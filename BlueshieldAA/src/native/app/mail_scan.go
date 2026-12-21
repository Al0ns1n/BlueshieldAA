package main

// Escaneo de remitentes: en qué sitios tienes cuenta y de cuáles recibes publicidad.
// Incremental (solo los correos nuevos desde la última vez) y cifrado en disco.

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const scanCacheVersion = 2

type folderState struct {
	UIDValidity string `json:"uv"`
	LastUID     uint32 `json:"last"`
}

type subjEntry struct {
	T int64  `json:"t"`
	S string `json:"s"`
}

type SiteRec struct {
	Domain       string               `json:"domain"`
	Names        []string             `json:"names"`
	Addresses    []string             `json:"addresses"`
	Accounts     []string             `json:"accounts"`
	Count        int                  `json:"count"`
	Unread       int                  `json:"unread"`
	Promo        int                  `json:"promo"`
	AccountHits  int                  `json:"accountHits"`
	PurchaseHits int                  `json:"purchaseHits"`
	First        int64                `json:"first"`
	Last         int64                `json:"last"`
	LastPromo    int64                `json:"lastPromo"` // último correo de publicidad (para comprobar las bajas)
	Subjects     []subjEntry          `json:"subjects"`
	Unsub        map[string]UnsubInfo `json:"unsub"`       // enlaces de baja sacados de la PUBLICIDAD
	UnsubNotice  map[string]UnsubInfo `json:"unsubNotice"` // enlaces de baja sacados de AVISOS DE CUENTA
}

type ScanCache struct {
	Version   int                     `json:"version"`
	Folders   map[string]*folderState `json:"folders"`
	Domains   map[string]*SiteRec     `json:"domains"`
	ScannedAt int64                   `json:"scannedAt"`
}

func emptyCache() *ScanCache {
	return &ScanCache{Version: scanCacheVersion, Folders: map[string]*folderState{}, Domains: map[string]*SiteRec{}}
}

func newSite(d string) *SiteRec {
	return &SiteRec{Domain: d, Names: []string{}, Addresses: []string{}, Accounts: []string{}, Subjects: []subjEntry{},
		Unsub: map[string]UnsubInfo{}, UnsubNotice: map[string]UnsubInfo{}}
}

func addUnique(l []string, v string, max int) []string {
	if v == "" || len(l) >= max {
		return l
	}
	for _, x := range l {
		if x == v {
			return l
		}
	}
	return append(l, v)
}

func trimSubjects(r *SiteRec, n int) {
	sort.Slice(r.Subjects, func(i, j int) bool { return r.Subjects[i].T > r.Subjects[j].T })
	if len(r.Subjects) > n {
		r.Subjects = r.Subjects[:n]
	}
}

// addMessage suma un correo a las estadísticas de su dominio.
func addMessage(domains map[string]*SiteRec, accID string, h mailHeader, seen bool, own map[string]bool) {
	if h.FromAddr == "" || own[h.FromAddr] {
		return
	}
	dom := domainOf(h.FromAddr)
	if !strings.Contains(dom, ".") {
		return
	}
	r := domains[dom]
	if r == nil {
		r = newSite(dom)
		domains[dom] = r
	}
	r.Count++
	if !seen {
		r.Unread++
	}
	r.Accounts = addUnique(r.Accounts, accID, 100)
	if h.TS > 0 {
		if r.First == 0 || h.TS < r.First {
			r.First = h.TS
		}
		if h.TS > r.Last {
			r.Last = h.TS
		}
	}
	r.Names = addUnique(r.Names, h.FromName, 6)
	r.Addresses = addUnique(r.Addresses, h.FromAddr, 6)
	notice := true
	switch {
	case accountRe.MatchString(h.Subject):
		r.AccountHits++
	case purchaseRe.MatchString(h.Subject):
		r.PurchaseHits++
	default:
		r.Promo++
		notice = false
		if h.TS > r.LastPromo {
			r.LastPromo = h.TS
		}
	}
	r.Subjects = append(r.Subjects, subjEntry{h.TS, h.Subject})
	if len(r.Subjects) > 30 {
		trimSubjects(r, 10)
	}
	if h.UnsubMail != "" || h.UnsubHTTP != "" {
		m := r.Unsub
		if notice {
			m = r.UnsubNotice
		}
		if cur, ok := m[accID]; !ok || h.TS >= cur.Date {
			m[accID] = UnsubInfo{Mailto: h.UnsubMail, HTTP: h.UnsubHTTP, OneClick: h.OneClick, Date: h.TS}
		}
	}
}

var (
	mailArchiveNames = map[string]bool{"archive": true, "archivo": true, "archivados": true, "archivar": true}
	mailJunkNames    = map[string]bool{"junk": true, "spam": true, "junk email": true, "junk e-mail": true, "correo no deseado": true, "bulk mail": true}
	mailTrashNames   = map[string]bool{"trash": true, "papelera": true, "deleted items": true, "deleted messages": true, "deleted": true,
		"elementos eliminados": true, "[gmail]/trash": true, "[gmail]/papelera": true, "inbox.trash": true}
)

// pickScanFolders: "Todos" (Gmail) o Entrada + Archivo; más Spam. Nunca Enviados, Borradores ni Papelera.
func pickScanFolders(l []imapFolder) []imapFolder {
	var usable, chosen []imapFolder
	for _, f := range l {
		if !f.Flags[`\noselect`] && !f.Flags[`\nonexistent`] {
			usable = append(usable, f)
		}
	}
	pick := func(ok func(f imapFolder) bool) []imapFolder {
		var o []imapFolder
		for _, f := range usable {
			if ok(f) {
				o = append(o, f)
			}
		}
		return o
	}
	last := func(f imapFolder) string {
		p := strings.FieldsFunc(strings.ToLower(f.Display), func(r rune) bool { return r == '/' || r == '.' })
		if len(p) == 0 {
			return ""
		}
		return p[len(p)-1]
	}
	if all := pick(func(f imapFolder) bool { return f.Flags[`\all`] }); len(all) > 0 {
		chosen = append(chosen, all[0])
	} else {
		chosen = append(chosen, pick(func(f imapFolder) bool { return strings.EqualFold(f.Name, "INBOX") })...)
		arch := pick(func(f imapFolder) bool { return f.Flags[`\archive`] })
		if len(arch) == 0 {
			arch = pick(func(f imapFolder) bool { return mailArchiveNames[strings.ToLower(f.Display)] })
		}
		chosen = append(chosen, arch...)
	}
	junk := pick(func(f imapFolder) bool { return f.Flags[`\junk`] })
	if len(junk) == 0 {
		junk = pick(func(f imapFolder) bool { return mailJunkNames[last(f)] })
	}
	chosen = append(chosen, junk...)
	seen := map[string]bool{}
	var out []imapFolder
	for _, f := range chosen {
		if !seen[f.Name] {
			seen[f.Name] = true
			out = append(out, f)
		}
	}
	return out
}

func findTrash(l []imapFolder) string {
	for _, f := range l {
		if f.Flags[`\trash`] {
			return f.Name
		}
	}
	for _, f := range l {
		if mailTrashNames[strings.ToLower(f.Display)] {
			return f.Name
		}
	}
	return ""
}

// scanAccount: escaneo incremental de una cuenta.
func scanAccount(c *imapClient, acc *MailAccount, cache *ScanCache, own map[string]bool, limit int,
	progress func(text string, frac float64), stop <-chan struct{}, log func(string)) (*ScanCache, error) {
	if cache == nil || cache.Version != scanCacheVersion {
		if cache != nil {
			log(acc.Email + ": resultados de una versión anterior; se analiza desde cero.")
		}
		cache = emptyCache()
	}
	l, err := c.List()
	if err != nil {
		return cache, err
	}
	folders := pickScanFolders(l)
	names := []string{}
	for _, f := range folders {
		names = append(names, f.Display)
	}
	log(acc.Email + ": carpetas a analizar: " + strings.Join(names, ", "))
	uvs := map[string]string{}
	for _, f := range folders {
		uv, err := c.Select(f.Name, true)
		if err != nil {
			continue
		}
		uvs[f.Name] = uv
		if st := cache.Folders[f.Name]; st != nil && st.UIDValidity != "" && st.UIDValidity != uv {
			log(acc.Email + ": el servidor renumeró los mensajes; se analiza desde cero.")
			cache = emptyCache()
		}
	}
	for _, f := range folders {
		uv, ok := uvs[f.Name]
		if !ok {
			continue
		}
		if _, err := c.Select(f.Name, true); err != nil {
			continue
		}
		st := cache.Folders[f.Name]
		if st == nil {
			st = &folderState{UIDValidity: uv}
			cache.Folders[f.Name] = st
		}
		crit := "ALL"
		if st.LastUID > 0 {
			crit = fmt.Sprintf("UID %d:*", st.LastUID+1)
		}
		all, err := c.UIDSearch(crit)
		if err != nil {
			return cache, err
		}
		var uids []uint32
		for _, u := range all {
			if u > st.LastUID {
				uids = append(uids, u)
			}
		}
		if st.LastUID == 0 && limit > 0 && len(uids) > limit {
			uids = uids[len(uids)-limit:]
		}
		for k := 0; k < len(uids); k += 250 {
			select {
			case <-stop:
				return cache, nil
			default:
			}
			chunk := uids[k:min(k+250, len(uids))]
			fs, err := c.UIDFetch(uidSet(chunk), "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)]")
			if err != nil {
				return cache, err
			}
			for _, m := range fs {
				addMessage(cache.Domains, acc.ID, parseHeader(m.Body), m.Seen(), own)
			}
			st.LastUID = chunk[len(chunk)-1]
			done := min(k+250, len(uids))
			progress(fmt.Sprintf("%s · %s: %s de %s correos", acc.Email, f.Display, thousands(done), thousands(len(uids))), float64(done)/float64(len(uids)))
		}
	}
	for _, r := range cache.Domains {
		trimSubjects(r, 10)
	}
	cache.ScannedAt = time.Now().Unix()
	return cache, nil
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}

// ---------- escaneo en segundo plano ----------

type scanState struct {
	mu      sync.Mutex
	running bool
	stop    chan struct{}
	text    string
	frac    float64
	acc     int
	accs    int
	errors  []string
	doneAt  int64
}

func (s *MailService) ScanStart(full bool) error {
	accs := s.Accounts()
	if len(accs) == 0 {
		return errors.New("primero añade alguna cuenta de correo")
	}
	var limit int
	s.V.With(false, func(d *MailData) { limit = d.Settings.ScanLimit })
	s.scan.mu.Lock()
	if s.scan.running {
		s.scan.mu.Unlock()
		return nil
	}
	s.scan.running, s.scan.stop, s.scan.errors, s.scan.text, s.scan.frac, s.scan.accs = true, make(chan struct{}), []string{}, "Conectando…", 0, len(accs)
	stop := s.scan.stop
	s.scan.mu.Unlock()
	own := map[string]bool{}
	for _, a := range accs {
		own[a.Email] = true
	}
	go func() {
		for i, a := range accs {
			select {
			case <-stop:
			default:
			}
			s.scan.mu.Lock()
			s.scan.acc = i
			s.scan.text, s.scan.frac = a.Email+": conectando…", 0
			s.scan.mu.Unlock()
			var cache *ScanCache
			if !full {
				cache = s.V.LoadCache(a.ID)
			}
			err := s.withIMAP(a.ID, func(c *imapClient, acc *MailAccount) error {
				nc, err := scanAccount(c, acc, cache, own, limit, func(t string, f float64) {
					s.scan.mu.Lock()
					s.scan.text, s.scan.frac = t, f
					s.scan.mu.Unlock()
				}, stop, func(m string) { s.Log("info", "%s", m) })
				if nc != nil {
					s.V.SaveCache(acc.ID, nc)
					s.Log("ok", "%s: %d remitentes distintos", acc.Email, len(nc.Domains))
				}
				return err
			})
			if err != nil {
				s.scan.mu.Lock()
				s.scan.errors = append(s.scan.errors, a.Email+": "+friendlyMailErr(err))
				s.scan.mu.Unlock()
				s.Log("warn", "Escaneo de %s: %v", a.Email, err)
			}
			select {
			case <-stop:
				goto end
			default:
			}
		}
	end:
		s.scan.mu.Lock()
		s.scan.running, s.scan.doneAt = false, time.Now().Unix()
		s.scan.mu.Unlock()
	}()
	return nil
}

func (s *MailService) ScanStop() {
	s.scan.mu.Lock()
	if s.scan.running && s.scan.stop != nil {
		select {
		case <-s.scan.stop:
		default:
			close(s.scan.stop)
		}
	}
	s.scan.mu.Unlock()
}

func (s *MailService) ScanPoll() map[string]any {
	s.scan.mu.Lock()
	defer s.scan.mu.Unlock()
	total := 0.0
	if s.scan.accs > 0 {
		total = (float64(s.scan.acc) + s.scan.frac) / float64(s.scan.accs)
	}
	return map[string]any{"running": s.scan.running, "text": s.scan.text, "frac": total, "errors": append([]string{}, s.scan.errors...), "doneAt": s.scan.doneAt}
}

// ---------- vista de sitios para la interfaz ----------

func (s *MailService) merged() (map[string]*SiteRec, int64, bool) {
	out := map[string]*SiteRec{}
	var last int64
	stale := false
	for _, a := range s.Accounts() {
		c := s.V.LoadCache(a.ID)
		if c == nil {
			continue
		}
		if c.Version != scanCacheVersion {
			stale = true
		}
		if c.ScannedAt > last {
			last = c.ScannedAt
		}
		for d, r := range c.Domains {
			m := out[d]
			if m == nil {
				m = newSite(d)
				out[d] = m
			}
			m.Count += r.Count
			m.Unread += r.Unread
			m.Promo += r.Promo
			m.AccountHits += r.AccountHits
			m.PurchaseHits += r.PurchaseHits
			if r.First > 0 && (m.First == 0 || r.First < m.First) {
				m.First = r.First
			}
			if r.Last > m.Last {
				m.Last = r.Last
			}
			for _, x := range r.Names {
				m.Names = addUnique(m.Names, x, 6)
			}
			for _, x := range r.Addresses {
				m.Addresses = addUnique(m.Addresses, x, 6)
			}
			for _, x := range r.Accounts {
				m.Accounts = addUnique(m.Accounts, x, 100)
			}
			m.Subjects = append(m.Subjects, r.Subjects...)
			trimSubjects(m, 10)
			for k, v := range r.Unsub {
				m.Unsub[k] = v
			}
			for k, v := range r.UnsubNotice {
				m.UnsubNotice[k] = v
			}
		}
	}
	return out, last, stale
}

func classifySite(r *SiteRec) string {
	if isPersonalDomain(r.Domain) {
		return "Persona"
	}
	acct := r.AccountHits > 0 || r.PurchaseHits > 0
	news := len(r.Unsub) > 0
	switch {
	case acct && news:
		return "Cuenta + publicidad"
	case acct:
		return "Cuenta"
	case news:
		return "Publicidad"
	}
	return "Otro"
}

func unsubHow(u UnsubInfo) string {
	switch {
	case u.OneClick:
		return "1 clic"
	case u.Mailto != "":
		return "Email"
	case u.HTTP != "":
		return "Web"
	}
	return ""
}

func unsubLabel(r *SiteRec) string {
	if len(r.Unsub) == 0 && len(r.UnsubNotice) > 0 {
		return "Solo avisos"
	}
	k := map[string]bool{}
	for _, u := range r.Unsub {
		k[unsubHow(u)] = true
	}
	var o []string
	for _, x := range []string{"1 clic", "Email", "Web"} {
		if k[x] {
			o = append(o, x)
		}
	}
	return strings.Join(o, " / ")
}

type SiteOut struct {
	Domain      string              `json:"domain"`
	Kind        string              `json:"kind"`
	Count       int                 `json:"count"`
	Unread      int                 `json:"unread"`
	Promo       int                 `json:"promo"`
	Notices     int                 `json:"notices"`
	AccountHits int                 `json:"accountHits"`
	First       int64               `json:"first"`
	Last        int64               `json:"last"`
	Accounts    []string            `json:"accounts"`
	Names       []string            `json:"names"`
	Addresses   []string            `json:"addresses"`
	Subjects    []subjEntry         `json:"subjects"`
	UnsubLabel  string              `json:"unsubLabel"`
	UnsubPromo  []map[string]string `json:"unsubPromo"`
	UnsubNotice []map[string]string `json:"unsubNotice"`
	State       *UnsubRec           `json:"state"`
	KindNote    string              `json:"kindNote,omitempty"`
	KindPending bool                `json:"kindPending,omitempty"`
	AccDel      *AccDelRec          `json:"accDel,omitempty"`
	Check       string              `json:"check"` // confirmada | pendiente | siguen (tras darse de baja)
	LastPromo   int64               `json:"lastPromo"`
	Hidden      bool                `json:"hidden"`
}

// UnsubCheck: ¿la baja ha funcionado de verdad? Se mira si el sitio te ha seguido mandando
// publicidad después de pedirla (dando 2 días de margen, que es lo que suelen tardar).
//   - siguen: hay publicidad posterior a la baja + 2 días → no ha funcionado
//   - confirmada: han pasado 7 días sin publicidad nueva
//   - pendiente: aún es pronto para saberlo
func UnsubCheck(st *UnsubRec, lastPromo, now int64, lastAny ...int64) string {
	if st == nil {
		return ""
	}
	lp := max(lastPromo, st.PromoAfter)
	wait := int64(7 * 86400)
	if st.Method == "auto" {
		wait = 3 * 86400 // aceptada por su servidor: la ley (y el RFC 8058) les da 2 días
	}
	switch {
	case lp > st.Date+2*86400:
		return "siguen"
	case st.Confirmed > 0:
		return "confirmada"
	case len(lastAny) > 0 && lastAny[0] > 0 && lastAny[0] < st.Date-180*86400:
		// hacía más de 6 meses que no escribía: no hay nada que esperar
		return "inactivo"
	case now > st.Date+wait && st.Checked > st.Date+wait:
		// se ha mirado el buzón pasado el plazo y no ha llegado publicidad
		return "confirmada"
	}
	return "pendiente"
}

func (s *MailService) Sites() map[string]any {
	recs, last, stale := s.merged()
	emails := map[string]string{}
	for _, a := range s.Accounts() {
		emails[a.ID] = a.Email
	}
	var unsub map[string]UnsubRec
	accdel := map[string]AccDelRec{}
	hidden := map[string]bool{}
	s.V.With(false, func(d *MailData) {
		for k, v := range d.AccDel {
			accdel[k] = v
		}
		unsub = map[string]UnsubRec{}
		for k, v := range d.Unsub {
			unsub[k] = v
		}
		for _, h := range d.Hidden {
			hidden[h] = true
		}
	})
	desc := func(m map[string]UnsubInfo) []map[string]string {
		o := []map[string]string{}
		for id, u := range m {
			o = append(o, map[string]string{"account": emails[id], "how": unsubHow(u)})
		}
		sort.Slice(o, func(i, j int) bool { return o[i]["account"] < o[j]["account"] })
		return o
	}
	sites := []SiteOut{}
	for _, r := range recs {
		so := SiteOut{Domain: r.Domain, Kind: classifySite(r), Count: r.Count, Unread: r.Unread, Promo: r.Promo,
			Notices: r.AccountHits + r.PurchaseHits, AccountHits: r.AccountHits, First: r.First, Last: r.Last,
			Names: r.Names, Addresses: r.Addresses, Subjects: r.Subjects, UnsubLabel: unsubLabel(r),
			UnsubPromo: desc(r.Unsub), UnsubNotice: desc(r.UnsubNotice), Hidden: hidden[r.Domain], Accounts: []string{}}
		for _, id := range r.Accounts {
			if e := emails[id]; e != "" {
				so.Accounts = append(so.Accounts, e)
			}
		}
		so.LastPromo = r.LastPromo
		if u, ok := unsub[r.Domain]; ok {
			u := u
			so.State = &u
			so.Check = UnsubCheck(&u, r.LastPromo, time.Now().Unix(), r.Last)
			// confirmada de verdad: el tipo cambia (ya no te mandan publicidad)
			// y también nada más darse de baja (un clic aceptado o email enviado), como
			// «por confirmar»; si siguen mandando publicidad, vuelve a su tipo de antes
			done := so.Check == "confirmada" || so.Check == "inactivo"
			asked := so.Check == "pendiente" && (u.Method == "auto" || u.Method == "email")
			if done || asked {
				switch so.Kind {
				case "Cuenta + publicidad":
					so.Kind = "Cuenta"
					so.KindNote = "sin publicidad"
				case "Publicidad", "Otro":
					so.Kind = "Dado de baja"
				}
				if asked {
					so.KindPending = true
					if so.KindNote == "" {
						so.KindNote = "por confirmar"
					}
				}
			}
		}
		if a, ok := accdel[r.Domain]; ok {
			a := a
			so.AccDel = &a
			if a.Confirmed > 0 {
				so.Kind, so.KindNote = "Borrada", "cuenta eliminada"
			}
		}
		sites = append(sites, so)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Count > sites[j].Count })
	return map[string]any{"sites": sites, "scannedAt": last, "stale": stale}
}

func (s *MailService) recsFor(domains []string) []*SiteRec {
	recs, _, _ := s.merged()
	var out []*SiteRec
	for _, d := range domains {
		if r := recs[d]; r != nil {
			out = append(out, r)
		}
	}
	return out
}

// UnsubPreview cuenta lo que se haría en cada modo (para el diálogo).
func (s *MailService) UnsubPreview(domains []string) map[string]any {
	recs := s.recsFor(domains)
	out := map[string]any{"sites": len(recs)}
	for _, mode := range []string{"publicidad", "todo"} {
		one, mail, web := 0, 0, 0
		touched := map[string]bool{}
		for _, r := range recs {
			for _, st := range unsubPlan(r, mode == "todo") {
				touched[r.Domain] = true
				switch {
				case st.Info.OneClick:
					one++
				case st.Info.Mailto != "":
					mail++
				default:
					web++
				}
			}
		}
		skipped := []string{}
		for _, r := range recs {
			if !touched[r.Domain] && len(r.UnsubNotice) > 0 {
				skipped = append(skipped, r.Domain)
			}
		}
		none := 0
		for _, r := range recs {
			if len(r.Unsub) == 0 && len(r.UnsubNotice) == 0 {
				none++
			}
		}
		out[mode] = map[string]any{"sites": len(touched), "oneClick": one, "email": mail, "web": web, "onlyNotices": skipped, "none": none}
	}
	return out
}

func (s *MailService) Unsubscribe(domains []string, mode string) UnsubResult {
	if mode != "todo" {
		mode = "publicidad"
	}
	return s.runUnsub(s.recsFor(domains), mode)
}

// DeleteFromDomains mueve a la papelera los correos de esos sitios (todos o solo la publicidad).
func (s *MailService) DeleteFromDomains(domains []string, mode string) (int, error) {
	return s.DeleteFromDomainsP(domains, mode, nil, nil)
}

// DeleteFromDomainsP: igual, avisando de cada sitio con prog(dominio, movidos) y descontando
// lo borrado de los resultados del escaneo al momento (sin tener que escanear de nuevo).
func (s *MailService) DeleteFromDomainsP(domains []string, mode string, prog func(dom string, moved int, acc string), say func(string)) (int, error) {
	if prog == nil {
		prog = func(string, int, string) {}
	}
	if say == nil {
		say = func(string) {}
	}
	recs := s.recsFor(domains)
	keepNotices := mode != "todo"
	s.V.With(true, func(d *MailData) {
		d.Settings.DeleteMode = map[bool]string{true: "publicidad", false: "todo"}[keepNotices]
	})
	moved := 0
	var errs []string
	for _, a := range s.Accounts() {
		var mine []string
		for _, r := range recs {
			for _, id := range r.Accounts {
				if id == a.ID {
					mine = append(mine, r.Domain)
				}
			}
		}
		if len(mine) == 0 {
			continue
		}
		say("Conectando con " + a.Email + "…")
		err := s.withIMAP(a.ID, func(c *imapClient, acc *MailAccount) error {
			l, err := c.List()
			if err != nil {
				return err
			}
			trash := findTrash(l)
			gmail := isGmail(c, acc)
			for _, f := range pickScanFolders(l) {
				if f.Name == trash {
					continue
				}
				if _, err := c.Select(f.Name, false); err != nil {
					continue
				}
				for _, dom := range mine {
					say("Buscando los correos de " + dom + " en " + f.Display + "…")
					// Gmail: su buscador (al momento); «FROM» en «Todos» puede tardar minutos
					crit := `FROM ` + imapQuoteMailbox(dom)
					if gmail {
						crit = `X-GM-RAW ` + imapQuoteMailbox("from:"+dom)
					}
					cand, err := c.UIDSearch(crit)
					if err != nil || len(cand) == 0 {
						continue
					}
					var match []uint32
					for k := 0; k < len(cand); k += 250 {
						fs, err := c.UIDFetch(uidSet(cand[k:min(k+250, len(cand))]), "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]")
						if err != nil {
							return err
						}
						for _, m := range fs {
							h := parseHeader(m.Body)
							if domainOf(h.FromAddr) != dom || (keepNotices && isNoticeSubject(h.Subject)) {
								continue
							}
							match = append(match, m.UID)
						}
					}
					if len(match) > 0 {
						say(fmt.Sprintf("Moviendo %d correos de %s a la papelera…", len(match), dom))
					}
					for k := 0; k < len(match); k += 500 {
						if err := c.MoveToTrash(uidSet(match[k:min(k+500, len(match))]), trash); err != nil {
							return err
						}
					}
					moved += len(match)
					s.Log("ok", "%s: %d correos a la papelera en %s", dom, len(match), acc.Email)
					if len(match) > 0 {
						s.discountCache(acc.ID, dom, len(match), keepNotices)
					}
					prog(dom, len(match), acc.Email)
				}
			}
			return nil
		})
		if err != nil {
			errs = append(errs, a.Email+": "+friendlyMailErr(err))
		}
	}
	if len(errs) > 0 {
		return moved, errors.New(strings.Join(errs, "\n"))
	}
	return moved, nil
}

// refreshUnsubLinks: los enlaces de baja caducan (Google, Amazon, LinkedIn… firman cada enlace y
// lo invalidan con el tiempo), y el escaneo pudo guardarlos hace semanas. Antes de darse de baja
// se leen las cabeceras de los correos MÁS RECIENTES de cada sitio, directamente del servidor,
// para usar el enlace vigente. Si algo falla, se sigue con el enlace guardado.
func (s *MailService) refreshUnsubLinks(recs []*SiteRec, prog ...func(string)) {
	if len(recs) == 0 {
		return
	}
	say := func(string) {}
	if len(prog) > 0 && prog[0] != nil {
		say = prog[0]
	}
	byAcc := map[string][]*SiteRec{}
	for _, r := range recs {
		for _, id := range r.Accounts {
			byAcc[id] = appendRec(byAcc[id], r)
		}
		for id := range r.Unsub {
			byAcc[id] = appendRec(byAcc[id], r)
		}
		for id := range r.UnsubNotice {
			byAcc[id] = appendRec(byAcc[id], r)
		}
	}
	since := time.Now().AddDate(0, 0, -180)
	for id, list := range byAcc {
		acc, _, err := s.account(id)
		if err != nil {
			continue
		}
		say("Buscando los enlaces de baja más recientes en " + acc.Email + "…")
		s.Log("info", "Bajas: buscando enlaces recientes en %s", acc.Email)
		// Tope de tiempo por cuenta: si el servidor tarda, se sigue con los enlaces guardados y
		// la búsqueda se abandona (nunca se espera a que termine).
		var mu sync.Mutex
		var cur *imapClient
		abandoned := false
		done := make(chan struct{})
		found := map[*SiteRec]map[string]UnsubInfo{}
		foundN := map[*SiteRec]map[string]UnsubInfo{}
		t0 := time.Now()
		go func() {
			defer close(done)
			_ = s.withIMAP(id, func(c *imapClient, acc *MailAccount) error {
				mu.Lock()
				cur = c
				stop := abandoned
				mu.Unlock()
				if stop {
					return nil
				}
				s.Log("info", "Bajas: conectado a %s en %.1f s", acc.Email, time.Since(t0).Seconds())
				l, err := c.List()
				if err != nil {
					return err
				}
				gmail := isGmail(c, acc)
				for _, f := range pickScanFolders(l) {
					if _, err := c.Select(f.Name, true); err != nil {
						continue
					}
					for _, r := range list {
						// Gmail: su propio buscador (rapidísimo); el resto: remitente + últimos 6 meses
						crit := `FROM ` + imapQuoteMailbox(r.Domain) + ` SINCE ` + since.Format("02-Jan-2006")
						if gmail {
							crit = `X-GM-RAW ` + imapQuoteMailbox("from:"+r.Domain+" newer_than:180d")
						}
						uids, err := c.UIDSearch(crit)
						if err != nil || len(uids) == 0 {
							continue
						}
						if len(uids) > 10 {
							uids = uids[len(uids)-10:]
						}
						fs, err := c.UIDFetch(uidSet(uids), "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)]")
						if err != nil {
							continue
						}
						mu.Lock()
						for _, m := range fs {
							h := parseHeader(m.Body)
							if domainOf(h.FromAddr) != r.Domain || (h.UnsubMail == "" && h.UnsubHTTP == "") {
								continue
							}
							dst := found
							if isNoticeSubject(h.Subject) {
								dst = foundN
							}
							if dst[r] == nil {
								dst[r] = map[string]UnsubInfo{}
							}
							if cur, ok := dst[r][acc.ID]; !ok || h.TS >= cur.Date {
								dst[r][acc.ID] = UnsubInfo{Mailto: h.UnsubMail, HTTP: h.UnsubHTTP, OneClick: h.OneClick, Date: h.TS}
							}
						}
						mu.Unlock()
					}
				}
				return nil
			})
		}()
		select {
		case <-done:
		case <-time.After(unsubRefreshCap):
			mu.Lock()
			abandoned = true
			cur.Abort()
			mu.Unlock()
			s.Log("warn", "%s tarda en responder: se usan los enlaces de baja guardados en el escaneo", acc.Email)
		}
		s.Log("info", "Bajas: enlaces de %s revisados en %.1f s", acc.Email, time.Since(t0).Seconds())
		mu.Lock()
		// solo se aplica lo que se terminó de leer, y solo si es más nuevo
		for r, m := range found {
			for k, v := range m {
				if cur, ok := r.Unsub[k]; !ok || v.Date >= cur.Date {
					r.Unsub[k] = v
				}
			}
		}
		for r, m := range foundN {
			for k, v := range m {
				if cur, ok := r.UnsubNotice[k]; !ok || v.Date >= cur.Date {
					r.UnsubNotice[k] = v
				}
			}
		}
		mu.Unlock()
	}
}

// isGmail: el servidor es Gmail (tiene su propio buscador, X-GM-RAW, mucho más rápido).
func isGmail(c *imapClient, acc *MailAccount) bool {
	h := strings.ToLower(acc.IMAPHost)
	return c.caps["X-GM-EXT-1"] || strings.HasSuffix(h, "gmail.com") || strings.HasSuffix(h, "googlemail.com")
}

// unsubRefreshCap: lo máximo que se espera por cuenta al buscar los enlaces de baja recientes.
var unsubRefreshCap = 12 * time.Second

func appendRec(l []*SiteRec, r *SiteRec) []*SiteRec {
	for _, x := range l {
		if x == r {
			return l
		}
	}
	return append(l, r)
}

// discountCache descuenta del escaneo guardado los correos que se acaban de mandar a la papelera.
func (s *MailService) discountCache(accID, dom string, n int, onlyPromo bool) {
	c := s.V.LoadCache(accID)
	if c == nil || c.Domains[dom] == nil {
		return
	}
	r := c.Domains[dom]
	r.Count -= n
	if onlyPromo {
		r.Promo = max(0, r.Promo-n)
	} else {
		r.Promo, r.AccountHits, r.PurchaseHits, r.Unread = 0, 0, 0, 0
	}
	if r.Count <= 0 {
		delete(c.Domains, dom)
	}
	s.V.SaveCache(accID, c)
}

func (s *MailService) SetHidden(domains []string, hide bool) error {
	return s.V.With(true, func(d *MailData) {
		set := map[string]bool{}
		for _, h := range d.Hidden {
			set[h] = true
		}
		for _, x := range domains {
			set[x] = hide
		}
		d.Hidden = []string{}
		for h, on := range set {
			if on {
				d.Hidden = append(d.Hidden, h)
			}
		}
		sort.Strings(d.Hidden)
	})
}

// SitesCSV: la lista completa, separada por ';' para que Excel en español la abra bien.
func (s *MailService) SitesCSV() []byte {
	v := s.Sites()
	var b bytes.Buffer
	b.WriteString("\xef\xbb\xbf")
	w := csv.NewWriter(&b)
	w.Comma = ';'
	w.Write([]string{"Sitio", "Tipo", "Correos", "Publicidad", "Avisos de cuenta", "Sin leer", "Primero", "Último", "Cuentas", "Baja de publicidad", "Estado", "Remitentes", "Último asunto"})
	for _, x := range v["sites"].([]SiteOut) {
		st := ""
		if x.State != nil {
			st = x.State.Detail + " " + fmtUnix(x.State.Date)
		}
		last := ""
		if len(x.Subjects) > 0 {
			last = x.Subjects[0].S
		}
		w.Write([]string{x.Domain, x.Kind, fmt.Sprint(x.Count), fmt.Sprint(x.Promo), fmt.Sprint(x.Notices), fmt.Sprint(x.Unread),
			fmtUnix(x.First), fmtUnix(x.Last), strings.Join(x.Accounts, ", "), x.UnsubLabel, st, strings.Join(x.Addresses, ", "), last})
	}
	w.Flush()
	return b.Bytes()
}
