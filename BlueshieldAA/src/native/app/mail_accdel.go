package main

// Borrar tu cuenta de los sitios donde estás registrado. BlueShieldAA nunca borra nada por su
// cuenta: te dice cómo se hace en cada sitio (directorio libre JustDeleteMe, licencia MIT, más de
// 2.600 webs), te abre su página de borrado o te prepara la petición por email para que la
// envíes tú, y después mira en tu buzón si el sitio confirma que la ha borrado.

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed jdm-sites.json.gz
var jdmEmbedded []byte

type jdmSite struct {
	Name         string   `json:"name"`
	URL          string   `json:"url"`
	URLES        string   `json:"url_es,omitempty"`
	Difficulty   string   `json:"difficulty"`
	Domains      []string `json:"domains"`
	Notes        string   `json:"notes,omitempty"`
	NotesES      string   `json:"notes_es,omitempty"`
	Email        string   `json:"email,omitempty"`
	EmailSubject string   `json:"email_subject,omitempty"`
	EmailBody    string   `json:"email_body,omitempty"`
}

var jdm struct {
	once  sync.Once
	mu    sync.Mutex
	sites []jdmSite
	byDom map[string]int
	byKey map[string]int
}

const jdmURL = "https://raw.githubusercontent.com/jdm-contrib/jdm/master/_data/sites.json"

func jdmLoad(dir string) {
	jdm.once.Do(func() {
		var list []jdmSite
		// copia descargada (más nueva), si la hay; si no, la que va dentro del programa
		if b, err := os.ReadFile(filepath.Join(dir, "borrar-cuentas.json")); err == nil {
			_ = json.Unmarshal(b, &list)
		}
		if len(list) < 500 {
			if zr, err := gzip.NewReader(bytes.NewReader(jdmEmbedded)); err == nil {
				b, _ := io.ReadAll(zr)
				list = nil
				_ = json.Unmarshal(b, &list)
			}
		}
		jdmIndex(list)
		go jdmRefresh(dir)
	})
}

func jdmIndex(list []jdmSite) {
	byDom, byKey := map[string]int{}, map[string]int{}
	for i, x := range list {
		for _, d := range x.Domains {
			d = strings.ToLower(strings.TrimPrefix(d, "www."))
			if _, ok := byDom[d]; !ok {
				byDom[d] = i
			}
			if b := baseDomain(d); b != "" {
				if _, ok := byDom[b]; !ok {
					byDom[b] = i
				}
			}
		}
		if k := nameKey(x.Name); len(k) >= 4 {
			if _, ok := byKey[k]; !ok {
				byKey[k] = i
			}
		}
	}
	jdm.mu.Lock()
	jdm.sites, jdm.byDom, jdm.byKey = list, byDom, byKey
	jdm.mu.Unlock()
}

// jdmRefresh: una vez por semana se baja el directorio actualizado (GitHub, sin claves).
func jdmRefresh(dir string) {
	p := filepath.Join(dir, "borrar-cuentas.json")
	if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) < 7*24*time.Hour {
		return
	}
	cl := &http.Client{Timeout: 30 * time.Second}
	res, err := cl.Get(jdmURL)
	if err != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 20<<20))
	if err != nil {
		return
	}
	var list []jdmSite
	if json.Unmarshal(b, &list) != nil || len(list) < 500 {
		return
	}
	slim, _ := json.Marshal(list)
	_ = os.WriteFile(p, slim, 0o600)
	jdmIndex(list)
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

func nameKey(s string) string {
	s = strings.ToLower(s)
	if i := strings.IndexAny(s, "(/"); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), " account")
	return nonAlnum.ReplaceAllString(s, "")
}

// jdmFind busca cómo borrar la cuenta de un sitio: por su dominio (o el dominio principal) y,
// si no, por el nombre del remitente (dropboxmail.com → Dropbox). approx = no es seguro.
func jdmFind(domain string, names []string) (site *jdmSite, approx bool) {
	jdm.mu.Lock()
	defer jdm.mu.Unlock()
	if len(jdm.sites) == 0 {
		return nil, false
	}
	d := strings.ToLower(domain)
	for _, k := range []string{d, baseDomain(d)} {
		if i, ok := jdm.byDom[k]; ok {
			x := jdm.sites[i]
			return &x, false
		}
	}
	for _, n := range names {
		if i, ok := jdm.byKey[nameKey(n)]; ok {
			x := jdm.sites[i]
			return &x, false
		}
	}
	// dropboxmail.com, em.riotgames.com…: el primer trozo del dominio empieza por el nombre
	label := nonAlnum.ReplaceAllString(strings.SplitN(baseDomain(d), ".", 2)[0], "")
	best, bl := -1, 0
	for k, i := range jdm.byKey {
		if len(k) >= 5 && len(k) > bl && strings.HasPrefix(label, k) {
			best, bl = i, len(k)
		}
	}
	if best >= 0 {
		x := jdm.sites[best]
		return &x, true
	}
	return nil, false
}

type AccDelInfo struct {
	Domain     string     `json:"domain"`
	Known      bool       `json:"known"`
	Approx     bool       `json:"approx"`
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	Difficulty string     `json:"difficulty"` // easy | medium | hard | impossible | limited
	Notes      string     `json:"notes"`
	NotesLang  string     `json:"notesLang"` // es | en
	Email      string     `json:"email"`
	Subject    string     `json:"subject"`
	Body       string     `json:"body"`
	Accounts   []string   `json:"accounts"` // tus direcciones donde recibes sus correos
	State      *AccDelRec `json:"state"`
}

// AccDelInfo: todo lo necesario para la ventana «Borrar mi cuenta» de un sitio.
func (s *MailService) AccDelInfo(domain string) AccDelInfo {
	jdmLoad(s.V.dir)
	out := AccDelInfo{Domain: domain, Accounts: []string{}}
	var names []string
	emails := map[string]string{}
	for _, a := range s.Accounts() {
		emails[a.ID] = a.Email
	}
	for _, r := range s.recsFor([]string{domain}) {
		names = r.Names
		for _, id := range r.Accounts {
			if e := emails[id]; e != "" {
				out.Accounts = append(out.Accounts, e)
			}
		}
	}
	if x, approx := jdmFind(domain, names); x != nil {
		out.Known, out.Approx, out.Name, out.Difficulty = true, approx, x.Name, x.Difficulty
		out.URL = x.URL
		if x.URLES != "" {
			out.URL = x.URLES
		}
		out.Notes, out.NotesLang = x.Notes, "en"
		if x.NotesES != "" {
			out.Notes, out.NotesLang = x.NotesES, "es"
		}
		out.Email, out.Subject, out.Body = x.Email, x.EmailSubject, x.EmailBody
	}
	if out.Name == "" && len(names) > 0 {
		out.Name = names[0]
	}
	if out.Subject == "" {
		out.Subject = "Solicitud de supresión de mi cuenta y mis datos (art. 17 RGPD)"
	}
	if out.Body == "" {
		out.Body = gdprDeleteBody(out.Name, domain)
	}
	s.V.With(false, func(d *MailData) {
		if r, ok := d.AccDel[domain]; ok {
			out.State = &r
		}
	})
	return out
}

func gdprDeleteBody(name, domain string) string {
	if name == "" {
		name = domain
	}
	return "Hola:\n\n" +
		"Al amparo del artículo 17 del Reglamento General de Protección de Datos (RGPD), solicito la " +
		"supresión de mi cuenta en " + name + " y de todos los datos personales asociados a esta dirección " +
		"de correo electrónico, así como la baja de cualquier comunicación comercial.\n\n" +
		"Os ruego que me confirméis por escrito la supresión en el plazo de un mes, tal como establece el " +
		"artículo 12.3 del RGPD.\n\nGracias.\n"
}

// AccDelMark apunta que se ha pedido el borrado (página abierta o email enviado).
func (s *MailService) AccDelMark(domain, method, detail string) error {
	return s.V.With(true, func(d *MailData) {
		if d.AccDel == nil {
			d.AccDel = map[string]AccDelRec{}
		}
		now := time.Now().Unix()
		if method == "manual" { // «Ya la he borrado»: lo confirmas tú
			r := d.AccDel[domain]
			if r.Date == 0 {
				r = AccDelRec{Date: now, Method: "manual", Detail: detail}
			}
			r.Confirmed, r.ConfirmHow = now, "lo has marcado tú como borrada"
			d.AccDel[domain] = r
			return
		}
		d.AccDel[domain] = AccDelRec{Date: now, Method: method, Detail: detail}
	})
}

// AccDelSend envía, desde tu cuenta, la petición de borrado por email (solo cuando pulsas Enviar).
func (s *MailService) AccDelSend(domain, accEmail, to, subject, body string) error {
	to = strings.TrimSpace(to)
	// solo a la dirección oficial de borrado que publica el directorio (nunca a una adivinada)
	if info := s.AccDelInfo(domain); info.Email == "" || !strings.EqualFold(info.Email, to) {
		return errString("este sitio no tiene una dirección oficial de borrado: usa su página")
	}
	if ok, why := mailDomainAlive(to); !ok {
		return errString("no se puede enviar: " + why)
	}
	var acc *MailAccount
	var cid string
	for _, a := range s.Accounts() {
		if strings.EqualFold(a.Email, accEmail) {
			x, c, err := s.account(a.ID)
			if err != nil {
				return err
			}
			acc, cid = x, c
		}
	}
	if acc == nil {
		return errString("elige desde qué cuenta enviarlo")
	}
	if err := s.smtpSend(acc, cid, []string{to}, buildMail(acc.Email, to, subject, body, "")); err != nil {
		return errString(friendlyMailErr(err))
	}
	s.Log("ok", "Petición de borrado de cuenta enviada a %s (%s) desde %s", to, domain, acc.Email)
	if err := s.AccDelMark(domain, "email", "petición de borrado enviada a "+to+" desde "+acc.Email); err != nil {
		return err
	}
	return s.V.With(true, func(d *MailData) {
		r := d.AccDel[domain]
		r.To = strings.ToLower(to)
		d.AccDel[domain] = r
	})
}

type errString string

func (e errString) Error() string { return string(e) }

var accDelConfirmRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`account (has been |was |is )?(deleted|closed|removed|terminated|deactivated)`, `(deleted|closed) your account`,
	`(deletion|erasure|closure) (request )?(received|confirmed|complete|completed|processed)`,
	`(received|processing) your (account )?(deletion|erasure|closure) request`, `goodbye from`, `sorry to see you go`,
	`cuenta (ha sido |se ha |fue )?(eliminada|borrada|cerrada|suprimida|desactivada)`, `(eliminado|borrado|cerrado) tu cuenta`,
	`solicitud de (eliminaci[oó]n|supresi[oó]n|borrado|cierre)`, `confirmaci[oó]n de (eliminaci[oó]n|cierre|baja de la cuenta)`,
	`compte (a [ée]t[ée] )?supprim[ée]`, `konto (wurde )?gel[öo]scht`,
}, "|"))

func isAccDelConfirmSubject(s string) bool { return accDelConfirmRe.MatchString(s) }

// VerifyAccDel mira en el buzón si los sitios han confirmado que han borrado tu cuenta.
func (s *MailService) VerifyAccDel(domains []string) map[string]bool {
	var want map[string]AccDelRec
	now := time.Now().Unix()
	s.V.With(false, func(d *MailData) {
		want = map[string]AccDelRec{}
		for k, v := range d.AccDel {
			if v.Confirmed != 0 {
				continue
			}
			if len(domains) == 0 && now-v.Date < 60*86400 {
				want[k] = v
			}
			for _, x := range domains {
				if x == k {
					want[k] = v
				}
			}
		}
	})
	out := map[string]bool{}
	if len(want) == 0 {
		return out
	}
	since := map[string]int64{}
	owners := map[string][]string{} // dominio que se mira → sitios a los que corresponde
	for d, v := range want {
		since[d] = v.Date
		owners[d] = append(owners[d], d)
		if v.To != "" {
			td := v.To[strings.LastIndex(v.To, "@")+1:]
			if td != d {
				if old, ok := since[td]; !ok || v.Date < old {
					since[td] = v.Date
				}
				owners[td] = append(owners[td], d)
			}
		}
	}
	found := map[string]mailHeader{}
	replies := map[string]mailHeader{}
	s.scanSince(since, unsubVerifyCap, func(dom string, h mailHeader) {
		for _, site := range owners[dom] {
			if h.TS < want[site].Date-60 {
				continue
			}
			switch {
			case isAccDelConfirmSubject(h.Subject):
				if h.TS > found[site].TS {
					found[site] = h
				}
			case isAccDelReply(h.Subject, dom, want[site]):
				if h.TS > replies[site].TS {
					replies[site] = h
				}
			}
		}
	})
	s.V.With(true, func(d *MailData) {
		for dom, base := range want {
			r, ok := d.AccDel[dom]
			if !ok || r.Date != base.Date {
				continue
			}
			r.Checked = now
			if h, ok := replies[dom]; ok && h.TS > r.Replied {
				r.Replied, r.ReplySubj = h.TS, trimRunes(h.Subject, 90)
			}
			if h, ok := found[dom]; ok {
				r.Confirmed, r.ConfirmHow = h.TS, "el sitio lo ha confirmado por email: «"+trimRunes(h.Subject, 70)+"»"
				s.Log("ok", "%s ha confirmado el borrado de tu cuenta", dom)
			}
			d.AccDel[dom] = r
			out[dom] = r.Confirmed > 0
		}
	})
	return out
}

var accDelReplyRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`^\s*(re|aw|rv|sv|antw)\s*:`, `your (privacy |data |personal data )?request`, `tu solicitud`, `su solicitud`,
	`personal (data|information)`, `datos personales`, `data subject`, `privacy (request|inquiry|team)`, `verif(y|ication)`, `verifica`,
	`case #?\d`, `ticket #?\d`, `request #?\d`, `caso`, `rgpd`, `gdpr`,
}, "|"))

// isAccDelReply: correo de la empresa en respuesta a la petición de borrado (sin confirmarlo):
// suelen pedir verificar tu identidad o rellenar su formulario de privacidad.
func isAccDelReply(subject, fromDomain string, r AccDelRec) bool {
	if r.Method != "email" || r.To == "" {
		return false
	}
	if isNoticeSubject(subject) && !accDelReplyRe.MatchString(subject) {
		return false
	}
	_ = fromDomain
	return accDelReplyRe.MatchString(subject)
}
