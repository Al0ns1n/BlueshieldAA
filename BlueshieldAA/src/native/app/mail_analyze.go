package main

// Analizador de remitente: quién te ha mandado un correo DE VERDAD, sin tener que pegar las
// cabeceras en webs como MXToolbox. Todo se calcula en el equipo; solo se hacen consultas DNS
// (SPF, DMARC, MX, DNS inverso y listas negras públicas) y una consulta RDAP (fecha de alta del
// dominio). El correo no sale del equipo.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type MACheck struct {
	Status string `json:"status"` // ok | warn | bad | info
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type MAHop struct {
	From  string `json:"from"`
	IP    string `json:"ip"`
	By    string `json:"by"`
	When  int64  `json:"when"`
	Delay int64  `json:"delay"` // segundos desde el salto anterior
	RDNS  string `json:"rdns,omitempty"`
}

type MailAnalysis struct {
	Verdict    string    `json:"verdict"` // ok | warn | bad
	Summary    string    `json:"summary"`
	FromName   string    `json:"fromName"`
	FromAddr   string    `json:"fromAddr"`
	ReturnPath string    `json:"returnPath"`
	ReplyTo    string    `json:"replyTo"`
	OriginIP   string    `json:"originIp"`
	OriginHost string    `json:"originHost"`
	Checks     []MACheck `json:"checks"`
	Hops       []MAHop   `json:"hops"`
	Links      []string  `json:"links"`
	Headers    string    `json:"headers"`
}

// AnalyzeMessage analiza un correo de la bandeja.
func (s *MailService) AnalyzeMessage(key string) (*MailAnalysis, error) {
	m, err := s.msg(key)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = s.withIMAP(m.AccID, func(c *imapClient, acc *MailAccount) error {
		if _, err := c.Select(m.Folder, true); err != nil {
			return err
		}
		fs, err := c.UIDFetch(strconv.FormatUint(uint64(m.UID), 10), "BODY.PEEK[]")
		if err != nil {
			return err
		}
		if len(fs) == 0 {
			return errString("no se encontró el mensaje (¿se ha borrado o movido?)")
		}
		raw = fs[0].Body
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.AnalyzeRaw(string(raw)), nil
}

// AnalyzeRaw analiza un correo entero o solo sus cabeceras (pegadas a mano).
func (s *MailService) AnalyzeRaw(raw string) *MailAnalysis {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	hdrEnd := strings.Index(raw, "\r\n\r\n")
	headers := raw
	if hdrEnd >= 0 {
		headers = raw[:hdrEnd]
	}
	full := raw
	if hdrEnd < 0 {
		full = raw + "\r\n\r\n"
	}
	jdmLoad(s.V.dir)
	a := &MailAnalysis{Checks: []MACheck{}, Hops: []MAHop{}, Links: []string{}, Headers: headers}
	msg, err := mail.ReadMessage(strings.NewReader(full))
	if err != nil {
		a.Verdict, a.Summary = "warn", "No se han podido leer las cabeceras de este correo."
		return a
	}
	h := msg.Header
	a.FromName, a.FromAddr = parseFrom(h.Get("From"))
	a.FromName = decodeHeader(a.FromName)
	a.FromAddr = strings.ToLower(a.FromAddr)
	_, a.ReturnPath = parseFrom(h.Get("Return-Path"))
	a.ReturnPath = strings.ToLower(a.ReturnPath)
	_, a.ReplyTo = parseFrom(h.Get("Reply-To"))
	a.ReplyTo = strings.ToLower(a.ReplyTo)
	fromDom := domainOf(a.FromAddr)
	add := func(st, t, d string) { a.Checks = append(a.Checks, MACheck{st, t, d}) }

	// ---- 1) autenticación (lo que comprobó TU servidor de correo al recibirlo) ----
	ar := strings.Join(h["Authentication-Results"], "; ")
	if ar == "" {
		ar = strings.Join(h["Arc-Authentication-Results"], "; ")
	}
	spf, dkim, dmarc := authResult(ar, "spf"), authResult(ar, "dkim"), authResult(ar, "dmarc")
	if spf == "" {
		if rs := h.Get("Received-Spf"); rs != "" {
			spf = strings.ToLower(strings.Fields(rs)[0])
		}
	}
	authCheck := func(name, res, okTxt, why string) {
		switch res {
		case "pass":
			add("ok", name+": correcto", okTxt)
		case "":
			add("info", name+": sin datos", "Tu servidor de correo no dejó este resultado en las cabeceras.")
		case "none", "neutral":
			add("warn", name+": "+res, why)
		default:
			add("bad", name+": "+res, why)
		}
	}
	authCheck("SPF", spf, "El servidor que lo envió está autorizado por el dominio del remitente.", "El servidor que lo envió NO está autorizado por el dominio que aparece como remitente técnico.")
	authCheck("DKIM", dkim, "Lleva una firma digital válida: no se ha modificado por el camino.", "La firma digital falta o no es válida: pudo modificarse o falsificarse.")
	authCheck("DMARC", dmarc, "El dominio del remitente («De») coincide con el que lo firmó o lo envió.", "El dominio que ves en «De» no coincide con quien lo envió de verdad: es típico de suplantaciones.")

	// ---- 2) coherencia del remitente ----
	if a.ReturnPath != "" && fromDom != "" && baseDomain(domainOf(a.ReturnPath)) != baseDomain(fromDom) {
		add("info", "Remitente técnico distinto", "Las respuestas automáticas van a "+a.ReturnPath+". Es normal en boletines y plataformas de envío (Mailchimp, SendGrid…); solo preocupa si además falla DMARC.")
	}
	if a.ReplyTo != "" && fromDom != "" && baseDomain(domainOf(a.ReplyTo)) != baseDomain(fromDom) {
		st := "warn"
		if isFreeMail(domainOf(a.ReplyTo)) {
			st = "bad"
		}
		add(st, "Si respondes, va a otra dirección", "«Responder» lo enviaría a "+a.ReplyTo+", no a "+a.FromAddr+". Las estafas lo usan para que contestes a ellos.")
	}
	if m := emailRe.FindString(a.FromName); m != "" && !strings.EqualFold(m, a.FromAddr) {
		add("bad", "El nombre esconde otra dirección", "El nombre que ves («"+a.FromName+"») muestra "+m+", pero lo envía "+a.FromAddr+".")
	}
	if strings.Contains(fromDom, "xn--") {
		add("bad", "Dominio con letras disfrazadas", fromDom+" usa caracteres de otros alfabetos que pueden parecer letras normales.")
	}
	brand, look := brandCheck(a.FromName, fromDom)
	if brand != "" {
		add("bad", "Se hace pasar por "+brand, "El nombre dice «"+a.FromName+"», pero el correo viene de "+fromDom+", que no es de "+brand+".")
	}
	if look != "" {
		add("bad", "Dominio parecido a "+look, fromDom+" se parece mucho a "+look+" pero NO es el mismo. Truco típico de suplantación.")
	}
	if isFreeMail(fromDom) && a.FromName != "" && brandCheckName(a.FromName) != "" {
		add("warn", "Empresa escribiendo desde un correo gratuito", "Dice ser «"+a.FromName+"» pero escribe desde "+fromDom+".")
	}

	// ---- 3) ruta: por qué servidores ha pasado ----
	a.Hops = parseReceived(h["Received"])
	for i := len(a.Hops) - 1; i >= 0; i-- { // el primer salto con IP pública = origen
		if ip := net.ParseIP(a.Hops[i].IP); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			a.OriginIP, a.OriginHost = a.Hops[i].IP, a.Hops[i].From
			break
		}
	}
	if x := strings.Trim(h.Get("X-Originating-Ip"), "[] "); a.OriginIP == "" && net.ParseIP(x) != nil {
		a.OriginIP = x
	}
	var total int64
	for _, hp := range a.Hops {
		total += max(hp.Delay, 0)
	}
	if total > 3600 {
		add("info", "Tardó en llegar", fmt.Sprintf("Pasó %s entre servidores. Puede ser un servidor saturado o un envío masivo.", durES(total)))
	}

	// ---- 4) enlaces y adjuntos ----
	if hdrEnd >= 0 {
		_, body := parseBody([]byte(raw))
		linkChecks(a, body, add)
	}

	// ---- 5) consultas DNS y RDAP (en paralelo, con tope) ----
	netChecks(a, fromDom, add)

	// ---- veredicto ----
	bad, warn := 0, 0
	for _, c := range a.Checks {
		switch c.Status {
		case "bad":
			bad++
		case "warn":
			warn++
		}
	}
	switch {
	case bad > 0:
		a.Verdict, a.Summary = "bad", fmt.Sprintf("Cuidado: hay %d señal%s de que no es quien dice ser. No abras enlaces ni adjuntos, ni respondas con datos.", bad, plural(bad, "", "es"))
	case warn > 0:
		a.Verdict, a.Summary = "warn", fmt.Sprintf("Parece legítimo, pero hay %d detalle%s que conviene mirar.", warn, plural(warn, "", "s"))
	default:
		a.Verdict, a.Summary = "ok", "Todo cuadra: lo envía de verdad "+fromDom+"."
	}
	// los graves primero
	order := map[string]int{"bad": 0, "warn": 1, "info": 2, "ok": 3}
	sort.SliceStable(a.Checks, func(i, j int) bool { return order[a.Checks[i].Status] < order[a.Checks[j].Status] })
	return a
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func durES(s int64) string {
	switch {
	case s < 120:
		return fmt.Sprintf("%d s", s)
	case s < 7200:
		return fmt.Sprintf("%d min", s/60)
	case s < 172800:
		return fmt.Sprintf("%d h", s/3600)
	}
	return fmt.Sprintf("%d días", s/86400)
}

var authResRe = map[string]*regexp.Regexp{
	"spf":   regexp.MustCompile(`(?i)\bspf\s*=\s*([a-z]+)`),
	"dkim":  regexp.MustCompile(`(?i)\bdkim\s*=\s*([a-z]+)`),
	"dmarc": regexp.MustCompile(`(?i)\bdmarc\s*=\s*([a-z]+)`),
}

var (
	reDMARCp = regexp.MustCompile(`(?i)\bp\s*=\s*(\w+)`)
	emailRe  = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]+>`)
)

func authResult(ar, k string) string {
	if m := authResRe[k].FindStringSubmatch(ar); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

var (
	rcvFromRe = regexp.MustCompile(`(?is)^\s*from\s+(\S+)`)
	rcvByRe   = regexp.MustCompile(`(?is)\bby\s+([^\s;]+)`)
	rcvIPRe   = regexp.MustCompile(`\[(?:IPv6:)?([0-9a-fA-F:.]+)\]`)
	rcvIP2Re  = regexp.MustCompile(`\(\s*(?:[^\s()]+\s+)?\[?((?:\d{1,3}\.){3}\d{1,3})\]?\s*\)`)
)

// parseReceived: las cabeceras Received de arriba (la última) a abajo (la primera); se
// devuelven en orden de envío, del primer servidor al último.
func parseReceived(rs []string) []MAHop {
	var hops []MAHop
	for i := len(rs) - 1; i >= 0; i-- {
		r := strings.Join(strings.Fields(rs[i]), " ")
		hp := MAHop{}
		if m := rcvFromRe.FindStringSubmatch(r); m != nil {
			hp.From = strings.Trim(m[1], "()")
		}
		if m := rcvByRe.FindStringSubmatch(r); m != nil {
			hp.By = m[1]
		}
		head := r
		if j := strings.Index(strings.ToLower(r), " by "); j > 0 {
			head = r[:j] // la IP del que ENVÍA va antes de «by»
		}
		if m := rcvIPRe.FindStringSubmatch(head); m != nil && net.ParseIP(m[1]) != nil {
			hp.IP = m[1]
		} else if m := rcvIP2Re.FindStringSubmatch(head); m != nil {
			hp.IP = m[1]
		}
		if j := strings.LastIndex(r, ";"); j >= 0 {
			if t, err := mail.ParseDate(strings.TrimSpace(r[j+1:])); err == nil {
				hp.When = t.Unix()
			}
		}
		if len(hops) > 0 && hp.When > 0 && hops[len(hops)-1].When > 0 {
			hp.Delay = hp.When - hops[len(hops)-1].When
		}
		hops = append(hops, hp)
	}
	if hops == nil {
		hops = []MAHop{}
	}
	return hops
}

var freeMail = map[string]bool{}

func init() {
	for _, d := range strings.Fields(`gmail.com googlemail.com hotmail.com hotmail.es outlook.com outlook.es live.com live.com.mx msn.com
		yahoo.com yahoo.es ymail.com aol.com icloud.com me.com mac.com gmx.com gmx.es gmx.net gmx.de mail.com proton.me protonmail.com
		zoho.com yandex.com yandex.ru mail.ru tutanota.com tuta.io`) {
		freeMail[d] = true
	}
}

func isFreeMail(d string) bool { return freeMail[strings.ToLower(d)] }

// brandCheckName: el nombre visible es una marca conocida (del directorio de webs).
func brandCheckName(name string) string {
	k := nameKey(name)
	if len(k) < 4 {
		return ""
	}
	jdm.mu.Lock()
	defer jdm.mu.Unlock()
	if i, ok := jdm.byKey[k]; ok {
		return jdm.sites[i].Name
	}
	return ""
}

// brandCheck: ¿el nombre dice ser una marca pero el dominio no es suyo? ¿el dominio se parece
// a uno de una marca conocida (paypa1.com, rnicrosoft.com…)?
func brandCheck(name, dom string) (brand, lookalike string) {
	if dom == "" {
		return
	}
	base := baseDomain(dom)
	jdm.mu.Lock()
	defer jdm.mu.Unlock()
	if len(jdm.sites) == 0 {
		return
	}
	owns := func(x jdmSite) bool {
		for _, d := range x.Domains {
			if baseDomain(strings.ToLower(d)) == base {
				return true
			}
		}
		// dominios de envío de la marca: paypal-communication.com, em.paypal.com…
		return strings.Contains(nonAlnum.ReplaceAllString(base, ""), nameKey(x.Name))
	}
	if k := nameKey(name); len(k) >= 5 {
		if i, ok := jdm.byKey[k]; ok && !owns(jdm.sites[i]) && !isFreeMail(dom) {
			brand = jdm.sites[i].Name
		}
	}
	if _, known := jdm.byDom[base]; known {
		return
	}
	label := strings.SplitN(base, ".", 2)[0]
	norm := homoglyph(label)
	if len(norm) < 5 {
		return
	}
	for d := range jdm.byDom {
		if strings.Count(d, ".") != 1 {
			continue
		}
		l2 := strings.SplitN(d, ".", 2)[0]
		if len(l2) < 5 || l2 == label {
			continue
		}
		if homoglyph(l2) == norm || (abs(len(l2)-len(label)) <= 1 && editDist(l2, label) == 1 && popular[d]) {
			lookalike = d
			return
		}
	}
	return
}

// marcas muy suplantadas (para el parecido por una letra: evita falsos positivos)
var popular = map[string]bool{}

func init() {
	for _, d := range strings.Fields(`paypal.com amazon.com amazon.es apple.com icloud.com microsoft.com outlook.com live.com google.com
		gmail.com facebook.com instagram.com whatsapp.com netflix.com spotify.com dropbox.com linkedin.com twitter.com steampowered.com
		steamcommunity.com epicgames.com playstation.com nintendo.com xbox.com ebay.com aliexpress.com wallapop.com correos.es
		santander.es bbva.es caixabank.es ing.es dhl.com ups.com fedex.com seur.com binance.com coinbase.com adobe.com docusign.com`) {
		popular[d] = true
	}
}

func homoglyph(s string) string {
	r := strings.NewReplacer("rn", "m", "vv", "w", "0", "o", "1", "l", "3", "e", "5", "s", "7", "t", "@", "a", "-", "")
	return r.Replace(strings.ToLower(s))
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func editDist(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			c := 1
			if ra[i-1] == rb[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev = cur
	}
	return prev[len(rb)]
}

var (
	anchorRe   = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	urlInTxtRe = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"')]+`)
	shorteners = map[string]bool{"bit.ly": true, "tinyurl.com": true, "t.co": true, "goo.gl": true, "ow.ly": true, "is.gd": true, "buff.ly": true, "cutt.ly": true, "rebrand.ly": true, "shorturl.at": true, "t.ly": true, "rb.gy": true, "tiny.cc": true, "s.id": true}
	dangerExt  = regexp.MustCompile(`(?i)\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|msix|ps1|jar|iso|img|vhd|vhdx|cpl|reg|docm|xlsm|pptm|one|svg|html?)$`)
)

func linkChecks(a *MailAnalysis, b mailBody, add func(st, t, d string)) {
	doms := map[string]bool{}
	var mism []string
	ipLinks, short := 0, 0
	for _, m := range anchorRe.FindAllStringSubmatch(b.HTML, -1) {
		u, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		host := strings.ToLower(u.Hostname())
		doms[host] = true
		txt := strings.TrimSpace(tagRe.ReplaceAllString(m[2], ""))
		if t := urlInTxtRe.FindString(txt); t != "" || strings.Contains(txt, ".com") || strings.Contains(txt, ".es") {
			shown := t
			if shown == "" {
				shown = "https://" + strings.Fields(txt + " x")[0]
			}
			if su, err := url.Parse(shown); err == nil && su.Hostname() != "" && baseDomain(strings.ToLower(su.Hostname())) != baseDomain(host) && strings.Contains(su.Hostname(), ".") {
				mism = append(mism, su.Hostname()+" → en realidad "+host)
			}
		}
	}
	for _, t := range urlInTxtRe.FindAllString(b.Text, -1) {
		if u, err := url.Parse(t); err == nil {
			doms[strings.ToLower(u.Hostname())] = true
		}
	}
	for d := range doms {
		if net.ParseIP(d) != nil {
			ipLinks++
		}
		if shorteners[d] {
			short++
		}
		a.Links = append(a.Links, d)
	}
	sort.Strings(a.Links)
	if len(mism) > 0 {
		add("bad", "Enlaces que engañan", "El texto del enlace dice una web y lleva a otra: "+strings.Join(mism[:min(3, len(mism))], "; ")+".")
	}
	if ipLinks > 0 {
		add("bad", "Enlaces a una dirección IP", "Lleva enlaces a números (IP) en vez de a una web con nombre: las empresas de verdad no lo hacen.")
	}
	if short > 0 {
		add("warn", "Enlaces acortados", "Usa acortadores (bit.ly, tinyurl…) que esconden adónde llevan.")
	}
	for _, f := range b.Attachments {
		if dangerExt.MatchString(f) {
			add("bad", "Adjunto peligroso: "+f, "Ese tipo de archivo puede ejecutar programas al abrirlo. No lo abras salvo que lo esperes; puedes analizarlo antes en «Analizar archivo».")
		}
	}
}

// ---- consultas de red ----

var maResolver = &net.Resolver{}

var rdapHTTP = &http.Client{Timeout: 10 * time.Second}

// domainAge: días desde el alta del dominio (RDAP, sin claves). -1 si no se sabe.
var domainAge = func(dom string) int {
	res, err := rdapHTTP.Get("https://rdap.org/domain/" + url.PathEscape(dom))
	if err != nil {
		return -1
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return -1
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var r struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if json.Unmarshal(b, &r) != nil {
		return -1
	}
	for _, e := range r.Events {
		if e.Action == "registration" {
			if t, err := time.Parse(time.RFC3339, e.Date); err == nil {
				return int(time.Since(t).Hours() / 24)
			}
		}
	}
	return -1
}

func netChecks(a *MailAnalysis, fromDom string, add func(st, t, d string)) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	addS := func(st, t, d string) { mu.Lock(); add(st, t, d); mu.Unlock() }
	base := baseDomain(fromDom)
	if base != "" {
		wg.Add(3)
		go func() { // DMARC: ¿qué pide el dominio que se haga con los correos falsos?
			defer wg.Done()
			txts, err := maResolver.LookupTXT(ctx, "_dmarc."+base)
			if err != nil && !dnsNotFound(err) {
				return // sin respuesta del DNS: no se sabe (no se acusa a nadie)
			}
			pol := ""
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
					if m := reDMARCp.FindStringSubmatch(t); m != nil {
						pol = strings.ToLower(m[1])
					}
				}
			}
			switch pol {
			case "reject", "quarantine":
				addS("ok", "El dominio se protege contra suplantaciones", base+" pide rechazar (DMARC «"+pol+"») los correos falsos con su nombre.")
			case "none":
				addS("info", "El dominio no bloquea suplantaciones", base+" tiene DMARC en modo «solo vigilar»: los correos falsos con su nombre no se bloquean.")
			default:
				addS("warn", "El dominio no tiene DMARC", base+" no publica DMARC: cualquiera podría enviar correos con su nombre más fácilmente.")
			}
		}()
		go func() { // ¿puede recibir correo? (dominios inventados no tienen MX)
			defer wg.Done()
			if mx, err := maResolver.LookupMX(ctx, base); (err != nil && dnsNotFound(err)) || (err == nil && len(mx) == 0) {
				if _, err := maResolver.LookupHost(ctx, base); err != nil && dnsNotFound(err) {
					addS("bad", "El dominio del remitente no existe", base+" no tiene servidores de correo ni web: no se le puede responder.")
				}
			}
		}()
		go func() { // edad del dominio
			defer wg.Done()
			if days := domainAge(base); days >= 0 {
				switch {
				case days < 30:
					addS("bad", "Dominio recién creado", fmt.Sprintf("%s se registró hace solo %d día%s. Las estafas usan dominios nuevos.", base, days, plural(days, "", "s")))
				case days < 180:
					addS("warn", "Dominio bastante nuevo", fmt.Sprintf("%s se registró hace %d días.", base, days))
				default:
					addS("ok", "Dominio con historia", fmt.Sprintf("%s existe desde hace %s.", base, yearsES(days)))
				}
			}
		}()
	}
	if ip := net.ParseIP(a.OriginIP); ip != nil && ip.To4() != nil {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if names, err := maResolver.LookupAddr(ctx, a.OriginIP); err == nil && len(names) > 0 {
				n := strings.TrimSuffix(names[0], ".")
				mu.Lock()
				a.OriginHost = n
				for i := range a.Hops {
					if a.Hops[i].IP == a.OriginIP {
						a.Hops[i].RDNS = n
					}
				}
				mu.Unlock()
			}
		}()
		go func() { // listas negras públicas de spam
			defer wg.Done()
			o := strings.Split(ip.To4().String(), ".")
			rev := o[3] + "." + o[2] + "." + o[1] + "." + o[0]
			var listed []string
			answered := 0
			for _, bl := range [][2]string{{"zen.spamhaus.org", "Spamhaus"}, {"bl.spamcop.net", "SpamCop"}} {
				ips, err := maResolver.LookupHost(ctx, rev+"."+bl[0])
				if err != nil {
					if dnsNotFound(err) {
						answered++ // no está en la lista
					}
					continue
				}
				if len(ips) == 0 {
					continue
				}
				if !strings.HasPrefix(ips[0], "127.255.255.") {
					answered++
				}
				if strings.HasPrefix(ips[0], "127.0.0.") || strings.HasPrefix(ips[0], "127.0.1.") {
					listed = append(listed, bl[1])
				} // 127.255.255.x = la lista no responde a este DNS: no cuenta
			}
			if len(listed) > 0 {
				addS("bad", "Servidor en listas negras de spam", "El servidor que lo envió ("+a.OriginIP+") está en "+strings.Join(listed, " y ")+".")
			} else if answered > 0 {
				addS("ok", "Servidor limpio", "El servidor que lo envió ("+a.OriginIP+") no está en las listas negras de spam consultadas.")
			}
		}()
	}
	wg.Wait()
}

func yearsES(days int) string {
	if y := days / 365; y >= 1 {
		return fmt.Sprintf("%d año%s", y, plural(y, "", "s"))
	}
	return fmt.Sprintf("%d meses", days/30)
}

// dnsNotFound: el DNS ha respondido «no existe» (no es un fallo de red).
func dnsNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}
