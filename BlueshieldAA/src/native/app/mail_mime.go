package main

// Lectura de cabeceras y cuerpos de correo (MIME), y clasificación de remitentes.

import (
	"bytes"
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ---------- juegos de caracteres ----------

// win1252 cubre los caracteres de 0x80-0x9F que se usan de verdad (comillas, €, guiones…).
var win1252 = map[byte]rune{0x80: '€', 0x82: '‚', 0x84: '„', 0x85: '…', 0x86: '†', 0x87: '‡', 0x89: '‰', 0x8A: 'Š', 0x8B: '‹',
	0x8C: 'Œ', 0x8E: 'Ž', 0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—', 0x98: '˜', 0x99: '™',
	0x9A: 'š', 0x9B: '›', 0x9C: 'œ', 0x9E: 'ž', 0x9F: 'Ÿ'}

func toUTF8(b []byte, charset string) string {
	cs := strings.ToLower(strings.Trim(strings.TrimSpace(charset), `"`))
	switch cs {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		if utf8.Valid(b) {
			return string(b)
		}
	}
	if cs == "" && utf8.Valid(b) {
		return string(b)
	}
	// latin-1 / iso-8859-15 / windows-1252 y, a falta de algo mejor, cualquier otro
	var sb strings.Builder
	for _, c := range b {
		if r, ok := win1252[c]; ok && (cs == "windows-1252" || cs == "cp1252" || cs == "") {
			sb.WriteRune(r)
		} else if c == 0xA4 && (cs == "iso-8859-15" || cs == "latin9") {
			sb.WriteRune('€')
		} else {
			sb.WriteRune(rune(c))
		}
	}
	return sb.String()
}

var wordDec = &mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	return strings.NewReader(toUTF8(b, charset)), nil
}}

// decodeHeader decodifica =?utf-8?...?= y también UTF-8 o latin-1 "en crudo".
func decodeHeader(s string) string {
	if !utf8.ValidString(s) {
		s = toUTF8([]byte(s), "windows-1252")
	}
	if d, err := wordDec.DecodeHeader(s); err == nil {
		s = d
	}
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

var spaceRe = regexp.MustCompile(`\s+`)

// ---------- cabeceras ----------

type mailHeader struct {
	FromName  string `json:"fromName"`
	FromAddr  string `json:"fromAddr"`
	Subject   string `json:"subject"`
	TS        int64  `json:"ts"` // segundos
	MessageID string `json:"messageId,omitempty"`
	UnsubMail string `json:"-"`
	UnsubHTTP string `json:"-"`
	OneClick  bool   `json:"-"`
}

func readHeaders(raw []byte) textproto.MIMEHeader {
	raw = bytes.TrimRight(raw, "\r\n")
	m, err := mail.ReadMessage(bytes.NewReader(append(raw, []byte("\r\n\r\n")...)))
	if err != nil {
		// cabeceras mal formadas: lectura línea a línea
		h := textproto.MIMEHeader{}
		var key string
		for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			if ln == "" {
				continue
			}
			if (ln[0] == ' ' || ln[0] == '\t') && key != "" {
				v := h[key]
				v[len(v)-1] += " " + strings.TrimSpace(ln)
				continue
			}
			if i := strings.IndexByte(ln, ':'); i > 0 {
				key = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(ln[:i]))
				h.Add(key, strings.TrimSpace(ln[i+1:]))
			}
		}
		return h
	}
	return textproto.MIMEHeader(m.Header)
}

var angleAddrRe = regexp.MustCompile(`<([^<>@\s]+@[^<>\s]+)>`)
var bareAddrRe = regexp.MustCompile(`[A-Za-z0-9._%+\-=]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

func parseFrom(v string) (name, addr string) {
	p := mail.AddressParser{WordDecoder: wordDec}
	if a, err := p.Parse(v); err == nil {
		return strings.TrimSpace(a.Name), strings.ToLower(a.Address)
	}
	dv := decodeHeader(v)
	if m := angleAddrRe.FindStringSubmatch(dv); m != nil {
		name = strings.Trim(strings.TrimSpace(dv[:strings.Index(dv, "<")]), `"' `)
		return name, strings.ToLower(m[1])
	}
	if m := bareAddrRe.FindString(dv); m != "" {
		return "", strings.ToLower(m)
	}
	return dv, ""
}

func parseHeader(raw []byte) mailHeader {
	h := readHeaders(raw)
	out := mailHeader{}
	out.FromName, out.FromAddr = parseFrom(h.Get("From"))
	out.FromName = decodeHeader(out.FromName)
	out.Subject = decodeHeader(h.Get("Subject"))
	if d, err := mail.ParseDate(h.Get("Date")); err == nil {
		out.TS = d.Unix()
	}
	out.MessageID = strings.TrimSpace(h.Get("Message-Id"))
	out.UnsubMail, out.UnsubHTTP = parseListUnsub(h.Get("List-Unsubscribe"))
	post := strings.ToLower(h.Get("List-Unsubscribe-Post"))
	out.OneClick = strings.Contains(post, "one-click") && strings.HasPrefix(strings.ToLower(out.UnsubHTTP), "https://")
	return out
}

var angleRe = regexp.MustCompile(`<([^>]+)>`)

func parseListUnsub(v string) (mailto, http string) {
	for _, m := range angleRe.FindAllStringSubmatch(v, -1) {
		u := spaceRe.ReplaceAllString(m[1], "")
		l := strings.ToLower(u)
		if strings.HasPrefix(l, "mailto:") && mailto == "" {
			mailto = u
		} else if (strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://")) && http == "" && !isAccountRemovalLink(u) {
			http = u
		}
	}
	return
}

// isAccountRemovalLink: algunos avisos de cuenta (Instagram «¿Suprimir correo electrónico?»,
// «no fui yo», «correo equivocado»…) ponen como «baja» un enlace que QUITA tu correo de la
// cuenta o la desactiva. Eso no es darse de baja de la publicidad y podría dejarte sin acceso:
// esos enlaces no se usan ni se abren nunca.
func isAccountRemovalLink(u string) bool {
	l := strings.ToLower(u)
	if i := strings.Index(l, "?"); i >= 0 {
		l = l[:i]
	}
	for _, k := range []string{"revoke", "wrong_email", "wrong-email", "wrongemail", "remove_email", "remove-email",
		"accounts/remove", "not_me", "not-me", "notme", "notmyaccount", "not_my_account", "disavow",
		"deactivate", "delete_account", "delete-account", "close_account", "close-account", "/disown"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// ---------- dominios ----------

var multiSuffix = map[string]bool{}

func init() {
	for _, s := range strings.Fields(`co.uk org.uk ac.uk gov.uk me.uk com.es org.es nom.es gob.es edu.es com.mx org.mx gob.mx
		com.ar gob.ar com.br com.co com.pe com.ve com.uy com.ec com.bo com.py com.do com.gt com.au co.jp co.nz co.za com.tr
		co.in com.cn com.hk com.sg co.kr com.tw co.il`) {
		multiSuffix[s] = true
	}
}

func baseDomain(d string) string {
	d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".>")
	parts := strings.FieldsFunc(d, func(r rune) bool { return r == '.' })
	if len(parts) < 2 {
		return d
	}
	if len(parts) >= 3 && multiSuffix[strings.Join(parts[len(parts)-2:], ".")] {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return baseDomain(addr[i+1:])
	}
	return ""
}

var personalLabels = map[string]bool{}

func init() {
	for _, s := range strings.Fields("gmail googlemail hotmail outlook live msn yahoo ymail icloud me mac aol gmx protonmail proton pm yandex tutanota tuta zoho zohomail mail terra telefonica") {
		personalLabels[s] = true
	}
}

func isPersonalDomain(d string) bool {
	return personalLabels[strings.SplitN(d, ".", 2)[0]]
}

// ---------- avisos de cuenta frente a publicidad ----------

var accountRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`bienvenid[oa]s?`, `\bwelcome\b`, `verifica`, `\bverify`, `verification`,
	`confirma (tu|su) (nuev[oa] )?(correo|cuenta|email|e-mail|direcci[oó]n|registro|suscripci[oó]n)`,
	`confirm (your|the) (new )?(email|account|address|registration|subscription)`,
	`activa (tu|su) cuenta`, `activate (your )?account`, `cuenta (creada|activada)`,
	`account (has been )?(created|activated)`, `gracias por (registrarte|unirte|crear)`,
	`thanks? (you )?for (signing up|registering|joining|creating)`, `restablec`,
	`reset (your )?password`, `password reset`, `recupera(r)? (tu |la )?contrase[nñ]a`,
	`cambio de contrase[nñ]a`, `password (changed|change)`, `c[oó]digo de (verificaci[oó]n|seguridad|acceso|inicio)`,
	`verification code`, `security code`, `one[- ]time (code|password)`, `\botp\b`,
	`inicio de sesi[oó]n`, `nuevo inicio`, `new sign[- ]?in`, `new login`, `sign[- ]?in attempt`,
	`nuevo dispositivo`, `new device`, `\btu cuenta\b`, `\byour account\b`, `\bsu cuenta\b`,
	`completa (tu|el) registro`, `complete (your )?registration`, `registro completado`,
	`t[eé]rminos (de servicio|y condiciones)`, `terms of (service|use)`, `pol[ií]tica de privacidad`,
	`privacy policy`, `two[- ]factor`, `\b2fa\b`, `doble factor`, `alerta de seguridad`, `security alert`,
}, "|"))

var purchaseRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`pedido`, `\border\b`, `factura`, `invoice`, `recibo`, `receipt`, `tu compra`,
	`your purchase`, `confirmaci[oó]n de (compra|reserva)`, `booking`, `reserva`,
	`env[ií]o`, `shipped`, `has been delivered`, `entregado`, `suscripci[oó]n (renovada|activa)`,
	`subscription (renewed|confirmed)`, `pago (recibido|realizado)`, `payment (received|confirmation)`,
}, "|"))

// isNoticeSubject: el asunto parece un aviso de cuenta, seguridad o compra (no publicidad).
func isNoticeSubject(s string) bool { return accountRe.MatchString(s) || purchaseRe.MatchString(s) }

// ---------- cuerpo ----------

type mailBody struct {
	Text        string   `json:"text"`
	HTML        string   `json:"html"`
	Attachments []string `json:"attachments"`
}

func parseBody(raw []byte) (textproto.MIMEHeader, mailBody) {
	out := mailBody{Attachments: []string{}}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		out.Text = toUTF8(raw, "")
		return textproto.MIMEHeader{}, out
	}
	h := textproto.MIMEHeader(m.Header)
	walkPart(h, m.Body, &out, 0)
	if strings.TrimSpace(out.Text) == "" && out.HTML != "" {
		out.Text = htmlToText(out.HTML)
	}
	return h, out
}

func walkPart(h textproto.MIMEHeader, body io.Reader, out *mailBody, depth int) {
	if depth > 8 {
		return
	}
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, params = "text/plain", map[string]string{}
	}
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	fname := dparams["filename"]
	if fname == "" {
		fname = params["name"]
	}
	if strings.HasPrefix(mt, "multipart/") {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return
			}
			walkPart(p.Header, p, out, depth+1)
		}
	}
	data, _ := io.ReadAll(io.LimitReader(decodeCTE(h.Get("Content-Transfer-Encoding"), body), 20<<20))
	if disp == "attachment" || (fname != "" && !strings.HasPrefix(mt, "text/")) {
		out.Attachments = append(out.Attachments, decodeHeader(fname))
		return
	}
	switch mt {
	case "text/plain":
		if out.Text == "" {
			out.Text = toUTF8(data, params["charset"])
		}
	case "text/html":
		if out.HTML == "" {
			out.HTML = toUTF8(data, params["charset"])
		}
	case "message/rfc822":
		_, inner := parseBody(data)
		if out.Text == "" {
			out.Text = inner.Text
		}
		if out.HTML == "" {
			out.HTML = inner.HTML
		}
	}
}

func decodeCTE(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &b64Clean{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// b64Clean quita saltos de línea y espacios antes de decodificar base64.
type b64Clean struct{ r io.Reader }

func (b *b64Clean) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	j := 0
	for i := 0; i < n; i++ {
		c := p[i]
		if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			p[j] = c
			j++
		}
	}
	if j == 0 && err == nil {
		return b.Read(p)
	}
	return j, err
}

var (
	htmlDropRe  = regexp.MustCompile(`(?is)<(script|style|head|title)\b.*?</(script|style|head|title)>`)
	htmlBlockRe = regexp.MustCompile(`(?i)<\s*(br|/p|p|/div|div|/tr|tr|li|/li|h[1-6]|/h[1-6]|hr|/table|table)\b[^>]*>`)
	htmlTagRe   = regexp.MustCompile(`(?s)<[^>]*>`)
	blankRe     = regexp.MustCompile(`\n[ \t]*\n[\s]*\n+`)
	hspaceRe    = regexp.MustCompile(`[ \t\f\v\r]+`)
)

func htmlToText(s string) string {
	s = htmlDropRe.ReplaceAllString(s, "")
	s = htmlBlockRe.ReplaceAllString(s, "\n")
	s = htmlTagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, " ", " ")
	s = hspaceRe.ReplaceAllString(s, " ")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	s = strings.Join(lines, "\n")
	s = blankRe.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

func fmtUnix(ts int64) string {
	if ts == 0 {
		return ""
	}
	return time.Unix(ts, 0).Format("02/01/2006")
}
