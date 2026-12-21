package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMailHeaders(t *testing.T) {
	raw := "From: =?utf-8?q?Zalando_Espa=C3=B1a?= <News@News.Zalando.es>\r\n" +
		"Subject: =?utf-8?q?=C2=A1Rebajas_del_70=25!?=\r\n" +
		"Date: Tue, 01 Dec 2026 10:00:00 +0100\r\n" +
		"List-Unsubscribe: <mailto:baja@zalando.es?subject=unsubscribe>,\r\n <https://zalando.es/u?t=1>\r\n" +
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
	h := parseHeader([]byte(raw))
	if h.FromName != "Zalando España" || h.FromAddr != "news@news.zalando.es" {
		t.Errorf("remitente: %q %q", h.FromName, h.FromAddr)
	}
	if h.Subject != "¡Rebajas del 70%!" || h.TS == 0 {
		t.Errorf("asunto/fecha: %q %d", h.Subject, h.TS)
	}
	if h.UnsubMail != "mailto:baja@zalando.es?subject=unsubscribe" || h.UnsubHTTP != "https://zalando.es/u?t=1" || !h.OneClick {
		t.Errorf("baja: %+v", h)
	}
	// UTF-8 y latin-1 "en crudo", remitente mal formado
	h = parseHeader([]byte("From: Banco <alertas@mibanco.es>\r\nSubject: Código de verificación\r\n"))
	if h.Subject != "Código de verificación" {
		t.Errorf("utf-8 en crudo: %q", h.Subject)
	}
	h = parseHeader([]byte("From: \"Tienda\" promo@tienda.com\r\nSubject: Caf\xe9\r\n"))
	if h.FromAddr != "promo@tienda.com" || h.Subject != "Café" {
		t.Errorf("latin-1 / mal formado: %q %q", h.FromAddr, h.Subject)
	}
}

func TestMailDomainsAndClassify(t *testing.T) {
	for in, want := range map[string]string{"mailer.netflix.com": "netflix.com", "a.b.amazon.com.mx": "amazon.com.mx", "news.tiendax.co.uk": "tiendax.co.uk", "x.es": "x.es"} {
		if g := baseDomain(in); g != want {
			t.Errorf("baseDomain(%s)=%s", in, g)
		}
	}
	if !isPersonalDomain("gmail.com") || isPersonalDomain("netflix.com") {
		t.Error("dominios personales")
	}
	for _, s := range []string{"Nuevo inicio de sesión en tu cuenta", "Your verification code", "Tu pedido 123 ha sido enviado", "Restablece tu contraseña", "Factura de noviembre"} {
		if !isNoticeSubject(s) {
			t.Errorf("debería ser aviso: %s", s)
		}
	}
	for _, s := range []string{"¡Rebajas del 70%!", "Lo más destacado de hoy", "Novedades de esta semana"} {
		if isNoticeSubject(s) {
			t.Errorf("debería ser publicidad: %s", s)
		}
	}
	if decodeMUTF7("Elementos &AOk-liminados") != "Elementos éliminados" || decodeMUTF7("A&-B") != "A&B" {
		t.Error("UTF-7 modificado")
	}
}

func TestMailSitesAndPlan(t *testing.T) {
	d := map[string]*SiteRec{}
	own := map[string]bool{"yo@x.com": true}
	add := func(from, subj string, ts int64, http string, one bool) {
		h := parseHeader([]byte("From: " + from + "\r\nSubject: " + subj + "\r\n"))
		h.TS, h.UnsubHTTP, h.OneClick = ts, http, one
		addMessage(d, "a1", h, false, own)
	}
	add("X <notify@twitter.com>", "Lo más destacado de hoy", 10, "https://tw/promo", true)
	add("X <verify@twitter.com>", "Nuevo inicio de sesión en tu cuenta", 20, "https://tw/avisos", true)
	add("X <info@twitter.com>", "Tus novedades", 5, "", false)
	add("Yo <yo@x.com>", "Hola", 1, "", false)
	add("Mamá <mama@gmail.com>", "Cena", 3, "", false)
	add("G <no-reply@accounts.google.com>", "Alerta de seguridad", 4, "https://g/avisos", false)
	tw := d["twitter.com"]
	if tw == nil || tw.Count != 3 || tw.Promo != 2 || tw.AccountHits != 1 {
		t.Fatalf("twitter: %+v", tw)
	}
	if d["x.com"] != nil {
		t.Error("los correos propios no cuentan")
	}
	if classifySite(tw) != "Cuenta + publicidad" || classifySite(d["gmail.com"]) != "Persona" || classifySite(d["google.com"]) != "Cuenta" {
		t.Errorf("tipos: %s %s %s", classifySite(tw), classifySite(d["gmail.com"]), classifySite(d["google.com"]))
	}
	if p := unsubPlan(tw, false); len(p) != 1 || p[0].Info.HTTP != "https://tw/promo" {
		t.Errorf("solo publicidad: %+v", p)
	}
	if p := unsubPlan(tw, true); len(p) != 2 {
		t.Errorf("todo: %+v", p)
	}
	if unsubLabel(d["google.com"]) != "Solo avisos" || unsubLabel(tw) != "1 clic" {
		t.Errorf("etiquetas: %q %q", unsubLabel(d["google.com"]), unsubLabel(tw))
	}
	if len(unsubPlan(d["google.com"], false)) != 0 {
		t.Error("google en modo publicidad no se toca")
	}
}

func TestMailFolders(t *testing.T) {
	f := func(name string, flags ...string) imapFolder {
		m := map[string]bool{}
		for _, x := range flags {
			m[strings.ToLower(x)] = true
		}
		return imapFolder{Name: name, Display: decodeMUTF7(name), Flags: m}
	}
	gmail := []imapFolder{f("INBOX"), f("[Gmail]", `\Noselect`), f("[Gmail]/Todos", `\All`), f("[Gmail]/Spam", `\Junk`), f("[Gmail]/Papelera", `\Trash`), f("[Gmail]/Enviados", `\Sent`)}
	if p := pickScanFolders(gmail); len(p) != 2 || p[0].Name != "[Gmail]/Todos" || p[1].Name != "[Gmail]/Spam" {
		t.Errorf("gmail: %+v", p)
	}
	other := []imapFolder{f("INBOX"), f("Archivo"), f("Correo no deseado"), f("Elementos eliminados"), f("Enviados")}
	if p := pickScanFolders(other); len(p) != 3 {
		t.Errorf("sin marcas: %+v", p)
	}
	if findTrash(other) != "Elementos eliminados" || findTrash(gmail) != "[Gmail]/Papelera" {
		t.Error("papelera")
	}
}

func TestMailBody(t *testing.T) {
	raw := "From: a@b.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n" +
		"--B1\r\nContent-Type: multipart/alternative; boundary=\"B2\"\r\n\r\n" +
		"--B2\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<html><style>x{}</style><p>Hola =E1</p><script>evil()</script><br>Adi=F3s &amp; m=E1s</html>\r\n" +
		"--B2--\r\n" +
		"--B1\r\nContent-Type: application/pdf; name=\"factura.pdf\"\r\nContent-Disposition: attachment; filename=\"factura.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\n" +
		"--B1--\r\n"
	_, b := parseBody([]byte(raw))
	if !strings.HasPrefix(b.Text, "Hola á\n") || !strings.HasSuffix(b.Text, "\nAdiós & más") || strings.Contains(b.Text, "evil") {
		t.Errorf("texto: %q", b.Text)
	}
	if !strings.Contains(b.HTML, "Hola á") || len(b.Attachments) != 1 || b.Attachments[0] != "factura.pdf" {
		t.Errorf("html/adjuntos: %q %v", b.HTML, b.Attachments)
	}
	m := string(buildMail("yo@x.com", "a@b.com", "Prueba ñ", "Línea 1\nLínea 2", "<id@x>"))
	if !strings.Contains(m, "Subject: =?utf-8?q?Prueba_=C3=B1?=") || !strings.Contains(m, "L=C3=ADnea 1\r\n") || !strings.Contains(m, "In-Reply-To: <id@x>") {
		t.Errorf("mensaje: %s", m)
	}
	if to, s, body := parseMailto("mailto:x@y.com?subject=Baja%20ya"); to != "x@y.com" || s != "Baja ya" || body != "unsubscribe" {
		t.Errorf("mailto: %s %s %s", to, s, body)
	}
}

func TestMailVault(t *testing.T) {
	dir := t.TempDir()
	v := NewMailVault(dir)
	if err := v.Create("corta"); err == nil {
		t.Error("debería exigir 8 caracteres")
	}
	if err := v.Create("clave-larga"); err != nil {
		t.Fatal(err)
	}
	v.With(true, func(d *MailData) {
		d.Accounts = append(d.Accounts, &MailAccount{ID: "a1", Email: "yo@x.com", Password: "secreto123"})
	})
	v.SaveCache("a1", &ScanCache{Version: 2, Domains: map[string]*SiteRec{"x.com": newSite("x.com")}})
	raw, _ := os.ReadFile(v.path())
	if strings.Contains(string(raw), "secreto123") || strings.Contains(string(raw), "yo@x.com") {
		t.Error("datos en claro en el archivo")
	}
	v2 := NewMailVault(dir)
	if err := v2.Unlock("mala"); err != errWrongMaster {
		t.Errorf("contraseña mala: %v", err)
	}
	if err := v2.Unlock("clave-larga"); err != nil || v2.Data.Accounts[0].Password != "secreto123" {
		t.Fatalf("desbloquear: %v", err)
	}
	if err := v2.ChangePassword("otra-clave-larga"); err != nil {
		t.Fatal(err)
	}
	v3 := NewMailVault(dir)
	if v3.Unlock("clave-larga") == nil || v3.Unlock("otra-clave-larga") != nil {
		t.Fatal("cambio de contraseña")
	}
	if c := v3.LoadCache("a1"); c == nil || c.Domains["x.com"] == nil {
		t.Error("la caché debe seguir legible tras cambiar la contraseña")
	}
}

// ---------- extremo a extremo (solo con BSAA_MAIL_E2E=1 y Dovecot/SMTP/HTTPS de prueba) ----------

func appendMsg(t *testing.T, c *imapClient, box string, flags string, raw string) {
	c.tag++
	tag := fmt.Sprintf("T%04d", c.tag)
	fmt.Fprintf(c.conn, "%s APPEND %s (%s) {%d}\r\n", tag, imapQuoteMailbox(box), flags, len(raw))
	if l, _ := c.r.ReadString('\n'); !strings.HasPrefix(l, "+") {
		t.Fatalf("APPEND: %s", l)
	}
	fmt.Fprintf(c.conn, "%s\r\n", raw)
	for {
		l, err := c.r.ReadString('\n')
		if err != nil || strings.HasPrefix(l, tag) {
			if !strings.Contains(l, "OK") {
				t.Fatalf("APPEND: %s %v", l, err)
			}
			return
		}
	}
}

func mkMail(from, subj string, daysAgo int, lu, lup string) string {
	h := []string{"From: " + from, "To: yo@ejemplo.com", "Subject: " + subj,
		"Date: " + time.Now().Add(-time.Duration(daysAgo)*24*time.Hour).Format(time.RFC1123Z),
		"Message-ID: <" + randB64(8) + "@test>", "MIME-Version: 1.0", "Content-Type: text/html; charset=utf-8"}
	if lu != "" {
		h = append(h, "List-Unsubscribe: "+lu)
	}
	if lup != "" {
		h = append(h, "List-Unsubscribe-Post: "+lup)
	}
	return strings.Join(h, "\r\n") + "\r\n\r\n<html><body><p>Hola</p><script>x</script></body></html>"
}

func TestMailE2E(t *testing.T) {
	if os.Getenv("BSAA_MAIL_E2E") == "" {
		t.Skip("BSAA_MAIL_E2E no definido")
	}
	mailTLS = func(string) *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
	unsubHTTP = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	c, err := imapDial("127.0.0.1", 9993)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login("yo@ejemplo.com", "secreto123"); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"INBOX", "Archivo", "Spam", "Papelera", "Enviados"} {
		c.Select(b, false)
		c.cmd(`STORE 1:* +FLAGS.SILENT (\Deleted)`)
		c.cmd("EXPUNGE")
	}
	one := "<https://127.0.0.1:8443/u/%s>"
	seed := [][3]string{
		{"INBOX", `\Seen`, mkMail(`"Netflix" <info@mailer.netflix.com>`, "Bienvenido a Netflix", 300, "", "")},
		{"INBOX", "", mkMail(`"Netflix" <info@mailer.netflix.com>`, "Novedades de esta semana", 2, fmt.Sprintf(one, "netflix")+", <mailto:unsub@netflix.com>", "List-Unsubscribe=One-Click")},
		{"INBOX", "", mkMail(`"Zalando" <news@news.zalando.es>`, "=?utf-8?q?=C2=A1Rebajas_del_70=25!?=", 3, "<mailto:baja@zalando.es?subject=unsubscribe>", "")},
		{"Archivo", "", mkMail(`"Zalando" <pedidos@zalando.es>`, "Tu pedido 12345 ha sido enviado", 40, "", "")},
		{"INBOX", "", mkMail(`"Tienda X" <promo@tiendax.co.uk>`, "Ofertas", 5, "<https://tiendax.co.uk/unsub?id=9>", "")},
		{"INBOX", "", mkMail(`"Mamá" <mama@gmail.com>`, "Cena el domingo", 1, "", "")},
		{"Spam", "", mkMail(`"GitHub" <noreply@github.com>`, "[GitHub] Please verify your email address", 600, "", "")},
		{"INBOX", "", mkMail(`"Banco" <alertas@mibanco.es>`, "Código de verificación: 1234", 0, "", "")},
		{"Enviados", `\Seen`, mkMail(`"Yo" <yo@ejemplo.com>`, "Hola", 0, "", "")},
		{"INBOX", "", mkMail(`"X" <notify@twitter.com>`, "Lo más destacado de hoy", 4, fmt.Sprintf(one, "tw-promo"), "List-Unsubscribe=One-Click")},
		{"INBOX", "", mkMail(`"X" <verify@twitter.com>`, "Nuevo inicio de sesión en tu cuenta", 1, fmt.Sprintf(one, "tw-avisos"), "List-Unsubscribe=One-Click")},
		{"Archivo", "", mkMail(`"X" <info@twitter.com>`, "Tus novedades semanales", 9, "", "")},
	}
	for _, s := range seed {
		appendMsg(t, c, s[0], s[1], s[2])
	}
	c.Close()

	s := NewMailService(t.TempDir(), func(string) {}, func(l, f string, a ...any) { t.Logf("[%s] "+f, append([]any{l}, a...)...) })
	if err := s.V.Create("clave-larga"); err != nil {
		t.Fatal(err)
	}
	acc, err := s.SaveAccount(AccountIn{Provider: "imap", Email: "yo@ejemplo.com", Password: "secreto123", IMAPHost: "127.0.0.1", IMAPPort: 9993,
		SMTPHost: "127.0.0.1", SMTPPort: 8465, SMTPMode: "ssl"})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.TestAccount(acc.ID); err != nil || n < 5 {
		t.Fatalf("probar cuenta: %d %v", n, err)
	}
	// escaneo
	if err := s.ScanStart(false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && s.ScanPoll()["running"].(bool); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if e := s.ScanPoll()["errors"].([]string); len(e) > 0 {
		t.Fatalf("errores de escaneo: %v", e)
	}
	v := s.Sites()
	got := map[string]SiteOut{}
	for _, x := range v["sites"].([]SiteOut) {
		got[x.Domain] = x
	}
	want := map[string]string{"netflix.com": "Cuenta + publicidad", "zalando.es": "Cuenta + publicidad", "tiendax.co.uk": "Publicidad",
		"gmail.com": "Persona", "github.com": "Cuenta", "mibanco.es": "Cuenta", "twitter.com": "Cuenta + publicidad"}
	if len(got) != len(want) {
		t.Errorf("sitios: %v", got)
	}
	for d, k := range want {
		if got[d].Kind != k {
			t.Errorf("%s: %q, esperaba %q", d, got[d].Kind, k)
		}
	}
	if tw := got["twitter.com"]; tw.Promo != 2 || tw.Notices != 1 || tw.UnsubLabel != "1 clic" {
		t.Errorf("twitter: %+v", tw)
	}
	// incremental: no duplica
	s.ScanStart(false)
	for i := 0; i < 100 && s.ScanPoll()["running"].(bool); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	for _, x := range s.Sites()["sites"].([]SiteOut) {
		if x.Domain == "netflix.com" && x.Count != 2 {
			t.Errorf("reescaneo duplicado: %d", x.Count)
		}
	}
	// vista previa de bajas
	pv := s.UnsubPreview([]string{"twitter.com", "netflix.com", "tiendax.co.uk"})
	pp, pt := pv["publicidad"].(map[string]any), pv["todo"].(map[string]any)
	if pp["oneClick"].(int) != 2 || pp["web"].(int) != 1 || pt["oneClick"].(int) != 3 {
		t.Errorf("vista previa: %v / %v", pp, pt)
	}
	// bajas: solo publicidad
	r := s.Unsubscribe([]string{"twitter.com", "netflix.com", "zalando.es", "tiendax.co.uk"}, "publicidad")
	if r.OK != 3 || len(r.Manual) != 1 || len(r.Errors) != 0 {
		t.Errorf("bajas: %+v", r)
	}
	posts, _ := os.ReadFile(os.Getenv("BSAA_MAIL_POSTLOG"))
	if !strings.Contains(string(posts), "/u/tw-promo") || strings.Contains(string(posts), "/u/tw-avisos") {
		t.Errorf("en modo publicidad no debe tocar los avisos: %s", posts)
	}
	sent, _ := os.ReadFile(os.Getenv("BSAA_MAIL_SMTPLOG"))
	if !strings.Contains(string(sent), "baja@zalando.es") {
		t.Errorf("email de baja no enviado: %s", sent)
	}
	if st := s.Sites(); true {
		for _, x := range st["sites"].([]SiteOut) {
			if x.Domain == "twitter.com" && (x.State == nil || x.State.Scope != "publicidad") {
				t.Errorf("estado: %+v", x.State)
			}
		}
	}
	// bandeja, mensaje, leído, borrar
	in := s.FetchInbox(50)
	if len(in.Errors) > 0 || len(in.Messages) != 8 {
		t.Fatalf("bandeja: %d %v", len(in.Messages), in.Errors)
	}
	var mama, bank string
	for _, m := range in.Messages {
		if m.FromAddr == "mama@gmail.com" {
			mama = m.Key
		}
		if m.FromAddr == "alertas@mibanco.es" {
			bank = m.Key
			if m.Subject != "Código de verificación: 1234" || !m.Notice {
				t.Errorf("banco: %+v", m)
			}
		}
	}
	msg, err := s.Message(mama)
	if err != nil || msg.Text != "Hola" || !strings.Contains(msg.HTML, "<script>") {
		t.Errorf("mensaje: %+v %v", msg, err)
	}
	in = s.FetchInbox(50)
	for _, m := range in.Messages {
		if m.Key == mama && !m.Seen {
			t.Error("abrir debería marcarlo como leído")
		}
	}
	if err := s.SetSeen([]string{mama}, false); err != nil {
		t.Error(err)
	}
	if err := s.DeleteMessages([]string{mama, bank}); err != nil {
		t.Error(err)
	}
	if in = s.FetchInbox(50); len(in.Messages) != 6 {
		t.Errorf("tras borrar: %d", len(in.Messages))
	}
	// borrar solo la publicidad de twitter
	n, err := s.DeleteFromDomains([]string{"twitter.com"}, "publicidad")
	if err != nil || n != 2 {
		t.Errorf("borrar publicidad: %d %v", n, err)
	}
	in = s.FetchInbox(50)
	left := []string{}
	for _, m := range in.Messages {
		if strings.HasSuffix(m.FromAddr, "twitter.com") {
			left = append(left, m.Subject)
		}
	}
	if len(left) != 1 || left[0] != "Nuevo inicio de sesión en tu cuenta" {
		t.Errorf("debe quedar el aviso: %v", left)
	}
	if n, _ := s.DeleteFromDomains([]string{"zalando.es"}, "todo"); n != 2 {
		t.Errorf("borrar todo zalando: %d", n)
	}
	// envío
	if err := s.Send(acc.ID, "Amigo <amigo@x.com>", "Prueba ñ", "Cuerpo con tildes áé", ""); err != nil {
		t.Error(err)
	}
	// contraseña errónea
	s.SaveAccount(AccountIn{ID: acc.ID, Provider: "imap", Email: "yo@ejemplo.com", Password: "mala", IMAPHost: "127.0.0.1", IMAPPort: 9993, SMTPHost: "127.0.0.1", SMTPPort: 8465})
	if _, err := s.TestAccount(acc.ID); err == nil || !strings.Contains(friendlyMailErr(err), "CONTRASEÑA DE APLICACIÓN") {
		t.Errorf("error de contraseña: %v", err)
	}
}

func TestMailMicrosoftOAuth(t *testing.T) {
	var gotVerifier string
	srv := httptestServer(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			gotVerifier = r.Form.Get("code_verifier")
			if r.Form.Get("code") != "CODIGO" || r.Form.Get("client_id") != "cid" {
				w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Write([]byte(`{"access_token":"AT1","refresh_token":"RT1","expires_in":3600}`))
		case "refresh_token":
			if r.Form.Get("refresh_token") != "RT1" {
				w.Write([]byte(`{"error":"invalid_grant","error_description":"caducado"}`))
				return
			}
			w.Write([]byte(`{"access_token":"AT2","refresh_token":"RT2","expires_in":3600}`))
		}
	})
	defer srv.Close()
	old := msAuthority
	msAuthority = srv.URL
	defer func() { msAuthority = old }()
	// el "navegador": sigue la redirección con el código y el state recibidos
	open := func(u string) {
		go func() {
			pu, _ := urlParse(u)
			q := pu.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("login_hint") != "yo@outlook.es" {
				t.Errorf("petición de autorización: %s", u)
			}
			http.Get(q.Get("redirect_uri") + "/?code=CODIGO&state=" + q.Get("state"))
		}()
	}
	ctx, cancel := contextTimeout(10 * time.Second)
	defer cancel()
	ref, err := msInteractive(ctx, "cid", "yo@outlook.es", "acc1", open)
	if err != nil || ref != "RT1" || len(gotVerifier) < 43 {
		t.Fatalf("login: %q %v %q", ref, err, gotVerifier)
	}
	acc := &MailAccount{ID: "acc1", Refresh: "RT1"}
	if a, nr, err := msAccess("cid", acc); err != nil || a != "AT1" || nr != "" {
		t.Errorf("token en memoria: %s %s %v", a, nr, err)
	}
	msTokMu.Lock()
	delete(msTok, "acc1")
	msTokMu.Unlock()
	if a, nr, err := msAccess("cid", acc); err != nil || a != "AT2" || nr != "RT2" {
		t.Errorf("renovar: %s %s %v", a, nr, err)
	}
	msTokMu.Lock()
	delete(msTok, "acc1")
	msTokMu.Unlock()
	acc.Refresh = "viejo"
	if _, _, err := msAccess("cid", acc); err == nil || !strings.Contains(friendlyMailErr(err), "volver a iniciar sesión") {
		t.Errorf("token caducado: %v", err)
	}
}
