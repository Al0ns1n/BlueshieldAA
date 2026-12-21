package main

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Los enlaces de «un clic» que el remitente rechaza (o los caducados) no deben abrirse en el
// navegador: solo darían una página de error como el «401» de notifications.google.com.
func TestUnsubNoDeadPages(t *testing.T) {
	posts, gets := 0, 0
	srv := httptestServer(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/ok"):
			posts++
			w.WriteHeader(200)
		case r.Method == "POST":
			posts++
			w.WriteHeader(401)
		case strings.HasPrefix(r.URL.Path, "/vivo"):
			gets++
			w.WriteHeader(200)
		default:
			gets++
			w.WriteHeader(401)
		}
	})
	defer srv.Close()
	old := unsubHTTP
	unsubHTTP = srv.Client()
	defer func() { unsubHTTP = old }()
	s := NewMailService(t.TempDir(), func(string) {}, nil)
	// el POST usa https; el servidor de prueba es http: se prueba oneClickPost directamente
	if code, err := oneClickPost(srv.URL + "/ok"); err != nil || code != 200 {
		t.Fatal("POST un clic", code, err)
	}
	cases := []struct {
		info UnsubInfo
		want string
	}{
		{UnsubInfo{HTTP: srv.URL + "/caducado"}, "error"},
		{UnsubInfo{HTTP: srv.URL + "/vivo"}, "manual"},
		{UnsubInfo{HTTP: "https://127.0.0.1:1/x", OneClick: true}, "error"},
	}
	for _, c := range cases {
		st, detail := s.execUnsub(unsubStep{Domain: "ejemplo.com", Info: c.info})
		if st != c.want {
			t.Errorf("%+v → %s (%s), esperaba %s", c.info, st, detail, c.want)
		}
	}
}

func TestUnsubDeadMailDomain(t *testing.T) {
	old := mailDomainAlive
	mailDomainAlive = func(a string) (bool, string) {
		if strings.HasSuffix(a, "@leave.em.ejemplo.com") {
			return false, "el dominio leave.em.ejemplo.com ya no existe"
		}
		return true, ""
	}
	defer func() { mailDomainAlive = old }()
	s := NewMailService(t.TempDir(), func(string) {}, nil)
	st, detail := s.execUnsub(unsubStep{Domain: "ejemplo.com", AccID: "a1", Info: UnsubInfo{Mailto: "mailto:leave-123@leave.em.ejemplo.com"}})
	if st != "error" || !strings.Contains(detail, "ya no existe") {
		t.Fatalf("no debe mandar el email de baja a un dominio muerto: %s %s", st, detail)
	}
}

func TestUnsubBounceAddressPrefersWeb(t *testing.T) {
	old, oldP := mailDomainAlive, probeUnsubPage
	mailDomainAlive = func(string) (bool, string) { return true, "" }
	probeUnsubPage = func(string) (bool, int) { return true, 200 }
	defer func() { mailDomainAlive, probeUnsubPage = old, oldP }()
	s := NewMailService(t.TempDir(), func(string) {}, nil)
	st, detail := s.execUnsub(unsubStep{Domain: "epicgames.com", AccID: "nadie", Info: UnsubInfo{
		Mailto: "mailto:bounce-HP2v6000001786@mail.epicgames.com", HTTP: "https://www.epicgames.com/unsub?x=1"}})
	if st != "manual" {
		t.Fatalf("con dirección de rebote debe usar la web: %s %s", st, detail)
	}
	if !mailtoDoubtful("bounce-abc@x.com") || mailtoDoubtful("unsubscribe-abc@x.com") {
		t.Fatal("mailtoDoubtful")
	}
}

func TestUnsubCheck(t *testing.T) {
	st := &UnsubRec{Date: 1000000}
	if UnsubCheck(st, 1000000+3*86400, 1000000+4*86400) != "siguen" {
		t.Fatal("publicidad después de la baja → siguen")
	}
	st.Checked = 1000000 + 8*86400
	if UnsubCheck(st, 1000000+86400, 1000000+8*86400) != "confirmada" {
		t.Fatal("una semana sin publicidad → confirmada (lo de antes de 2 días no cuenta)")
	}
	if UnsubCheck(st, 0, 1000000+86400) != "pendiente" {
		t.Fatal("pronto → pendiente")
	}
}

func TestMailJobAndDiscount(t *testing.T) {
	old, oldP := mailDomainAlive, probeUnsubPage
	mailDomainAlive = func(string) (bool, string) { return true, "" }
	probeUnsubPage = func(string) (bool, int) { return true, 200 }
	defer func() { mailDomainAlive, probeUnsubPage = old, oldP }()
	s := NewMailService(t.TempDir(), func(string) {}, nil)
	if err := s.V.Create("clave-larga"); err != nil {
		t.Fatal(err)
	}
	acc, err := s.SaveAccount(AccountIn{Provider: "imap", Email: "yo@ejemplo.com", Password: "x", IMAPHost: "127.0.0.1", IMAPPort: 1})
	if err != nil {
		t.Fatal(err)
	}
	c := emptyCache()
	r := newSite("tienda.com")
	r.Count, r.Promo, r.AccountHits, r.Accounts = 5, 4, 1, []string{acc.ID}
	r.Unsub[acc.ID] = UnsubInfo{HTTP: "https://tienda.com/baja"}
	c.Domains["tienda.com"] = r
	s.V.SaveCache(acc.ID, c)
	if err := s.StartUnsubJob([]string{"tienda.com"}, "publicidad"); err != nil {
		t.Fatal(err)
	}
	var j *MailJob
	for i := 0; i < 100; i++ {
		if j = s.JobPoll(); j != nil && !j.Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if j == nil || j.Running || len(j.Items) != 1 || j.Items[0].Status != "manual" || len(j.Manual) != 1 {
		t.Fatalf("trabajo de bajas: %+v", j)
	}
	// borrar 3 de publicidad: se descuentan del escaneo sin volver a escanear
	s.discountCache(acc.ID, "tienda.com", 3, true)
	if x := s.V.LoadCache(acc.ID).Domains["tienda.com"]; x.Count != 2 || x.Promo != 1 || x.AccountHits != 1 {
		t.Fatalf("descuento: %+v", x)
	}
	s.discountCache(acc.ID, "tienda.com", 2, false)
	if s.V.LoadCache(acc.ID).Domains["tienda.com"] != nil {
		t.Fatal("sin correos, el sitio desaparece")
	}
}

// Un servidor que acepta la conexión y no contesta nunca no debe dejar colgada la baja.
func TestUnsubRefreshNeverHangs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // acepta y se queda callado
		}
	}()
	old := unsubRefreshCap
	unsubRefreshCap = 300 * time.Millisecond
	defer func() { unsubRefreshCap = old }()
	s := NewMailService(t.TempDir(), func(string) {}, nil)
	_ = s.V.Create("clave-larga")
	acc, _ := s.SaveAccount(AccountIn{Provider: "imap", Email: "yo@ejemplo.com", Password: "x", IMAPHost: "127.0.0.1", IMAPPort: ln.Addr().(*net.TCPAddr).Port})
	r := newSite("tienda.com")
	r.Accounts = []string{acc.ID}
	t0 := time.Now()
	s.refreshUnsubLinks([]*SiteRec{r})
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("la búsqueda de enlaces tardó %v: debe abandonarse al llegar al tope", d)
	}
}

func TestUnsubDeadHost(t *testing.T) {
	ok, code := probeUnsubPage("http://no-existe-de-verdad.invalid/baja?a=1")
	if ok || code != -1 {
		t.Fatalf("un servidor que no existe debe darse por muerto: %v %d", ok, code)
	}
}

func TestUnsubNeverRemovesAccountEmail(t *testing.T) {
	ig := "https://www.instagram.com/accounts/remove/revoke_wrong_email/?uidb36=x&token=y&nonce=z"
	if !isAccountRemovalLink(ig) {
		t.Fatal("el enlace de Instagram de quitar el correo debe detectarse")
	}
	if _, h := parseListUnsub("<" + ig + ">"); h != "" {
		t.Fatal("no debe guardarse como enlace de baja")
	}
	if _, h := parseListUnsub("<https://www.instagram.com/emails/unsubscribe/?x=1>"); h == "" {
		t.Fatal("una baja normal sí debe guardarse")
	}
	s := &MailService{Log: func(string, string, ...any) {}}
	st, _, _ := s.execUnsubM(unsubStep{Domain: "instagram.com", Info: UnsubInfo{HTTP: ig}})
	if st == "manual" || st == "ok" {
		t.Fatalf("nunca debe abrirse ni usarse: %s", st)
	}
}

func TestUnsubCheckInactive(t *testing.T) {
	st := &UnsubRec{Date: 2000000000}
	if UnsubCheck(st, 0, 2000000000+86400, 2000000000-400*86400) != "inactivo" {
		t.Fatal("un sitio que no escribe desde hace más de 6 meses no tiene nada que comprobar")
	}
	if !isNoticeSubject("[Cfx.re Community] Confirm your new account") {
		t.Fatal("«Confirm your new account» es un aviso de cuenta, no publicidad")
	}
}

func TestUnsubConfirmSubjects(t *testing.T) {
	for _, x := range []string{"You've been unsubscribed", "Te has dado de baja de nuestra newsletter", "Baja confirmada", "You will no longer receive emails from AliExpress", "Confirmación de baja"} {
		if !isUnsubConfirmSubject(x) {
			t.Errorf("debería ser confirmación de baja: %q", x)
		}
	}
	for _, x := range []string{"Ofertas de la semana", "Your order has shipped", "Confirm your new account"} {
		if isUnsubConfirmSubject(x) {
			t.Errorf("no es confirmación de baja: %q", x)
		}
	}
	st := &UnsubRec{Date: 1000000, Method: "auto"}
	if UnsubCheck(st, 0, 1000000+4*86400) != "pendiente" {
		t.Fatal("sin mirar el buzón no se puede dar por confirmada")
	}
	st.Checked = 1000000 + 4*86400
	if UnsubCheck(st, 0, 1000000+4*86400) != "confirmada" {
		t.Fatal("un clic aceptado + 3 días sin publicidad (mirado) = confirmada")
	}
	st2 := &UnsubRec{Date: 1000000, Confirmed: 1000100}
	if UnsubCheck(st2, 0, 1000200) != "confirmada" {
		t.Fatal("con email de confirmación del remitente, confirmada al momento")
	}
	st2.PromoAfter = 1000000 + 3*86400
	if UnsubCheck(st2, 0, 1000000+4*86400) != "siguen" {
		t.Fatal("si siguen mandando publicidad, no vale la confirmación")
	}
}
