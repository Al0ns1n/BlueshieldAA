package main

import "testing"

func TestAccDelDirectory(t *testing.T) {
	jdmLoad(t.TempDir())
	cases := []struct {
		dom    string
		names  []string
		want   string
		approx bool
	}{
		{"duolingo.com", nil, "Duolingo", false},
		{"aliexpress.com", nil, "AliExpress", false},
		{"slackhq.com", nil, "Slack", false},
		{"dropboxmail.com", []string{"Dropbox"}, "Dropbox", false},
		{"dropboxmail.com", nil, "Dropbox", true},
	}
	for _, c := range cases {
		x, approx := jdmFind(c.dom, c.names)
		if x == nil || x.Name != c.want || approx != c.approx {
			t.Errorf("%s: %+v approx=%v (quería %s)", c.dom, x, approx, c.want)
		}
	}
	if x, _ := jdmFind("comunidad-de-vecinos-inventada.es", nil); x != nil {
		t.Errorf("no debería encontrar nada: %+v", x)
	}
	for _, s := range []string{"Your account has been deleted", "Tu cuenta ha sido eliminada", "We received your deletion request", "Confirmación de eliminación de cuenta"} {
		if !isAccDelConfirmSubject(s) {
			t.Errorf("confirmación de borrado no detectada: %q", s)
		}
	}
	for _, s := range []string{"Ofertas de la semana", "Confirm your new account", "Tu pedido ha sido enviado"} {
		if isAccDelConfirmSubject(s) {
			t.Errorf("no es confirmación de borrado: %q", s)
		}
	}
}

func TestAccDelReply(t *testing.T) {
	r := AccDelRec{Method: "email", To: "privacy@salesforce.com"}
	if !isAccDelReply("Re: Solicitud de supresión de mi cuenta y mis datos (art. 17 RGPD)", "salesforce.com", r) {
		t.Fatal("la respuesta a la petición debe detectarse")
	}
	if !isAccDelReply("Your Privacy Request", "salesforce.com", r) {
		t.Fatal("respuesta de privacidad")
	}
	if isAccDelReply("Your Privacy Request", "salesforce.com", AccDelRec{Method: "web"}) {
		t.Fatal("si no se envió email, no hay respuesta que esperar")
	}
}
