package main

import (
	"reflect"
	"testing"
)

func TestMailLabels(t *testing.T) {
	r := imapResp{Line: `* 12 FETCH (X-GM-LABELS ("\\Inbox" "\\Important" Compras "Gestiones" "Viajes/2026" "&AMk-xito" {#1}) UID 345 FLAGS (\Seen $label1 $Forwarded) BODY[HEADER.FIELDS (FROM)] {#0})`,
		Lits: [][]byte{[]byte("From: x@y.com\r\n\r\n"), []byte(`Con "comillas"`)}}
	got := parseGMLabels(r)
	want := []string{"Compras", "Gestiones", "Viajes/2026", "Éxito", `Con "comillas"`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Gmail: %q", got)
	}
	if k := keywordLabels([]string{`\Seen`, `$label1`, `$Forwarded`, `NonJunk`, `Facturas`}); !reflect.DeepEqual(k, []string{"Importante", "Facturas"}) {
		t.Fatalf("palabras clave: %q", k)
	}
	if l := parseGMLabels(imapResp{Line: `* 1 FETCH (UID 3 FLAGS ())`}); l != nil {
		t.Fatalf("sin etiquetas: %q", l)
	}
}

func TestLabelEncoding(t *testing.T) {
	for _, x := range []string{"Éxito", "Facturas 2026", "Viajes/Año", "A&B", "😀 Fotos"} {
		if got := decodeMUTF7(encodeMUTF7(x)); got != x {
			t.Errorf("ida y vuelta %q → %q → %q", x, encodeMUTF7(x), got)
		}
	}
	if encodeMUTF7("Éxito") != "&AMk-xito" {
		t.Errorf("UTF-7: %s", encodeMUTF7("Éxito"))
	}
	if k, _ := keywordFor("Importante"); k != "$label1" {
		t.Errorf("Thunderbird: %s", k)
	}
	if k, _ := keywordFor("Mis facturas"); k != "Mis_facturas" {
		t.Errorf("espacios: %s", k)
	}
	if l := keywordLabels([]string{"Mis_facturas"}); len(l) != 1 || l[0] != "Mis facturas" {
		t.Errorf("vuelta: %q", l)
	}
	if _, err := keywordFor(`mal(nombre)`); err == nil {
		t.Error("debería rechazar paréntesis")
	}
}
