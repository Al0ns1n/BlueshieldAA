package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestTitleES(t *testing.T) {
	cases := map[string]string{
		"Google Chromium V8 Type Confusion Vulnerability":                                           "Confusión de tipos en Google Chromium V8",
		"Microsoft Windows Common Log File System (CLFS) Driver Privilege Escalation Vulnerability": "Escalada de privilegios en Microsoft Windows Common Log File System (CLFS) Driver",
		"RARLAB WinRAR Code Execution Vulnerability":                                                "Ejecución de código en RARLAB WinRAR",
		"Microsoft Windows SmartScreen Security Feature Bypass Vulnerability":                       "Saltarse SmartScreen en Microsoft Windows",
		"Foo Bar Weird Thing Vulnerability":                                                         "Fallo de seguridad: Foo Bar Weird Thing",
	}
	for in, want := range cases {
		if got := TitleES(in); got != want {
			t.Errorf("%q → %q, quería %q", in, got, want)
		}
	}
}

func TestDescES(t *testing.T) {
	d := DescES("Google Chromium V8", "Google Chromium V8 Type Confusion Vulnerability", "Google Chromium V8 contains a type confusion vulnerability that allows a remote attacker to execute arbitrary code inside a sandbox via a crafted HTML page.")
	if d != "Google Chromium V8 tiene un fallo de tipo «confusión de tipos» que permite a un atacante a distancia ejecutar el código que quiera en el equipo con solo visitar una página web preparada." {
		t.Fatal(d)
	}
	d = DescES("Windows", "Microsoft Windows Win32k Privilege Escalation Vulnerability", "Microsoft Win32k contains an unspecified vulnerability that allows a local attacker to gain SYSTEM privileges.")
	if !strings.Contains(d, "alguien con acceso al equipo conseguir permisos de administrador") {
		t.Fatal(d)
	}
}

// Con el catálogo real: casi todos los títulos deben quedar traducidos.
func TestTitleESCoverage(t *testing.T) {
	b, err := os.ReadFile("testdata/kev_muestra.json")
	if err != nil {
		t.Skip()
	}
	var f KEVFeed
	_ = json.Unmarshal(b, &f)
	ok := 0
	for _, k := range f.List {
		if !strings.HasPrefix(TitleES(k.Name), "Fallo de seguridad:") {
			ok++
		}
		if DescES(k.Product, k.Name, k.Desc) == "" {
			t.Fatal("descripción vacía", k.CVE)
		}
	}
	if ok*100/len(f.List) < 80 {
		t.Fatalf("solo %d de %d títulos traducidos", ok, len(f.List))
	}
}
