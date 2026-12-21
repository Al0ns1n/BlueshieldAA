package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseCVECard5(t *testing.T) {
	b, _ := os.ReadFile("testdata/cve5.json")
	c, err := ParseCVECard5(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "CVE-2024-3400" || c.Published != "2024-04-12" || c.Score != 10 || c.Severity != "CRITICAL" {
		t.Errorf("%+v", c)
	}
	if len(c.Affected) != 1 || !strings.Contains(c.Affected[0], "11.1 – <11.1.2-h3") {
		t.Errorf("afectados %v", c.Affected)
	}
	if len(c.Refs) != 1 { // el javascript: se descarta
		t.Errorf("refs %v", c.Refs)
	}
	if len(c.CWE) != 1 || c.CWE[0] != "CWE-77" {
		t.Errorf("cwe %v", c.CWE)
	}
	if bad := FetchCVECard("CVE-xx", nil); bad.Err == "" {
		t.Error("debería rechazar un id raro")
	}
}

func TestParseOSVCard(t *testing.T) {
	c, err := ParseOSVCard([]byte(`{"id":"CVE-2023-1","summary":"x","details":"Detalle","affected":[{"package":{"name":"b"}},{"package":{"name":"a"}}],"references":[{"url":"https://e.com"}],"database_specific":{"severity":"high"}}`))
	if err != nil || c.Desc != "Detalle" || c.Severity != "HIGH" || len(c.Affected) != 2 || c.Affected[0] != "a" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestCardToSpanish(t *testing.T) {
	fake := func(s string) string { return "ES:" + s }
	c := CVECard{Title: "Microsoft Outlook Spoofing Vulnerability", Desc: "Product ui does not warn user.", Affected: []string{"Microsoft 365 Apps (16.0.1)"},
		KEV: &KEVEntry{Action: "Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA BOD 26-04... or discontinue use of the product if mitigations are unavailable."}}
	cardToSpanish(&c, fake)
	if !strings.Contains(c.Title, "Microsoft Outlook") || strings.Contains(c.Title, "Vulnerability") {
		t.Errorf("título: %s", c.Title)
	}
	if c.Desc != "ES:Product ui does not warn user." || !c.Auto || c.DescEN == "" {
		t.Errorf("desc: %+v", c)
	}
	if !strings.HasPrefix(c.ActionES, "Instala la actualización") || !strings.Contains(c.ActionES, "deja de usar") {
		t.Errorf("acción: %s", c.ActionES)
	}
	// sin traductor: resumen propio
	c2 := CVECard{Title: "X Remote Code Execution Vulnerability", Desc: "allows a remote attacker to execute arbitrary code", Affected: []string{"Foo Bar"}}
	cardToSpanish(&c2, func(string) string { return "" })
	if !strings.Contains(c2.Desc, "Foo Bar") {
		t.Errorf("resumen: %s", c2.Desc)
	}
}

func TestMyMemoryAndChunks(t *testing.T) {
	if parseMyMemory([]byte(`{"responseData":{"translatedText":"Hola &amp; adi&#243;s"},"responseStatus":200}`)) != "Hola & adiós" {
		t.Error("parse")
	}
	if parseMyMemory([]byte(`{"responseData":{"translatedText":"MYMEMORY WARNING: YOU USED ALL AVAILABLE FREE TRANSLATIONS"},"responseStatus":429}`)) != "" {
		t.Error("cupo agotado")
	}
	long := strings.Repeat("This is a sentence about a bug. ", 40)
	for _, ch := range chunkText(long, 450) {
		if len(ch) > 450 {
			t.Errorf("trozo de %d", len(ch))
		}
	}
	c := CVECard{}
	_ = c
}

func TestAffectedSinFabricanteRepetido(t *testing.T) {
	b := []byte(`{"cveMetadata":{"cveId":"CVE-2026-1"},"containers":{"cna":{"affected":[{"vendor":"Microsoft","product":"Microsoft 365 Apps for Enterprise","versions":[{"version":"16.0.1","lessThan":"https://aka.ms/OfficeSecurityReleases","status":"affected"}]}]}}}`)
	c, err := ParseCVECard5(b)
	if err != nil || len(c.Affected) != 1 || strings.Contains(c.Affected[0], "Microsoft Microsoft") || strings.Contains(c.Affected[0], "http") {
		t.Errorf("%v %v", c.Affected, err)
	}
}
