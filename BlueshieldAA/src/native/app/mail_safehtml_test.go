package main

import (
	"strings"
	"testing"
)

func TestMailHTMLForBrowser(t *testing.T) {
	in := `<html><head><title>x</title></head><body onload="steal()"><script>alert(1)</script><a href="javascript:alert(2)">a</a><img src=x onerror=alert(3)><iframe src="https://evil"></iframe><p>Hola</p></body></html>`
	out := mailHTMLForBrowser(in)
	for _, bad := range []string{"<script", "onload=", "onerror=", "javascript:", "<iframe"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("queda %q en %s", bad, out)
		}
	}
	if !strings.Contains(out, "script-src 'none'") || !strings.Contains(out, "<p>Hola</p>") {
		t.Errorf("salida: %s", out)
	}
}
