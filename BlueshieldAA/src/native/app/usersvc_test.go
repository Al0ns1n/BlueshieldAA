package main

import "testing"

func TestUserServiceSuffix(t *testing.T) {
	cmd := `C:\WINDOWS\system32\svchost.exe -k ClipboardSvcGroup -p`
	base := map[string]bool{persistKey(PersistEntry{Kind: "service", Name: "cbdhsvc_5a2f1", Cmd: cmd}): true}
	// tras reiniciar: con el sufijo nuevo (versión vieja) o ya sin sufijo (versión nueva) → no avisa
	for _, n := range []string{"cbdhsvc_7c1e7", "cbdhsvc"} {
		if l := BuildChanges([]PersistEntry{{Kind: "service", Name: n, Cmd: cmd}}, base); len(l) != 0 {
			t.Errorf("%s: aviso falso", n)
		}
	}
	// un servicio de verdad nuevo sí avisa
	if l := BuildChanges([]PersistEntry{{Kind: "service", Name: "malo", Cmd: `C:\x\malo.exe`}}, base); len(l) != 1 {
		t.Error("debería avisar del servicio nuevo")
	}
}
