package main

import (
	"strings"
	"testing"
)

func TestThreatIntelFeeds(t *testing.T) {
	m := map[string]IntelHit{}
	var nets []intelNet
	tf := "################\n# ThreatFox IOCs\n# first_seen_utc,ioc_id,...\n" +
		`"2026-10-03 10:13:38", "1948398", "94.154.43.138:48101", "ip:port", "botnet_cc", "elf.mirai", "Katana", "Mirai", "", "100", "0", "", "Mirai", "0", "x"` + "\n" +
		`"2026-10-03 10:13:37", "1948443", "23.95.235.108:6667", "ip:port", "botnet_cc", "pl.perlbot", "", "PerlBot", "", "25", "0", "", "", "0", "x"` + "\n"
	if n := ParseThreatFoxCSV([]byte(tf), m); n != 1 {
		t.Errorf("ThreatFox: %d (la de confianza 25 se ignora)", n)
	}
	ParseIPLines([]byte("# Feodo\n# DstIP\n50.16.16.211\n# END\n"), "Feodo Tracker", m, &nets)
	ParseSpamhausJSON([]byte(`{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}`+"\n"+`{"type":"metadata","timestamp":1}`), &nets)
	fwIntel.Replace(m, nets)
	if h, ok := fwIntel.Lookup("94.154.43.138"); !ok || h.Malware != "Mirai" {
		t.Errorf("%+v %v", h, ok)
	}
	if _, ok := fwIntel.Lookup("1.10.20.5"); !ok {
		t.Error("CIDR de Spamhaus")
	}
	if _, ok := fwIntel.Lookup("8.8.8.8"); ok {
		t.Error("falso positivo")
	}
	if r := DestRisk("50.16.16.211", 443, true); r.Level != "danger" || !strings.Contains(r.Why[0], "Feodo") {
		t.Errorf("%+v", r)
	}
	fwIntel.Replace(map[string]IntelHit{}, nil)
}

func TestAppRisk(t *testing.T) {
	cases := []struct {
		path, signed, want string
	}{
		{`C:\Program Files\Mozilla Firefox\firefox.exe`, "Firmado", "ok"},
		{`C:\Users\ana\AppData\Local\Discord\app-1.0\Discord.exe`, "Firmado", "ok"},
		{`C:\Program Files\Meta Horizon\Support\oculus-remote-desktop\RemoteDesktopCompanion.exe`, "Firmado", "ok"},
		{`C:\Users\ana\AppData\Local\Temp\x\svch0st.exe`, "Sin firmar", "danger"},
		{`C:\Users\ana\Downloads\juego_crack.exe`, "Sin firmar", "warn"},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Microsoft", "warn"},
		{`C:\Program Files (x86)\AnyDesk\AnyDesk.exe`, "Firmado", "warn"},
		{`C:\Users\ana\AppData\Roaming\Tool\tool.exe`, "Sin firmar", "info"},
	}
	for _, c := range cases {
		if r := AppRisk(c.path, c.signed, ""); r.Level != c.want {
			t.Errorf("%s: %s (quería %s) %v", c.path, r.Level, c.want, r.Why)
		}
	}
	if r := DestRisk("1.2.3.4", 4444, false); r.Level != "warn" {
		t.Errorf("puerto raro: %+v", r)
	}
	if r := DestRisk("1.2.3.4", 4444, true); r.Level != "ok" {
		t.Errorf("firmado con puerto raro no avisa: %+v", r)
	}
}
