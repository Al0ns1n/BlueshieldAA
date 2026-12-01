package main

import (
	"os"
	"testing"
	"time"
)

func loadCVE(t *testing.T, id string) CVEInfo {
	b, err := os.ReadFile("testdata/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	ci, err := ParseCVE5(b)
	if err != nil || ci.ID != id {
		t.Fatal(err, ci.ID)
	}
	return ci
}

func TestCVE5URL(t *testing.T) {
	if u := CVE5URL("CVE-2024-4947"); u != "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/4xxx/CVE-2024-4947.json" {
		t.Fatal(u)
	}
	if u := CVE5URL("CVE-2026-125160"); u != "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/125xxx/CVE-2026-125160.json" {
		t.Fatal(u)
	}
}

func TestCheckVersion(t *testing.T) {
	ch := loadCVE(t, "CVE-2024-4947")
	if s, fix := ch.CheckVersion([]string{"chrome"}, "124.0.6367.207", false); s != "affected" || fix != "125.0.6422.60" {
		t.Fatal("chrome viejo:", s, fix)
	}
	if s, _ := ch.CheckVersion([]string{"chrome"}, "131.0.6778.86", false); s != "fixed" {
		t.Fatal("chrome nuevo:", s)
	}
	if s, _ := ch.CheckVersion([]string{"chrome"}, "124.0.2478.80", true); s != "affected" {
		t.Fatal("edge 124 (mismo motor que Chrome 124):", s)
	}
	if s, _ := ch.CheckVersion([]string{"chrome"}, "125.0.2535.51", true); s != "" {
		t.Fatal("edge 125: con el mismo número principal no se puede saber:", s)
	}
	ff := loadCVE(t, "CVE-2024-9680")
	if s, _ := ff.CheckVersion([]string{"firefox"}, "130.0.1", false); s != "affected" {
		t.Fatal("firefox 130:", s)
	}
	if s, _ := ff.CheckVersion([]string{"firefox"}, "132.0", false); s != "fixed" {
		t.Fatal("firefox 132:", s)
	}
	wr := loadCVE(t, "CVE-2023-38831") // la versión buena está en el contenedor de CISA (ADP)
	if s, fix := wr.CheckVersion([]string{"winrar"}, "6.22.0", false); s != "affected" || fix != "6.23" {
		t.Fatal("winrar 6.22:", s, fix)
	}
	if s, _ := wr.CheckVersion([]string{"winrar"}, "7.01.0", false); s != "fixed" {
		t.Fatal("winrar 7.01:", s)
	}
}

func TestMatchFamily(t *testing.T) {
	chrome := KEVEntry{CVE: "C1", Vendor: "Google", Product: "Chromium V8"}
	cases := []struct {
		k    KEVEntry
		app  string
		pub  string
		want string
	}{
		{chrome, "Google Chrome", "Google LLC", "chrome"},
		{chrome, "Microsoft Edge", "Microsoft Corporation", "edge"},
		{chrome, "Brave", "Brave Software Inc", "brave"},
		{chrome, "Notepad++", "Notepad++ Team", ""},
		{KEVEntry{Vendor: "Google", Product: "ChromeOS"}, "Google Chrome", "Google LLC", ""},
		{KEVEntry{Vendor: "RARLAB", Product: "WinRAR"}, "WinRAR 6.22 (64-bit)", "win.rar GmbH", "winrar"},
		{KEVEntry{Vendor: "7-Zip", Product: "7-Zip"}, "7-Zip 24.08 (x64)", "Igor Pavlov", "7zip"},
		{KEVEntry{Vendor: "Fortinet", Product: "FortiClient EMS"}, "FortiClient VPN", "Fortinet Technologies Inc", ""},
		{KEVEntry{Vendor: "Fortinet", Product: "FortiOS"}, "FortiClient VPN", "Fortinet Technologies Inc", ""},
		{KEVEntry{Vendor: "Fortinet", Product: "FortiClient"}, "FortiClient VPN", "Fortinet Technologies Inc", "forticlient"},
		{KEVEntry{Vendor: "Python", Product: "Python"}, "Python 3.13.0 (64-bit)", "Python Software Foundation", "generic"},
		{KEVEntry{Vendor: "Python", Product: "Python"}, "Python Launcher", "Python Software Foundation", ""},
		{KEVEntry{Vendor: "Microsoft", Product: "Microsoft"}, "Microsoft Teams", "Microsoft", ""},
		{KEVEntry{Vendor: "Microsoft", Product: "Edge and Internet Explorer"}, "Microsoft Edge", "Microsoft", ""},
		{KEVEntry{Vendor: "Microsoft", Product: "Exchange Server"}, "Microsoft Exchange Online", "Microsoft", ""},
		{KEVEntry{Vendor: "Microsoft", Product: "Office"}, "Microsoft 365 Apps para empresas - es-es", "Microsoft Corporation", "office"},
		{KEVEntry{Vendor: "Apple", Product: "Multiple Products"}, "iTunes", "Apple Inc.", ""},
		{KEVEntry{Vendor: "Zimbra", Product: "Webmail"}, "Webmail Helper", "Zimbra", ""},
	}
	for _, c := range cases {
		f, ok := MatchFamily(c.k, ThreatApp{Name: c.app, Publisher: c.pub})
		got := ""
		if ok {
			got = f.id
		}
		if got != c.want {
			t.Errorf("%s/%s ↔ %s: %q, quería %q", c.k.Vendor, c.k.Product, c.app, got, c.want)
		}
	}
	if !IsWindowsKEV(KEVEntry{Vendor: "Microsoft", Product: "Windows"}) || !IsWindowsKEV(KEVEntry{Vendor: "Microsoft", Product: "Win32k"}) || IsWindowsKEV(KEVEntry{Vendor: "Microsoft", Product: "Windows Server Update Service (WSUS)"}) {
		t.Fatal("familia Windows")
	}
}

func TestAssessAndView(t *testing.T) {
	b, err := os.ReadFile("testdata/kev_muestra.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseKEV(b)
	if err != nil {
		t.Fatal(err)
	}
	apps := []ThreatApp{
		{Name: "Google Chrome", Version: "124.0.6367.207", Publisher: "Google LLC", Update: "131.0.6778.86"},
		{Name: "Mozilla Firefox (x64 es-ES)", Version: "140.0.1", Publisher: "Mozilla"},
		{Name: "WinRAR 6.22 (64-bit)", Version: "6.22.0", Publisher: "win.rar GmbH"},
		{Name: "FortiClient VPN", Version: "7.4.0.1658", Publisher: "Fortinet Technologies Inc"},
		{Name: "Notepad++ (64-bit x64)", Version: "8.7", Publisher: "Notepad++ Team"},
	}
	cves := map[string]CVEInfo{}
	for _, id := range []string{"CVE-2024-4947", "CVE-2024-9680", "CVE-2023-38831", "CVE-2025-0411"} {
		cves[id] = loadCVE(t, id)
	}
	if c := Candidates(f.List, apps); !c["CVE-2024-4947"] || !c["CVE-2023-38831"] || !c["CVE-2024-9680"] {
		t.Fatal("candidatos:", c)
	}
	host := ThreatHost{OS: "Windows 11 Pro", Build: "26100.4000", LastPatch: "2026-10-20", PendingWU: 1}
	m := Assess(f.List, apps, host, cves, map[string]float64{"CVE-2023-38831": 0.94})
	st := map[string]string{}
	for _, x := range m {
		if x.Kind == "app" {
			st[x.CVE+"|"+x.App] = x.Status
		}
	}
	if st["CVE-2024-4947|Google Chrome"] != "vulnerable" || st["CVE-2023-38831|WinRAR 6.22 (64-bit)"] != "vulnerable" || st["CVE-2024-9680|Mozilla Firefox (x64 es-ES)"] != "ok" {
		t.Fatalf("estados: %v", st)
	}
	for _, x := range m {
		if x.App == "FortiClient VPN" || x.App == "Notepad++ (64-bit x64)" {
			t.Fatalf("no debe emparejar %s con %s %s", x.App, x.Vendor, x.Product)
		}
	}
	win := 0
	for _, x := range m {
		if x.Kind == "windows" {
			win++
			if x.Added <= "2026-10-20" && x.Status != "ok" || x.Added > "2026-10-20" && x.Status != "probable" {
				t.Fatalf("windows %s %s → %s", x.CVE, x.Added, x.Status)
			}
		}
	}
	if win == 0 {
		t.Fatal("faltan las de Windows")
	}
	if m[0].Status != "vulnerable" {
		t.Fatal("lo vulnerable va primero")
	}
	v := BuildThreatView(f, apps, host, cves, nil, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	if v.Total != len(f.List) || v.Vulnerable < 2 || len(v.Weekly) != thWeeks || v.Weekly[thWeeks-1].N == 0 || len(v.Latest) == 0 || v.Latest[0].Added < v.Latest[len(v.Latest)-1].Added {
		t.Fatalf("vista: total %d vuln %d semanas %v", v.Total, v.Vulnerable, v.Weekly)
	}
	nos := host
	nos.NoSupport, nos.PendingWU = true, 0
	for _, x := range Assess(f.List, nil, nos, nil, nil) {
		if x.Added > "2026-10-20" && x.Status != "vulnerable" {
			t.Fatal("Windows sin soporte: lo posterior al último parche queda sin corregir")
		}
	}
}

func TestParseEPSS(t *testing.T) {
	m := ParseEPSS([]byte(`{"status":"OK","data":[{"cve":"CVE-2023-38831","epss":"0.944120000","percentile":"0.999","date":"2026-11-30"}]}`))
	if m["CVE-2023-38831"] < 0.94 {
		t.Fatal(m)
	}
}

func TestUnknownPatchNotAlarming(t *testing.T) {
	b, _ := os.ReadFile("testdata/kev_muestra.json")
	f, _ := ParseKEV(b)
	nowFn = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	defer func() { nowFn = time.Now }()
	for _, x := range Assess(f.List, nil, ThreatHost{OS: "Windows 11"}, nil, nil) {
		if x.Added < "2026-10-15" && x.Status != "ok" {
			t.Fatalf("sin fecha de parche, lo antiguo no debe salir como expuesto: %s %s", x.CVE, x.Added)
		}
	}
	if ParseQFEDate("11/12/2025") != "2025-11-12" || ParseQFEDate("20251112") != "2025-11-12" {
		t.Fatal("fecha QFE")
	}
}
