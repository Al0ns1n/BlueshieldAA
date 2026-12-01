package main

// Amenazas en vivo: el catálogo de fallos que se están explotando AHORA (CISA KEV), cruzado con
// lo que hay instalado en este equipo y con su versión exacta (datos oficiales de cada CVE del
// programa CVE, cvelistV5) y la probabilidad de explotación (EPSS de FIRST). Todo con fuentes
// públicas y sin clave; de este equipo no sale nada: solo se piden datos por número de CVE.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	KEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	KEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	EPSSURL      = "https://api.first.org/data/v1/epss?cve="
)

// CVE5URL: ficha oficial de un CVE en el repositorio público del programa CVE (GitHub).
func CVE5URL(id string) string {
	p := strings.Split(strings.ToUpper(id), "-")
	if len(p) != 3 {
		return ""
	}
	n, err := strconv.Atoi(p[2])
	if err != nil {
		return ""
	}
	return fmt.Sprintf("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/%s/%dxxx/%s.json", p[1], n/1000, strings.ToUpper(id))
}

type KEVFeed struct {
	Version  string     `json:"catalogVersion"`
	Released string     `json:"dateReleased"`
	Count    int        `json:"count"`
	List     []KEVEntry `json:"vulnerabilities"`
}

func ParseKEV(b []byte) (KEVFeed, error) {
	var f KEVFeed
	if err := json.Unmarshal(b, &f); err != nil {
		return f, err
	}
	if len(f.List) == 0 {
		return f, fmt.Errorf("el catálogo viene vacío")
	}
	return f, nil
}

// ---------- ficha de un CVE (formato CVE JSON 5) ----------

type VRange struct {
	Product string `json:"p"`
	Version string `json:"v,omitempty"`
	Less    string `json:"lt,omitempty"`
	LessEq  string `json:"le,omitempty"`
}

type CVEInfo struct {
	ID        string   `json:"id"`
	CVSS      float64  `json:"cvss,omitempty"`
	Severity  string   `json:"sev,omitempty"`
	Published string   `json:"pub,omitempty"`
	Ranges    []VRange `json:"r,omitempty"`
	Fetched   string   `json:"f"`
}

func ParseCVE5(b []byte) (CVEInfo, error) {
	type ver struct {
		Version string `json:"version"`
		Status  string `json:"status"`
		Less    string `json:"lessThan"`
		LessEq  string `json:"lessThanOrEqual"`
		VerType string `json:"versionType"`
	}
	type aff struct {
		Vendor   string `json:"vendor"`
		Product  string `json:"product"`
		Versions []ver  `json:"versions"`
	}
	type metric struct {
		V31 *struct {
			Score float64 `json:"baseScore"`
			Sev   string  `json:"baseSeverity"`
		} `json:"cvssV3_1"`
		V30 *struct {
			Score float64 `json:"baseScore"`
			Sev   string  `json:"baseSeverity"`
		} `json:"cvssV3_0"`
		V40 *struct {
			Score float64 `json:"baseScore"`
			Sev   string  `json:"baseSeverity"`
		} `json:"cvssV4_0"`
	}
	type cont struct {
		Affected []aff    `json:"affected"`
		Metrics  []metric `json:"metrics"`
	}
	var d struct {
		Meta struct {
			ID   string `json:"cveId"`
			Publ string `json:"datePublished"`
		} `json:"cveMetadata"`
		C struct {
			CNA cont   `json:"cna"`
			ADP []cont `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return CVEInfo{}, err
	}
	ci := CVEInfo{ID: d.Meta.ID, Published: cutDate(d.Meta.Publ)}
	all := append([]cont{d.C.CNA}, d.C.ADP...)
	for _, c := range all {
		for _, m := range c.Metrics {
			for _, x := range []*struct {
				Score float64 `json:"baseScore"`
				Sev   string  `json:"baseSeverity"`
			}{m.V31, m.V40, m.V30} {
				if x != nil && x.Score > ci.CVSS {
					ci.CVSS, ci.Severity = x.Score, x.Sev
				}
			}
		}
		for _, a := range c.Affected {
			p := strings.ToLower(strings.TrimSpace(a.Vendor + " " + a.Product))
			for _, v := range a.Versions {
				if !strings.EqualFold(v.Status, "affected") {
					continue
				}
				r := VRange{Product: p, Version: v.Version, Less: v.Less, LessEq: v.LessEq}
				if r.Less == "*" {
					r.Less = ""
				}
				if r.LessEq == "*" {
					r.LessEq = ""
				}
				ci.Ranges = append(ci.Ranges, r)
			}
		}
	}
	return ci, nil
}

func cutDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func verUseful(v string) bool {
	return v != "" && v != "0" && v != "*" && v != "-" && v != "n/a" && v != "unspecified"
}

// CheckVersion dice si la versión instalada está afectada según los rangos de los productos
// cuyo nombre contiene alguna de las claves. Devuelve "affected", "fixed" o "" (no se sabe) y la
// versión que lo corrige, si se conoce.
func (ci CVEInfo) CheckVersion(keys []string, installed string, majorOnly bool) (string, string) {
	if !verUseful(installed) {
		return "", ""
	}
	cmp := func(a, b string) int {
		if majorOnly {
			return CompareVersions(strings.Split(a, ".")[0], strings.Split(b, ".")[0])
		}
		return CompareVersions(a, b)
	}
	known, fix := false, ""
	for _, r := range ci.Ranges {
		ok := false
		for _, k := range keys {
			if strings.Contains(r.Product, k) {
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		switch {
		case verUseful(r.Less):
			known = true
			if fix == "" || CompareVersions(r.Less, fix) > 0 {
				fix = r.Less
			}
			lo := r.Version
			if lo == r.Less {
				lo = ""
			}
			if (!verUseful(lo) || cmp(installed, lo) >= 0) && cmp(installed, r.Less) < 0 {
				if majorOnly && cmp(installed, r.Less) == 0 {
					continue
				}
				return "affected", r.Less
			}
		case verUseful(r.LessEq):
			known = true
			if (!verUseful(r.Version) || cmp(installed, r.Version) >= 0) && cmp(installed, r.LessEq) <= 0 {
				return "affected", ""
			}
		case verUseful(r.Version) && !majorOnly:
			// solo una versión suelta: solo vale si es exactamente la instalada
			if CompareVersions(installed, r.Version) == 0 {
				return "affected", ""
			}
		}
	}
	if known {
		if majorOnly && fix != "" && cmp(installed, fix) == 0 {
			return "", fix
		}
		return "fixed", fix
	}
	return "", ""
}

// ---------- qué programas de un PC corresponden a cada entrada del catálogo ----------

type ThreatApp struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	Update    string `json:"update,omitempty"` // versión nueva disponible (si la hay)
}

type family struct {
	id, label string
	kev       func(v, p string) bool
	apps      []string // trozos del nombre instalado (minúsculas)
	cve       []string // trozos del producto en la ficha del CVE
	ver       string   // "same" | "major" | "none"
}

var reChromium = regexp.MustCompile(`chrom(e|ium)`)

var reWordOS = regexp.MustCompile(`\bos\b`)

func isChromium(v, p string) bool {
	return v == "google" && reChromium.MatchString(p) && !reWordOS.MatchString(p) && !strings.HasPrefix(p, "chromeos") && !strings.Contains(p, "chromebook")
}

var reOfficeProd = regexp.MustCompile(`^(office|word|excel|outlook|powerpoint|publisher|365|microsoft 365)`)

var families = []family{
	{"chrome", "Google Chrome", isChromium, []string{"google chrome"}, []string{"chrome"}, "same"},
	{"edge", "Microsoft Edge", func(v, p string) bool {
		// el Edge antiguo (EdgeHTML, junto a Internet Explorer) era parte de Windows
		return isChromium(v, p) || (v == "microsoft" && strings.Contains(p, "edge") && !strings.Contains(p, "internet explorer") && !strings.Contains(p, "edgehtml"))
	}, []string{"microsoft edge"}, []string{"chrome", "edge"}, "major"},
	{"brave", "Brave", isChromium, []string{"brave"}, nil, "none"},
	{"opera", "Opera", isChromium, []string{"opera"}, nil, "none"},
	{"vivaldi", "Vivaldi", isChromium, []string{"vivaldi"}, nil, "none"},
	{"firefox", "Mozilla Firefox", func(v, p string) bool {
		return v == "mozilla" && (strings.Contains(p, "firefox") || strings.Contains(p, "multiple"))
	}, []string{"mozilla firefox", "firefox"}, []string{"firefox"}, "same"},
	{"thunderbird", "Thunderbird", func(v, p string) bool {
		return v == "mozilla" && (strings.Contains(p, "thunderbird") || strings.Contains(p, "multiple"))
	}, []string{"thunderbird"}, []string{"thunderbird"}, "same"},
	{"acrobat", "Adobe Acrobat / Reader", func(v, p string) bool {
		return v == "adobe" && (strings.Contains(p, "acrobat") || strings.Contains(p, "reader"))
	}, []string{"adobe acrobat", "acrobat reader", "adobe reader"}, nil, "none"},
	{"office", "Microsoft Office", func(v, p string) bool {
		return v == "microsoft" && reOfficeProd.MatchString(p)
	}, []string{"microsoft office", "microsoft 365"}, nil, "none"},
	{"winrar", "WinRAR", func(v, p string) bool { return strings.Contains(v, "rarlab") || p == "winrar" }, []string{"winrar"}, []string{"winrar"}, "same"},
	{"7zip", "7-Zip", func(v, p string) bool { return p == "7-zip" }, []string{"7-zip"}, []string{"7-zip"}, "same"},
	{"java", "Java", func(v, p string) bool { return v == "oracle" && strings.HasPrefix(p, "java") }, []string{"java(tm)", "java ", "java 8"}, nil, "none"},
	{"forticlient", "FortiClient", func(v, p string) bool {
		return v == "fortinet" && strings.Contains(p, "forticlient") && !strings.Contains(p, "ems")
	}, []string{"forticlient"}, []string{"forticlient"}, "same"},
}

// ¿La entrada es de Windows (se corrige con Windows Update)?
var reWinProd = regexp.MustCompile(`windows|win32k|internet explorer|\.net framework|mshtml|smbv|scripting engine|common log file|dwm|directx|jet database|graphics component|kernel`)
var reServerOnly = regexp.MustCompile(`server|exchange|sharepoint|sql|dynamics|skype for business|lync|iis|active directory|azure|hyper-v|remote desktop gateway|wsus|system center|defender for|intune`)

func IsWindowsKEV(k KEVEntry) bool {
	v, p := strings.ToLower(k.Vendor), strings.ToLower(k.Product)
	return v == "microsoft" && reWinProd.MatchString(p) && !reServerOnly.MatchString(p)
}

var multiVendor = map[string]bool{"microsoft": true, "apache": true, "oracle": true, "google": true, "apple": true, "adobe": true, "cisco": true, "ibm": true, "sap": true, "vmware": true, "mozilla": true, "linux": true, "android": true}

var genericStop = map[string]bool{"and": true, "the": true, "for": true, "of": true, "multiple": true, "products": true, "product": true, "software": true, "client": true, "desktop": true, "app": true, "application": true}
var reNotPC = regexp.MustCompile(`server|appliance|firewall|gateway|router|switch|\bios\b|ipados|android|mobile|chipset|firmware|nas\b|camera|plc|scada|webmail|cms|portal|vpn gateway|connect secure|netscaler|weblogic|struts|tomcat|confluence|jira|screenconnect|exchange|sharepoint|kernel|linux|macos|watchos|tvos|visionos|safari|fortios|pan-os|junos|asa`)

func appTokens(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range reWord.FindAllString(strings.ToLower(s), -1) {
		m[w] = true
	}
	return m
}

// MatchFamily: qué familia (o "generic") explica que esta entrada afecte a esta aplicación.
func MatchFamily(k KEVEntry, a ThreatApp) (family, bool) {
	v, p := strings.ToLower(k.Vendor), strings.ToLower(k.Product)
	n := strings.ToLower(a.Name)
	for _, f := range families {
		if !f.kev(v, p) {
			continue
		}
		for _, s := range f.apps {
			if strings.Contains(n, s) {
				return f, true
			}
		}
	}
	// Genérico: todas las palabras del producto en el nombre instalado, y el fabricante en el
	// nombre o en el editor. Nunca productos de servidores, móviles o equipos de red.
	if reNotPC.MatchString(p) || IsWindowsKEV(k) || v == "microsoft" && reServerOnly.MatchString(p) {
		return family{}, false
	}
	for _, f := range families {
		if f.kev(v, p) {
			return family{}, false // es de una familia conocida que no está instalada
		}
	}
	// entradas sin producto concreto («Microsoft / Microsoft», «Apache / Apache»)
	if strings.TrimSpace(p) == "" || p == v && multiVendor[v] {
		return family{}, false
	}
	// «Python Launcher» no es Python; «Epic Games Launcher» no es el juego
	if strings.Contains(n, "launcher") && !strings.Contains(p, "launcher") {
		return family{}, false
	}
	pw := []string{}
	for _, w := range reWord.FindAllString(p, -1) {
		if !genericStop[w] {
			pw = append(pw, w)
		}
	}
	if len(pw) == 0 {
		return family{}, false
	}
	at := appTokens(a.Name)
	for _, w := range pw {
		if !at[w] {
			return family{}, false
		}
	}
	vt := reWord.FindAllString(v, -1)
	pub := strings.ToLower(a.Publisher)
	vendOK := len(vt) == 0
	for _, w := range vt {
		if at[w] || strings.Contains(pub, w) || strings.Contains(p, w) {
			vendOK = true
		}
	}
	if !vendOK {
		return family{}, false
	}
	return family{id: "generic", label: a.Name, cve: []string{strings.Join(pw, " ")}, ver: "same"}, true
}

// ---------- resultado ----------

type ThreatHost struct {
	OS        string `json:"os"`
	Build     string `json:"build"`
	LastPatch string `json:"lastPatch"` // AAAA-MM-DD de la última actualización de Windows instalada
	PendingWU int    `json:"pendingWU"`
	NoSupport bool   `json:"noSupport"` // Windows sin actualizaciones de seguridad (p. ej. Windows 10 sin ESU)
}

type ThreatMatch struct {
	CVE     string  `json:"cve"`
	Vendor  string  `json:"vendor"`
	Product string  `json:"product"`
	Title   string  `json:"title"`
	TitleES string  `json:"titleEs"`
	Added   string  `json:"added"`
	Due     string  `json:"due,omitempty"`
	Desc    string  `json:"desc"`
	DescES  string  `json:"descEs"`
	Ransom  bool    `json:"ransom"`
	App     string  `json:"app"`
	Version string  `json:"version,omitempty"`
	Fixed   string  `json:"fixed,omitempty"`
	Update  string  `json:"update,omitempty"`
	Kind    string  `json:"kind"`   // "app" | "windows"
	Status  string  `json:"status"` // "vulnerable" | "probable" | "ok"
	Why     string  `json:"why"`
	Sure    bool    `json:"sure"` // decidido por la versión exacta (no por deducción)
	CVSS    float64 `json:"cvss,omitempty"`
	EPSS    float64 `json:"epss,omitempty"`
}

// Candidates: entradas del catálogo que tocan programas instalados (para pedir sus fichas).
func Candidates(feed []KEVEntry, apps []ThreatApp) map[string]bool {
	m := map[string]bool{}
	for _, k := range feed {
		for _, a := range apps {
			if f, ok := MatchFamily(k, a); ok && f.ver != "none" {
				m[k.CVE] = true
			}
		}
	}
	return m
}

func ransomKnown(k KEVEntry) bool { return strings.EqualFold(k.Ransom, "Known") }

// Assess cruza el catálogo con el equipo. cves: fichas ya descargadas; epss: probabilidad.
func Assess(feed []KEVEntry, apps []ThreatApp, host ThreatHost, cves map[string]CVEInfo, epss map[string]float64) []ThreatMatch {
	var out []ThreatMatch
	seen := map[string]bool{}
	// sin la ficha exacta del CVE, solo se da por probable lo de los últimos 6 meses
	recent := nowFn().AddDate(0, 0, -180).Format("2006-01-02")
	recent30 := nowFn().AddDate(0, 0, -30).Format("2006-01-02")
	for _, k := range feed {
		base := ThreatMatch{CVE: k.CVE, Vendor: k.Vendor, Product: k.Product, Title: k.Name, Added: k.Added, Due: k.Due, Desc: k.Desc, Ransom: ransomKnown(k), EPSS: epss[k.CVE],
			TitleES: TitleES(k.Name), DescES: DescES(ProductES(k.Vendor, k.Product), k.Name, k.Desc)}
		if ci, ok := cves[k.CVE]; ok {
			base.CVSS = ci.CVSS
		}
		if IsWindowsKEV(k) && host.OS != "" {
			m := base
			m.Kind, m.App, m.Version = "windows", firstNonEmpty(host.OS, "Windows"), host.Build
			switch {
			case host.NoSupport && host.LastPatch != "" && k.Added > host.LastPatch:
				m.Status, m.Why = "vulnerable", "Tu Windows ya no recibe parches de seguridad y este fallo es posterior al último que recibió."
			case host.LastPatch != "" && k.Added <= host.LastPatch:
				m.Status, m.Sure, m.Why = "ok", true, "Tu última actualización de Windows ("+host.LastPatch+") es posterior: ya incluye la corrección."
			case host.LastPatch == "" && (k.Added >= recent30 || host.PendingWU > 0 && k.Added >= recent):
				m.Status, m.Why = "probable", "Es reciente y no se ha podido leer la fecha de tu último parche de Windows: comprueba Windows Update."
			case host.LastPatch == "":
				m.Status, m.Why = "ok", "No se ha podido leer la fecha de tu último parche, pero es un fallo antiguo que cualquier Windows actualizado ya corrige."
			case host.PendingWU > 0:
				m.Status, m.Why = "probable", "Hay actualizaciones de Windows pendientes de instalar: instálalas para corregirlo."
			default:
				m.Status, m.Why = "probable", "Es posterior a tu última actualización de Windows ("+host.LastPatch+"): busca actualizaciones."
			}
			out = append(out, m)
			continue
		}
		for _, a := range apps {
			f, ok := MatchFamily(k, a)
			if !ok {
				continue
			}
			key := k.CVE + "|" + strings.ToLower(a.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			m := base
			m.Kind, m.App, m.Version, m.Update = "app", a.Name, a.Version, a.Update
			st, fix := "", ""
			if ci, ok := cves[k.CVE]; ok && f.ver != "none" {
				st, fix = ci.CheckVersion(f.cve, a.Version, f.ver == "major")
			}
			m.Fixed = fix
			switch {
			case st == "affected":
				m.Status, m.Sure = "vulnerable", true
				m.Why = "Tu versión (" + a.Version + ") está entre las afectadas" + ternary(fix != "", "; se corrige en la "+fix+".", ".")
			case st == "fixed":
				m.Status, m.Sure = "ok", true
				m.Why = "Tu versión (" + a.Version + ") ya incluye la corrección" + ternary(fix != "", " (corregido en la "+fix+").", ".")
			case a.Update != "" && k.Added >= recent:
				m.Status = "probable"
				m.Why = "Hay una versión nueva (" + a.Update + ") sin instalar y el fallo es reciente: lo más probable es que la corrija."
			case a.Update != "":
				m.Status = "ok"
				m.Why = "Es un fallo antiguo que las versiones actuales ya corrigen. Aun así tienes una versión nueva (" + a.Update + ") pendiente."
			case f.id == "office":
				m.Status = "ok"
				m.Why = "Office se actualiza solo y no se puede comprobar su versión exacta: mira en Archivo → Cuenta → Opciones de actualización que esté al día."
			default:
				m.Status = "ok"
				m.Why = "Tienes la última versión disponible; el fabricante ya publicó la corrección."
			}
			out = append(out, m)
		}
	}
	rank := map[string]int{"vulnerable": 0, "probable": 1, "ok": 2}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		if out[i].Ransom != out[j].Ransom {
			return out[i].Ransom
		}
		return out[i].Added > out[j].Added
	})
	return out
}

var nowFn = time.Now

const thWeeks = 26

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// ParseQFEDate: «11/12/2025», «2025-11-12» o «20251112» → «2025-11-12» (WMI lo da en formato EE. UU.).
func ParseQFEDate(s string) string {
	s = strings.TrimSpace(s)
	for _, l := range []string{"1/2/2006", "01/02/2006", "2006-01-02", "20060102"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return ""
}

// ---------- EPSS ----------

func ParseEPSS(b []byte) map[string]float64 {
	var d struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	m := map[string]float64{}
	if json.Unmarshal(b, &d) == nil {
		for _, x := range d.Data {
			if f, err := strconv.ParseFloat(x.EPSS, 64); err == nil {
				m[x.CVE] = f
			}
		}
	}
	return m
}

// ---------- vista para la pantalla ----------

type WeekPoint struct {
	From   string `json:"from"`
	N      int    `json:"n"`
	Ransom int    `json:"ransom"`
	Mine   int    `json:"mine"`
}

type KEVLite struct {
	CVE     string  `json:"cve"`
	Vendor  string  `json:"vendor"`
	Product string  `json:"product"`
	Title   string  `json:"title"`
	TitleES string  `json:"titleEs"`
	Added   string  `json:"added"`
	Due     string  `json:"due,omitempty"`
	Desc    string  `json:"desc"`
	DescES  string  `json:"descEs"`
	Ransom  bool    `json:"ransom"`
	EPSS    float64 `json:"epss,omitempty"`
	Mine    string  `json:"mine,omitempty"` // estado si toca a este equipo
	Win     bool    `json:"win"`
	Browser bool    `json:"browser"`
}

type ThreatView struct {
	Catalog    string        `json:"catalog"`
	Released   string        `json:"released"`
	Checked    string        `json:"checked"`
	Source     string        `json:"source"`
	Total      int           `json:"total"`
	Last7      int           `json:"last7"`
	Last30     int           `json:"last30"`
	RansomAll  int           `json:"ransomAll"`
	Apps       int           `json:"apps"`
	Vulnerable int           `json:"vulnerable"`
	Probable   int           `json:"probable"`
	Covered    int           `json:"covered"`
	MatchMs    float64       `json:"matchMs"`
	Weekly     []WeekPoint   `json:"weekly"`
	Matches    []ThreatMatch `json:"matches"`
	Latest     []KEVLite     `json:"latest"`
	Host       ThreatHost    `json:"host"`
	Busy       bool          `json:"busy"`
	Err        string        `json:"err,omitempty"`
}

func BuildThreatView(f KEVFeed, apps []ThreatApp, host ThreatHost, cves map[string]CVEInfo, epss map[string]float64, now time.Time) ThreatView {
	t0 := time.Now()
	m := Assess(f.List, apps, host, cves, epss)
	v := ThreatView{Catalog: f.Version, Released: f.Released, Total: len(f.List), Apps: len(apps), Host: host}
	v.MatchMs = float64(time.Since(t0).Microseconds()) / 1000
	d7, d30 := now.AddDate(0, 0, -7).Format("2006-01-02"), now.AddDate(0, 0, -30).Format("2006-01-02")
	mine := map[string]string{}
	for _, x := range m {
		switch x.Status {
		case "vulnerable":
			v.Vulnerable++
		case "probable":
			v.Probable++
		default:
			v.Covered++
		}
		st := x.Status
		if st == "ok" && !x.Sure {
			st = "uptodate"
		}
		if r := map[string]int{"vulnerable": 0, "probable": 1, "uptodate": 2, "ok": 3}; mine[x.CVE] == "" || r[st] < r[mine[x.CVE]] {
			mine[x.CVE] = st
		}
	}
	// para la pantalla: lo que afecta, y de lo cubierto solo lo de los últimos 90 días
	d90 := now.AddDate(0, 0, -90).Format("2006-01-02")
	for _, x := range m {
		if x.Status != "ok" || x.Added >= d90 {
			v.Matches = append(v.Matches, x)
		}
		if len(v.Matches) >= 150 {
			break
		}
	}
	// 12 semanas (lunes a domingo)
	wd := (int(now.Weekday()) + 6) % 7
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -wd-7*(thWeeks-1))
	v.Weekly = make([]WeekPoint, thWeeks)
	for i := range v.Weekly {
		v.Weekly[i].From = start.AddDate(0, 0, 7*i).Format("2006-01-02")
	}
	sorted := append([]KEVEntry(nil), f.List...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Added > sorted[j].Added })
	for _, k := range sorted {
		if k.Added >= d7 {
			v.Last7++
		}
		if k.Added >= d30 {
			v.Last30++
		}
		if ransomKnown(k) {
			v.RansomAll++
		}
		if t, err := time.Parse("2006-01-02", k.Added); err == nil && !t.Before(start) {
			i := int(t.Sub(start).Hours() / 24 / 7)
			if i >= 0 && i < thWeeks {
				v.Weekly[i].N++
				if ransomKnown(k) {
					v.Weekly[i].Ransom++
				}
				if s := mine[k.CVE]; s == "vulnerable" || s == "probable" {
					v.Weekly[i].Mine++
				}
			}
		}
		if len(v.Latest) < 60 {
			p := strings.ToLower(k.Product)
			v.Latest = append(v.Latest, KEVLite{CVE: k.CVE, Vendor: k.Vendor, Product: k.Product, Title: k.Name, Added: k.Added, Due: k.Due, Desc: k.Desc,
				TitleES: TitleES(k.Name), DescES: DescES(ProductES(k.Vendor, k.Product), k.Name, k.Desc),
				Ransom: ransomKnown(k), EPSS: epss[k.CVE], Mine: mine[k.CVE], Win: IsWindowsKEV(k),
				Browser: isChromium(strings.ToLower(k.Vendor), p) || strings.Contains(p, "firefox") || strings.Contains(p, "edge") || strings.Contains(p, "safari")})
		}
	}
	return v
}
