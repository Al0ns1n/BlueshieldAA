package main

// Ficha de una vulnerabilidad dentro de la app: no depende de una sola web (la del NIST a veces
// se cae). Fuente principal: el registro oficial de CVE (cveawg.mitre.org, sin clave); si falla,
// OSV.dev. Se añade si está en el catálogo de explotadas (CISA KEV) y la probabilidad EPSS.

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type CVECard struct {
	ID        string    `json:"id"`
	Title     string    `json:"title,omitempty"`
	Desc      string    `json:"desc,omitempty"`   // en español si se pudo traducir
	DescEN    string    `json:"descEn,omitempty"` // original
	TitleEN   string    `json:"titleEn,omitempty"`
	ActionES  string    `json:"actionEs,omitempty"`
	Auto      bool      `json:"auto,omitempty"` // la descripción es traducción automática
	Published string    `json:"published,omitempty"`
	Updated   string    `json:"updated,omitempty"`
	Score     float64   `json:"score,omitempty"`
	Severity  string    `json:"severity,omitempty"` // CRITICAL / HIGH / …
	Vector    string    `json:"vector,omitempty"`
	CVSSVer   string    `json:"cvssVer,omitempty"`
	CWE       []string  `json:"cwe,omitempty"`
	Affected  []string  `json:"affected,omitempty"`
	Refs      []CVERef  `json:"refs,omitempty"`
	Source    string    `json:"source,omitempty"`
	State     string    `json:"state,omitempty"` // PUBLISHED / REJECTED
	KEV       *KEVEntry `json:"kev,omitempty"`
	EPSS      float64   `json:"epss"`
	Err       string    `json:"err,omitempty"`
}

type CVERef struct {
	URL  string `json:"url"`
	Name string `json:"name,omitempty"`
}

var reCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

var cveCardCache = struct {
	sync.Mutex
	m map[string]cveCached
}{m: map[string]cveCached{}}

type cveCached struct {
	c  CVECard
	at time.Time
}

// FetchCVECard reúne la ficha. kev: el catálogo ya descargado (puede ir vacío).
func FetchCVECard(id string, kev []KEVEntry) CVECard {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !reCVEID.MatchString(id) {
		return CVECard{ID: id, Err: "Identificador de vulnerabilidad no válido."}
	}
	cveCardCache.Lock()
	if c, ok := cveCardCache.m[id]; ok && time.Since(c.at) < 6*time.Hour {
		cveCardCache.Unlock()
		return c.c
	}
	cveCardCache.Unlock()

	var c CVECard
	var errs []string
	if b, code, err := httpGet("https://cveawg.mitre.org/api/cve/"+id, map[string]string{"Accept": "application/json"}); err == nil && code == 200 {
		if c2, err := ParseCVECard5(b); err == nil {
			c = c2
		} else {
			errs = append(errs, "CVE.org: "+err.Error())
		}
	} else {
		errs = append(errs, fmt.Sprintf("CVE.org: %v %d", err, code))
	}
	if c.Desc == "" { // plan B: OSV.dev
		if b, code, err := httpGet("https://api.osv.dev/v1/vulns/"+id, nil); err == nil && code == 200 {
			if c2, err := ParseOSVCard(b); err == nil {
				if c.ID == "" {
					c = c2
				} else {
					c.Desc, c.Refs = c2.Desc, append(c.Refs, c2.Refs...)
				}
			}
		} else {
			errs = append(errs, fmt.Sprintf("OSV: %v %d", err, code))
		}
	}
	if c.ID == "" {
		c = CVECard{ID: id, Err: "No se ha podido descargar la ficha ahora mismo (" + strings.Join(errs, "; ") + "). Prueba en otra web con los botones de abajo."}
	}
	c.ID = id
	for i := range kev {
		if strings.EqualFold(kev[i].CVE, id) {
			k := kev[i]
			c.KEV = &k
			break
		}
	}
	if b, code, err := httpGet(EPSSURL+id, nil); err == nil && code == 200 {
		c.EPSS = ParseEPSS(b)[id]
	}
	if c.Err == "" {
		cardToSpanish(&c, translateES)
		cveCardCache.Lock()
		cveCardCache.m[id] = cveCached{c, time.Now()}
		cveCardCache.Unlock()
	}
	return c
}

// ParseCVE5: formato JSON 5.x del registro oficial de CVE.
func ParseCVECard5(b []byte) (CVECard, error) {
	type metric struct {
		V40 *struct {
			Score  float64 `json:"baseScore"`
			Sev    string  `json:"baseSeverity"`
			Vector string  `json:"vectorString"`
		} `json:"cvssV4_0"`
		V31 *struct {
			Score  float64 `json:"baseScore"`
			Sev    string  `json:"baseSeverity"`
			Vector string  `json:"vectorString"`
		} `json:"cvssV3_1"`
		V30 *struct {
			Score  float64 `json:"baseScore"`
			Sev    string  `json:"baseSeverity"`
			Vector string  `json:"vectorString"`
		} `json:"cvssV3_0"`
	}
	type container struct {
		Title        string `json:"title"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics      []metric `json:"metrics"`
		ProblemTypes []struct {
			Descriptions []struct {
				CWE  string `json:"cweId"`
				Desc string `json:"description"`
			} `json:"descriptions"`
		} `json:"problemTypes"`
		Affected []struct {
			Vendor   string `json:"vendor"`
			Product  string `json:"product"`
			Versions []struct {
				Version     string `json:"version"`
				LessThan    string `json:"lessThan"`
				LessOrEqual string `json:"lessThanOrEqual"`
				Status      string `json:"status"`
			} `json:"versions"`
		} `json:"affected"`
		References []struct {
			URL  string `json:"url"`
			Name string `json:"name"`
		} `json:"references"`
		Provider struct {
			Short string `json:"shortName"`
		} `json:"providerMetadata"`
	}
	var d struct {
		Meta struct {
			ID        string `json:"cveId"`
			State     string `json:"state"`
			Published string `json:"datePublished"`
			Updated   string `json:"dateUpdated"`
		} `json:"cveMetadata"`
		C struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return CVECard{}, err
	}
	if d.Meta.ID == "" {
		return CVECard{}, fmt.Errorf("respuesta sin identificador")
	}
	c := CVECard{ID: d.Meta.ID, State: d.Meta.State, Published: day(d.Meta.Published), Updated: day(d.Meta.Updated), Source: "CVE.org"}
	cna := d.C.CNA
	c.Title = cna.Title
	for _, x := range cna.Descriptions {
		if c.Desc == "" || strings.HasPrefix(strings.ToLower(x.Lang), "es") {
			c.Desc = x.Value
		}
	}
	// la nota CVSS: la del fabricante (CNA) y, si no da, la que añade CISA (ADP)
	all := append([]container{cna}, d.C.ADP...)
	for _, ct := range all {
		for _, m := range ct.Metrics {
			switch {
			case m.V31 != nil && c.Score == 0:
				c.Score, c.Severity, c.Vector, c.CVSSVer = m.V31.Score, m.V31.Sev, m.V31.Vector, "3.1"
			case m.V30 != nil && c.Score == 0:
				c.Score, c.Severity, c.Vector, c.CVSSVer = m.V30.Score, m.V30.Sev, m.V30.Vector, "3.0"
			case m.V40 != nil && c.Score == 0:
				c.Score, c.Severity, c.Vector, c.CVSSVer = m.V40.Score, m.V40.Sev, m.V40.Vector, "4.0"
			}
		}
	}
	seenCWE := map[string]bool{}
	for _, ct := range all {
		for _, p := range ct.ProblemTypes {
			for _, x := range p.Descriptions {
				t := x.CWE
				if t == "" {
					t = x.Desc
				}
				if t != "" && !seenCWE[t] && len(c.CWE) < 4 {
					seenCWE[t] = true
					c.CWE = append(c.CWE, t)
				}
			}
		}
	}
	for _, a := range cna.Affected {
		if len(c.Affected) >= 8 {
			break
		}
		name := strings.TrimSpace(a.Vendor + " " + a.Product)
		if a.Vendor != "" && strings.HasPrefix(strings.ToLower(a.Product), strings.ToLower(a.Vendor)) {
			name = a.Product // «Microsoft Microsoft 365» → «Microsoft 365»
		}
		if name == "" || strings.EqualFold(a.Vendor, "n/a") {
			name = a.Product
		}
		var vs []string
		for _, v := range a.Versions {
			if v.Status != "" && v.Status != "affected" {
				continue
			}
			if strings.Contains(v.LessThan, "://") { // algunos fabricantes ponen un enlace en vez de versión
				v.LessThan = ""
			}
			switch {
			case v.LessThan != "" && v.Version != "" && v.Version != "0":
				vs = append(vs, v.Version+" – <"+v.LessThan)
			case v.LessThan != "":
				vs = append(vs, "< "+v.LessThan)
			case v.LessOrEqual != "":
				vs = append(vs, "≤ "+v.LessOrEqual)
			case v.Version != "" && v.Version != "n/a" && v.Version != "*":
				vs = append(vs, v.Version)
			}
			if len(vs) >= 3 {
				break
			}
		}
		if len(vs) > 0 {
			name += " (" + strings.Join(vs, ", ") + ")"
		}
		if name != "" && name != "n/a" {
			c.Affected = append(c.Affected, name)
		}
	}
	for _, r := range cna.References {
		if okRefURL(r.URL) && len(c.Refs) < 10 {
			c.Refs = append(c.Refs, CVERef{URL: r.URL, Name: r.Name})
		}
	}
	return c, nil
}

// ParseOSVCard: plan B con el formato de OSV.dev.
func ParseOSVCard(b []byte) (CVECard, error) {
	var d struct {
		ID        string `json:"id"`
		Summary   string `json:"summary"`
		Details   string `json:"details"`
		Published string `json:"published"`
		Modified  string `json:"modified"`
		Affected  []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
		DBSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return CVECard{}, err
	}
	if d.ID == "" {
		return CVECard{}, fmt.Errorf("respuesta sin identificador")
	}
	c := CVECard{ID: d.ID, Title: d.Summary, Desc: strings.TrimSpace(d.Details), Published: day(d.Published), Updated: day(d.Modified), Source: "OSV.dev", Severity: strings.ToUpper(d.DBSpecific.Severity)}
	if c.Desc == "" {
		c.Desc = d.Summary
	}
	seen := map[string]bool{}
	for _, a := range d.Affected {
		if n := a.Package.Name; n != "" && !seen[n] && len(c.Affected) < 8 {
			seen[n] = true
			c.Affected = append(c.Affected, n)
		}
	}
	sort.Strings(c.Affected)
	for _, r := range d.References {
		if okRefURL(r.URL) && len(c.Refs) < 10 {
			c.Refs = append(c.Refs, CVERef{URL: r.URL})
		}
	}
	return c, nil
}

func okRefURL(u string) bool {
	l := strings.ToLower(u)
	return (strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://")) && len(u) < 600
}

func day(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

// ---------- en español ----------

// cardToSpanish traduce título, descripción y «qué hacer». tr: traductor (puede fallar → "").
func cardToSpanish(c *CVECard, tr func(string) string) {
	if c.Title != "" {
		c.TitleEN = c.Title
		if t := TitleES(c.Title); !strings.HasPrefix(t, "Fallo de seguridad: ") {
			c.Title = t
		} else if t := tr(c.Title); t != "" {
			c.Title = t
		}
	}
	if c.Desc != "" {
		c.DescEN = c.Desc
		if t := tr(c.Desc); t != "" {
			c.Desc, c.Auto = t, true
		} else if t := DescES(firstProduct(c), c.TitleEN, c.Desc); t != "" {
			c.Desc, c.Auto = t, true // resumen propio si el traductor no responde
		}
	}
	if c.KEV != nil && c.KEV.Action != "" {
		c.ActionES = kevActionES(c.KEV.Action, tr)
	}
}

func firstProduct(c *CVECard) string {
	if len(c.Affected) > 0 {
		p := c.Affected[0]
		if i := strings.Index(p, " ("); i > 0 {
			p = p[:i]
		}
		return p
	}
	return "El programa afectado"
}

// kevActionES: las instrucciones de CISA son casi siempre la misma frase (y hablan de normas para
// la administración de EE. UU.): se dice lo que importa en una casa.
func kevActionES(a string, tr func(string) string) string {
	l := strings.ToLower(a)
	switch {
	case strings.HasPrefix(l, "apply mitigations") || strings.HasPrefix(l, "apply updates"):
		s := "Instala la actualización o aplica las medidas que indica el fabricante."
		if strings.Contains(l, "discontinue") {
			s += " Si no hay solución, deja de usar el producto."
		}
		return s
	case strings.Contains(l, "discontinue") && (strings.Contains(l, "end-of-life") || strings.Contains(l, "eol")):
		return "El producto ya no recibe parches: deja de usarlo o cámbialo por uno con soporte."
	}
	if t := tr(a); t != "" {
		return t
	}
	return ""
}

var trCache sync.Map

// translateES: traducción automática inglés → español con MyMemory (servicio público sin clave).
// Si no responde o se agota el cupo gratuito devuelve "" y se usa el texto original.
func translateES(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if v, ok := trCache.Load(s); ok {
		return v.(string)
	}
	var out []string
	for _, part := range chunkText(s, 450) {
		b, code, err := httpGet("https://api.mymemory.translated.net/get?langpair=en%7Ces&q="+url.QueryEscape(part), nil)
		if err != nil || code != 200 {
			return ""
		}
		t := parseMyMemory(b)
		if t == "" {
			return ""
		}
		out = append(out, t)
	}
	r := strings.Join(out, " ")
	trCache.Store(s, r)
	return r
}

func parseMyMemory(b []byte) string {
	var d struct {
		Data struct {
			Text string `json:"translatedText"`
		} `json:"responseData"`
		Status any `json:"responseStatus"`
	}
	if json.Unmarshal(b, &d) != nil {
		return ""
	}
	if fmt.Sprint(d.Status) != "200" {
		return ""
	}
	t := strings.TrimSpace(html.UnescapeString(d.Data.Text))
	if t == "" || strings.Contains(strings.ToUpper(t), "MYMEMORY WARNING") || strings.Contains(strings.ToUpper(t), "QUERY LENGTH LIMIT") {
		return ""
	}
	return t
}

// chunkText corta en trozos de como mucho n bytes, por frases (y si no, por palabras).
func chunkText(s string, n int) []string {
	var out []string
	cur := ""
	flush := func() {
		if strings.TrimSpace(cur) != "" {
			out = append(out, strings.TrimSpace(cur))
		}
		cur = ""
	}
	for _, sent := range splitSentences(s) {
		if len(sent) > n {
			flush()
			for _, w := range strings.Fields(sent) {
				if len(cur)+len(w)+1 > n {
					flush()
				}
				cur += w + " "
			}
			flush()
			continue
		}
		if len(cur)+len(sent)+1 > n {
			flush()
		}
		cur += sent + " "
	}
	flush()
	return out
}

func splitSentences(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s)-1; i++ {
		if (s[i] == '.' || s[i] == '!' || s[i] == '?' || s[i] == '\n') && (s[i+1] == ' ' || s[i+1] == '\n') {
			out = append(out, strings.TrimSpace(s[start:i+1]))
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, strings.TrimSpace(s[start:]))
	}
	return out
}
