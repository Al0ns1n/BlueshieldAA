package main

// Inteligencia de amenazas para el cortafuegos: listas públicas y sin clave de servidores de
// malware (ThreatFox y Feodo Tracker de abuse.ch, Spamhaus DROP) y reglas lógicas sobre el
// programa que se conecta (firma, carpeta, herramientas que usa el malware). Con esto solo se
// avisa cuando hay un motivo, en vez de por cada programa nuevo.

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IntelHit: por qué una IP es peligrosa.
type IntelHit struct {
	Src     string `json:"src"`               // ThreatFox, Feodo Tracker, Spamhaus DROP
	Malware string `json:"malware,omitempty"` // p. ej. «Cobalt Strike»
	Kind    string `json:"kind,omitempty"`    // botnet_cc, payload_delivery…
}

type intelNet struct {
	n   *net.IPNet
	hit IntelHit
}

type threatIntel struct {
	sync.RWMutex
	ips     map[string]IntelHit
	nets    []intelNet
	Updated time.Time
}

var fwIntel = &threatIntel{ips: map[string]IntelHit{}}

// Lookup: ¿esta IP está en alguna lista?
func (t *threatIntel) Lookup(ip string) (IntelHit, bool) {
	t.RLock()
	defer t.RUnlock()
	if h, ok := t.ips[ip]; ok {
		return h, true
	}
	p := net.ParseIP(ip)
	if p == nil {
		return IntelHit{}, false
	}
	for _, n := range t.nets {
		if n.n.Contains(p) {
			return n.hit, true
		}
	}
	return IntelHit{}, false
}

func (t *threatIntel) Count() (int, int) {
	t.RLock()
	defer t.RUnlock()
	return len(t.ips), len(t.nets)
}

// Replace pone listas nuevas (todas a la vez).
func (t *threatIntel) Replace(ips map[string]IntelHit, nets []intelNet) {
	t.Lock()
	t.ips, t.nets, t.Updated = ips, nets, time.Now()
	t.Unlock()
}

// addIP: la de más confianza manda (ThreatFox con nombre de malware > Feodo > listas genéricas).
func addIP(m map[string]IntelHit, ip string, h IntelHit) {
	if net.ParseIP(ip) == nil {
		return
	}
	if old, ok := m[ip]; ok && old.Malware != "" {
		return
	}
	m[ip] = h
}

// ParseThreatFoxCSV: export «ip-port recent» de ThreatFox (sin clave).
func ParseThreatFoxCSV(b []byte, m map[string]IntelHit) int {
	var clean bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(l), "#") || strings.TrimSpace(l) == "" {
			continue
		}
		clean.WriteString(l + "\n")
	}
	r := csv.NewReader(&clean)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	n := 0
	for {
		f, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(f) < 10 {
			continue
		}
		ioc := strings.TrimSpace(f[2])
		if i := strings.LastIndex(ioc, ":"); i > 0 {
			ioc = ioc[:i]
		}
		if conf, _ := strconv.Atoi(strings.TrimSpace(f[9])); conf > 0 && conf < 50 {
			continue // poca confianza: no se avisa por eso
		}
		mal := strings.TrimSpace(f[7])
		if mal == "" || strings.EqualFold(mal, "unknown malware") {
			mal = strings.TrimSpace(f[5])
		}
		addIP(m, ioc, IntelHit{Src: "ThreatFox", Malware: mal, Kind: strings.TrimSpace(f[4])})
		n++
	}
	return n
}

// ParseIPLines: una IP (o red) por línea; «#» y «;» son comentarios.
func ParseIPLines(b []byte, src string, m map[string]IntelHit, nets *[]intelNet) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		tok := strings.Fields(strings.NewReplacer(";", " ", ",", " ").Replace(l))[0]
		if strings.Contains(tok, "/") {
			if _, nn, err := net.ParseCIDR(tok); err == nil {
				ones, bits := nn.Mask.Size()
				if bits-ones <= 24 { // nada más grande que un /8: evita bloqueos absurdos
					*nets = append(*nets, intelNet{nn, IntelHit{Src: src}})
					n++
				}
			}
			continue
		}
		if net.ParseIP(tok) != nil {
			addIP(m, tok, IntelHit{Src: src, Kind: "botnet_cc"})
			n++
		}
	}
	return n
}

// ParseSpamhausJSON: drop_v4.json (un objeto JSON por línea).
func ParseSpamhausJSON(b []byte, nets *[]intelNet) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var r struct {
			CIDR string `json:"cidr"`
			SBL  string `json:"sblid"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.CIDR == "" {
			continue
		}
		if _, nn, err := net.ParseCIDR(r.CIDR); err == nil {
			*nets = append(*nets, intelNet{nn, IntelHit{Src: "Spamhaus DROP", Kind: "red secuestrada " + r.SBL}})
			n++
		}
	}
	return n
}

// ---------- riesgo del programa ----------

// FwRisk: nivel de aviso para un programa que se conecta.
type FwRisk struct {
	Level string   `json:"level"` // ok | info | warn | danger
	Why   []string `json:"why,omitempty"`
}

var riskRank = map[string]int{"": 0, "ok": 0, "info": 1, "warn": 2, "danger": 3}

func (r *FwRisk) raise(level, why string) {
	if riskRank[level] > riskRank[r.Level] {
		r.Level = level
	}
	for _, w := range r.Why {
		if w == why {
			return
		}
	}
	r.Why = append(r.Why, why)
}

// herramientas de Windows que el malware usa para descargar o ejecutar cosas: que salgan a
// Internet casi nunca es normal en una casa
var fwLOLBins = map[string]string{
	"powershell": "PowerShell", "pwsh": "PowerShell", "mshta": "mshta (ejecuta páginas HTA)", "rundll32": "rundll32",
	"regsvr32": "regsvr32", "certutil": "certutil", "bitsadmin": "bitsadmin", "wscript": "Windows Script Host",
	"cscript": "Windows Script Host", "msbuild": "MSBuild", "installutil": "InstallUtil", "cmstp": "CMSTP",
	"msiexec": "msiexec", "wmic": "WMIC", "hh": "Ayuda HTML (hh)", "forfiles": "forfiles", "odbcconf": "odbcconf",
}

// programas de control remoto: legítimos, pero son lo que usan las estafas de «soporte técnico»
var fwRemoteTools = []string{"anydesk", "teamviewer", "rustdesk", "screenconnect", "connectwise", "atera", "splashtop",
	"ultraviewer", "supremo", "remoteutilities", "rutserv", "rfusclient", "ammyy", "aeroadmin", "netsupport", "client32",
	"dwagent", "dwservice", "tightvnc", "tvnserver", "ultravnc", "winvnc", "logmein", "gotoassist", "zohoassist", "action1",
	"simplehelp", "remotepc", "ngrok", "cloudflared", "chrome remote desktop", "remoting_host"}

// puertos típicos de malware y de Tor
var fwOddPorts = map[int]string{4444: "4444 (Metasploit)", 1337: "1337", 31337: "31337", 6666: "6666 (IRC)", 6667: "6667 (IRC)",
	6668: "6668 (IRC)", 6669: "6669 (IRC)", 9001: "9001 (Tor)", 9030: "9030 (Tor)", 5552: "5552 (njRAT)", 1604: "1604 (DarkComet)",
	7777: "7777", 8888: "8888"}

// AppRisk: lo que dice el propio programa (sin mirar a quién se conecta).
func AppRisk(path, signed, company string) FwRisk {
	r := FwRisk{Level: "ok"}
	lp := strings.ToLower(path)
	base := strings.TrimSuffix(lp[strings.LastIndexAny(lp, `\/`)+1:], ".exe")
	trusted := signed == "Firmado" || signed == "Microsoft"
	if n, ok := fwLOLBins[base]; ok {
		r.raise("warn", n+" se conecta a Internet: el malware lo usa a menudo para descargar o ejecutar cosas. Si no lo has lanzado tú (o un programa tuyo), bloquéalo.")
	}
	for _, t := range fwRemoteTools {
		if strings.Contains(lp, t) {
			r.raise("warn", "Es un programa de control remoto. Si alguien te ha pedido instalarlo por teléfono o por un mensaje, es una estafa: bloquéalo.")
			break
		}
	}
	userDir := strings.Contains(lp, `\appdata\local\temp\`) || strings.Contains(lp, `\windows\temp\`)
	dl := strings.Contains(lp, `\downloads\`) || strings.Contains(lp, `\descargas\`) || strings.Contains(lp, `\desktop\`) || strings.Contains(lp, `\escritorio\`) || strings.Contains(lp, `\users\public\`)
	switch {
	case !trusted && userDir:
		r.raise("danger", "No está firmado y se ejecuta desde una carpeta temporal: así suele funcionar el malware.")
	case !trusted && dl:
		r.raise("warn", "No está firmado y se ejecuta desde Descargas, el Escritorio o una carpeta pública.")
	case !trusted && strings.Contains(lp, `\appdata\`):
		r.raise("info", "No está firmado y está instalado solo para tu usuario (AppData).")
	case trusted && userDir:
		r.raise("info", "Se ejecuta desde una carpeta temporal (suele ser un instalador).")
	}
	return r
}

// DestRisk: lo que dice el destino.
func DestRisk(ip string, port int, trusted bool) FwRisk {
	r := FwRisk{Level: "ok"}
	if h, ok := fwIntel.Lookup(ip); ok {
		w := "Se conecta a " + ip + ", que figura como servidor de malware en " + h.Src
		if h.Malware != "" {
			w += " (" + h.Malware + ")"
		}
		r.raise("danger", w+".")
	}
	if p, ok := fwOddPorts[port]; ok && !trusted {
		r.raise("warn", "Usa el puerto "+p+", típico de malware o de la red Tor.")
	}
	return r
}

// intelSummary para la interfaz.
func intelSummary() map[string]any {
	ips, nets := fwIntel.Count()
	fwIntel.RLock()
	up := fwIntel.Updated
	fwIntel.RUnlock()
	srcs := map[string]int{}
	fwIntel.RLock()
	for _, h := range fwIntel.ips {
		srcs[h.Src]++
	}
	for _, n := range fwIntel.nets {
		srcs[n.hit.Src]++
	}
	fwIntel.RUnlock()
	var l []string
	for k, v := range srcs {
		l = append(l, k+": "+strconv.Itoa(v))
	}
	sort.Strings(l)
	u := ""
	if !up.IsZero() {
		u = up.Format("02/01 15:04")
	}
	return map[string]any{"ips": ips, "nets": nets, "updated": u, "sources": l}
}
