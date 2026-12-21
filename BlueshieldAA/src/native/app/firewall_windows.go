package main

// Cortafuegos de BlueShieldAA: por encima del de Windows (que es el que filtra de verdad, a nivel
// del sistema). BlueShieldAA:
//   - vigila qué programas se conectan a Internet y avisa cuando uno lo hace por primera vez;
//   - deja bloquear o permitir cada programa con un clic (reglas propias, grupo «BlueShieldAA»,
//     que se pueden quitar cuando quieras);
//   - «Modo escudo»: no deja entrar ninguna conexión desde fuera;
//   - «Cortar Internet»: bloquea todas las salidas (por si algo raro está pasando) y se
//     deshace con otro clic.
// Solo cambia el cortafuegos de este equipo.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

const fwGroup = "BlueShieldAA"

type FwApp struct {
	Path     string   `json:"path"`
	Name     string   `json:"name"`
	First    int64    `json:"first"`
	Last     int64    `json:"last"`
	LastDest string   `json:"lastDest"`
	Hosts    []string `json:"hosts"`
	Count    int      `json:"count"`
	System   bool     `json:"system"`
	Blocked  bool     `json:"blocked"`
	Allowed  bool     `json:"allowed"` // lo has marcado como de confianza
	Live     int      `json:"live"`    // conexiones abiertas ahora
	Company  string   `json:"company,omitempty"`
	Signed   string   `json:"signed,omitempty"`
	Cat      string   `json:"cat"`
	Dests    []FwDest `json:"dests"`
	Risk     string   `json:"risk,omitempty"` // ok | info | warn | danger
	Why      []string `json:"why,omitempty"`
}

// FwDest: un sitio al que se conecta un programa.
type FwDest struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Svc    string `json:"svc"`
	Org    string `json:"org"`
	CC     string `json:"cc"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
	Threat string `json:"threat,omitempty"` // por qué este destino es peligroso
	Live   bool   `json:"live"`
}

type FwStatus struct {
	Profiles map[string]bool `json:"profiles"` // Domain/Private/Public → activado
	Current  []string        `json:"current"`  // perfiles activos ahora (Privada/Pública…)
	Shield   bool            `json:"shield"`   // bloquea todas las entradas
	Cut      bool            `json:"cut"`      // salidas bloqueadas (Cortar Internet)
	Apps     []FwApp         `json:"apps"`
	Rules    int             `json:"rules"`
	Watching bool            `json:"watching"`
	Intel    map[string]any  `json:"intel"`
	Err      string          `json:"err,omitempty"`
}

var fw struct {
	sync.Mutex
	apps    map[string]*FwApp
	news    []FwApp
	dirty   bool
	started bool
	path    string
}

// fwKey: la misma clave aunque el programa se actualice a una carpeta con otra versión
// (…\EdgeWebView\Application\158.0.4370.61\msedgewebview2.exe).
var fwVerDir = regexp.MustCompile(`\\\d+(\.\d+){1,3}\\`)

func fwKey(p string) string { return fwVerDir.ReplaceAllString(strings.ToLower(p), `\*\`) }

func fwIsSystem(p string) bool {
	l := strings.ToLower(p)
	win := strings.ToLower(os.Getenv("WINDIR"))
	return win != "" && strings.HasPrefix(l, win+`\`)
}

// fwWatch: cada 5 s mira qué programas tienen conexiones a Internet (mientras el programa está
// abierto). Barato: la misma tabla de conexiones que usa «Tráfico en vivo».
func fwWatch(a *App) {
	fw.Lock()
	if fw.started {
		fw.Unlock()
		return
	}
	fw.started = true
	fw.path = a.St.Path("cortafuegos-programas.json")
	fw.apps = map[string]*FwApp{}
	if b, err := os.ReadFile(fw.path); err == nil {
		var l []*FwApp
		if json.Unmarshal(b, &l) == nil {
			for _, x := range l {
				fw.apps[fwKey(x.Path)] = x
			}
		}
	}
	first := len(fw.apps) == 0 // la primera vez se aprende sin avisar de todo
	fw.Unlock()
	me, _ := os.Executable()
	ipath := a.St.Path("listas-amenazas.json")
	go func() {
		intelLoad(ipath)
		for {
			fwIntel.RLock()
			age := time.Since(fwIntel.Updated)
			fwIntel.RUnlock()
			if age > intelMaxAge {
				if err := intelRefresh(ipath); err != nil {
					time.Sleep(20 * time.Minute)
					continue
				}
			}
			time.Sleep(30 * time.Minute)
		}
	}()
	go func() {
		lastSave := time.Now()
		for {
			conns := NetConns(false)
			names := map[int]string{}
			parent := map[int]int{}
			hasNet := false
			for _, c := range conns {
				if ip := net.ParseIP(c.RAddr); ip != nil && c.State != "Listen" && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() {
					hasNet = true
					break
				}
			}
			if hasNet { // la lista de procesos solo si hay algo conectado a Internet
				for _, p := range snapProcs(false) {
					names[p.PID] = p.Name
					parent[p.PID] = p.PPID
				}
			}
			mine := os.Getpid()
			fromMe := func(pid int) bool { // procesos de BlueShieldAA (su ventana WebView2…)
				for i := 0; i < 8 && pid > 4; i++ {
					if pid == mine {
						return true
					}
					pid = parent[pid]
				}
				return false
			}
			live := map[string]int{}
			now := time.Now().Unix()
			fw.Lock()
			for _, x := range fw.apps {
				for i := range x.Dests {
					x.Dests[i].Live = false
				}
			}
			fw.Unlock()
			for _, c := range conns {
				if c.State == "Listen" || c.PID <= 4 || c.RAddr == "" || c.RAddr == "0.0.0.0" || c.RAddr == "::" {
					continue
				}
				ip := net.ParseIP(c.RAddr)
				if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
					continue // solo lo que sale a Internet
				}
				path := procPath(c.PID, names[c.PID])
				if path == "" || strings.EqualFold(path, me) {
					continue
				}
				k := fwKey(path)
				live[k]++
				fw.Lock()
				x := fw.apps[k]
				if x == nil {
					fw.Unlock()
					meta := FileMeta(path) // fuera del cerrojo: mira la firma del archivo
					fw.Lock()
					x = &FwApp{Path: path, Name: strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)), First: now, System: fwIsSystem(path), Company: meta.Company, Signed: meta.Signed}
					fw.apps[k] = x
					// solo se avisa si hay un motivo: herramienta que usa el malware, control remoto,
					// sin firmar desde Descargas o Temp… Lo firmado y normal se apunta sin molestar.
					rk := AppRisk(path, meta.Signed, meta.Company)
					x.Risk, x.Why = rk.Level, rk.Why
					if !first && riskRank[rk.Level] >= 2 && !fromMe(c.PID) {
						fwPushNews(*x)
					}
				}
				// destinos (con dueño y país de la IP)
				host := lookupHost(c.RAddr)
				org, cc := ipOwner(c.RAddr)
				dk := c.RAddr + ":" + strconv.Itoa(c.RPort)
				found := false
				for i := range x.Dests {
					d := &x.Dests[i]
					if d.IP+":"+strconv.Itoa(d.Port) == dk {
						if now-d.Last > 30 { // una «visita» nueva si llevaba un rato sin conectarse
							d.Count++
						}
						d.Last, d.Live = now, true
						if host != "" {
							d.Host = host
						}
						if org != "" {
							d.Org, d.CC = org, cc
						}
						found = true
						break
					}
				}
				if !found {
					nd := FwDest{Host: host, IP: c.RAddr, Port: c.RPort, Svc: SvcCategory(c.RPort), Org: org, CC: cc, First: now, Last: now, Count: 1, Live: true}
					// ¿el destino es un servidor de malware conocido o un puerto raro?
					dr := DestRisk(c.RAddr, c.RPort, x.Signed == "Firmado" || x.Signed == "Microsoft")
					if dr.Level == "danger" || (dr.Level == "warn" && !x.Allowed) {
						nd.Threat = strings.Join(dr.Why, " ")
						if riskRank[dr.Level] > riskRank[x.Risk] {
							x.Risk = dr.Level
						}
						x.Why = append(x.Why, dr.Why...)
						if !x.Blocked && !fromMe(c.PID) {
							ev := *x
							ev.Risk, ev.Why, ev.LastDest = dr.Level, dr.Why, firstNonEmpty(host, c.RAddr)+":"+strconv.Itoa(c.RPort)
							fwPushNews(ev)
						}
					}
					x.Dests = append(x.Dests, nd)
					if len(x.Dests) > 40 { // se quedan los más recientes
						sort.Slice(x.Dests, func(a, b int) bool { return x.Dests[a].Last > x.Dests[b].Last })
						x.Dests = x.Dests[:40]
					}
				}
				if x.Cat == "" {
					x.Cat = AppCategory(x.Name, path)
				}
				if now-x.Last > 60 || x.LastDest == "" {
					dest := c.RAddr
					if h := lookupHost(c.RAddr); h != "" {
						dest = h
					}
					x.LastDest = dest + ":" + strconv.Itoa(c.RPort)
					if !contains(x.Hosts, dest) {
						x.Hosts = append(x.Hosts, dest)
						if len(x.Hosts) > 12 {
							x.Hosts = x.Hosts[len(x.Hosts)-12:]
						}
					}
				}
				x.Path = path // la ruta de la versión actual (para las reglas)
				x.Last = now
				x.Count++
				fw.dirty = true
				fw.Unlock()
			}
			fw.Lock()
			for k, x := range fw.apps {
				x.Live = live[k]
			}
			if fw.dirty && time.Since(lastSave) > 3*time.Minute {
				fwSaveLocked()
				lastSave = time.Now()
			}
			fw.Unlock()
			first = false
			time.Sleep(5 * time.Second)
		}
	}()
}

// fwPushNews deja un aviso para la interfaz (con el cerrojo ya cogido).
func fwPushNews(x FwApp) {
	x.Dests = nil
	fw.news = append(fw.news, x)
	if len(fw.news) > 20 {
		fw.news = fw.news[len(fw.news)-20:]
	}
}

// ---------- listas de servidores de malware (sin clave) ----------

const intelMaxAge = 12 * time.Hour

type intelCache struct {
	IPs     map[string]IntelHit `json:"ips"`
	Nets    map[string]IntelHit `json:"nets"`
	Updated time.Time           `json:"updated"`
}

func intelLoad(path string) {
	var c intelCache
	if readJSON(path, &c) != nil || c.IPs == nil {
		return
	}
	var nets []intelNet
	for k, h := range c.Nets {
		if _, n, err := net.ParseCIDR(k); err == nil {
			nets = append(nets, intelNet{n, h})
		}
	}
	fwIntel.Replace(c.IPs, nets)
	fwIntel.Lock()
	fwIntel.Updated = c.Updated
	fwIntel.Unlock()
}

// intelRefresh descarga las listas. Si alguna falla se queda lo que haya.
func intelRefresh(path string) error {
	m := map[string]IntelHit{}
	var nets []intelNet
	got := 0
	if b, code, err := httpGet("https://threatfox.abuse.ch/export/csv/ip-port/recent/", nil); err == nil && code == 200 {
		got += ParseThreatFoxCSV(b, m)
	}
	if b, code, err := httpGet("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", nil); err == nil && code == 200 {
		got += ParseIPLines(b, "Feodo Tracker", m, &nets)
	}
	if b, code, err := httpGet("https://www.spamhaus.org/drop/drop_v4.json", nil); err == nil && code == 200 {
		got += ParseSpamhausJSON(b, &nets)
	} else if b, code, err := httpGet("https://www.spamhaus.org/drop/drop.txt", nil); err == nil && code == 200 {
		got += ParseIPLines(b, "Spamhaus DROP", m, &nets)
	}
	if got == 0 {
		return errors.New("no se ha podido descargar ninguna lista")
	}
	fwIntel.Replace(m, nets)
	c := intelCache{IPs: m, Nets: map[string]IntelHit{}, Updated: time.Now()}
	for _, n := range nets {
		c.Nets[n.n.String()] = n.hit
	}
	return writeJSON(path, c)
}

func fwSaveLocked() {
	l := make([]*FwApp, 0, len(fw.apps))
	for _, x := range fw.apps {
		l = append(l, x)
	}
	if b, err := json.Marshal(l); err == nil {
		_ = os.WriteFile(fw.path, b, 0o600)
		fw.dirty = false
	}
}

// FwNews: programas que se han conectado a Internet por primera vez (para avisar).
func FwNews() []FwApp {
	fw.Lock()
	defer fw.Unlock()
	out := fw.news
	fw.news = nil
	if out == nil {
		out = []FwApp{}
	}
	return out
}

// ---- reglas del cortafuegos de Windows ----

type fwRule struct {
	Name, App string
	Dir       int // 1 entrada, 2 salida
	Action    int // 0 bloquear, 1 permitir
}

func fwOurRules() ([]fwRule, error) {
	var out []fwRule
	err := comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		rules, err := getObj(pol, "Rules")
		if err != nil {
			return err
		}
		defer rules.Release()
		return oleutil.ForEach(rules, func(v *ole.VARIANT) error {
			r := v.ToIDispatch()
			if r == nil {
				return nil
			}
			if g, _ := getProp(r, "Grouping").(string); g == fwGroup {
				n, _ := getProp(r, "Name").(string)
				app, _ := getProp(r, "ApplicationName").(string)
				out = append(out, fwRule{Name: n, App: app, Dir: toInt(getProp(r, "Direction")), Action: toInt(getProp(r, "Action"))})
			}
			return nil
		})
	})
	return out, err
}

func toInt(v any) int {
	switch x := v.(type) {
	case int32:
		return int(x)
	case int64:
		return int(x)
	case int:
		return x
	case uint32:
		return int(x)
	case int16:
		return int(x)
	}
	return 0
}

func fwAddRule(name, app string, dir, action int) error {
	return comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		rule, err := comObject("HNetCfg.FWRule")
		if err != nil {
			return err
		}
		defer rule.Release()
		for _, kv := range []struct {
			k string
			v any
		}{{"Name", name}, {"Description", "Creada por BlueShieldAA. Se puede quitar desde BlueShieldAA › Cortafuegos."}, {"ApplicationName", app}, {"Direction", dir}, {"Action", action}, {"Profiles", 0x7FFFFFFF}, {"Grouping", fwGroup}, {"Enabled", true}} {
			if kv.k == "ApplicationName" && app == "" {
				continue // regla para todos los programas
			}
			if _, err := oleutil.PutProperty(rule, kv.k, kv.v); err != nil {
				return fmt.Errorf("regla del cortafuegos (%s): %v", kv.k, err)
			}
		}
		rules, err := getObj(pol, "Rules")
		if err != nil {
			return err
		}
		defer rules.Release()
		_, err = oleutil.CallMethod(rules, "Add", rule)
		return err
	})
}

func fwRemoveRule(name string) error {
	return comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		rules, err := getObj(pol, "Rules")
		if err != nil {
			return err
		}
		defer rules.Release()
		for i := 0; i < 4; i++ { // Remove quita una regla con ese nombre cada vez
			if _, err := oleutil.CallMethod(rules, "Remove", name); err != nil {
				break
			}
		}
		return nil
	})
}

func fwRuleName(kind, app string) string {
	return "BlueShieldAA · " + kind + " · " + filepath.Base(app) + " · " + fmt.Sprintf("%08x", fnv32(strings.ToLower(app)))
}

func fnv32(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// FwSetApp: «block» bloquea el programa (entrada y salida), «allow» lo marca como de confianza,
// «reset» quita lo que hubiera puesto BlueShieldAA.
func FwSetApp(e *Engine, path, mode string) string {
	if path == "" || !filepath.IsAbs(path) {
		return "Ruta de programa no válida."
	}
	if fwIsSystem(path) && mode == "block" && !strings.HasSuffix(strings.ToLower(path), `\system32\curl.exe`) {
		// bloquear componentes de Windows puede dejar el equipo sin red o sin actualizaciones
		low := strings.ToLower(filepath.Base(path))
		if low == "svchost.exe" || low == "lsass.exe" || low == "services.exe" || low == "system" {
			return "Ese es un componente básico de Windows: bloquearlo dejaría el equipo sin red o sin actualizaciones."
		}
	}
	for _, k := range []string{"Bloqueado (salida)", "Bloqueado (entrada)", "Permitido"} {
		_ = fwRemoveRule(fwRuleName(k, path))
	}
	var err error
	switch mode {
	case "block":
		if err = fwAddRule(fwRuleName("Bloqueado (salida)", path), path, 2, 0); err == nil {
			err = fwAddRule(fwRuleName("Bloqueado (entrada)", path), path, 1, 0)
		}
		if err == nil {
			e.Log("ok", "Cortafuegos: %s bloqueado (no puede conectarse)", filepath.Base(path))
		}
	case "allow":
		fw.Lock()
		if x := fw.apps[fwKey(path)]; x != nil {
			x.Allowed = true
			fw.dirty = true
		}
		fw.Unlock()
		e.Log("ok", "Cortafuegos: %s marcado como de confianza", filepath.Base(path))
	case "reset":
		fw.Lock()
		if x := fw.apps[fwKey(path)]; x != nil {
			x.Allowed = false
			fw.dirty = true
		}
		fw.Unlock()
		e.Log("ok", "Cortafuegos: %s vuelve a la normalidad", filepath.Base(path))
	}
	if err != nil {
		return "No se ha podido cambiar el cortafuegos: " + err.Error()
	}
	return ""
}

// FwState: estado del cortafuegos y programas vistos.
func FwState() FwStatus {
	st := FwStatus{Profiles: map[string]bool{}, Apps: []FwApp{}, Current: []string{}, Intel: intelSummary()}
	err := comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		cur := toInt(getProp(pol, "CurrentProfileTypes"))
		shield := true
		any := false
		for _, p := range fwProfiles {
			st.Profiles[p.name] = toBool(getProp(pol, "FirewallEnabled", p.id))
			if cur&p.id != 0 {
				any = true
				st.Current = append(st.Current, map[string]string{"Domain": "Dominio", "Private": "Privada", "Public": "Pública"}[p.name])
				if !toBool(getProp(pol, "BlockAllInboundTraffic", p.id)) {
					shield = false
				}
			}
		}
		st.Shield = shield && any
		return nil
	})
	if err != nil {
		st.Err = err.Error()
	}
	rules, _ := fwOurRules()
	st.Rules = len(rules)
	for _, r := range rules {
		if r.Name == fwCutRule {
			st.Cut = true
		}
	}
	blocked := map[string]bool{}
	for _, r := range rules {
		if r.Action == 0 && r.App != "" {
			blocked[fwKey(r.App)] = true
		}
	}
	fw.Lock()
	st.Watching = fw.started
	for k, x := range fw.apps {
		if x.Cat == "" {
			x.Cat = AppCategory(x.Name, x.Path)
		}
		c := *x
		c.Dests = append([]FwDest{}, x.Dests...)
		sort.Slice(c.Dests, func(a, b int) bool { return c.Dests[a].Last > c.Dests[b].Last })
		c.Blocked = blocked[k]
		st.Apps = append(st.Apps, c)
	}
	// programas bloqueados que no se han visto conectarse (p. ej. bloqueados antes)
	for p := range blocked {
		if fw.apps[p] == nil {
			for _, r := range rules {
				if fwKey(r.App) == p {
					st.Apps = append(st.Apps, FwApp{Path: r.App, Name: strings.TrimSuffix(filepath.Base(r.App), filepath.Ext(r.App)), Blocked: true})
					break
				}
			}
		}
	}
	fw.Unlock()
	sort.SliceStable(st.Apps, func(i, j int) bool {
		if st.Apps[i].Live != st.Apps[j].Live {
			return st.Apps[i].Live > st.Apps[j].Live
		}
		return st.Apps[i].Last > st.Apps[j].Last
	})
	return st
}

// FwSetShield: «Modo escudo» (no entra nada desde fuera) en los perfiles activos.
func FwSetShield(e *Engine, on bool) string {
	err := comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		cur := toInt(getProp(pol, "CurrentProfileTypes"))
		for _, p := range fwProfiles {
			if cur&p.id != 0 {
				if _, err := oleutil.PutProperty(pol, "BlockAllInboundTraffic", p.id, on); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return "No se ha podido cambiar: " + err.Error()
	}
	e.Log("ok", "Cortafuegos: modo escudo %s", ternary(on, "activado (no entra ninguna conexión desde fuera)", "desactivado"))
	return ""
}

const fwCutRule = "BlueShieldAA · CORTE DE INTERNET (todas las salidas bloqueadas)"

// FwSetCut: «Cortar Internet»: una regla que bloquea TODAS las salidas (las reglas de bloqueo
// mandan sobre las de permitir, así que no sale nada). Se deshace quitando esa regla.
func FwSetCut(a *App, on bool) string {
	_ = fwRemoveRule(fwCutRule)
	if on {
		if err := fwAddRule(fwCutRule, "", 2, 0); err != nil {
			return "No se ha podido cortar: " + err.Error()
		}
	}
	a.E.Log(ternary(on, "warn", "ok"), "Cortafuegos: %s", ternary(on, "Internet CORTADO para todos los programas (nada puede salir)", "Internet restaurado"))
	return ""
}

// FwBlockIP: bloquea una dirección en las dos direcciones (entrada y salida).
func FwBlockIP(e *Engine, ip string) string {
	if net.ParseIP(ip) == nil {
		return "Dirección no válida."
	}
	for _, d := range []struct {
		dir int
		t   string
	}{{2, "salida"}, {1, "entrada"}} {
		name := "BlueShieldAA · IP bloqueada (" + d.t + ") · " + ip
		_ = fwRemoveRule(name)
		if err := fwAddRuleIP(name, ip, d.dir); err != nil {
			return "No se ha podido bloquear: " + err.Error()
		}
	}
	e.Log("ok", "Cortafuegos: dirección %s bloqueada", ip)
	return ""
}

func fwAddRuleIP(name, ip string, dir int) error {
	return comDo(func() error {
		pol, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer pol.Release()
		rule, err := comObject("HNetCfg.FWRule")
		if err != nil {
			return err
		}
		defer rule.Release()
		for _, kv := range []struct {
			k string
			v any
		}{{"Name", name}, {"Description", "Creada por BlueShieldAA."}, {"RemoteAddresses", ip}, {"Direction", dir}, {"Action", 0}, {"Profiles", 0x7FFFFFFF}, {"Grouping", fwGroup}, {"Enabled", true}} {
			if _, err := oleutil.PutProperty(rule, kv.k, kv.v); err != nil {
				return fmt.Errorf("regla del cortafuegos (%s): %v", kv.k, err)
			}
		}
		rules, err := getObj(pol, "Rules")
		if err != nil {
			return err
		}
		defer rules.Release()
		_, err = oleutil.CallMethod(rules, "Add", rule)
		return err
	})
}
