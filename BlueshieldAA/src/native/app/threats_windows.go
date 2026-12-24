package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

// Estado de «Amenazas en vivo». Todo se guarda en la carpeta de datos (también en portable).
var thr struct {
	sync.Mutex
	feed    KEVFeed
	source  string
	fetched time.Time
	cves    map[string]CVEInfo
	epss    map[string]float64
	epssAt  time.Time
	host    ThreatHost
	hostAt  time.Time
	view    *ThreatView
	busy    bool
	err     string
	known   map[string]bool // lo que ya se avisó
	loaded  bool
	started bool
}

func thrDir() string {
	d, _ := dataDir()
	p := filepath.Join(d, "amenazas")
	_ = os.MkdirAll(p, 0o755)
	return p
}

func thrLoad() {
	if thr.loaded {
		return
	}
	thr.loaded = true
	d := thrDir()
	thr.cves, thr.epss, thr.known = map[string]CVEInfo{}, map[string]float64{}, map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(d, "kev.json")); err == nil {
		if f, err := ParseKEV(b); err == nil {
			thr.feed = f
			if st, err := os.Stat(filepath.Join(d, "kev.json")); err == nil {
				thr.fetched = st.ModTime()
			}
			thr.source = "copia guardada"
		}
	}
	var aux struct {
		CVEs   map[string]CVEInfo `json:"cves"`
		EPSS   map[string]float64 `json:"epss"`
		EPSSAt time.Time          `json:"epssAt"`
		Known  map[string]bool    `json:"known"`
		Source string             `json:"source"`
	}
	if b, err := os.ReadFile(filepath.Join(d, "estado.json")); err == nil && json.Unmarshal(b, &aux) == nil {
		if aux.CVEs != nil {
			thr.cves = aux.CVEs
		}
		if aux.EPSS != nil {
			thr.epss, thr.epssAt = aux.EPSS, aux.EPSSAt
		}
		if aux.Known != nil {
			thr.known = aux.Known
		}
		if aux.Source != "" && thr.source != "" {
			thr.source = aux.Source
		}
	}
}

func thrSave() {
	b, _ := json.Marshal(map[string]any{"cves": thr.cves, "epss": thr.epss, "epssAt": thr.epssAt, "known": thr.known, "source": thr.source})
	_ = os.WriteFile(filepath.Join(thrDir(), "estado.json"), b, 0o644)
}

// fetchKEV: catálogo de CISA; si su web no responde, el espejo oficial de CISA en GitHub.
func fetchKEV() ([]byte, string, error) {
	var last error
	for _, src := range []struct{ u, name string }{{KEVURL, "cisa.gov"}, {KEVMirrorURL, "GitHub de CISA"}} {
		b, code, err := httpGet(src.u, nil)
		if err == nil && code == 200 {
			if _, err := ParseKEV(b); err == nil {
				return b, src.name, nil
			} else {
				last = err
			}
		} else if err != nil {
			last = err
		} else {
			last = &httpErr{code}
		}
	}
	return nil, "", last
}

type httpErr struct{ code int }

func (h *httpErr) Error() string { return "el servidor respondió " + strconv.Itoa(h.code) }

// threatHost: Windows instalado, última actualización acumulativa y pendientes.
func threatHost() ThreatHost {
	k := `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	name := regStr(registry.LOCAL_MACHINE, k, "ProductName")
	build := regStr(registry.LOCAL_MACHINE, k, "CurrentBuild")
	if ubr := regDW(registry.LOCAL_MACHINE, k, "UBR"); ubr != nil && build != "" {
		build += "." + strconv.Itoa(*ubr)
	}
	b, _ := strconv.Atoi(strings.Split(build, ".")[0])
	if b >= 22000 {
		name = strings.Replace(name, "Windows 10", "Windows 11", 1)
	}
	if dv := regStr(registry.LOCAL_MACHINE, k, "DisplayVersion"); dv != "" {
		name += " " + dv
	}
	// la fecha del último parche, por tres vías (la más reciente gana)
	var l [3]string
	par(func() { l[0] = cbsLastRollup() }, func() { l[1] = wuLastPatch() }, func() { l[2] = qfeLastPatch() })
	lp := max(l[0], l[1], l[2])
	h := ThreatHost{OS: name, Build: build, LastPatch: lp}
	// las pendientes, de la búsqueda que ya haya hecho (o esté haciendo) Actualizaciones
	if l, ok := wuRecent(6 * time.Hour); ok {
		h.PendingWU = len(l)
	} else if l, err := wuOnline(); err == nil {
		h.PendingWU = len(l)
	}
	// Windows 10 dejó de recibir parches el 14/10/2025 (salvo ESU, que sí trae parches nuevos)
	if b > 0 && b < 22000 && time.Now().After(time.Date(2025, 11, 20, 0, 0, 0, 0, time.UTC)) && (h.LastPatch == "" || h.LastPatch < "2025-11-01") {
		h.NoSupport = true
	}
	return h
}

// cbsLastRollup: fecha de instalación de la última actualización acumulativa («RollupFix»)
// según el registro de mantenimiento de Windows (Component Based Servicing). Es local y fiable.
func cbsLastRollup() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	best := ""
	for _, n := range names {
		if !strings.HasPrefix(n, "Package_for_RollupFix") {
			continue
		}
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		hi, _, e1 := sk.GetIntegerValue("InstallTimeHigh")
		lo, _, e2 := sk.GetIntegerValue("InstallTimeLow")
		st, _, e3 := sk.GetIntegerValue("CurrentState")
		sk.Close()
		if e1 != nil || e2 != nil || (e3 == nil && st != 0x70) {
			continue
		}
		ft := int64(hi)<<32 | int64(lo)
		t := time.Unix(0, (ft-116444736000000000)*100)
		if t.Year() >= 2015 && t.Before(time.Now().Add(48*time.Hour)) {
			if d := t.Format("2006-01-02"); d > best {
				best = d
			}
		}
	}
	return best
}

// qfeLastPatch: última actualización de seguridad según WMI (Win32_QuickFixEngineering).
func qfeLastPatch() string {
	rows, err := wmiQuery(nsCIM, "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering")
	if err != nil {
		return ""
	}
	best := ""
	for _, r := range rows {
		desc := strings.ToLower(toStr(r["Description"]))
		if !strings.Contains(desc, "security") && !strings.Contains(desc, "seguridad") && !strings.Contains(desc, "update") {
			continue
		}
		if d := ParseQFEDate(toStr(r["InstalledOn"])); d > best {
			best = d
		}
	}
	return best
}

// wuLastPatch: fecha de la última actualización acumulativa de Windows instalada con éxito,
// según el historial de Windows Update (COM, sin PowerShell).
func wuLastPatch() string {
	best := ""
	_ = comDo(func() error {
		sess, err := comObject("Microsoft.Update.Session")
		if err != nil {
			return err
		}
		defer sess.Release()
		sv, err := oleutil.CallMethod(sess, "CreateUpdateSearcher")
		if err != nil {
			return err
		}
		s := sv.ToIDispatch()
		defer s.Release()
		nv, err := oleutil.CallMethod(s, "GetTotalHistoryCount")
		if err != nil {
			return err
		}
		n := int(toI64(nv.Value()))
		nv.Clear()
		if n > 300 {
			n = 300
		}
		if n <= 0 {
			return nil
		}
		hv, err := oleutil.CallMethod(s, "QueryHistory", 0, n)
		if err != nil {
			return err
		}
		hist := hv.ToIDispatch()
		defer hist.Release()
		c := int(toI64(getProp(hist, "Count")))
		for i := 0; i < c; i++ {
			en, err := getObj(hist, "Item", i)
			if err != nil {
				continue
			}
			t := strings.ToLower(toStr(getProp(en, "Title")))
			op, rc := toI64(getProp(en, "Operation")), toI64(getProp(en, "ResultCode"))
			var d string
			if v, err := oleutil.GetProperty(en, "Date"); err == nil {
				if tm, ok := v.Value().(time.Time); ok {
					d = tm.Format("2006-01-02")
				}
				v.Clear()
			}
			en.Release()
			if op == 1 && (rc == 2 || rc == 3) && d != "" && (strings.Contains(t, "cumulative") || strings.Contains(t, "acumulativa")) &&
				strings.Contains(t, "windows") && !strings.Contains(t, ".net") && d > best {
				best = d
			}
		}
		return nil
	})
	return best
}

func threatApps(e *Engine) []ThreatApp {
	var l []ThreatApp
	for _, a := range InstalledApps(e) {
		if a.Kind == "Tienda" {
			continue
		}
		l = append(l, ThreatApp{Name: a.Name, Version: a.Version, Publisher: a.Publisher, Update: a.Update})
	}
	return l
}

// ThreatsRefresh descarga lo necesario y rehace la vista. force: aunque el catálogo sea reciente.
func ThreatsRefresh(e *Engine, force bool) {
	thr.Lock()
	thrLoad()
	if thr.busy {
		thr.Unlock()
		return
	}
	thr.busy = true
	needFeed := force || thr.feed.List == nil || time.Since(thr.fetched) > 6*time.Hour
	needHost := force || time.Since(thr.hostAt) > 6*time.Hour
	thr.Unlock()
	defer func() { thr.Lock(); thr.busy = false; thr.Unlock() }()

	errMsg := ""
	if needFeed {
		if b, src, err := fetchKEV(); err == nil {
			f, _ := ParseKEV(b)
			_ = os.WriteFile(filepath.Join(thrDir(), "kev.json"), b, 0o644)
			thr.Lock()
			thr.feed, thr.source, thr.fetched = f, src, time.Now()
			thr.Unlock()
		} else {
			errMsg = "No se ha podido descargar el catálogo de amenazas (" + err.Error() + ")."
		}
	}
	if needHost {
		h := threatHost()
		thr.Lock()
		thr.host, thr.hostAt = h, time.Now()
		thr.Unlock()
	}
	apps := threatApps(e)

	thr.Lock()
	feed := thr.feed
	var missing []string
	for id := range Candidates(feed.List, apps) {
		ci, ok := thr.cves[id]
		if !ok {
			missing = append(missing, id)
			continue
		}
		if t, err := time.Parse(time.RFC3339, ci.Fetched); err != nil || time.Since(t) > 30*24*time.Hour {
			missing = append(missing, id)
		}
	}
	thr.Unlock()

	// fichas oficiales de los CVE que tocan a este equipo (de 4 en 4, como mucho 80 por vez)
	sort.Strings(missing)
	if len(missing) > 80 {
		missing = missing[len(missing)-80:]
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, id := range missing {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			ci := CVEInfo{ID: id}
			if b, code, err := httpGet(CVE5URL(id), nil); err == nil && code == 200 {
				if x, err := ParseCVE5(b); err == nil {
					ci = x
				}
			} else if err != nil || code >= 500 || code == 429 {
				return // se reintenta la próxima vez
			}
			ci.Fetched = time.Now().UTC().Format(time.RFC3339)
			thr.Lock()
			thr.cves[id] = ci
			thr.Unlock()
		}(id)
	}
	wg.Wait()

	// EPSS (probabilidad de que se explote en 30 días), una vez al día
	thr.Lock()
	host, cves := thr.host, thr.cves
	view := BuildThreatView(feed, apps, host, cves, thr.epss, time.Now())
	doEPSS := force || time.Since(thr.epssAt) > 20*time.Hour
	thr.Unlock()
	if doEPSS && len(view.Latest) > 0 {
		ids := map[string]bool{}
		for _, m := range view.Matches {
			ids[m.CVE] = true
		}
		for _, l := range view.Latest {
			ids[l.CVE] = true
		}
		var list []string
		for id := range ids {
			list = append(list, id)
		}
		sort.Strings(list)
		got := map[string]float64{}
		for i := 0; i < len(list); i += 80 {
			j := min(i+80, len(list))
			if b, code, err := httpGet(EPSSURL+strings.Join(list[i:j], ","), nil); err == nil && code == 200 {
				for k, v := range ParseEPSS(b) {
					got[k] = v
				}
			}
		}
		if len(got) > 0 {
			thr.Lock()
			for k, v := range got {
				thr.epss[k] = v
			}
			thr.epssAt = time.Now()
			view = BuildThreatView(feed, apps, host, thr.cves, thr.epss, time.Now())
			thr.Unlock()
		}
	}

	thr.Lock()
	defer thr.Unlock()
	view.Source = thr.source
	view.Checked = time.Now().Format(time.RFC3339)
	view.Err = errMsg
	if len(feed.List) == 0 && errMsg == "" {
		view.Err = "Todavía no hay catálogo descargado."
	}
	thr.view = &view
	thr.err = errMsg
	thrSave()
}

// ThreatsGet devuelve la última vista (rápido) y lanza una actualización si toca.
func ThreatsGet(e *Engine) ThreatView {
	thr.Lock()
	thrLoad()
	v := thr.view
	busy := thr.busy
	stale := thr.view == nil || time.Since(thr.fetched) > 6*time.Hour
	thr.Unlock()
	if (stale || v == nil) && !busy {
		go ThreatsRefresh(e, false)
		busy = true
	}
	if v == nil {
		return ThreatView{Busy: true}
	}
	out := *v
	out.Busy = busy
	return out
}

// ThreatsNew: lo que afecta a este equipo y aún no se ha avisado (para el aviso de la campana).
func ThreatsNew(mark bool) []string {
	thr.Lock()
	defer thr.Unlock()
	if thr.view == nil {
		return nil
	}
	var out []string
	for _, m := range thr.view.Matches {
		if m.Status == "ok" {
			continue
		}
		k := m.CVE + "|" + m.App
		if !thr.known[k] {
			out = append(out, m.CVE+" · "+m.App)
			if mark {
				thr.known[k] = true
			}
		}
	}
	if mark && len(out) > 0 {
		thrSave()
	}
	return out
}

// threatsLoop: comprobación al arrancar y cada 6 horas mientras el programa está abierto.
func threatsLoop(e *Engine) {
	thr.Lock()
	if thr.started {
		thr.Unlock()
		return
	}
	thr.started = true
	thr.Unlock()
	go func() {
		time.Sleep(40 * time.Second)
		for {
			ThreatsRefresh(e, false)
			time.Sleep(6 * time.Hour)
		}
	}()
}
