//go:build windows

package main

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ---------- registro de analizadores ----------

var kevCache struct {
	sync.Mutex
	l    []KEVEntry
	when time.Time
}

func getKEV() []KEVEntry {
	kevCache.Lock()
	defer kevCache.Unlock()
	if time.Since(kevCache.when) < 6*time.Hour && kevCache.l != nil {
		return kevCache.l
	}
	// el catálogo de «Amenazas en vivo» si ya está descargado; si no, CISA o su espejo en GitHub
	thr.Lock()
	thrLoad()
	if len(thr.feed.List) > 0 { // lo guardado vale: «Amenazas en vivo» lo pone al día por su cuenta
		kevCache.l, kevCache.when = thr.feed.List, time.Now()
	}
	thr.Unlock()
	if kevCache.l != nil && time.Since(kevCache.when) < time.Minute {
		return kevCache.l
	}
	if b, _, err := fetchKEV(); err == nil {
		if f, err := ParseKEV(b); err == nil {
			kevCache.l, kevCache.when = f.List, time.Now()
		}
	}
	return kevCache.l
}

func wingetPath() string {
	if p, err := exec.LookPath("winget.exe"); err == nil {
		return p
	}
	// Con otra cuenta (.adm) o como SYSTEM winget no está en el PATH: se busca el paquete instalado
	matches, _ := filepath.Glob(filepath.Join(os.Getenv("ProgramFiles"), "WindowsApps", "Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe", "winget.exe"))
	if len(matches) > 0 {
		return matches[len(matches)-1]
	}
	return ""
}

func registerScanners(e *Engine) {
	e.AddScanner(Scanner{Name: "seguridad de Windows", Cmd: "Centro de seguridad, Defender, cortafuegos, BitLocker y registro (WMI y API de Windows)", Cats: []string{"Seguridad", "Endurecimiento"}, Order: 1, Run: func(e *Engine) ([]*Item, error) {
		return BuildSecurity(secInfoNative()), nil
	}})
	e.AddScanner(Scanner{Name: "puertos", Cmd: "Tabla de conexiones de Windows (GetExtendedTcpTable / GetExtendedUdpTable)", Cats: []string{"Red"}, Order: 2, Run: func(e *Engine) ([]*Item, error) {
		procs := map[int]nProc{}
		for _, p := range ProcList(false) {
			procs[p.PID] = p
		}
		var l []Listener
		for _, c := range NetConns(true) {
			if c.Proto == "TCP" && c.State != "Listen" {
				continue
			}
			p := procs[c.PID]
			l = append(l, Listener{Addr: c.LAddr, Port: c.LPort, Proto: c.Proto, Proc: strings.TrimSuffix(p.Name, ".exe"), Path: p.Path, PID: c.PID})
		}
		return BuildListeners(l), nil
	}})
	e.AddScanner(Scanner{Name: "intrusiones", Cmd: "Registro de Seguridad, evento 4625 (últimas 24 h)", Cats: []string{"Intrusiones"}, Order: 3, Run: func(e *Engine) ([]*Item, error) {
		l, err := failedLogonsNative()
		if err != nil {
			return nil, err
		}
		return BuildIntrusions(l), nil
	}})
	e.AddScanner(Scanner{Name: "hardware", Cmd: "Discos (MSFT_PhysicalDisk y contadores de fiabilidad) · batería · espacio libre", Cats: []string{"Hardware"}, Order: 4, Run: func(e *Engine) ([]*Item, error) {
		return BuildHardware(hwInfoNative()), nil
	}})
	e.AddScanner(Scanner{Name: "eventos", Cmd: "Visor de eventos: Sistema, Aplicación y Defender (últimos 7 días)", Cats: []string{"Eventos"}, Order: 5, Run: func(e *Engine) ([]*Item, error) {
		return BuildEvents(eventsNative()), nil
	}})
	e.AddScanner(Scanner{Name: "cambios", Cmd: "Tareas programadas, servicios, claves Run e inicio, y grupo Administradores", Cats: []string{"Cambios"}, Order: 6, Run: func(e *Engine) ([]*Item, error) {
		l := persistNative()
		var base map[string]bool
		bp := e.St.Path("base-persistencia.json")
		if readJSON(bp, &base) != nil {
			base = nil
		}
		// 4.3 lee el inicio automático de otra forma: la primera vez se rehace la foto en silencio
		// para no avisar de «cambios» que solo son diferencias de formato.
		if _, err := os.Stat(e.St.Path("base-persistencia.v43")); err != nil && base != nil {
			base = nil
			_ = os.WriteFile(e.St.Path("base-persistencia.v43"), []byte("1"), 0o644)
		}
		items := BuildChanges(l, base)
		if base == nil {
			base = map[string]bool{}
			for _, p := range l {
				base[persistKey(p)] = true
			}
			_ = writeJSON(bp, base)
			e.Log("info", "Cambios: guardada la foto inicial de programas de inicio, tareas, servicios y administradores (%d).", len(base))
		}
		return items, nil
	}})
	e.AddScanner(Scanner{Name: "limpieza", Cmd: "Midiendo carpetas temporales, cachés, papeleras y descargas de Windows Update", Cats: []string{"Limpieza"}, Order: 7, Run: func(e *Engine) ([]*Item, error) {
		return BuildJunk(MeasureJunk()), nil
	}})
	e.AddScanner(Scanner{Name: "programas", Cmd: "winget upgrade --source winget --include-unknown (y Microsoft Store aparte)", Cats: []string{"Programas"}, Order: 8, Slow: true, Cap: 25 * time.Second, Run: func(e *Engine) ([]*Item, error) {
		wg := wingetPath()
		if wg == "" {
			return []*Item{{ID: "w:nowinget", Category: "Programas", Name: "Instalador de aplicaciones (winget)", Status: "Revisar", Action: "open", Arg: "ms-windows-store://pdp/?productid=9NBLGGH4NNS1",
				Detail: "No se encuentra winget, que es lo que se usa para actualizar los programas. Instala o actualiza «Instalador de aplicaciones» desde Microsoft Store."}}, nil
		}
		return scanPrograms(e, wg)
	}})
	e.AddScanner(Scanner{Name: "Windows Update", Cmd: "Agente de Windows Update: buscando actualizaciones pendientes", Cats: []string{"Windows"}, Order: 9, Slow: true, Cap: 12 * time.Second, Run: func(e *Engine) ([]*Item, error) {
		wantWU := true
		e.St.WithCfg(func(c *Config) { wantWU = c.Settings.WU })
		if !wantWU {
			return nil, nil
		}
		return wuScan(e)
	}})
}

// wuScan: primero lo que Windows ya tiene apuntado (un par de segundos y se enseña ya) y luego
// la búsqueda de verdad en los servidores de Microsoft, que puede tardar minutos: el análisis no
// la espera, y lo nuevo aparece solo cuando contesta.
func wuScan(e *Engine) ([]*Item, error) {
	build := func(l []wuUpdate) []*Item {
		items, waiting := wuApplyDone(e, wuItems(l))
		if wuRebootPending() || waiting {
			items = append([]*Item{wuRebootItem()}, items...)
		}
		return items
	}
	t0 := time.Now()
	enough := wuLocalEnough()
	local, lerr := wuSearch(wuPendingCriteria, false)
	if lerr == nil {
		e.Timing("comprobación", "Windows Update (lo apuntado)", time.Since(t0), "")
		if enough {
			return build(local), nil
		}
		if len(local) > 0 {
			e.publish([]string{"Windows"}, build(local))
		}
	}
	l, err := wuOnline()
	if err != nil {
		if lerr == nil {
			e.Log("info", "Windows Update no ha podido consultar a Microsoft (%s): se enseña lo que Windows tenía apuntado.", wuErr("búsqueda", err).Error())
			return build(local), nil
		}
		return nil, wuErr("no se ha podido buscar", err)
	}
	return build(l), nil
}

// ---------- programas (winget) ----------

// Actualizaciones ya instaladas que esperan a que se cierre el programa (id de winget → versión).
var deferredUpd struct {
	sync.Mutex
	m map[string]string
}

func deferUpdate(id, version string) {
	deferredUpd.Lock()
	if deferredUpd.m == nil {
		deferredUpd.m = map[string]string{}
	}
	deferredUpd.m[id] = version
	deferredUpd.Unlock()
}

func wingetUpgrades(wg, source string, wait time.Duration) ([]WingetPkg, int, error) {
	args := []string{"upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"}
	if source != "" {
		args = append(args, "--source", source)
	}
	out, code, err := runExe(wait, wg, args...)
	if err != nil {
		return nil, code, err
	}
	if source == "" {
		return ParseWingetTable(out), code, nil
	}
	return ParseWingetUpgrade(out, source), code, nil
}

// wingetExtras: lo que ofrecen los demás orígenes (Microsoft Store y los que haya añadido el usuario).
func wingetExtras(wg string) []WingetPkg {
	src := []string{"msstore"}
	if out, code, err := runExe(30*time.Second, wg, "source", "list", "--disable-interactivity"); err == nil && code == 0 {
		if l := ParseWingetSources(out); len(l) > 0 {
			src = l
		}
	}
	var all []WingetPkg
	for _, s := range src {
		if strings.EqualFold(s, "winget") {
			continue
		}
		if l, _, err := wingetUpgrades(wg, s, 150*time.Second); err == nil {
			all = MergePkgs(all, l)
		}
	}
	return all
}

func scanPrograms(e *Engine, wg string) ([]*Item, error) {
	go getKEV() // que esté listo para cuando conteste winget
	extras := make(chan []WingetPkg, 1)
	go func() { extras <- wingetExtras(wg) }()
	build := func(pk []WingetPkg) []*Item {
		l := BuildPrograms(pk, getKEV())
		deferredUpd.Lock()
		MarkDeferred(l, deferredUpd.m)
		deferredUpd.Unlock()
		return l
	}
	t0 := time.Now()
	pk, code, err := wingetUpgrades(wg, "winget", 6*time.Minute)
	if err != nil {
		return nil, err
	}
	if len(pk) == 0 && !wingetEmpty(code) { // sin el origen «winget» (o uno con otro nombre): como siempre, a todos a la vez
		if pk, _, err = wingetUpgrades(wg, "", 6*time.Minute); err != nil {
			return nil, err
		}
		return build(pk), nil
	}
	e.Timing("comprobación", "programas (catálogo winget)", time.Since(t0), "")
	select {
	case x := <-extras:
		return build(MergePkgs(pk, x)), nil
	default:
	}
	// Microsoft Store sigue buscando: se enseña ya lo de winget, conservando lo que se supiera de ella
	now := build(pk)
	have := map[string]bool{}
	for _, it := range now {
		have[it.ID] = true
	}
	for _, it := range e.Items() {
		if it.Category == "Programas" && isStoreID(it.Arg) && !have[it.ID] {
			now = append(now, it)
		}
	}
	e.publish([]string{"Programas"}, now)
	return build(MergePkgs(pk, <-extras)), nil
}

func wuItems(l []wuUpdate) []*Item {
	var items []*Item
	for _, u := range l {
		st := "Actualizar"
		if u.Sev == "Critical" || u.Sev == "Important" {
			st = "Vulnerable"
		}
		it := &Item{ID: "wu:" + u.ID, Category: "Windows", Name: u.T, Status: st, Action: "winupdate", Arg: u.ID, Reboot: u.Reboot, Available: ternary(u.KB != "", "KB"+u.KB, "-"),
			Detail: "Actualización de Windows pendiente" + ternary(u.Cat != "", " ("+u.Cat+")", "") + "." + ternary(u.Sev != "", " Gravedad según Microsoft: "+sevES(u.Sev)+".", "") + ternary(u.Reboot, " Necesita reiniciar.", "")}
		if isDefenderSig(u.T, u.KB) {
			// las firmas del antivirus se bajan con el propio Defender: segundos, no minutos
			it.Action = "defsig"
		}
		items = append(items, it)
	}
	return items
}

func sevES(s string) string {
	return map[string]string{"Critical": "crítica", "Important": "importante", "Moderate": "moderada", "Low": "baja"}[s]
}

// wuRebootPending: Windows tiene una actualización a medias y no instalará otras hasta reiniciar.
func wuRebootPending() bool {
	return regExists(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`) ||
		regExists(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)
}

func wuRebootItem() *Item {
	return &Item{ID: "wu:reboot", Category: "Windows", Name: "Reiniciar para terminar las actualizaciones", Status: "Vulnerable", Action: "reboot", Current: "Reinicio pendiente", Available: "-",
		Detail: "Windows tiene una actualización a medias que necesita reiniciar. Hasta que reinicies, Windows no deja instalar ninguna otra (ni desde aquí ni desde Configuración). Guarda tu trabajo y reinicia; al volver, las demás se instalarán con normalidad."}
}

// Actualizaciones ya instaladas que esperan al reinicio: Windows las sigue ofreciendo hasta
// reiniciar, así que se recuerdan (hasta el próximo arranque) para no pedirlas otra vez.
type wuDone struct {
	Boot int64           `json:"boot"` // arranque del equipo (en segundos, redondeado)
	IDs  map[string]bool `json:"ids"`
}

func bootStamp() int64 {
	up := time.Duration(windows.DurationSinceBoot())
	return time.Now().Add(-up).Unix() / 60 // al minuto: no baila entre lecturas
}

func wuDoneLoad(e *Engine) wuDone {
	var d wuDone
	_ = readJSON(filepath.Join(e.St.Dir, "wu-instaladas.json"), &d)
	if b := bootStamp(); d.Boot < b-1 || d.Boot > b+1 || d.IDs == nil { // se ha reiniciado: ya no valen
		d = wuDone{Boot: b, IDs: map[string]bool{}}
	}
	return d
}

var wuDoneMu sync.Mutex // las firmas y Windows Update pueden terminar a la vez

func wuDoneMark(e *Engine, id string) {
	wuDoneMu.Lock()
	defer wuDoneMu.Unlock()
	d := wuDoneLoad(e)
	d.IDs[id] = true
	_ = writeJSON(filepath.Join(e.St.Dir, "wu-instaladas.json"), d)
}

// wuApplyDone: lo instalado a falta de reiniciar sale como «Pendiente de reinicio».
func wuApplyDone(e *Engine, items []*Item) ([]*Item, bool) {
	d := wuDoneLoad(e)
	any := false
	for _, it := range items {
		if d.IDs[it.Arg] {
			it.Status, it.Current, it.Reboot, it.Action = "Pendiente", "Instalada", true, "reboot"
			it.Detail = "Ya está instalada: falta reiniciar el equipo para que se aplique (Windows la seguirá mostrando en Configuración hasta entonces). El botón reinicia el equipo con 5 minutos de aviso."
			any = true
		}
	}
	return items, any
}
