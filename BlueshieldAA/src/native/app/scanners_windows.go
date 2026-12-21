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
	if len(thr.feed.List) > 0 && time.Since(thr.fetched) < 12*time.Hour {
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
	e.AddScanner(Scanner{Name: "programas", Cmd: "winget upgrade --include-unknown --accept-source-agreements", Cats: []string{"Programas"}, Order: 8, Slow: true, Run: func(e *Engine) ([]*Item, error) {
		wg := wingetPath()
		if wg == "" {
			return []*Item{{ID: "w:nowinget", Category: "Programas", Name: "Instalador de aplicaciones (winget)", Status: "Revisar", Action: "open", Arg: "ms-windows-store://pdp/?productid=9NBLGGH4NNS1",
				Detail: "No se encuentra winget, que es lo que se usa para actualizar los programas. Instala o actualiza «Instalador de aplicaciones» desde Microsoft Store."}}, nil
		}
		out, _, err := runExe(6*time.Minute, wg, "upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity")
		if err != nil {
			return nil, err
		}
		pk := ParseWingetTable(out)
		return BuildPrograms(pk, getKEV()), nil
	}})
	e.AddScanner(Scanner{Name: "Windows Update", Cmd: "Agente de Windows Update: buscando actualizaciones pendientes", Cats: []string{"Windows"}, Order: 9, Slow: true, Run: func(e *Engine) ([]*Item, error) {
		wantWU := true
		e.St.WithCfg(func(c *Config) { wantWU = c.Settings.WU })
		if !wantWU {
			return nil, nil
		}
		items, err := wuScanCapped(e)
		var waiting bool
		items, waiting = wuApplyDone(e, items)
		if err == nil && (wuRebootPending() || waiting) {
			items = append([]*Item{wuRebootItem()}, items...)
		}
		return items, err
	}})
}

// Windows Update a veces tarda muchos minutos en contestar (sobre todo si está preparando algo
// por su cuenta). La búsqueda no espera más de 75 s: si no ha terminado, se dejan los resultados
// anteriores y los nuevos aparecen solos cuando Windows conteste.
var wuRun struct {
	sync.Mutex
	ch chan wuResult
}

type wuResult struct {
	l   []wuUpdate
	err error
}

func wuScanCapped(e *Engine) ([]*Item, error) {
	wuRun.Lock()
	ch := wuRun.ch
	if ch == nil { // no hay ninguna búsqueda de Windows Update en marcha: se lanza una
		ch = make(chan wuResult, 1)
		wuRun.ch = ch
		go func() {
			t0 := time.Now()
			l, err := wuPending()
			wuRun.Lock()
			wuRun.ch = nil
			wuRun.Unlock()
			r := wuResult{l, err}
			select {
			case ch <- r: // alguien la está esperando
			default: // ya nadie espera: se colocan los resultados directamente
				if err == nil {
					e.replaceCats([]string{"Windows"}, wuItems(l))
					e.St.SaveItems(e.Items())
					e.Log("ok", "✔ Windows Update terminó de buscar en segundo plano (%.0f s): %d pendiente(s).", time.Since(t0).Seconds(), len(l))
				}
			}
		}()
	}
	wuRun.Unlock()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return wuItems(r.l), nil
	case <-time.After(75 * time.Second):
		e.Log("info", "Windows Update está tardando en contestar; se deja buscando en segundo plano y lo nuevo aparecerá solo.")
		var keep []*Item
		for _, it := range e.Items() {
			if it.Category == "Windows" && it.ID != "wu:reboot" {
				keep = append(keep, it)
			}
		}
		return keep, nil
	}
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

func wuDoneMark(e *Engine, id string) {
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
