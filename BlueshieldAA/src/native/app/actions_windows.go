//go:build windows

package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

func registerActions(e *Engine) {
	need := func(f func(e *Engine, it *Item) (string, error)) Action {
		return func(e *Engine, it *Item) (string, error) {
			if !isAdmin() {
				return "", fmt.Errorf("hace falta abrir BlueShieldAA con permisos de administrador")
			}
			return f(e, it)
		}
	}

	// 5.4.0: los programas van de 3 en 3. winget descarga en paralelo y él mismo pone en cola la
	// parte de instalar (tiene un cerrojo entre procesos), así que dos instaladores no se pisan.
	e.AddTask("winget", 3, func(t *Task, it *Item) TaskResult {
		if strings.EqualFold(it.Arg, "Microsoft.AppInstaller") {
			// es el propio winget: al actualizarse corta lo que esté haciendo, así que va solo y al final
			return TaskResult{Later: func(t *Task) (string, error) {
				r := wingetUpgrade(t, it, false)
				if r.Later != nil {
					return r.Later(t)
				}
				return r.Status, r.Err
			}}
		}
		return wingetUpgrade(t, it, e.TakeFlag("cerrar:"+it.ID))
	})
	e.AddTask("defsig", 1, func(t *Task, it *Item) TaskResult {
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		t.Cmd("MpCmdRun.exe -SignatureUpdate")
		t.SetSub("Descargando las firmas del antivirus", -1)
		out, code, err := runExeStream(t, 15*time.Minute, mp, "-SignatureUpdate")
		if err == nil && code == 0 {
			if it.Arg != "" {
				wuDoneMark(e, it.Arg)
				wuInstalledSomething()
			}
			return TaskResult{Status: "Al día"}
		}
		if it.Arg != "" && isAdmin() { // plan B: la misma actualización por Windows Update
			t.Out("El antivirus no ha podido actualizarse por su cuenta; se intenta con Windows Update…")
			if _, err2 := wuInstall(t, it.Arg); err2 == nil {
				wuDoneMark(e, it.Arg)
				wuInstalledSomething()
				return TaskResult{Status: "Al día"}
			}
		}
		if err != nil {
			return TaskResult{Err: err}
		}
		return TaskResult{Err: fmt.Errorf("no se pudieron actualizar las firmas: %s", firstLine(out))}
	})
	// Windows Update de una vez: una búsqueda, una descarga y una instalación para todas
	e.AddBatch("winupdate", func(t *Task, items []*Item) map[string]BatchResult {
		out := map[string]BatchResult{}
		if !isAdmin() {
			for _, it := range items {
				out[it.ID] = BatchResult{Err: fmt.Errorf("hace falta abrir BlueShieldAA con permisos de administrador")}
			}
			return out
		}
		var ids []string
		for _, it := range items {
			ids = append(ids, it.Arg)
		}
		t.Cmd("Windows Update: instalar %d actualización(es) de una vez", len(ids))
		res := wuInstallMany(t, ids)
		wuInstalledSomething()
		opened := false
		for _, it := range items {
			o := res[it.Arg]
			switch {
			case errors.Is(o.Err, errWUReboot):
				out[it.ID] = BatchResult{Err: o.Err}
			case o.Err != nil:
				if !opened { // plan B: que lo haga la propia Configuración de Windows
					openURLAsUser("ms-settings:windowsupdate-action")
					opened = true
				}
				out[it.ID] = BatchResult{Err: fmt.Errorf("%v. Se ha abierto Configuración → Windows Update para que la instale Windows directamente", o.Err)}
			case o.Reboot:
				it.Reboot = true
				wuDoneMark(e, it.Arg)
				out[it.ID] = BatchResult{Status: "Pendiente"}
			default:
				wuDoneMark(e, it.Arg)
				out[it.ID] = BatchResult{Status: "Actualizado"}
			}
		}
		return out
	})
	e.AddAction("cfa", func(e *Engine, it *Item) (string, error) {
		// La protección contra ransomware de Defender la activa el usuario desde Seguridad de
		// Windows: así no es un programa externo tocando la configuración del antivirus.
		shellOpen("windowsdefender://ransomwareprotection", "")
		return "Abierto", nil
	})
	e.AddAction("firewall", need(func(e *Engine, it *Item) (string, error) {
		e.Cmd("Cortafuegos de Windows: activar %s", ternary(it.Arg != "", it.Arg, "todos los perfiles"))
		return "", firewallEnable(it.Arg)
	}))
	e.AddAction("smb1", need(func(e *Engine, it *Item) (string, error) {
		e.Cmd("LanmanServer\\Parameters · SMB1 = 0")
		if err := regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", 0); err != nil {
			return "", err
		}
		return "Pendiente", nil
	}))
	e.AddAction("rdpnla", need(func(e *Engine, it *Item) (string, error) {
		return "", regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", 1)
	}))
	e.AddAction("rdpoff", need(func(e *Engine, it *Item) (string, error) {
		return "", regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", 1)
	}))
	e.AddAction("guestoff", need(func(e *Engine, it *Item) (string, error) { return "", disableGuest() }))
	e.AddAction("uac", need(func(e *Engine, it *Item) (string, error) {
		const k = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
		if err := regSetDW(registry.LOCAL_MACHINE, k, "EnableLUA", 1); err != nil {
			return "", err
		}
		if err := regSetDW(registry.LOCAL_MACHINE, k, "ConsentPromptBehaviorAdmin", 5); err != nil {
			return "", err
		}
		return "Pendiente", nil
	}))
	e.AddAction("reboot", need(func(e *Engine, it *Item) (string, error) {
		e.Cmd("shutdown /r /t 300")
		_, _, err := runExeStream(e, time.Minute, filepath.Join(sysDir(), "shutdown.exe"), "/r", "/t", "300", "/c", "BlueShieldAA: el equipo se reiniciará en 5 minutos para terminar de aplicar las actualizaciones. Guarda tu trabajo. Para cancelarlo: shutdown /a")
		if err != nil {
			return "", err
		}
		return "Pendiente", nil
	}))
	e.AddAction("open", func(e *Engine, it *Item) (string, error) {
		if strings.HasPrefix(it.Arg, "ms-windows-store:") {
			shellOpen(it.Arg, "")
		} else {
			openURL(it.Arg)
		}
		return "Abierto", nil
	})
	e.AddAction("blockip", need(func(e *Engine, it *Item) (string, error) {
		if net.ParseIP(it.Arg) == nil {
			return "", fmt.Errorf("dirección no válida")
		}
		e.Cmd("Cortafuegos de Windows: bloquear entrada desde %s", it.Arg)
		return "", firewallBlockIP("BlueShieldAA - bloqueo "+it.Arg, it.Arg)
	}))
	e.AddAction("pentestfix", need(func(e *Engine, it *Item) (string, error) {
		fix, ok := hardFixes[it.Arg]
		if !ok {
			return "", fmt.Errorf("no hay corrección automática para esto")
		}
		if err := fix(e); err != nil {
			return "", err
		}
		if it.Reboot {
			return "Pendiente", nil
		}
		return "Al día", nil
	}))
	e.AddAction("restorepoint", need(func(e *Engine, it *Item) (string, error) {
		e.SetSub("Mirando si ya hay un punto de restauración reciente", -1)
		if t := lastRestorePoint(); !t.IsZero() && time.Since(t) < 12*time.Hour {
			return "Reciente", nil
		}
		e.SetSub("Guardando una copia del estado de Windows", -1)
		e.Cmd("Restaurar sistema: crear punto «BlueShieldAA antes de cambios»")
		// Windows solo deja crear uno cada 24 h salvo que se cambie la frecuencia
		_ = regSetDW(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore`, "SystemRestorePointCreationFrequency", 0)
		_, _ = wmiCall(`root\default`, "SystemRestore", "Enable", os.Getenv("SystemDrive")+`\`)
		r, err := wmiCall(`root\default`, "SystemRestore", "CreateRestorePoint", "BlueShieldAA antes de cambios", 12, 100)
		if err != nil {
			return "", fmt.Errorf("no se pudo crear el punto de restauración: %v", err)
		}
		if r != 0 {
			return "", fmt.Errorf("Restaurar sistema devolvió el código %d (¿está desactivado en este equipo?)", r)
		}
		return "", nil
	}))
	e.AddAction("clean", cleanJunk)
	e.AddAction("acceptchange", func(e *Engine, it *Item) (string, error) {
		var base map[string]bool
		bp := e.St.Path("base-persistencia.json")
		_ = readJSON(bp, &base)
		if base == nil {
			base = map[string]bool{}
		}
		base[it.Arg] = true
		return "Al día", writeJSON(bp, base)
	})
}

var hardFixes = map[string]func(e *Engine) error{
	"wdigest": func(e *Engine) error {
		return regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", 0)
	},
	"lmcompat": func(e *Engine) error {
		return regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel", 3)
	},
	"llmnr": func(e *Engine) error {
		return regSetDW(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", 0)
	},
	"ppl": func(e *Engine) error {
		return regSetDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL", 1)
	},
	"autorun": func(e *Engine) error {
		return regSetDW(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", 255)
	},
	"psv2": func(e *Engine) error {
		e.Cmd("dism /online /disable-feature /featurename:MicrosoftWindowsPowerShellV2Root /norestart")
		out, code, err := runExe(10*time.Minute, filepath.Join(sysDir(), "dism.exe"), "/online", "/disable-feature", "/featurename:MicrosoftWindowsPowerShellV2Root", "/norestart")
		if err != nil {
			return err
		}
		if code != 0 && code != 3010 {
			return fmt.Errorf("%s", firstLine(cleanConsole(out)))
		}
		forgetFeatures() // ha cambiado: que se vuelva a mirar de verdad
		return nil
	},
}

func wingetErr(out string) string {
	lo := strings.ToLower(out)
	switch {
	case strings.Contains(lo, "0x8a15002b") || strings.Contains(lo, "no applicable upgrade") || strings.Contains(lo, "no se encontró ninguna actualización"):
		return "no hay una versión aplicable para este equipo"
	case strings.Contains(lo, "in use") || strings.Contains(lo, "en uso"):
		return "el programa está abierto; ciérralo y vuelve a intentarlo"
	case strings.Contains(lo, "hash"):
		return "la descarga no coincide con la huella publicada (se ha cancelado por seguridad)"
	}
	return firstLine(lastLines(cleanConsole(out), 2))
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " ")
}

type procInfo struct {
	ID      int    `json:"id"`
	Name    string `json:"n"`
	Product string `json:"p"`
	Desc    string `json:"d"`
	Path    string `json:"x"`
}

// openProcs: procesos abiertos que pertenecen al programa (por producto, descripción o nombre).
func openProcs(name string) []procInfo {
	key := NameKey(name)
	if key == "" {
		return nil
	}
	var l []procInfo
	for _, p := range ProcList(false) {
		if p.Path == "" {
			continue
		}
		m := FileMeta(p.Path)
		l = append(l, procInfo{ID: p.PID, Name: strings.TrimSuffix(p.Name, ".exe"), Product: m.Product, Desc: m.Desc, Path: p.Path})
	}
	me := os.Getpid()
	var out []procInfo
	for _, p := range l {
		if p.ID == me || strings.Contains(strings.ToLower(p.Path), `\windows\`) {
			continue
		}
		if ProcMatches(key, p.Product, p.Desc, p.Name+".exe") {
			out = append(out, p)
		}
	}
	return out
}

func procNames(l []procInfo) string {
	seen := map[string]bool{}
	var n []string
	for _, p := range l {
		if !seen[p.Name] {
			seen[p.Name] = true
			n = append(n, p.Name)
		}
	}
	return strings.Join(n, ", ")
}

// closeGracefully pide a los procesos que se cierren como si se pulsara la X (nunca a la fuerza).
func closeGracefully(e Con, l []procInfo) bool {
	pids := map[int]bool{}
	for _, p := range l {
		pids[p.ID] = true
	}
	e.Cmd("Cerrando con normalidad: %s", procNames(l))
	closeWindowsOf(pids)
	for t := 0; t < 20; t++ {
		alive := false
		for pid := range pids {
			if pidAlive(pid) {
				alive = true
			}
		}
		if !alive {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// installedVersion: versión que winget ve instalada ahora mismo.
// wingetSource: «winget» para los paquetes normales y «msstore» para los de la Tienda. Indicar la
// fuente evita que winget consulte también la Microsoft Store, que es lo que más tarda.
func wingetSource(id string) string {
	if isStoreID(id) {
		return "msstore"
	}
	if strings.Contains(id, ".") {
		return "winget"
	}
	return ""
}

// regVersion: versión instalada leyendo solo el registro (milisegundos); "" si no se encuentra.
// msix: si el programa va empaquetado (ChatGPT, Outlook nuevo…), su paquete.
func regVersion(it *Item, msix *MsixPkg) string {
	if msix != nil {
		return MsixVersion(msixPackages(), *msix)
	}
	key := NameKey(it.Name)
	for _, a := range appsQuick(true) {
		if k := NameKey(a.Name); (k == key || len(key) >= 6 && strings.HasPrefix(k, key)) && a.Version != "" {
			return a.Version
		}
	}
	return ""
}

// RestorePoint: un punto de restauración de Windows.
type RestorePoint struct {
	Seq  int    `json:"seq"`
	Desc string `json:"desc"`
	When string `json:"when"`
	Ours bool   `json:"ours"`
}

// listRestorePoints: todos los puntos de restauración del equipo.
func listRestorePoints() []RestorePoint {
	rows, err := wmiQuery(`root\default`, "SELECT SequenceNumber, Description, CreationTime FROM SystemRestore")
	if err != nil {
		return nil
	}
	var l []RestorePoint
	for _, r := range rows {
		d := fmt.Sprint(r["Description"])
		l = append(l, RestorePoint{Seq: int(toI64(r["SequenceNumber"])), Desc: d, When: cimTime(r["CreationTime"]).Format("02/01/2006 15:04"), Ours: strings.HasPrefix(d, "BlueShieldAA")})
	}
	return l
}

var pSRRemove = windows.NewLazySystemDLL("srclient.dll").NewProc("SRRemoveRestorePoint")

// removeOurRestorePoints borra solo los que creó BlueShieldAA. Devuelve cuántos.
func removeOurRestorePoints() (int, error) {
	if err := pSRRemove.Find(); err != nil {
		return 0, err
	}
	n := 0
	for _, p := range listRestorePoints() {
		if !p.Ours {
			continue
		}
		if r, _, _ := pSRRemove.Call(uintptr(uint32(p.Seq))); r == 0 {
			n++
		}
	}
	return n, nil
}

// lastRestorePoint: fecha del punto de restauración más reciente (de quien sea).
func lastRestorePoint() time.Time {
	rows, err := wmiQuery(`root\default`, "SELECT CreationTime FROM SystemRestore")
	if err != nil {
		return time.Time{}
	}
	var best time.Time
	for _, r := range rows {
		if t := cimTime(r["CreationTime"]); t.After(best) {
			best = t
		}
	}
	return best
}

func installedVersion(wg, id string) string {
	args := []string{"list", "--id", id, "--exact", "--accept-source-agreements", "--disable-interactivity"}
	if src := wingetSource(id); src != "" {
		args = append(args, "--source", src)
	}
	out, _, err := runExe(2*time.Minute, wg, args...)
	if err != nil {
		return ""
	}
	for _, p := range ParseWingetTable(out) {
		if strings.EqualFold(p.ID, id) {
			return p.Version
		}
	}
	return ""
}

// upTo: ¿la versión v ya es la que se ofrecía?
func upTo(v string, it *Item) bool {
	return v != "" && (it.Available == "" || it.Available == "-" || CompareVersions(v, it.Available) >= 0)
}

// runWinget ejecuta winget (reintenta si hay otra instalación en marcha) y comprueba
// de verdad la versión instalada al terminar.
func runWinget(e Con, wg string, it *Item, msix *MsixPkg, args []string) (WingetResult, error) {
	var res WingetResult
	for attempt := 1; attempt <= 4; attempt++ {
		e.Cmd("winget %s", strings.Join(args, " "))
		e.SetSub("Buscando el paquete", -1)
		o, code, err := runExeStream(e, 30*time.Minute, wg, args...)
		if err != nil {
			return res, err
		}
		res = InterpretWinget(o, code)
		if res.OK || !res.Retry || attempt == 4 {
			break
		}
		e.Log("warn", "Hay otra instalación en marcha; se reintenta dentro de 20 s…")
		e.SetSub("Esperando a que termine otra instalación", -1)
		time.Sleep(20 * time.Second)
	}
	if !res.OK {
		return res, nil
	}
	e.SetSub("Comprobando la versión instalada", -1)
	now := regVersion(it, msix)
	if !upTo(now, it) && !res.AppRestart && !res.Reboot {
		// el registro no lo sabe o tiene una entrada vieja: que lo confirme winget (más lento)
		if v := installedVersion(wg, it.Arg); v != "" {
			now = v
		}
	}
	switch {
	case upTo(now, it):
		it.Current = now
		res.AppRestart = false
		e.Out("Versión instalada ahora: " + now)
	case msix != nil && !res.Reboot && now != "" && len(procsIn([]string{msix.Root})) > 0:
		// empaquetado y abierto: Windows ya la tiene y la cambia al cerrarlo
		res.AppRestart = true
	case now != "" && !res.Reboot && !res.AppRestart:
		res.OK = false
		res.Message = fmt.Sprintf("El instalador terminó sin error, pero la versión instalada sigue siendo %s (se esperaba %s).", now, it.Available)
	}
	return res, nil
}

// wingetUpgrade: primero se intenta SIEMPRE actualizar directamente (muchos instaladores se
// apañan aunque el programa esté abierto). Solo si el instalador dice que algo está en uso se
// mira qué es de verdad: procesos que se ejecutan DESDE LA CARPETA DEL PROGRAMA (no por
// parecido de nombre, que confundía «Python Launcher» con pythonw) y otros programas que
// tienen cargados sus archivos. Si aun así no se puede, plan B.
func wingetUpgrade(e *Task, it *Item, closeFirst bool) TaskResult {
	bad := func(format string, a ...any) TaskResult { return TaskResult{Err: fmt.Errorf(format, a...)} }
	wg := wingetPath()
	if wg == "" {
		return bad("no se encuentra winget")
	}
	from := it.Current
	e.SetSub("Identificando "+it.Name, -1)
	dirs := programDirs(e.Engine, it.Name)
	var msix *MsixPkg
	if p, ok := MsixFor(msixPackages(), it.Arg, it.Name, from); ok {
		msix = &p
		if p.Root != "" && !contains(dirs, p.Root) {
			dirs = append(dirs, p.Root)
		}
	}
	if len(dirs) > 0 {
		e.Log("info", "Carpeta de %s: %s", it.Name, strings.Join(dirs, " · "))
	}
	running := ""
	if mine := procsIn(dirs); len(mine) > 0 {
		apps, _ := splitServices(mine)
		if len(apps) > 0 {
			running = apps[0].Path
			if closeFirst {
				e.SetSub("Cerrando "+it.Name, -1)
				if !closeGracefully(e, apps) {
					return bad("%s no se ha cerrado (puede tener algo sin guardar o seguir junto al reloj: clic derecho en su icono → Salir). Ciérralo a mano y vuelve a intentarlo", it.Name)
				}
			}
		} else {
			running = mine[0].Path
		}
	}
	if closeFirst { // si la versión nueva ya estaba esperando a que se cerrara, Windows la aplica ahora
		for i := 0; i < 5; i++ {
			if v := regVersion(it, msix); upTo(v, it) && from != v {
				it.Current, it.Alt, it.AltLabel = v, "", ""
				e.Out("Versión instalada ahora: " + v)
				e.St.AddHist(HistEntry{Name: it.Name, WingetID: it.Arg, Source: "manual", From: from, To: it.Available, Result: "OK"})
				return TaskResult{Status: "Actualizado"}
			}
			if msix == nil {
				break
			}
			time.Sleep(700 * time.Millisecond)
		}
	}
	args := []string{"upgrade", "--id", it.Arg, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity", "--include-unknown"}
	if src := wingetSource(it.Arg); src != "" {
		args = append(args, "--source", src) // no preguntar a la Microsoft Store si no es suyo (es lo más lento)
	}
	res, err := runWinget(e, wg, it, msix, args)
	if err != nil {
		return TaskResult{Err: err}
	}
	// Algo está en uso: ¿qué, exactamente?
	if !res.OK && res.InUse && len(dirs) > 0 {
		e.SetSub("Buscando qué está usando "+it.Name, -1)
		apps, bg := splitServices(procsIn(dirs))
		holders := holdersOfAll(dirs, append(apps, bg...))
		// 1) servicios / procesos sin ventana del propio programa: se paran y se vuelven a arrancar
		if names := servicesOf(bg); len(names) > 0 {
			e.Log("info", "Se paran un momento los servicios de %s: %s", it.Name, strings.Join(names, ", "))
			stopped := stopAppServices(e, names)
			if len(stopped) > 0 {
				if r, err := runWinget(e, wg, it, msix, args); err == nil {
					res = r
				}
				startAppServices(e, stopped)
			}
		}
		// 2) ventanas del programa u otros programas que usan sus archivos
		if !res.OK && res.InUse && len(apps)+len(holders) > 0 {
			who := append(apps, holders...)
			if closeFirst {
				e.Log("info", "Se pide que se cierren con normalidad: %s", procNames(who))
				if closeGracefully(e, who) {
					if r, err := runWinget(e, wg, it, msix, args); err == nil {
						res = r
					}
				}
			} else {
				it.Alt, it.AltLabel = "closeupdate", "Cerrar y actualizar"
				e.Log("warn", "Están usando %s: %s. «Cerrar y actualizar» los cierra con normalidad (como al pulsar la X) y vuelve a intentarlo.", it.Name, procNames(who))
			}
		}
	}
	hist := func(result string) {
		e.St.AddHist(HistEntry{Name: it.Name, WingetID: it.Arg, Source: "manual", From: from, To: it.Available, Result: result})
	}
	if res.OK {
		it.Alt, it.AltLabel = "", ""
		switch {
		case res.AppRestart:
			// ya está instalada: solo falta que se cierre el programa. No hay que descargarla más veces
			hist("OK")
			deferUpdate(it.Arg, it.Available)
			setDeferred(it)
			e.Log("info", "La versión %s ya está instalada: se aplica al cerrar %s del todo y volverlo a abrir.", it.Available, it.Name)
			return TaskResult{Status: "Pendiente"}
		case res.Reboot:
			hist("OK")
			it.Reboot = true
			return TaskResult{Status: "Pendiente"}
		}
		hist("OK")
		return TaskResult{Status: "Actualizado"}
	}
	e.Log("warn", "winget no ha podido: %s", res.Message)
	fail := func() (string, error) {
		hist("Error")
		if res.InUse {
			it.Alt, it.AltLabel = "closeupdate", "Cerrar y actualizar"
		}
		return "", fmt.Errorf("%s", res.Message)
	}
	if res.InUse && msix != nil {
		// empaquetado y en uso: volver a descargarlo daría lo mismo; hay que cerrarlo
		_, err := fail()
		return TaskResult{Err: err}
	}
	// Las otras vías son lentas (o necesitan al usuario): van al final, con los demás ya terminados
	return TaskResult{Later: func(t *Task) (string, error) {
		st, ok := planB(t, it, wg, msix, res, running, from)
		if !ok {
			return fail()
		}
		result := "OK"
		if st == "Abierto" {
			result = "Abierto"
			t.Log("warn", "%s", it.Name+" está abierto para que termine de actualizarse; se comprueba solo durante unos minutos.")
		} else {
			it.Alt, it.AltLabel = "", ""
		}
		hist(result)
		if st == "Pendiente" {
			it.Reboot = true
		}
		return st, nil
	}}
}
