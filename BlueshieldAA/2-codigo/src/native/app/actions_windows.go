//go:build windows

package main

import (
	"fmt"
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

	e.AddAction("winget", func(e *Engine, it *Item) (string, error) { return wingetUpgrade(e, it, e.TakeFlag("cerrar:"+it.ID)) })
	e.AddAction("winupdate", need(func(e *Engine, it *Item) (string, error) {
		e.SetSub("Descargando e instalando con Windows Update", -1)
		e.Cmd("Windows Update: instalar %s", it.Arg)
		reboot, err := wuInstall(e, it.Arg)
		if err != nil {
			return "", err
		}
		if reboot {
			it.Reboot = true
			return "Pendiente", nil
		}
		return "Actualizado", nil
	}))

	e.AddAction("defsig", func(e *Engine, it *Item) (string, error) {
		mp := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
		e.Cmd("MpCmdRun.exe -SignatureUpdate")
		e.SetSub("Descargando las firmas del antivirus", -1)
		out, code, err := runExeStream(e, 15*time.Minute, mp, "-SignatureUpdate")
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("no se pudieron actualizar las firmas: %s", firstLine(out))
		}
		return "Al día", nil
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
func closeGracefully(e *Engine, l []procInfo) bool {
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
func installedVersion(wg, id string) string {
	out, _, err := runExe(2*time.Minute, wg, "list", "--id", id, "--exact", "--accept-source-agreements", "--disable-interactivity")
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

// runWinget ejecuta winget (reintenta una vez si hay otra instalación en marcha) y comprueba
// de verdad la versión instalada al terminar.
func runWinget(e *Engine, wg string, it *Item, args []string) (WingetResult, error) {
	var res WingetResult
	for attempt := 1; attempt <= 2; attempt++ {
		e.Cmd("winget %s", strings.Join(args, " "))
		e.SetSub("Buscando el paquete", -1)
		o, code, err := runExeStream(e, 30*time.Minute, wg, args...)
		if err != nil {
			return res, err
		}
		res = InterpretWinget(o, code)
		if res.OK || !res.Retry || attempt == 2 {
			break
		}
		e.Log("warn", "Hay otra instalación en marcha; se reintenta dentro de 60 s…")
		e.SetSub("Esperando a que termine otra instalación", -1)
		time.Sleep(60 * time.Second)
	}
	if res.OK {
		e.SetSub("Comprobando la versión instalada", -1)
		now := installedVersion(wg, it.Arg)
		if now != "" && it.Available != "" && it.Available != "-" && CompareVersions(now, it.Available) < 0 && !res.Reboot {
			res.OK = false
			res.Message = fmt.Sprintf("El instalador terminó sin error, pero la versión instalada sigue siendo %s (se esperaba %s).", now, it.Available)
		} else if now != "" {
			it.Current = now
			e.Out("Versión instalada ahora: " + now)
		}
	}
	return res, nil
}

// wingetUpgrade: primero se intenta SIEMPRE actualizar directamente (muchos instaladores se
// apañan aunque el programa esté abierto). Solo si el instalador dice que algo está en uso se
// mira qué es de verdad: procesos que se ejecutan DESDE LA CARPETA DEL PROGRAMA (no por
// parecido de nombre, que confundía «Python Launcher» con pythonw) y otros programas que
// tienen cargados sus archivos. Si aun así no se puede, plan B.
func wingetUpgrade(e *Engine, it *Item, closeFirst bool) (string, error) {
	wg := wingetPath()
	if wg == "" {
		return "", fmt.Errorf("no se encuentra winget")
	}
	from := it.Current
	e.SetSub("Identificando "+it.Name, -1)
	dirs := programDirs(e, it.Name)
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
					return "", fmt.Errorf("%s no se ha cerrado (puede tener algo sin guardar). Ciérralo a mano y vuelve a intentarlo", it.Name)
				}
			}
		} else {
			running = mine[0].Path
		}
	}
	args := []string{"upgrade", "--id", it.Arg, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity", "--include-unknown"}
	res, err := runWinget(e, wg, it, args)
	if err != nil {
		return "", err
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
				if r, err := runWinget(e, wg, it, args); err == nil {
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
					if r, err := runWinget(e, wg, it, args); err == nil {
						res = r
					}
				}
			} else {
				it.Alt, it.AltLabel = "closeupdate", "Cerrar y actualizar"
				e.Log("warn", "Están usando %s: %s. «Cerrar y actualizar» los cierra con normalidad (como al pulsar la X) y vuelve a intentarlo.", it.Name, procNames(who))
			}
		}
	}
	if !res.OK {
		e.Log("warn", "winget no ha podido: %s", res.Message)
		if st, ok := planB(e, it, wg, res, running, from); ok {
			result := "OK"
			if st == "Abierto" {
				result = "Abierto"
				e.Log("warn", "%s", it.Name+" está abierto para que termine de actualizarse; al volver a analizar se comprobará la versión.")
			}
			e.St.AddHist(HistEntry{Name: it.Name, WingetID: it.Arg, Source: "manual", From: from, To: it.Available, Result: result})
			if st != "Abierto" {
				it.Alt, it.AltLabel = "", ""
			}
			if st == "Pendiente" {
				it.Reboot = true
			}
			return st, nil
		}
		e.St.AddHist(HistEntry{Name: it.Name, WingetID: it.Arg, Source: "manual", From: from, To: it.Available, Result: "Error"})
		if res.InUse {
			it.Alt, it.AltLabel = "closeupdate", "Cerrar y actualizar"
		}
		return "", fmt.Errorf("%s", res.Message)
	}
	e.St.AddHist(HistEntry{Name: it.Name, WingetID: it.Arg, Source: "manual", From: from, To: it.Available, Result: "OK"})
	it.Alt, it.AltLabel = "", ""
	if res.Reboot {
		it.Reboot = true
		return "Pendiente", nil
	}
	return "Actualizado", nil
}
