package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// isStoreID: los paquetes de Microsoft Store tienen ids como 9NBLGGH4NNS1 o XP89DCGQ3K6VLD.
func isStoreID(id string) bool {
	if strings.Contains(id, ".") || len(id) < 12 || len(id) > 14 {
		return false
	}
	return id[0] == '9' || id[0] == 'X' || id[0] == 'x'
}

// updatedNow mira si la versión instalada ya es la nueva. full: si el registro no lo sabe, se
// pregunta a winget (varios segundos).
func updatedNow(wg string, it *Item, msix *MsixPkg, from string, full bool) (string, bool) {
	if v := regVersion(it, msix); v != "" && versionIsNew(v, it, from) {
		return v, true
	}
	if !full {
		return "", false
	}
	v := installedVersion(wg, it.Arg)
	return v, v != "" && versionIsNew(v, it, from)
}

func versionIsNew(v string, it *Item, from string) bool {
	if it.Available != "" && it.Available != "-" && CompareVersions(v, it.Available) >= 0 {
		return true
	}
	return from != "" && from != "-" && !strings.ContainsAny(from, "<>") && CompareVersions(v, from) > 0
}

// waitUpdated espera a que otro (la Tienda, el actualizador del fabricante…) actualice el
// programa. El registro se mira cada 2 s (no cuesta nada) y winget, cada 30 s.
func waitUpdated(e Con, wg string, it *Item, msix *MsixPkg, from string, wait time.Duration) (string, bool) {
	end := time.Now().Add(wait)
	for i := 0; ; i++ {
		if v, ok := updatedNow(wg, it, msix, from, i%15 == 0); ok {
			return v, true
		}
		if time.Now().After(end) {
			return "", false
		}
		e.SetSub(fmt.Sprintf("Esperando a que %s se actualice (%d s)", it.Name, int(time.Until(end).Seconds())), -1)
		time.Sleep(2 * time.Second)
	}
}

// watchUpdated: lo mismo pero por detrás, sin hacer esperar a nadie. Si el programa se actualiza
// en los próximos minutos, se pone al día en la lista.
func watchUpdated(e *Engine, it *Item, msix *MsixPkg, from string) {
	c := *it
	go func() {
		defer func() { _ = recover() }()
		for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(5 * time.Second) {
			v, ok := updatedNow("", &c, msix, from, false)
			if !ok {
				continue
			}
			e.mu.Lock()
			if cur := e.find(c.ID); cur != nil && cur.Status != "Actualizado" {
				cur.Status, cur.Current, cur.Checked = "Actualizado", v, false
				e.ver++
			}
			e.mu.Unlock()
			e.Log("ok", "✔ %s ya está actualizado (%s)", c.Name, v)
			return
		}
	}()
}

// msixPackages: los programas empaquetados que tiene instalados el usuario, leídos del registro.
func msixPackages() []MsixPkg {
	sid := desktopUserSID()
	if sid == "" {
		return nil
	}
	k, err := registry.OpenKey(registry.USERS, sid+`\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(0)
	var l []MsixPkg
	for _, full := range subs {
		if strings.Contains(full, "_neutral_~_") || strings.Contains(full, "_neutral_split") {
			continue
		}
		n, v, pub := StoreAppName(full)
		if v == "" {
			continue
		}
		p := MsixPkg{Name: n, Version: v, Publisher: pub}
		if sk, err := registry.OpenKey(k, full, registry.QUERY_VALUE); err == nil {
			p.Root, _, _ = sk.GetStringValue("PackageRootFolder")
			sk.Close()
		}
		l = append(l, p)
	}
	return l
}

// appInfoFor: icono registrado y carpeta de instalación del programa.
func appInfoFor(e *Engine, name string) (icon, loc string) {
	key := NameKey(name)
	for _, a := range appsQuick(false) {
		k := NameKey(a.Name)
		// igual, o el nombre de winget recortado («Microsoft Visual C++ 2015-2022…»); nunca al
		// revés: «Python» no es «Python Launcher».
		if k == key || (len(key) >= 6 && strings.HasPrefix(k, key)) {
			icon, loc = a.Icon, a.Location
			if loc == "" && icon != "" {
				loc = filepath.Dir(strings.Trim(strings.Split(icon, ",")[0], `"`))
			}
			break
		}
	}
	return
}

// appExeFor busca el ejecutable principal del programa en la lista de aplicaciones instaladas.
func appExeFor(e *Engine, name, running string) string {
	icon, loc := appInfoFor(e, name)
	var files []string
	if loc != "" {
		for _, pat := range []string{`*.exe`, `*\*.exe`, `bin\*\*.exe`} {
			m, _ := filepath.Glob(filepath.Join(loc, pat))
			files = append(files, m...)
		}
	}
	p := PickAppExe(name, running, icon, files)
	if p != "" {
		if _, err := os.Stat(p); err != nil {
			return ""
		}
	}
	return p
}

// holdersOf: procesos de OTROS programas que tienen cargado algún archivo de la carpeta del
// programa (p. ej. Discord, Chrome o Teams usando la cámara virtual de OBS). Son los que hacen
// que el instalador diga "en uso" aunque el programa esté cerrado.
func holdersOf(dir string) []procInfo {
	dir = strings.ToLower(filepath.Clean(dir))
	if len(dir) < 8 || strings.HasPrefix(dir, strings.ToLower(os.Getenv("WINDIR"))) {
		return nil
	}
	me := os.Getpid()
	var out []procInfo
	for _, p := range ProcList(false) {
		if p.PID <= 4 || p.PID == me {
			continue
		}
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, uint32(p.PID))
		if err != nil {
			continue
		}
		var m windows.ModuleEntry32
		m.Size = uint32(unsafe.Sizeof(m))
		for err = windows.Module32First(snap, &m); err == nil; err = windows.Module32Next(snap, &m) {
			if strings.HasPrefix(strings.ToLower(windows.UTF16ToString(m.ExePath[:])), dir+`\`) {
				out = append(out, procInfo{ID: p.PID, Name: strings.TrimSuffix(p.Name, ".exe"), Path: p.Path})
				break
			}
		}
		windows.CloseHandle(snap)
	}
	return out
}

// programDirs: carpetas donde está instalado el programa (InstallLocation y la del icono).
// Se descartan Windows, la raíz de Archivos de programa y carpetas compartidas.
func programDirs(e *Engine, name string) []string {
	icon, loc := appInfoFor(e, name)
	var cand []string
	if loc != "" {
		cand = append(cand, loc)
	}
	if icon != "" {
		p := strings.Trim(strings.TrimSpace(strings.Split(icon, ",")[0]), `"`)
		if strings.HasSuffix(strings.ToLower(p), ".exe") || strings.HasSuffix(strings.ToLower(p), ".ico") {
			d := filepath.Dir(p)
			// ...\\bin\\64bit\\obs64.exe: la carpeta del programa es la de encima de «bin»
			for i := 0; i < 2; i++ {
				b := strings.ToLower(filepath.Base(d))
				if b == "bin" || b == "64bit" || b == "32bit" || b == "x64" || b == "x86" {
					d = filepath.Dir(d)
				}
			}
			cand = append(cand, d)
		}
	}
	bad := []string{os.Getenv("WINDIR"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramData"),
		os.Getenv("CommonProgramFiles"), os.Getenv("CommonProgramFiles(x86)"), os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs"), desktopUserHome()}
	var out []string
	seen := map[string]bool{}
	for _, c := range cand {
		c = filepath.Clean(expandEnv(c))
		lc := strings.ToLower(c)
		if len(c) < 8 || seen[lc] || strings.Count(c, `\`) < 2 {
			continue
		}
		skip := false
		for _, b := range bad {
			lb := strings.ToLower(filepath.Clean(b))
			if b != "" && (lc == lb || (lb == strings.ToLower(filepath.Clean(os.Getenv("WINDIR"))) && strings.HasPrefix(lc, lb+`\`))) {
				skip = true
			}
		}
		if strings.Contains(lc, `\common files`) && strings.Count(c, `\`) < 3 {
			skip = true
		}
		if _, err := os.Stat(c); err != nil {
			skip = true
		}
		if !skip {
			seen[lc] = true
			out = append(out, c)
		}
	}
	return out
}

func inDirs(p string, dirs []string) bool {
	lp := strings.ToLower(p)
	for _, d := range dirs {
		if strings.HasPrefix(lp, strings.ToLower(d)+`\`) {
			return true
		}
	}
	return false
}

// procsIn: procesos cuyo ejecutable está dentro de la carpeta del programa.
func procsIn(dirs []string) []procInfo {
	if len(dirs) == 0 {
		return nil
	}
	me := os.Getpid()
	var out []procInfo
	for _, p := range ProcList(false) {
		if p.PID != me && p.Path != "" && inDirs(p.Path, dirs) {
			out = append(out, procInfo{ID: p.PID, Name: strings.TrimSuffix(p.Name, ".exe"), Path: p.Path})
		}
	}
	return out
}

// holdersOfAll: otros procesos con archivos de esas carpetas cargados (sin repetir los ya conocidos).
func holdersOfAll(dirs []string, known []procInfo) []procInfo {
	skip := map[int]bool{}
	for _, p := range known {
		skip[p.ID] = true
	}
	var out []procInfo
	for _, d := range dirs {
		for _, h := range holdersOf(d) {
			if !skip[h.ID] {
				skip[h.ID] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// openURLAsUser abre una web o enlace con el navegador del usuario, sin permisos de administrador.
func openURLAsUser(u string) {
	explorer := filepath.Join(os.Getenv("WINDIR"), "explorer.exe")
	l := strings.ToLower(u)
	if !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "http://") {
		// solo Ajustes, la Tienda o algo que ha creado la propia app (un informe, una carpeta):
		// nunca un programa o una ruta de red que venga de fuera (p. ej. la «web» de un programa)
		ok := strings.HasPrefix(l, "ms-settings:") || strings.HasPrefix(l, "ms-windows-store:")
		if !ok && filepath.IsAbs(u) && !strings.HasPrefix(u, `\\`) {
			if fi, err := os.Stat(u); err == nil {
				ext := strings.ToLower(filepath.Ext(u))
				ok = fi.IsDir() || ext == ".html" || ext == ".htm" || ext == ".txt" || ext == ".json"
			}
		}
		if ok {
			_ = exec.Command(explorer, u).Start()
		}
		return
	}
	// Las direcciones web largas (bajas de correo, con comas, «&», «=»…) el Explorador las
	// malinterpreta y abre «Documentos». Se le da un acceso directo a internet (.url), que sí
	// abre siempre el navegador predeterminado, y como el usuario normal.
	if p, err := writeURLShortcut(u); err == nil {
		_ = exec.Command(explorer, p).Start()
		return
	}
	shellOpen(u, "")
}

// writeURLShortcut crea un .url temporal (se borran solos al minuto, en la siguiente apertura).
func writeURLShortcut(u string) (string, error) {
	if strings.ContainsAny(u, "\r\n") {
		return "", errors.New("dirección no válida")
	}
	dir, _ := dataDir()
	if dir == "" {
		return "", errors.New("sin carpeta de datos")
	}
	dir = filepath.Join(dir, "enlaces")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if old, _ := os.ReadDir(dir); old != nil {
		for _, f := range old {
			if i, err := f.Info(); err == nil && time.Since(i.ModTime()) > time.Minute {
				os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
	p := filepath.Join(dir, fmt.Sprintf("enlace-%d.url", time.Now().UnixNano()))
	return p, os.WriteFile(p, []byte("[InternetShortcut]\r\nURL="+u+"\r\n"), 0o600)
}

// openAsUser abre un programa como el usuario normal (sin permisos de administrador): se crea
// un acceso directo con su carpeta de trabajo (OBS y otros no arrancan si no se abren desde su
// carpeta) y se le pide al Explorador que lo abra, igual que un doble clic.
func openAsUser(p string) error {
	target := p
	dir, _ := dataDir()
	lnk := filepath.Join(dir, "abrir-programa.lnk")
	err := comDo(func() error {
		sh, err := comObject("WScript.Shell")
		if err != nil {
			return err
		}
		defer sh.Release()
		v, err := oleutil.CallMethod(sh, "CreateShortcut", lnk)
		if err != nil {
			return err
		}
		sc := v.ToIDispatch()
		defer v.Clear()
		if _, err := oleutil.PutProperty(sc, "TargetPath", p); err != nil {
			return err
		}
		_, _ = oleutil.PutProperty(sc, "WorkingDirectory", filepath.Dir(p))
		_, err = oleutil.CallMethod(sc, "Save")
		return err
	})
	if err == nil {
		target = lnk
	}
	cmd := exec.Command(filepath.Join(os.Getenv("WINDIR"), "explorer.exe"), target)
	cmd.Dir = filepath.Dir(p)
	return cmd.Start()
}

// planB intenta otras vías cuando winget no ha podido. Devuelve el estado final y si ha servido.
func planB(e *Task, it *Item, wg string, msix *MsixPkg, res WingetResult, running, from string) (string, bool) {
	if HopelessFail(res) {
		e.Log("warn", "Ninguna otra vía lo arregla ahora mismo (%s). Vuelve a intentarlo cuando se solucione.", res.Message)
		return "", false
	}
	// Se prueban TODAS las vías, por orden, hasta que una funcione.
	type paso struct {
		name string
		ok   bool // ¿se puede probar en este programa?
		why  string
		run  func() (string, bool)
	}
	done := func(r WingetResult) (string, bool) {
		if !r.OK {
			return "", false
		}
		if r.Reboot {
			it.Reboot = true
			return "Pendiente", true
		}
		if v, ok := updatedNow(wg, it, msix, from, true); ok {
			it.Current = v
			e.Out("Versión instalada ahora: " + v)
			return "Actualizado", true
		}
		return "", false
	}
	wingetTry := func(args []string, wait time.Duration) (string, bool) {
		e.Cmd("winget %s", strings.Join(args, " "))
		o, code, err := runExeStream(e, wait, wg, args...)
		if err != nil {
			return "", false
		}
		r := InterpretWinget(o, code)
		if !r.OK && r.Message != "" {
			e.Log("warn", "No ha servido: %s", r.Message)
		}
		return done(r)
	}
	vendor := ""
	var vendorU VendorUpdater
	for _, u := range VendorUpdatersFor(it.Arg) {
		for _, pat := range u.Paths {
			if m, _ := filepath.Glob(expandEnv(pat)); len(m) > 0 && vendor == "" {
				sort.Strings(m)
				vendor, vendorU = m[len(m)-1], u
			}
		}
	}
	exe := appExeFor(e.Engine, it.Name, running)
	store := isStoreID(it.Arg)
	pasos := []paso{
		{"Instalar la última versión encima de la actual", !store && !BadDownload(res), "usa la misma descarga que ha fallado", func() (string, bool) {
			e.SetSub("Reinstalando la última versión de "+it.Name, -1)
			return wingetTry([]string{"install", "--id", it.Arg, "--exact", "--force", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"}, 30*time.Minute)
		}},
		{"Microsoft Store: Descargas y actualizaciones", store, "no es de Microsoft Store", func() (string, bool) {
			openURLAsUser("ms-windows-store://downloadsandupdates")
			if v, ok := waitUpdated(e, wg, it, msix, from, 90*time.Second); ok {
				it.Current = v
				return "Actualizado", true
			}
			return "", false
		}},
		{"Actualizador oficial del fabricante (" + vendorU.Name + ")", vendor != "", "este fabricante no tiene uno conocido", func() (string, bool) {
			e.Cmd("%s %s", filepath.Base(vendor), strings.Join(vendorU.Args, " "))
			e.SetSub("Actualizando con "+vendorU.Name, -1)
			_, _, _ = runExe(10*time.Minute, vendor, vendorU.Args...)
			if v, ok := waitUpdated(e, wg, it, msix, from, 90*time.Second); ok {
				it.Current = v
				return "Actualizado", true
			}
			return "", false
		}},
		{"Instalador oficial a la vista (síguelo; si te dice que algo está abierto, ciérralo y pulsa Reintentar)", !store && !BadDownload(res), "usa la misma descarga que ha fallado", func() (string, bool) {
			e.SetSub("Esperando a que termines el instalador de "+it.Name, -1)
			return wingetTry([]string{"upgrade", "--id", it.Arg, "--exact", "--interactive", "--accept-package-agreements", "--accept-source-agreements", "--include-unknown"}, 60*time.Minute)
		}},
		{"Abrir " + it.Name + " para que se actualice desde dentro", exe != "", "no se ha encontrado su ejecutable", func() (string, bool) {
			e.Cmd("Abrir %s", exe)
			if openAsUser(exe) != nil {
				return "", false
			}
			e.Log("info", "Si no se actualiza solo, búscalo en su menú (Ayuda → Buscar actualizaciones).")
			// no se hace esperar a nadie: si se actualiza en los próximos minutos, la lista se entera sola
			watchUpdated(e.Engine, it, msix, from)
			return "Abierto", true
		}},
	}
	n := len(pasos) + 1
	for i, p := range pasos {
		if !p.ok {
			e.Log("info", "Vía %d de %d · %s: no aplica (%s)", i+1, n, p.name, p.why)
			continue
		}
		e.Log("info", "Vía %d de %d · %s", i+1, n, p.name)
		if st, ok := p.run(); ok {
			return st, true
		}
	}
	// Último recurso: la web oficial del programa, para descargar la versión nueva a mano.
	e.SetSub("Buscando la web oficial de "+it.Name, -1)
	o, _, _ := runExe(60*time.Second, wg, "show", "--id", it.Arg, "--exact", "--accept-source-agreements", "--disable-interactivity")
	if u := ParseHomepage(o); u != "" {
		e.Log("info", "Vía %d de %d · Abrir la web oficial (%s) para descargar la versión %s a mano", n, n, u, it.Available)
		openURLAsUser(u)
		return "Abierto", true
	}
	e.Log("info", "Vía %d de %d · Web oficial: winget no la conoce", n, n)
	return "", false
}

// windowPIDs: procesos que tienen alguna ventana visible.
func windowPIDs() map[int]bool {
	m := map[int]bool{}
	cb := windows.NewCallback(func(h, _ uintptr) uintptr {
		if v, _, _ := pIsWindowVisible.Call(h); v != 0 {
			var pid uint32
			pGetWindowThreadProcessId.Call(h, uintptr(unsafe.Pointer(&pid)))
			m[int(pid)] = true
		}
		return 1
	})
	pEnumWindows.Call(cb, 0)
	return m
}

// splitServices separa los programas con ventana (se les puede pedir que se cierren con la X)
// de los procesos en segundo plano y servicios, que no se pueden «cerrar» y no deben bloquear:
// si el instalador los necesita parados, se paran los servicios y se vuelven a arrancar.
func splitServices(l []procInfo) (apps, bg []procInfo) {
	w := windowPIDs()
	for _, p := range l {
		if w[p.ID] {
			apps = append(apps, p)
		} else {
			bg = append(bg, p)
		}
	}
	return
}

// servicesOf: nombres de los servicios que corren en esos procesos.
func servicesOf(l []procInfo) []string {
	pids := map[uint32]bool{}
	for _, p := range l {
		pids[uint32(p.ID)] = true
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil
	}
	defer m.Disconnect()
	names, _ := m.ListServices()
	var out []string
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		st, err := s.Query()
		s.Close()
		if err == nil && st.ProcessId != 0 && pids[st.ProcessId] {
			out = append(out, n)
		}
	}
	return out
}

// stopServices para los servicios y devuelve los que estaban en marcha (para volver a arrancarlos).
func stopAppServices(e Con, names []string) []string {
	m, err := mgr.Connect()
	if err != nil {
		return nil
	}
	defer m.Disconnect()
	var stopped []string
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		e.Cmd("Parar el servicio %s", n)
		if _, err := s.Control(svc.Stop); err == nil {
			stopped = append(stopped, n)
			for t := 0; t < 30; t++ {
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		s.Close()
	}
	return stopped
}

func startAppServices(e Con, names []string) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	for _, n := range names {
		if s, err := m.OpenService(n); err == nil {
			if st, err := s.Query(); err == nil && st.State == svc.Stopped {
				e.Cmd("Arrancar de nuevo el servicio %s", n)
				_ = s.Start()
			}
			s.Close()
		}
	}
}
