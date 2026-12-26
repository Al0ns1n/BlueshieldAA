//go:build windows

package main

// Guardián anti-ransomware (BlueShieldAA.exe --guardian, tarea programada como SYSTEM).
// Vigila los documentos trampa, el cifrado masivo de documentos y las órdenes que el ransomware
// lanza antes de cifrar y, si detecta un ataque, pone el equipo en modo contención: congela al culpable, deja ejecutar
// solo Windows, corta la red y para los servicios que comparten el equipo. Todo solo en ESTE
// equipo: nunca toca carpetas de red, OneDrive ni otros equipos.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	guardTask    = `\BlueShieldAA\Guardian`
	fwRuleOut    = "BlueShieldAA-Contencion-Salida"
	fwRuleIn     = "BlueShieldAA-Contencion-Entrada"
	guardMutex   = `Global\BlueShieldAA-Guardian4`
	guardStaleAt = 12 * time.Second
)

var (
	ntdll             = windows.NewLazySystemDLL("ntdll.dll")
	pNtSuspendProcess = ntdll.NewProc("NtSuspendProcess")
	pNtResumeProcess  = ntdll.NewProc("NtResumeProcess")
	pWTSSendMessageW  = wtsapi32.NewProc("WTSSendMessageW")
)

// ---------- archivos del guardián (en ProgramData\BlueShieldAA\v4) ----------

type guardFiles struct{ dir string }

func (g guardFiles) p(n string) string { return filepath.Join(g.dir, n) }

func (g guardFiles) cfg() GuardConfig {
	c := DefaultGuardConfig()
	_ = readJSON(g.p("guardian.json"), &c)
	if c.Mode != "contener" {
		c.Mode = "simulacro"
	}
	return c
}
func (g guardFiles) saveCfg(c GuardConfig) error { return writeJSON(g.p("guardian.json"), c) }

func (g guardFiles) rt() GuardRuntime {
	var r GuardRuntime
	_ = readJSON(g.p("guardian-estado.json"), &r)
	// la señal de vida es la fecha del archivo: así no se reescribe entero cada pocos segundos
	if fi, err := os.Stat(g.p("guardian-estado.json")); err == nil && r.PID != 0 && fi.ModTime().After(r.Beat) {
		r.Beat = fi.ModTime()
	}
	return r
}
func (g guardFiles) saveRt(r GuardRuntime) { _ = writeJSON(g.p("guardian-estado.json"), r) }

func (g guardFiles) beat() {
	now := time.Now()
	_ = os.Chtimes(g.p("guardian-estado.json"), now, now)
}

func (g guardFiles) cont() Containment {
	var c Containment
	_ = readJSON(g.p("contencion.json"), &c)
	return c
}
func (g guardFiles) saveCont(c Containment) { _ = writeJSON(g.p("contencion.json"), c) }

func (g guardFiles) incidents() []GuardIncident {
	var l []GuardIncident
	_ = readJSON(g.p("guardian-incidentes.json"), &l)
	return l
}
func (g guardFiles) saveIncidents(l []GuardIncident) {
	if len(l) > 60 {
		l = l[:60]
	}
	_ = writeJSON(g.p("guardian-incidentes.json"), l)
}
func (g guardFiles) addIncident(i GuardIncident) {
	g.saveIncidents(append([]GuardIncident{i}, g.incidents()...))
}
func (g guardFiles) updateIncident(id string, f func(i *GuardIncident)) {
	l := g.incidents()
	for k := range l {
		if l[k].ID == id {
			f(&l[k])
		}
	}
	g.saveIncidents(l)
}

func (g guardFiles) scan() ScanState {
	var s ScanState
	_ = readJSON(g.p("guardian-analisis.json"), &s)
	return s
}

var glogMu sync.Mutex

func (g guardFiles) log(format string, a ...any) {
	glogMu.Lock()
	defer glogMu.Unlock()
	p := g.p("guardian.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
	f.Close()
}

func (g guardFiles) order(o GuardOrder) error {
	o.When = time.Now()
	return writeJSON(g.p(filepath.Join("ordenes", fmt.Sprintf("%d-%s.json", time.Now().UnixNano(), o.Cmd))), o)
}

func (g guardFiles) running() bool {
	r := g.rt()
	return !r.Beat.IsZero() && time.Since(r.Beat) < guardStaleAt
}

// ---------- procesos ----------

type gProc struct {
	PID, PPID int
	Name      string
	Path      string
	Start     time.Time
}

func snapProcs(withPath bool) []gProc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []gProc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		p := gProc{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Name: windows.UTF16ToString(e.ExeFile[:])}
		if withPath && p.PID > 4 {
			if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID); err == nil {
				buf := make([]uint16, 1024)
				n := uint32(len(buf))
				if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
					p.Path = windows.UTF16ToString(buf[:n])
				}
				var c, x, k, u windows.Filetime
				if windows.GetProcessTimes(h, &c, &x, &k, &u) == nil {
					p.Start = time.Unix(0, c.Nanoseconds())
				}
				windows.CloseHandle(h)
			}
		}
		out = append(out, p)
	}
	return out
}

func cmdLineOf(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	return procCmdLine(h)
}

func suspendPID(pid int) bool {
	h, err := windows.OpenProcess(0x0800 /*PROCESS_SUSPEND_RESUME*/, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	r, _, _ := pNtSuspendProcess.Call(uintptr(h))
	return r == 0
}

func resumePID(pid int) {
	if h, err := windows.OpenProcess(0x0800 /*PROCESS_SUSPEND_RESUME*/, false, uint32(pid)); err == nil {
		pNtResumeProcess.Call(uintptr(h))
		windows.CloseHandle(h)
	}
}

func isOurPath(path, installDir string) bool {
	if path == "" || installDir == "" {
		return false
	}
	return strings.HasPrefix(strings.ToLower(path), strings.ToLower(installDir)+`\`)
}

// ---------- aviso en pantalla a todas las sesiones ----------

func alertSessions(title, msg string) {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &info, &n) != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	sessions := unsafe.Slice(info, n)
	t := utf16.Encode([]rune(title))
	m := utf16.Encode([]rune(msg))
	t = append(t, 0)
	m = append(m, 0)
	for _, s := range sessions {
		if s.State != windows.WTSActive {
			continue
		}
		var resp uint32
		pWTSSendMessageW.Call(0, uintptr(s.SessionID), uintptr(unsafe.Pointer(&t[0])), uintptr((len(t)-1)*2),
			uintptr(unsafe.Pointer(&m[0])), uintptr((len(m)-1)*2), 0x10|0x1000|0x40000 /*ICONERROR|SYSTEMMODAL|TOPMOST*/, 0, uintptr(unsafe.Pointer(&resp)), 0)
	}
}

// ---------- documentos trampa ----------

func guardFolderList(cfg GuardConfig) (list []string, errs []string) {
	seen := map[string]bool{}
	add := func(p string, custom bool) {
		k := strings.ToLower(filepath.Clean(p))
		if seen[k] {
			return
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() {
			if custom {
				errs = append(errs, "No existe la carpeta "+p)
			}
			return
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return
		}
		if ok, why := FolderAllowed(p); !ok {
			if custom {
				errs = append(errs, p+": "+why)
			}
			return
		}
		seen[k] = true
		list = append(list, p)
	}
	sysDrive := strings.ToUpper(os.Getenv("SystemDrive"))
	if sysDrive == "" {
		sysDrive = "C:"
	}
	users := filepath.Join(sysDrive+`\`, "Users")
	if es, err := os.ReadDir(users); err == nil {
		for _, e := range es {
			n := strings.ToLower(e.Name())
			if !e.IsDir() || n == "public" || n == "default" || n == "default user" || n == "all users" || strings.HasPrefix(n, "defaultuser") || strings.Contains(n, ".adm") {
				continue
			}
			home := filepath.Join(users, e.Name())
			if _, err := os.Stat(filepath.Join(home, "NTUSER.DAT")); err != nil {
				continue
			}
			for _, sub := range []string{"Desktop", "Documents", "Pictures", "Downloads"} {
				add(filepath.Join(home, sub), false)
			}
		}
	}
	add(filepath.Join(users, "Public", "Documents"), false)
	for l := 'D'; l <= 'Z'; l++ {
		root := string(l) + `:\`
		if strings.EqualFold(string(l)+":", sysDrive) {
			continue
		}
		rp, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(rp) == windows.DRIVE_FIXED && !driveIsRemovable(l) {
			add(root, false)
		}
	}
	for _, c := range cfg.Custom {
		if len(c) > 1 && c[1] == ':' && driveIsRemovable(rune(c[0])) {
			errs = append(errs, c+": está en un disco USB o una tarjeta")
			continue
		}
		add(c, true)
	}
	return
}

func writeDecoy(path, marker string) (Decoy, error) {
	p16, _ := windows.UTF16PtrFromString(path)
	_ = windows.SetFileAttributes(p16, windows.FILE_ATTRIBUTE_NORMAL)
	if err := os.WriteFile(path, DecoyBytes(filepath.Base(path), marker), 0o644); err != nil {
		return Decoy{}, err
	}
	_ = windows.SetFileAttributes(p16, windows.FILE_ATTRIBUTE_HIDDEN)
	return decoyRecord(path)
}

func decoyRecord(path string) (Decoy, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Decoy{}, err
	}
	return Decoy{Path: path, Size: fi.Size(), MTime: fi.ModTime().UnixNano(), V: 2}, nil
}

func intact(d Decoy) bool {
	fi, err := os.Stat(d.Path)
	return err == nil && d.same(fi)
}

// isDecoyFile: ¿lo que hay en esa ruta es un señuelo nuestro, byte a byte?
func isDecoyFile(path, marker string) bool {
	want := DecoyBytes(filepath.Base(path), marker)
	got, err := readShared(path, len(want)+1)
	return err == nil && bytes.Equal(want, got)
}

// removeDecoys borra solo los que siguen como se dejaron: si alguien ha escrito algo suyo en uno,
// ese archivo no se toca.
func removeDecoys(l []Decoy, marker string) {
	for _, d := range l {
		if !intact(d) && !isDecoyFile(d.Path, marker) {
			continue
		}
		p16, _ := windows.UTF16PtrFromString(d.Path)
		_ = windows.SetFileAttributes(p16, windows.FILE_ATTRIBUTE_NORMAL)
		_ = os.Remove(d.Path)
	}
}

// seedDecoys pone o repone los señuelos. Conserva los intactos y nunca pisa un archivo del usuario
// (en broken están los señuelos que ha estropeado un ataque: esos sí se pueden volver a escribir).
func seedDecoys(cfg GuardConfig, rt *GuardRuntime, broken map[string]bool) {
	folders, errs := guardFolderList(cfg)
	keep := map[string]Decoy{}
	for _, d := range rt.Decoys {
		keep[strings.ToLower(d.Path)] = d
	}
	in := map[string]bool{}
	var out []Decoy
	put := func(folder, ext string) (string, error) {
		h := int(folderHash(cfg.Marker, folder+ext) % decoyVariants)
		for v := 0; v < decoyVariants; v++ {
			p := filepath.Join(folder, decoyName(cfg.Marker, ext, (h+v)%decoyVariants))
			k := strings.ToLower(p)
			if in[k] {
				continue
			}
			if d, ok := keep[k]; ok && d.V >= 2 && intact(d) {
				in[k] = true
				out = append(out, d)
				return filepath.Base(p), nil
			}
			if _, mine := keep[k]; !mine && !broken[k] && fileExists(p) {
				if !isDecoyFile(p, cfg.Marker) {
					continue // se llama igual, pero es de la persona: se prueba con otro nombre
				}
				if d, err := decoyRecord(p); err == nil {
					in[k] = true
					out = append(out, d)
					return filepath.Base(p), nil
				}
			}
			d, err := writeDecoy(p, cfg.Marker)
			if err != nil {
				return "", err
			}
			in[k] = true
			out = append(out, d)
			return filepath.Base(p), nil
		}
		return "", nil
	}
	rt.Folders = nil
	for _, f := range folders {
		gf := GuardFolder{Path: f, Names: []string{}}
		for _, ext := range decoyKinds {
			name, err := put(f, ext)
			if err != nil {
				errs = append(errs, "No se pudo poner un señuelo en "+f+": "+err.Error())
				break
			}
			if name != "" {
				gf.N++
				gf.Names = append(gf.Names, name)
			}
		}
		rt.Folders = append(rt.Folders, gf)
	}
	for _, s := range rt.Subs {
		k := -1
		for i := range rt.Folders {
			if underPath(s, rt.Folders[i].Path) && (k < 0 || len(rt.Folders[i].Path) > len(rt.Folders[k].Path)) {
				k = i
			}
		}
		if fi, err := os.Lstat(s); k < 0 || err != nil || !fi.IsDir() {
			continue
		}
		// uno de los que quedan los primeros de la carpeta
		if name, err := put(s, []string{".docx", ".xlsx", ".jpg"}[folderHash(cfg.Marker, s)%3]); err == nil && name != "" {
			rt.Folders[k].Subs++
		}
	}
	var gone []Decoy
	for k, d := range keep {
		if !in[k] {
			gone = append(gone, d)
		}
	}
	removeDecoys(gone, cfg.Marker)
	rt.Decoys, rt.Errors = out, errs
}

// underPath: ¿está p dentro de root?
func underPath(p, root string) bool {
	p, root = strings.ToLower(filepath.Clean(p)), strings.ToLower(filepath.Clean(root))
	return p == root || strings.HasPrefix(p, strings.TrimRight(root, `\`)+`\`)
}

// ---------- contención ----------

func netsh(args ...string) (string, error) {
	out, code, err := runExe(60*time.Second, filepath.Join(sysDir(), "netsh.exe"), args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("netsh terminó con código %d", code)
	}
	return out, err
}

func isolateNetwork(g guardFiles, c *Containment) {
	bk := g.p("cortafuegos-antes.wfw")
	if !c.Isolated {
		_ = os.Remove(bk)
		if _, err := netsh("advfirewall", "export", bk); err == nil {
			c.FwBackup = bk
		} else {
			c.Errors = append(c.Errors, "No se pudo guardar la configuración del cortafuegos: "+err.Error())
		}
	}
	_, _ = netsh("advfirewall", "set", "allprofiles", "state", "on")
	for _, r := range [][2]string{{fwRuleOut, "out"}, {fwRuleIn, "in"}} {
		_, _ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r[0])
		if _, err := netsh("advfirewall", "firewall", "add", "rule", "name="+r[0], "dir="+r[1], "action=block", "enable=yes", "profile=any", "remoteip=any"); err != nil {
			c.Errors = append(c.Errors, "No se pudo bloquear la red ("+r[1]+"): "+err.Error())
			continue
		}
		c.Isolated = true
	}
}

func restoreNetwork(g guardFiles, c *Containment) []string {
	var errs []string
	for _, r := range []string{fwRuleOut, fwRuleIn} {
		_, _ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r)
	}
	if c.FwBackup != "" {
		if _, err := os.Stat(c.FwBackup); err == nil {
			if _, err := netsh("advfirewall", "import", c.FwBackup); err != nil {
				errs = append(errs, "No se pudo restaurar el cortafuegos tal cual estaba (se han quitado los bloqueos): "+err.Error())
			}
		}
	}
	c.Isolated = false
	return errs
}

// servicesToStop: lista de servicios a parar (se usa también en simulacro).
func servicesToStop() (out []SvcState, why map[string]string) {
	why = map[string]string{}
	m, err := mgr.Connect()
	if err != nil {
		return nil, why
	}
	defer m.Disconnect()
	names, _ := m.ListServices()
	sysRoot := os.Getenv("SystemRoot")
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		st, err1 := s.Query()
		cf, err2 := s.Config()
		s.Close()
		if err1 != nil || err2 != nil {
			continue
		}
		running := st.State == svc.Running || st.State == svc.StartPending
		if !running && cf.StartType != mgr.StartAutomatic {
			continue
		}
		if cf.StartType == mgr.StartDisabled && !running {
			continue
		}
		exe := ServiceExe(cf.BinaryPathName, sysRoot)
		meta := FileMeta(exe)
		w := MustStopService(n, meta.Signed, meta.vendor())
		if w == "" || isOurPath(exe, filepath.Dir(selfExe())) {
			continue
		}
		why[n] = w
		out = append(out, SvcState{Name: n, Display: cf.DisplayName, StartType: cf.StartType, Running: running})
	}
	return
}

func stopServices(g guardFiles, c *Containment) {
	list, _ := servicesToStop()
	m, err := mgr.Connect()
	if err != nil {
		c.Errors = append(c.Errors, "No se pudo abrir el administrador de servicios: "+err.Error())
		return
	}
	defer m.Disconnect()
	done := map[string]bool{}
	for _, s := range c.Services {
		done[strings.ToLower(s.Name)] = true
	}
	var stop func(name string, rec SvcState, depth int)
	stop = func(name string, rec SvcState, depth int) {
		if done[strings.ToLower(name)] || depth > 4 {
			return
		}
		s, err := m.OpenService(name)
		if err != nil {
			return
		}
		defer s.Close()
		if rec.Name == "" { // servicio que depende de otro: se apunta para devolverlo igual
			cf, _ := s.Config()
			st, _ := s.Query()
			rec = SvcState{Name: name, Display: cf.DisplayName, StartType: cf.StartType, Running: st.State == svc.Running}
		}
		if deps, err := s.ListDependentServices(svc.Active); err == nil {
			for _, d := range deps {
				stop(d, SvcState{}, depth+1)
			}
		}
		done[strings.ToLower(name)] = true
		c.Services = append(c.Services, rec)
		if cf, err := s.Config(); err == nil && cf.StartType != mgr.StartDisabled {
			cf.StartType = mgr.StartDisabled
			_ = s.UpdateConfig(cf)
		}
		if st, err := s.Control(svc.Stop); err == nil {
			for i := 0; i < 40 && st.State != svc.Stopped; i++ {
				time.Sleep(250 * time.Millisecond)
				st, _ = s.Query()
			}
		}
	}
	for _, s := range list {
		stop(s.Name, s, 0)
	}
	g.log("Servicios parados: %d", len(c.Services))
}

func restoreServices(c *Containment) []string {
	var errs []string
	m, err := mgr.Connect()
	if err != nil {
		return []string{"No se pudo abrir el administrador de servicios: " + err.Error()}
	}
	defer m.Disconnect()
	for i := len(c.Services) - 1; i >= 0; i-- {
		r := c.Services[i]
		s, err := m.OpenService(r.Name)
		if err != nil {
			continue
		}
		if cf, err := s.Config(); err == nil {
			cf.StartType = r.StartType
			if err := s.UpdateConfig(cf); err != nil {
				errs = append(errs, "No se pudo devolver el inicio de "+r.Display+": "+err.Error())
			}
		}
		if r.Running {
			if err := s.Start(); err != nil && !strings.Contains(err.Error(), "already") {
				if st, e2 := s.Query(); e2 != nil || st.State != svc.Running {
					errs = append(errs, "No arrancó "+r.Display+" (arráncalo a mano o reinicia)")
				}
			}
		}
		s.Close()
	}
	c.Services = nil
	return errs
}

// releaseContainment quita la contención: red, servicios y bloqueo. La puede ejecutar el
// guardián (orden de la ventana), la ventana si el guardián no responde, o desbloquear.cmd.
func releaseContainment(g guardFiles, by string) []string {
	c := g.cont()
	if !c.Active {
		return nil
	}
	var errs []string
	// un programa firmado que se quedó congelado no se reanuda: se cierra (su archivo sigue en su sitio)
	for _, x := range c.Culprits {
		if x.Action == actFreeze && x.Suspended && samePID(x) {
			_ = KillPID(x.PID)
		}
	}
	if c.Isolated {
		errs = append(errs, restoreNetwork(g, &c)...)
	}
	errs = append(errs, restoreServices(&c)...)
	c.Active = false
	c.Released = time.Now()
	c.ReleasedBy = by
	g.saveCont(c)
	if c.Incident != "" {
		g.updateIncident(c.Incident, func(i *GuardIncident) { i.Resolved = true })
	}
	g.log("Contención quitada por %s. %s", by, strings.Join(errs, " | "))
	return errs
}

func human(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%d KB", b>>10)
}

func dedupeCulprits(l []Culprit) []Culprit {
	seen := map[int]bool{}
	var out []Culprit
	for _, c := range l {
		if c.PID == 0 || seen[c.PID] {
			continue
		}
		seen[c.PID] = true
		out = append(out, c)
	}
	return out
}

// lockdownPass: cierra todo lo que no es Windows (o, en simulacro, devuelve lo que cerraría).
func (gd *guardian) lockdownPass(dry bool) []string {
	procs := snapProcs(true)
	byPID := map[int]gProc{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	install := gd.cfg.InstallDir
	if install == "" {
		install = filepath.Dir(selfExe())
	}
	cfg := gd.cfg
	cfg.InstallDir = install
	// procesos «nuestros»: BlueShieldAA, desbloquear.cmd y lo que lancen
	for pid, st := range gd.ours {
		if p, ok := byPID[pid]; !ok || !p.Start.Equal(st) {
			delete(gd.ours, pid)
		}
	}
	isOurs := func(p gProc) bool {
		if isOurPath(p.Path, install) {
			return true
		}
		if strings.EqualFold(p.Name, "cmd.exe") && strings.Contains(strings.ToLower(cmdLineOf(p.PID)), strings.ToLower(install)+`\desbloquear.cmd`) {
			return true
		}
		return false
	}
	for range 3 { // hijos y nietos
		for _, p := range procs {
			if _, ok := gd.ours[p.PID]; ok {
				continue
			}
			if isOurs(p) {
				gd.ours[p.PID] = p.Start
				continue
			}
			if st, ok := gd.ours[p.PPID]; ok && !p.Start.Before(st) {
				gd.ours[p.PID] = p.Start
			}
		}
	}
	var out []string
	for _, p := range procs {
		if p.PID <= 4 || p.PID == gd.self {
			continue
		}
		key := fmt.Sprintf("%d|%d", p.PID, p.Start.UnixNano())
		why, ok := gd.lock[key]
		if !ok {
			_, us := gd.ours[p.PID]
			meta := FileMeta(p.Path)
			why = lockdownWhy(p.Name, p.Path, meta.Signed, meta.vendor(), &cfg, us)
			if !dry {
				gd.lock[key] = why
			}
		}
		if why == "" {
			continue
		}
		label := p.Name + " — " + why
		if dry {
			out = append(out, label)
			continue
		}
		if KillPID(p.PID) == nil {
			gd.cont.Killed = appendCap(gd.cont.Killed, time.Now().Format("15:04:05")+"  "+label+"  ("+p.Path+")", 300)
			out = append(out, label)
		}
	}
	if !dry && len(out) > 0 {
		gd.g.saveCont(gd.cont)
	}
	if len(gd.lock) > 5000 {
		gd.lock = map[string]string{}
	}
	return out
}

func appendCap(l []string, s string, n int) []string {
	l = append(l, s)
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return l
}

// reapply: tras reiniciar en contención se vuelve a cortar la red y a parar servicios.
func (gd *guardian) reapply() {
	if gd.cont.Isolated || gd.cfg.Isolate {
		isolateNetwork(gd.g, &gd.cont)
	}
	if gd.cfg.StopSvc {
		stopServices(gd.g, &gd.cont)
	}
	gd.g.saveCont(gd.cont)
	go alertSessions("BlueShieldAA · Equipo en contención", "Este equipo sigue en MODO CONTENCIÓN por un posible ransomware.\n\nSolo pueden ejecutarse programas de Windows y no hay red. Abre BlueShieldAA → Anti-ransomware para ver cómo liberarlo.")
}

func (gd *guardian) orders() {
	dir := gd.g.p("ordenes")
	es, err := os.ReadDir(dir)
	if err != nil || len(es) == 0 {
		return
	}
	done := false
	for _, e := range es {
		p := filepath.Join(dir, e.Name())
		var o GuardOrder
		err := readJSON(p, &o)
		_ = os.Remove(p)
		if err != nil || time.Since(o.When) > 10*time.Minute {
			continue
		}
		done = true
		switch o.Cmd {
		case "prueba":
			if len(gd.rt.Decoys) == 0 {
				continue
			}
			d := gd.rt.Decoys[0]
			// se busca un señuelo .txt para no estropear un documento
			for _, x := range gd.rt.Decoys {
				if strings.HasSuffix(strings.ToLower(x.Path), ".txt") {
					d = x
					break
				}
			}
			gd.testPath, gd.testAt = d.Path, time.Now()
			if f, err := os.OpenFile(d.Path, os.O_APPEND|os.O_WRONLY, 0); err == nil {
				f.Write([]byte("\r\n"))
				f.Close()
			}
		case "liberar":
			releaseContainment(gd.g, o.By)
			gd.cont = gd.g.cont()
			gd.lock = map[string]string{}
			gd.lastHit = time.Time{}
			gd.seed()
		case "resolver":
			gd.g.updateIncident(o.Arg, func(i *GuardIncident) { i.Resolved = true })
		case "resembrar":
			gd.loadCfg()
			gd.lastSub = time.Time{}
			gd.seed()
		}
	}
	if done {
		gd.g.saveRt(gd.rt)
	}
}

// ---------- registro de Windows (Visor de eventos → Aplicación) ----------

func writeEventLog(msg string) {
	src, _ := windows.UTF16PtrFromString(AppName)
	h, err := windows.RegisterEventSource(nil, src)
	if err != nil {
		return
	}
	defer windows.DeregisterEventSource(h)
	m, _ := windows.UTF16PtrFromString(msg)
	_ = windows.ReportEvent(h, windows.EVENTLOG_ERROR_TYPE, 0, 4100, 0, 1, 0, &m, nil)
}

// ---------- tarea programada ----------

func guardTaskXML(exe string) []byte {
	x := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Guardián anti-ransomware de BlueShieldAA (solo actúa en este equipo)</Description></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author"><Exec><Command>"` + xmlEsc(exe) + `"</Command><Arguments>--guardian</Arguments></Exec></Actions>
</Task>`
	u := utf16.Encode([]rune(strings.ReplaceAll(x, "\n", "\r\n")))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

func schtasks(args ...string) (string, int, error) {
	return runExe(30*time.Second, filepath.Join(sysDir(), "schtasks.exe"), args...)
}

func installGuardTask() error {
	exe := selfExe()
	tmp := filepath.Join(os.TempDir(), "bsaa-guardian.xml")
	if err := os.WriteFile(tmp, guardTaskXML(exe), 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	out, code, err := schtasks("/Create", "/TN", guardTask, "/XML", tmp, "/F")
	if err != nil || code != 0 {
		return fmt.Errorf("no se pudo crear la tarea del guardián: %s", strings.TrimSpace(out))
	}
	_, _, _ = schtasks("/Run", "/TN", guardTask)
	return nil
}

func removeGuardTask() {
	_, _, _ = schtasks("/End", "/TN", guardTask)
	_, _, _ = schtasks("/Delete", "/TN", guardTask, "/F")
}

// ---------- inicio automático nuevo desde el ataque (para liberar) ----------

func newPersistence(since time.Time) []string {
	since = since.Add(-15 * time.Minute)
	var out []string
	runKeys := []string{`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`}
	check := func(root registry.Key, rootName, path string) {
		k, err := registry.OpenKey(root, path, registry.READ)
		if err != nil {
			return
		}
		defer k.Close()
		st, err := k.Stat()
		if err != nil || st.ModTime().Before(since) {
			return
		}
		names, _ := k.ReadValueNames(0)
		for _, n := range names {
			v, _, _ := k.GetStringValue(n)
			out = append(out, rootName+`\`+path+` → `+n+": "+v)
		}
	}
	for _, p := range runKeys {
		check(registry.LOCAL_MACHINE, "HKLM", p)
	}
	if k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := k.ReadSubKeyNames(0)
		k.Close()
		for _, s := range sids {
			if strings.HasSuffix(s, "_Classes") {
				continue
			}
			for _, p := range runKeys[:2] {
				check(registry.USERS, `HKU\`+s, s+`\`+p)
			}
		}
	}
	walk := func(dir, label string, depth int) {
		var f func(d string, n int)
		f = func(d string, n int) {
			es, err := os.ReadDir(d)
			if err != nil {
				return
			}
			for _, e := range es {
				p := filepath.Join(d, e.Name())
				if e.IsDir() {
					if n < depth {
						f(p, n+1)
					}
					continue
				}
				if fi, err := e.Info(); err == nil && fi.ModTime().After(since) && !strings.EqualFold(e.Name(), "desktop.ini") {
					out = append(out, label+": "+p)
				}
			}
		}
		f(dir, 0)
	}
	walk(filepath.Join(os.Getenv("SystemRoot"), "System32", "Tasks"), "Tarea programada", 4)
	walk(filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\StartUp`), "Inicio (todos)", 0)
	users := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	if es, err := os.ReadDir(users); err == nil {
		for _, e := range es {
			walk(filepath.Join(users, e.Name(), `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`), "Inicio ("+e.Name()+")", 0)
		}
	}
	// servicios creados desde el ataque
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(0)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n, registry.READ)
			if err != nil {
				continue
			}
			st, err := sk.Stat()
			img, _, _ := sk.GetStringValue("ImagePath")
			typ, _, _ := sk.GetIntegerValue("Type")
			sk.Close()
			// Solo servicios de Windows (no controladores) con la clave recién creada y nada de Microsoft
			if err != nil || st.ModTime().Before(since) || img == "" || typ&0x30 == 0 {
				continue
			}
			if m := FileMeta(ServiceExe(img, os.Getenv("SystemRoot"))); m.Signed != "Microsoft" {
				out = append(out, "Servicio "+n+": "+img)
			}
		}
	}
	return out
}

// samePID: ¿sigue vivo ese mismo programa (mismo PID y misma ruta)?
func samePID(x Culprit) bool {
	if x.PID == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(x.PID))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 259 { // STILL_ACTIVE
		return false
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	return windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil && strings.EqualFold(windows.UTF16ToString(buf[:n]), x.Path)
}

// runningCulprits: culpables que siguen en marcha (los firmados que están congelados no cuentan:
// no pueden hacer nada y se cierran al liberar).
func runningCulprits(c Containment) []string {
	var out []string
	for _, x := range c.Culprits {
		if !(x.Action == actFreeze && x.Suspended) && samePID(x) {
			out = append(out, fmt.Sprintf("%s (PID %d)", x.Name, x.PID))
		}
	}
	return out
}

// ---------- análisis completo con Microsoft Defender ----------

var scanMu sync.Mutex

func startDefenderScan(g guardFiles) string {
	scanMu.Lock()
	defer scanMu.Unlock()
	if s := g.scan(); s.Running && time.Since(s.Start) < 8*time.Hour {
		return "Ya hay un análisis en marcha."
	}
	exe := filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")
	if _, err := os.Stat(exe); err != nil {
		return "No se encuentra Microsoft Defender en este equipo. Analízalo con tu antivirus y marca la casilla «Analizado con otro antivirus»."
	}
	st := ScanState{Running: true, Start: time.Now()}
	_ = writeJSON(g.p("guardian-analisis.json"), st)
	go func() {
		out, code, err := runExe(8*time.Hour, exe, "-Scan", "-ScanType", "2")
		st.Running, st.End, st.Code = false, time.Now(), code
		lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				st.Tail = appendCap(st.Tail, l, 12)
			}
		}
		switch {
		case err != nil && code == 0:
			st.Error = "El análisis no ha podido terminar: " + err.Error()
		case code == 0:
			st.OK = true
		case code == 2:
			st.OK = false
		default:
			st.Error = fmt.Sprintf("Microsoft Defender devolvió el código %d (¿está desactivado porque hay otro antivirus?).", code)
		}
		_ = writeJSON(g.p("guardian-analisis.json"), st)
		g.log("Análisis completo de Defender: código %d, sin amenazas %v", code, st.OK)
	}()
	return ""
}

// ---------- estado para la ventana ----------

func guardStatus(g guardFiles, portable bool) map[string]any {
	cfg := g.cfg()
	rt := g.rt()
	c := g.cont()
	inc := g.incidents()
	if inc == nil {
		inc = []GuardIncident{}
	}
	folders := rt.Folders
	if folders == nil {
		folders = []GuardFolder{}
	}
	task := !portable && guardTaskExists()
	out := map[string]any{
		"portable": portable, "enabled": cfg.Enabled, "mode": cfg.Mode, "isolate": cfg.Isolate, "stopSvc": cfg.StopSvc, "lockdown": cfg.Lockdown,
		"running": !rt.Beat.IsZero() && time.Since(rt.Beat) < guardStaleAt, "beat": rt.Beat, "guardVersion": rt.Version, "task": task,
		"decoys": len(rt.Decoys), "folders": folders, "custom": nzs(cfg.Custom), "errors": nzs(rt.Errors),
		"incidents": inc, "containment": c, "scan": g.scan(),
	}
	return out
}

// guardTaskExists mira el archivo de la tarea (sin lanzar schtasks cada vez).
func guardTaskExists() bool {
	_, err := os.Stat(filepath.Join(os.Getenv("SystemRoot"), "System32", "Tasks", "BlueShieldAA", "Guardian"))
	return err == nil
}

func resetTaskCache() {}

func nzs(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func guardChecks(g guardFiles, reviewed, externalAV bool) map[string]any {
	c := g.cont()
	if !c.Active {
		return map[string]any{"active": false}
	}
	newAttacks := 0
	for _, i := range g.incidents() {
		if i.Kind == "ataque" && i.When.After(c.Since.Add(30*time.Second)) {
			newAttacks++
		}
	}
	persist := newPersistence(c.Since)
	checks := ReleaseChecks(c, g.scan(), runningCulprits(c), persist, newAttacks, reviewed, externalAV)
	return map[string]any{"active": true, "checks": checks, "can": CanRelease(checks)}
}

// guardJSON es solo para depurar desde la consola.
func guardJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
