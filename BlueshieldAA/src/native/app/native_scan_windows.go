//go:build windows

package main

// 4.3: todos los análisis automáticos leen Windows directamente (registro, WMI, Visor de
// eventos, SCM, NetAPI) en vez de lanzar PowerShell oculto, que es lo que más hace sospechar
// a los antivirus de un programa sin firmar.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	nsCIM      = `root\cimv2`
	nsSecCtr   = `root\SecurityCenter2`
	nsDefender = `root\Microsoft\Windows\Defender`
	nsStorage  = `root\Microsoft\Windows\Storage`
	nsSMB      = `root\Microsoft\Windows\SMB`
	nsWMI      = `root\wmi`
	nsBitlock  = `root\cimv2\Security\MicrosoftVolumeEncryption`
	nsStdCIM   = `root\StandardCimv2`
)

// ---------- registro ----------

func regDW(root registry.Key, path, name string) *int {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return nil
	}
	n := int(v)
	return &n
}

func regStr(root registry.Key, path, name string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue(name)
	return v
}

func regExists(root registry.Key, path string) bool {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

func regSetDW(root registry.Key, path, name string, v uint32) error {
	k, _, err := registry.CreateKey(root, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return fmt.Errorf("no se pudo abrir %s: %v", path, err)
	}
	defer k.Close()
	if err := k.SetDWordValue(name, v); err != nil {
		return fmt.Errorf("no se pudo cambiar %s: %v", name, err)
	}
	return nil
}

func expandEnv(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if v, err := registry.ExpandString(s); err == nil {
		return v
	}
	return s
}

// ---------- seguridad ----------

func bp(b bool) *bool { return &b }
func ip(i int) *int   { return &i }

func secInfoNative() SecInfo {
	var s SecInfo
	// cada consulta va por su cuenta y a la vez (cada una rellena campos distintos)
	par(
		func() {
			if rows, err := wmiQuery(nsSecCtr, "SELECT displayName, productState FROM AntiVirusProduct"); err == nil {
				for _, r := range rows {
					s.AV = append(s.AV, struct {
						Name  string `json:"name"`
						State int    `json:"state"`
					}{toStr(r["displayName"]), int(toI64(r["productState"]))})
				}
			}
		},
		func() {
			rows, err := wmiQuery(nsDefender, "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, IsTamperProtected FROM MSFT_MpComputerStatus")
			if err != nil || len(rows) == 0 {
				return
			}
			r := rows[0]
			s.DefPresent = true
			s.DefEnabled = toBool(r["AntivirusEnabled"])
			s.DefRT = toBool(r["RealTimeProtectionEnabled"])
			s.DefSigAge = int(toI64(r["AntivirusSignatureAge"]))
			if r["IsTamperProtected"] != nil {
				s.DefTamper = bp(toBool(r["IsTamperProtected"]))
			}
			if pr, err := wmiQuery(nsDefender, "SELECT EnableControlledFolderAccess FROM MSFT_MpPreference"); err == nil && len(pr) > 0 {
				s.CFA = ip(int(toI64(pr[0]["EnableControlledFolderAccess"])))
			}
		},
		func() {
			if fw, err := firewallState(); err == nil {
				for _, p := range fwProfiles {
					s.FW = append(s.FW, struct {
						Name    string `json:"Name"`
						Enabled bool   `json:"Enabled"`
					}{p.name, fw[p.name]})
				}
			}
		},
		func() {
			if rows, err := wmiQuery(nsBitlock, "SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='"+os.Getenv("SystemDrive")+"'"); err == nil && len(rows) > 0 {
				s.BL = ip(int(toI64(rows[0]["ProtectionStatus"])))
			}
		},
		func() {
			if rows, err := wmiQuery(nsSMB, "SELECT EnableSMB1Protocol FROM MSFT_SmbServerConfiguration"); err == nil && len(rows) > 0 {
				s.SMB1 = bp(toBool(rows[0]["EnableSMB1Protocol"]))
			}
		},
		func() { s.PSv2 = optionalFeature("MicrosoftWindowsPowerShellV2Root") },
		func() {
			if g, ok := guestAccount(); ok {
				s.Guest = bp(!g.disabled)
			}
		},
	)
	const sys = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	s.LUA = regDW(registry.LOCAL_MACHINE, sys, "EnableLUA")
	s.Consent = regDW(registry.LOCAL_MACHINE, sys, "ConsentPromptBehaviorAdmin")
	s.RDPDeny = regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections")
	s.RDPNLA = regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication")
	if v := regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"); v != nil {
		s.SecureBoot = bp(*v == 1)
	}
	s.Reboot = wuRebootPending()
	s.WDigest = regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential")
	s.LLMNR = regDW(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast")
	s.PPL = regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL")
	s.AutoRun = regDW(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun")
	s.LMCompat = regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel")
	s.Edition = regStr(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "EditionID")
	return s
}

// Las características opcionales de Windows casi nunca cambian, pero preguntarlas es de lo más
// lento que hay (Windows las recorre todas aunque se pida una). El valor se guarda un día; se
// olvida en cuanto BlueShieldAA cambia una.
var featCache struct {
	sync.Mutex
	path string // la pone main
	m    map[string]featState
}

type featState struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

func optionalFeature(name string) string {
	featCache.Lock()
	if featCache.m == nil {
		featCache.m = map[string]featState{}
		if featCache.path != "" {
			_ = readJSON(featCache.path, &featCache.m)
		}
	}
	c, ok := featCache.m[name]
	featCache.Unlock()
	if ok && time.Since(c.At) < 24*time.Hour && time.Since(c.At) >= 0 {
		return c.State
	}
	st, err := optionalFeatureState(name)
	if err != nil {
		return c.State // no ha contestado: lo último que se supo
	}
	featCache.Lock()
	featCache.m[name] = featState{st, time.Now()}
	if featCache.path != "" {
		_ = writeJSON(featCache.path, featCache.m)
	}
	featCache.Unlock()
	return st
}

func forgetFeatures() {
	featCache.Lock()
	featCache.m = map[string]featState{}
	if featCache.path != "" {
		_ = os.Remove(featCache.path)
	}
	featCache.Unlock()
}

// optionalFeatureState: "Enabled", "Disabled" o "" si no existe.
func optionalFeatureState(name string) (string, error) {
	rows, err := wmiQuery(nsCIM, "SELECT InstallState FROM Win32_OptionalFeature WHERE Name='"+name+"'")
	if err != nil || len(rows) == 0 {
		return "", err
	}
	switch toI64(rows[0]["InstallState"]) {
	case 1:
		return "Enabled", nil
	case 2:
		return "Disabled", nil
	}
	return "", nil
}

// ---------- cuentas locales (NetAPI) ----------

var (
	netapi32                 = windows.NewLazySystemDLL("netapi32.dll")
	pNetUserEnum             = netapi32.NewProc("NetUserEnum")
	pNetUserSetInfo          = netapi32.NewProc("NetUserSetInfo")
	pNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
)

type userInfo20 struct {
	name, fullName, comment *uint16
	flags, userID           uint32
}

type guestInfo struct {
	name     string
	disabled bool
}

// guestAccount: la cuenta Invitado (RID 501), se llame como se llame en este idioma.
func guestAccount() (guestInfo, bool) {
	var buf *byte
	var read, total, resume uint32
	r, _, _ := pNetUserEnum.Call(0, 20, 2 /*FILTER_NORMAL_ACCOUNT*/, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if r != 0 || buf == nil {
		return guestInfo{}, false
	}
	defer windows.NetApiBufferFree(buf)
	l := unsafe.Slice((*userInfo20)(unsafe.Pointer(buf)), read)
	for _, u := range l {
		if u.userID == 501 {
			return guestInfo{name: windows.UTF16PtrToString(u.name), disabled: u.flags&0x2 != 0}, true
		}
	}
	return guestInfo{}, false
}

func disableGuest() error {
	g, ok := guestAccount()
	if !ok {
		return fmt.Errorf("no se encuentra la cuenta Invitado")
	}
	if g.disabled {
		return nil
	}
	var buf *byte
	var read, total, resume uint32
	pNetUserEnum.Call(0, 20, 2, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf == nil {
		return fmt.Errorf("no se pudo leer las cuentas")
	}
	defer windows.NetApiBufferFree(buf)
	var flags uint32
	for _, u := range unsafe.Slice((*userInfo20)(unsafe.Pointer(buf)), read) {
		if u.userID == 501 {
			flags = u.flags
		}
	}
	info := struct{ flags uint32 }{flags | 0x2} // USER_INFO_1008 · UF_ACCOUNTDISABLE
	name, _ := windows.UTF16PtrFromString(g.name)
	if r, _, _ := pNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(name)), 1008, uintptr(unsafe.Pointer(&info)), 0); r != 0 {
		return fmt.Errorf("Windows no dejó desactivar la cuenta Invitado (código %d)", r)
	}
	return nil
}

type lgMember2 struct {
	sid      *windows.SID
	sidUsage uint32
	name     *uint16
}

// localAdmins: miembros del grupo Administradores (S-1-5-32-544).
func localAdmins() []PersistEntry {
	sid, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return nil
	}
	grp, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil
	}
	g, _ := windows.UTF16PtrFromString(grp)
	var buf *byte
	var read, total, resume uint32
	r, _, _ := pNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(g)), 2, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if r != 0 || buf == nil {
		return nil
	}
	defer windows.NetApiBufferFree(buf)
	var out []PersistEntry
	for _, m := range unsafe.Slice((*lgMember2)(unsafe.Pointer(buf)), read) {
		s := ""
		if m.sid != nil {
			s = m.sid.String()
		}
		out = append(out, PersistEntry{Kind: "admin", Name: windows.UTF16PtrToString(m.name), Cmd: s})
	}
	return out
}

// ---------- intentos de inicio de sesión fallidos ----------

func failedLogonsNative() ([]FailedLogon, error) {
	evs, err := evtQuery("Security", xpEvents([]int{4625}, "", 24*time.Hour), 5000)
	if err != nil {
		return nil, err
	}
	g := map[string]*FailedLogon{}
	var order []string
	for _, e := range evs {
		k := e.Get("IpAddress") + "|" + e.Get("TargetUserName")
		f, ok := g[k]
		if !ok {
			f = &FailedLogon{IP: e.Get("IpAddress"), User: e.Get("TargetUserName")}
			g[k] = f
			order = append(order, k)
		}
		f.Count++
		if t := e.Time.Format("2006-01-02 15:04"); t > f.Last {
			f.Last = t
		}
	}
	out := []FailedLogon{}
	for _, k := range order {
		out = append(out, *g[k])
	}
	return out, nil
}

// ---------- hardware ----------

var diskMedia = map[int64]string{3: "HDD", 4: "SSD", 5: "SCM"}
var diskBus = map[int64]string{1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "1394", 5: "SSA", 6: "Fibre Channel", 7: "USB", 8: "RAID", 9: "iSCSI", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 15: "File Backed Virtual", 16: "Storage Spaces", 17: "NVMe"}
var diskHealth = map[int64]string{0: "Healthy", 1: "Warning", 2: "Unhealthy", 5: "Unknown"}

type physDisk struct {
	DiskHW
	Bus string
}

func physicalDisks() []physDisk {
	var rows, rr []WMIRow
	var err, err2 error
	par(
		func() {
			rows, err = wmiQuery(nsStorage, "SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus, Size FROM MSFT_PhysicalDisk")
		},
		func() {
			rr, err2 = wmiQuery(nsStorage, "SELECT DeviceId, Wear, Temperature, ReadErrorsUncorrected FROM MSFT_StorageReliabilityCounter")
		},
	)
	if err != nil {
		return nil
	}
	rel := map[string]WMIRow{}
	if err2 == nil {
		for _, r := range rr {
			rel[toStr(r["DeviceId"])] = r
		}
	}
	var out []physDisk
	for _, r := range rows {
		d := physDisk{DiskHW: DiskHW{Name: toStr(r["FriendlyName"]), Media: ternary(diskMedia[toI64(r["MediaType"])] != "", diskMedia[toI64(r["MediaType"])], "Unspecified"),
			Health: diskHealth[toI64(r["HealthStatus"])], Size: toI64(r["Size"])}, Bus: diskBus[toI64(r["BusType"])]}
		if c, ok := rel[toStr(r["DeviceId"])]; ok {
			if c["Wear"] != nil {
				d.Wear = ip(int(toI64(c["Wear"])))
			}
			if t := toI64(c["Temperature"]); t > 0 {
				d.Temp = ip(int(t))
			}
			if c["ReadErrorsUncorrected"] != nil {
				v := toI64(c["ReadErrorsUncorrected"])
				d.ReadErr = &v
			}
		}
		out = append(out, d)
	}
	return out
}

func hwInfoNative() HWInfo {
	var h HWInfo
	par(
		func() {
			for _, d := range physicalDisks() {
				h.Disks = append(h.Disks, d.DiskHW)
			}
		},
		func() {
			if s, err := wmiQuery(nsWMI, "SELECT DesignedCapacity FROM BatteryStaticData"); err == nil && len(s) > 0 {
				h.BatDesign = toI64(s[0]["DesignedCapacity"])
				if f, err := wmiQuery(nsWMI, "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity"); err == nil && len(f) > 0 {
					h.BatFull = toI64(f[0]["FullChargedCapacity"])
				}
			}
		},
	)
	root, _ := windows.UTF16PtrFromString(os.Getenv("SystemDrive") + `\`)
	var free, total, tfree uint64
	if windows.GetDiskFreeSpaceEx(root, &free, &total, &tfree) == nil {
		h.SysFree, h.SysSize = int64(tfree), int64(total)
	}
	return h
}

// ---------- Visor de eventos (últimos 7 días) ----------

func eventsNative() []EvGroup {
	week := 7 * 24 * time.Hour
	var system, application, defender, security []Evt
	// un recorrido por registro, y los cuatro registros a la vez
	par(
		func() { system = evtSystemWeek(week) },
		func() { application, _ = evtQuery("Application", xpEvents([]int{1000}, "", week), evGroupMax) },
		func() {
			defender, _ = evtQuery("Microsoft-Windows-Windows Defender/Operational", xpEvents([]int{1116, 1117}, "", week), 200)
		},
		func() { security, _ = evtQuery("Security", xpEvents([]int{1102}, "", week), evGroupMax) },
	)
	return GroupEvents(system, application, defender, security)
}

// ---------- inicio automático (para Cambios) ----------

var reTaskCmd = regexp.MustCompile(`(?s)<Exec>.*?<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?`)

func xmlUnesc(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(s)
}

// decodeTaskXML: las tareas se guardan en UTF-16 (a veces UTF-8).
func decodeTaskXML(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

func persistNative() []PersistEntry {
	var r []PersistEntry
	runVals := func(root registry.Key, path string) {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			return
		}
		defer k.Close()
		names, _ := k.ReadValueNames(0)
		sort.Strings(names)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			r = append(r, PersistEntry{Kind: "run", Name: n, Cmd: v})
		}
	}
	runVals(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
	runVals(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`)
	runVals(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`)
	if k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := k.ReadSubKeyNames(0)
		k.Close()
		reUser := regexp.MustCompile(`^S-1-5-21-[\d-]+$`)
		for _, s := range sids {
			if reUser.MatchString(s) {
				runVals(registry.USERS, s+`\Software\Microsoft\Windows\CurrentVersion\Run`)
			}
		}
	}
	if es, err := os.ReadDir(filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`)); err == nil {
		for _, e := range es {
			if !e.IsDir() {
				r = append(r, PersistEntry{Kind: "run", Name: e.Name(), Cmd: filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`, e.Name())})
			}
		}
	}
	run := r
	var taskL, svcL, admL []PersistEntry
	par(func() { taskL = persistTasks() }, func() { svcL = persistServices() }, func() { admL = localAdmins() })
	return append(append(append(run, taskL...), svcL...), admL...)
}

// persistTasks: tareas programadas que no son de Microsoft (o que lo parecen y son raras).
func persistTasks() []PersistEntry {
	var r []PersistEntry
	tasks := filepath.Join(os.Getenv("SystemRoot"), "System32", "Tasks")
	_ = filepath.WalkDir(tasks, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(tasks, p)
		if d.IsDir() {
			return nil
		}
		// las de Microsoft solo cuentan si apuntan a algo raro: el malware se esconde a menudo
		// en \Microsoft\Windows\… con un nombre que parece del sistema
		inMS := strings.HasPrefix(strings.ToLower(rel), `microsoft\`)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var acts []string
		for _, m := range reTaskCmd.FindAllStringSubmatch(decodeTaskXML(b), -1) {
			acts = append(acts, strings.TrimSpace(xmlUnesc(strings.TrimSpace(m[1]))+" "+xmlUnesc(strings.TrimSpace(m[2]))))
		}
		cmd := strings.Join(acts, " ; ")
		if inMS && !msTaskOdd(cmd) {
			return nil
		}
		r = append(r, PersistEntry{Kind: "task", Name: `\` + rel, Cmd: cmd})
		return nil
	})
	return r
}

// persistServices: servicios con inicio automático.
func persistServices() []PersistEntry {
	var r []PersistEntry
	if m, err := mgr.Connect(); err == nil {
		names, _ := m.ListServices()
		for _, n := range names {
			s, err := m.OpenService(n)
			if err != nil {
				continue
			}
			cf, err := s.Config()
			s.Close()
			if err == nil && cf.StartType == mgr.StartAutomatic {
				if cf.ServiceType&0x80 != 0 { // copia por usuario («cbdhsvc_7c1e7»): el sufijo cambia en cada inicio de sesión
					n = stripUserSvcSuffix(n)
				}
				r = append(r, PersistEntry{Kind: "service", Name: n, Cmd: expandEnv(cf.BinaryPathName)})
			}
		}
		m.Disconnect()
	}
	return r
}

// ---------- Windows Update ----------

const wuPendingCriteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"

// wuState: la última búsqueda en los servidores de Microsoft. Solo hay una en marcha a la vez y
// la comparten todos los que la necesitan (Actualizaciones, Amenazas en vivo…): antes cada uno
// lanzaba la suya, Windows las ponía en cola y tardaban el doble.
var wuState struct {
	sync.Mutex
	list      []wuUpdate
	at        time.Time // cuándo terminó la última búsqueda en línea que fue bien
	installed bool      // se ha instalado algo después
	fl        *wuFlight
}

type wuFlight struct {
	done chan struct{}
	l    []wuUpdate
	err  error
}

// wuOnline busca en los servidores de Microsoft (o espera a la búsqueda que ya esté en marcha).
func wuOnline() ([]wuUpdate, error) {
	wuState.Lock()
	f := wuState.fl
	if f == nil {
		f = &wuFlight{done: make(chan struct{})}
		wuState.fl = f
		go func() {
			f.l, f.err = wuSearch(wuPendingCriteria, true)
			wuState.Lock()
			wuState.fl = nil
			if f.err == nil {
				wuState.list, wuState.at, wuState.installed = f.l, time.Now(), false
			}
			wuState.Unlock()
			close(f.done)
		}()
	}
	wuState.Unlock()
	<-f.done
	return f.l, f.err
}

// wuRecent: lo último que se sabe si no es más viejo que maxAge.
func wuRecent(maxAge time.Duration) ([]wuUpdate, bool) {
	wuState.Lock()
	defer wuState.Unlock()
	if wuState.at.IsZero() || time.Since(wuState.at) > maxAge {
		return nil, false
	}
	return wuState.list, true
}

func wuInstalledSomething() { wuState.Lock(); wuState.installed = true; wuState.Unlock() }

// wuLocalEnough: ¿basta con lo que Windows tiene apuntado, sin volver a salir a Internet? Sí si
// se acaba de buscar, o si solo se quiere comprobar qué queda tras instalar.
func wuLocalEnough() bool {
	wuState.Lock()
	defer wuState.Unlock()
	age := time.Since(wuState.at)
	return !wuState.at.IsZero() && (age < 3*time.Minute || wuState.installed && age < 6*time.Hour)
}

// ---------- ficha del equipo (Diagnóstico y Hardware) ----------

var memTypes = map[int64]string{20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 29: "LPDDR3", 30: "LPDDR4", 34: "DDR5", 35: "LPDDR5"}

func hostInfoNative() map[string]any {
	o := map[string]any{"ready": true}
	var mu sync.Mutex
	set := func(k string, v any) { mu.Lock(); o[k] = v; mu.Unlock() }
	par(func() {
		if c, err := wmiQuery(nsCIM, "SELECT Name, MaxClockSpeed, NumberOfCores, NumberOfLogicalProcessors, L2CacheSize, L3CacheSize, VirtualizationFirmwareEnabled FROM Win32_Processor"); err == nil && len(c) > 0 {
			var cores, threads int64
			for _, x := range c {
				cores += toI64(x["NumberOfCores"])
				threads += toI64(x["NumberOfLogicalProcessors"])
			}
			set("cpu", toStr(c[0]["Name"]))
			set("baseMHz", float64(toI64(c[0]["MaxClockSpeed"])))
			set("cores", cores)
			set("threads", threads)
			set("sockets", len(c))
			set("l2", toI64(c[0]["L2CacheSize"]))
			set("l3", toI64(c[0]["L3CacheSize"]))
			set("virt", toBool(c[0]["VirtualizationFirmwareEnabled"]))
		}
	}, func() {
		if cs, err := wmiQuery(nsCIM, "SELECT Manufacturer, Model FROM Win32_ComputerSystem"); err == nil && len(cs) > 0 {
			set("board", strings.TrimSpace(toStr(cs[0]["Manufacturer"])+" "+toStr(cs[0]["Model"])))
		}
	}, func() {
		if os_, err := wmiQuery(nsCIM, "SELECT Caption, Version, LastBootUpTime FROM Win32_OperatingSystem"); err == nil && len(os_) > 0 {
			set("os", toStr(os_[0]["Caption"])+" ("+toStr(os_[0]["Version"])+")")
			if t := cimTime(os_[0]["LastBootUpTime"]); !t.IsZero() {
				set("boot", t.Format(time.RFC3339))
			}
		}
	}, func() {
		if pm, err := wmiQuery(nsCIM, "SELECT DeviceLocator, Capacity, ConfiguredClockSpeed, Manufacturer, PartNumber, SMBIOSMemoryType FROM Win32_PhysicalMemory"); err == nil {
			var mods []map[string]any
			for _, m := range pm {
				mods = append(mods, map[string]any{"bank": toStr(m["DeviceLocator"]), "size": toI64(m["Capacity"]), "speed": toI64(m["ConfiguredClockSpeed"]), "maker": toStr(m["Manufacturer"]), "part": toStr(m["PartNumber"])})
			}
			set("modules", mods)
			if len(pm) > 0 {
				set("memType", memTypes[toI64(pm[0]["SMBIOSMemoryType"])])
				set("memSpeed", toI64(pm[0]["ConfiguredClockSpeed"]))
			}
		}
	}, func() {
		if ma, err := wmiQuery(nsCIM, "SELECT MemoryDevices FROM Win32_PhysicalMemoryArray"); err == nil {
			var n int64
			for _, a := range ma {
				n += toI64(a["MemoryDevices"])
			}
			set("slots", n)
		}
	}, func() {
		if v, err := wmiQuery(nsCIM, "SELECT Name, DriverVersion FROM Win32_VideoController"); err == nil {
			var g []map[string]any
			for _, x := range v {
				g = append(g, map[string]any{"name": toStr(x["Name"]), "driver": toStr(x["DriverVersion"])})
			}
			set("gpus", g)
		}
	}, func() {
		var disks []map[string]any
		for _, d := range physicalDisks() {
			disks = append(disks, map[string]any{"name": d.Name, "media": d.Media, "bus": d.Bus, "health": d.Health, "size": d.Size})
		}
		set("disks", disks)
	}, func() {
		if n, err := wmiQuery(nsStdCIM, "SELECT Name, InterfaceDescription, Speed, MediaConnectState, HardwareInterface FROM MSFT_NetAdapter"); err == nil {
			var l []map[string]any
			for _, x := range n {
				if !toBool(x["HardwareInterface"]) || toI64(x["MediaConnectState"]) != 1 {
					continue
				}
				l = append(l, map[string]any{"name": toStr(x["Name"]), "desc": toStr(x["InterfaceDescription"]), "speed": linkSpeed(toI64(x["Speed"]))})
			}
			set("nics", l)
		}
	})
	return o
}

func linkSpeed(bps int64) string {
	switch {
	case bps <= 0:
		return ""
	case bps >= 1e9:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(bps)/1e9), ".0") + " Gbps"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(bps)/1e6), ".0") + " Mbps"
}

// ---------- inicios de sesión en este equipo (Mis cuentas) ----------

func logonsNative() ([]logonRow, int, map[string]int, error) {
	xp := "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 1209600000]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
	evs, err := evtQuery("Security", xp, 400)
	if err != nil {
		return nil, 0, nil, err
	}
	var rows []logonRow
	for _, e := range evs {
		u := e.Get("TargetUserName")
		lu := strings.ToUpper(u)
		if strings.HasPrefix(lu, "DWM-") || strings.HasPrefix(lu, "UMFD-") || lu == "SYSTEM" || strings.HasPrefix(lu, "ANONYMOUS") || strings.HasSuffix(u, "$") {
			continue
		}
		var ty int
		fmt.Sscan(e.Get("LogonType"), &ty)
		rows = append(rows, logonRow{T: e.Time.Format(time.RFC3339), U: e.Get("TargetDomainName") + `\` + u, Ty: ty, IP: e.Get("IpAddress"), WS: e.Get("WorkstationName")})
	}
	f, _ := evtQuery("Security", xpEvents([]int{4625}, "", 14*24*time.Hour), 2000)
	ips := map[string]int{}
	for _, e := range f {
		if v := e.Get("IpAddress"); v != "" && v != "-" {
			ips[v]++
		}
	}
	return rows, len(f), ips, nil
}

// ---------- papelera (sin VisualBasic ni PowerShell) ----------

var pSHFileOperationW = shell32.NewProc("SHFileOperationW")

type shFileOp struct {
	hwnd     uintptr
	wFunc    uint32
	pFrom    *uint16
	pTo      *uint16
	fFlags   uint16
	aborted  int32
	mappings uintptr
	title    *uint16
}

// recycleNative manda un archivo o carpeta a la papelera.
func recycleNative(p string) error {
	u := utf16.Encode([]rune(p))
	u = append(u, 0, 0) // doble nulo
	op := shFileOp{wFunc: 3 /*FO_DELETE*/, pFrom: &u[0], fFlags: 0x40 | 0x10 | 0x4 | 0x400 /*ALLOWUNDO|NOCONFIRMATION|SILENT|NOERRORUI*/}
	r, _, _ := pSHFileOperationW.Call(uintptr(unsafe.Pointer(&op)))
	if r != 0 {
		return fmt.Errorf("Windows no pudo enviarlo a la papelera (código %d)", r)
	}
	if op.aborted != 0 {
		return fmt.Errorf("se canceló")
	}
	return nil
}

// ---------- cerrar programas como si se pulsara la X ----------

var (
	pEnumWindows              = user32.NewProc("EnumWindows")
	pGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	pIsWindowVisible          = user32.NewProc("IsWindowVisible")
)

func closeWindowsOf(pids map[int]bool) {
	cb := windows.NewCallback(func(h, _ uintptr) uintptr {
		var pid uint32
		pGetWindowThreadProcessId.Call(h, uintptr(unsafe.Pointer(&pid)))
		if pids[int(pid)] {
			if v, _, _ := pIsWindowVisible.Call(h); v != 0 {
				pPostMessageW.Call(h, 0x0010 /*WM_CLOSE*/, 0, 0)
			}
		}
		return 1
	})
	pEnumWindows.Call(cb, 0)
}

func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}
