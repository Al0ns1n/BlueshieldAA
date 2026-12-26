//go:build windows

package main

// El bucle del guardián: qué mira, cuándo y qué hace cuando encuentra algo.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const (
	guardTick   = 100 * time.Millisecond // procesos nuevos
	guardStep   = 10 * time.Millisecond  // archivos por comprobar, solo cuando los hay
	guardIOKeep = 6                      // fotos de escritura en disco, una cada medio segundo
	subsEvery   = 6 * time.Hour          // cada cuánto se buscan subcarpetas nuevas con documentos
)

type gInfo struct {
	sysProc
	path string
	gen  uint32
	gone time.Time // cuándo terminó (se recuerda un minuto)
}

type guardian struct {
	g        guardFiles
	st       *Store
	cfg      GuardConfig
	cfgStamp string
	rt       GuardRuntime
	cont     Containment

	procs   gTable
	known   map[int]*gInfo
	gen     uint32
	started bool // ya hay una primera foto: lo que aparezca después es nuevo
	ring    []map[int]procIO

	mass    *MassDetector
	watches map[string]*folderWatch
	evc     chan watchMsg
	subc    chan subScan
	scanSub bool
	lastSub time.Time
	dmap    map[string]int // ruta del señuelo → posición en rt.Decoys
	pool    map[string]bool

	reseed    time.Time       // cuándo toca reponer señuelos
	broken    map[string]bool // señuelos estropeados por un ataque
	testPath  string
	testAt    time.Time
	lock      map[string]string // pid|inicio → "" permitido | motivo
	ours      map[int]time.Time
	self      int
	lastHit   time.Time // último ataque: durante 1 min no se repiten avisos (el cifrado sigue tocando señuelos)
	lastAviso time.Time
	lastLog   time.Time
	deaf      time.Time // tras parar un ataque se descartan los avisos atrasados (son del culpable ya parado)
	wanted    int       // carpetas que habría que vigilar
}

func selfExe() string { p, _ := os.Executable(); return p }

func runGuardian() {
	name, _ := windows.UTF16PtrFromString(guardMutex)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil || windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
		return // ya hay un guardián en marcha
	}
	defer windows.CloseHandle(h)
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(48 << 20)
	rulesErr := LoadRules(filepath.Join(filepath.Dir(selfExe()), "reglas-analisis.json"))
	dir, portable := dataDir()
	if portable {
		return
	}
	_ = os.MkdirAll(filepath.Join(dir, "ordenes"), 0o755)
	gd := &guardian{g: guardFiles{dir}, st: NewStore(dir), known: map[int]*gInfo{}, lock: map[string]string{}, ours: map[int]time.Time{}, self: os.Getpid(),
		watches: map[string]*folderWatch{}, evc: make(chan watchMsg, 256), subc: make(chan subScan, 1), dmap: map[string]int{}, broken: map[string]bool{}}
	gd.mass = NewMassDetector(headOf, fileExists)
	if rulesErr != nil {
		gd.g.log("Falta reglas-analisis.json: no se reconocerán las órdenes previas al cifrado (%v)", rulesErr)
	}
	defer func() {
		if r := recover(); r != nil {
			gd.g.log("FALLO del guardián: %v\r\n%s", r, debug.Stack())
			os.Exit(2) // la tarea programada lo vuelve a arrancar
		}
	}()
	gd.run()
}

func (gd *guardian) run() {
	g := gd.g
	gd.loadCfg()
	gd.rt = g.rt()
	gd.cont = g.cont()
	g.log("Guardián %s en marcha (modo %s)", AppVersion, gd.cfg.Mode)
	gd.scanProcs()
	gd.pushIO()
	if gd.cont.Active && !gd.cont.Simulated {
		g.log("El equipo sigue en contención desde %s: se vuelve a aplicar", gd.cont.Since.Format("02/01 15:04"))
		gd.reapply()
	}
	if gd.cfg.Enabled {
		// Señuelos dañados con el guardián parado (p. ej. cifrado en modo seguro o con el equipo apagado)
		if ev := CheckDecoys(gd.rt.Decoys, gd.cfg.Marker, true); IsAttack(ev) {
			gd.respond("Documentos trampa dañados mientras el guardián estaba parado", ev, nil)
		}
		gd.seed()
	}
	gd.rt.PID, gd.rt.Version, gd.rt.Beat = gd.self, AppVersion, time.Now()
	g.saveRt(gd.rt)
	tick := time.NewTicker(guardTick)
	defer tick.Stop()
	step := time.NewTimer(time.Hour)
	stepOn := false
	n := 0
	for {
		select {
		case m := <-gd.evc:
			gd.onChanges(m)
		case r := <-gd.subc:
			gd.scanSub, gd.lastSub = false, time.Now()
			if gd.cfg.Enabled {
				gd.cleanLoose(r.named)
				if strings.Join(r.subs, "|") != strings.Join(gd.rt.Subs, "|") {
					gd.rt.Subs = r.subs
					gd.seed()
				}
			}
		case <-step.C:
			stepOn = false
			gd.massStep()
		case <-tick.C:
			n++
			if !gd.onTick(n) {
				return
			}
		}
		if len(gd.mass.pend) > 0 && !stepOn {
			step.Reset(guardStep)
			stepOn = true
		}
	}
}

// onTick: lo periódico. Devuelve false cuando el guardián tiene que terminar.
func (gd *guardian) onTick(n int) bool {
	fresh := gd.scanProcs()
	contained := gd.cont.Active && !gd.cont.Simulated && gd.cfg.Lockdown
	if contained && (fresh || n%10 == 0) {
		gd.lockdownPass(false)
	}
	if n%5 == 0 {
		gd.pushIO()
		gd.orders()
	}
	if gd.cfg.Enabled {
		// con la vigilancia de carpetas en marcha esto es solo un repaso por si acaso
		if n%50 == 0 || (n%5 == 0 && !gd.watching()) {
			gd.checkDecoys(nil, false)
		}
		if !gd.reseed.IsZero() && time.Now().After(gd.reseed) {
			gd.seed()
		}
		if !gd.scanSub && n > 200 && time.Since(gd.lastSub) > subsEvery {
			gd.scanSub = true
			go gd.findSubs(append([]GuardFolder{}, gd.rt.Folders...), gd.pool)
		}
	}
	if n%20 == 0 {
		was, custom := gd.cfg.Enabled, strings.Join(gd.cfg.Custom, "|")
		if gd.loadCfg() {
			if !gd.cfg.Enabled && was {
				gd.g.log("Protección desactivada: se quitan los señuelos")
				gd.unwatch()
				loose := scanSubs(gd.rt.Folders, gd.pool).named
				removeDecoys(gd.rt.Decoys, gd.cfg.Marker)
				gd.dmap = map[string]int{}
				gd.cleanLoose(loose)
				gd.rt.Decoys, gd.rt.Folders, gd.rt.Subs = nil, nil, nil
				gd.g.saveRt(gd.rt)
			}
			if gd.cfg.Enabled && (!was || custom != strings.Join(gd.cfg.Custom, "|")) {
				gd.lastSub = time.Time{}
				gd.seed()
			}
		}
		if !gd.cfg.Enabled && !gd.cont.Active {
			gd.g.log("Guardián parado (protección desactivada)")
			return false
		}
	}
	if n%50 == 0 {
		gd.g.beat()
	}
	if n%6000 == 0 && gd.cfg.Enabled { // 10 min: usuarios o discos nuevos, señuelos que falten
		gd.seed()
	}
	return true
}

// loadCfg relee la configuración solo si el archivo ha cambiado.
func (gd *guardian) loadCfg() bool {
	stamp := ""
	if fi, err := os.Stat(gd.g.p("guardian.json")); err == nil {
		stamp = fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
	}
	if stamp == gd.cfgStamp && stamp != "" {
		return false
	}
	gd.cfgStamp, gd.cfg = stamp, gd.g.cfg()
	gd.pool = decoyPool(gd.cfg.Marker)
	return true
}

// ---------- señuelos y vigilancia ----------

func (gd *guardian) seed() {
	gd.reseed = time.Time{}
	seedDecoys(gd.cfg, &gd.rt, gd.broken)
	gd.broken = map[string]bool{}
	gd.index()
	gd.watch()
	gd.g.saveRt(gd.rt)
}

func (gd *guardian) index() {
	gd.dmap = make(map[string]int, len(gd.rt.Decoys))
	for i, d := range gd.rt.Decoys {
		gd.dmap[strings.ToLower(d.Path)] = i
	}
}

// watch pone a Windows a avisar de los cambios en cada carpeta principal (y todo lo que cuelga).
func (gd *guardian) watch() {
	want := map[string]string{}
	for _, f := range gd.rt.Folders {
		inside := false
		for _, o := range gd.rt.Folders {
			if o.Path != f.Path && underPath(f.Path, o.Path) {
				inside = true
			}
		}
		if !inside {
			want[strings.ToLower(f.Path)] = f.Path
		}
	}
	for k, w := range gd.watches {
		if want[k] == "" || w.dead.Load() {
			w.stop()
			delete(gd.watches, k)
		}
	}
	for k, p := range want {
		if gd.watches[k] == nil {
			w, err := newFolderWatch(p, gd.evc)
			if err != nil {
				gd.g.log("No se pueden vigilar al instante los cambios de %s: se revisará cada medio segundo (%v)", p, err)
				continue
			}
			gd.watches[k] = w
		}
	}
	gd.rt.Watch = len(gd.watches)
	gd.wanted = len(want)
}

func (gd *guardian) watching() bool {
	for _, w := range gd.watches {
		if w.dead.Load() {
			if gd.reseed.IsZero() {
				gd.reseed = time.Now().Add(5 * time.Second) // se intenta recuperar
			}
			return false
		}
	}
	return len(gd.watches) >= gd.wanted
}

func (gd *guardian) unwatch() {
	for k, w := range gd.watches {
		w.stop()
		delete(gd.watches, k)
	}
	gd.rt.Watch, gd.wanted = 0, 0
	gd.mass.Reset()
}

type subScan struct{ subs, named []string }

func scanSubs(folders []GuardFolder, pool map[string]bool) (r subScan) {
	seen := map[string]bool{}
	for _, f := range folders {
		l, named := pickSubfolders(f.Path, subsPerRoot, pool)
		for _, s := range l {
			if k := strings.ToLower(s); len(r.subs) < subsTotal && !seen[k] {
				seen[k] = true
				r.subs = append(r.subs, s)
			}
		}
		r.named = append(r.named, named...)
	}
	return
}

func (gd *guardian) findSubs(folders []GuardFolder, pool map[string]bool) {
	var r subScan
	defer func() {
		_ = recover()
		gd.subc <- r
	}()
	r = scanSubs(folders, pool)
}

// cleanLoose borra los señuelos que se han quedado sueltos (por ejemplo, dentro de una carpeta que
// se ha movido o copiado): solo si son nuestros byte a byte y no están en la lista.
func (gd *guardian) cleanLoose(named []string) {
	var l []Decoy
	for _, p := range named {
		if _, ok := gd.dmap[strings.ToLower(p)]; !ok && isDecoyFile(p, gd.cfg.Marker) {
			l = append(l, Decoy{Path: p})
		}
	}
	removeDecoys(l, gd.cfg.Marker)
}

func (gd *guardian) onChanges(m watchMsg) {
	if !gd.cfg.Enabled || time.Now().Before(gd.deaf) {
		return
	}
	if m.lost {
		gd.checkDecoys(nil, true)
	}
	now := time.Now()
	var hit []int
	seen := map[int]bool{}
	for _, e := range m.ev {
		mine := false
		for _, p := range []string{e.Path, e.Old} {
			if p == "" {
				continue
			}
			if i, ok := gd.dmap[strings.ToLower(p)]; ok {
				mine = true
				if !seen[i] {
					seen[i] = true
					hit = append(hit, i)
				}
			}
		}
		if mine || (e.Act == fsRemoved && gd.pool[strings.ToLower(winBase(e.Path))]) {
			continue
		}
		gd.mass.Feed(e, now)
	}
	if len(hit) > 0 {
		gd.checkDecoys(hit, true)
	}
}

func (gd *guardian) massStep() {
	if !gd.cfg.Enabled {
		gd.mass.Reset()
		return
	}
	if hit, why, ev := gd.mass.Step(time.Now()); hit {
		gd.mass.Reset()
		gd.attack(why, ev, nil)
	}
}

// checkDecoys mira los señuelos indicados (nil = todos; deep = leyendo también su contenido).
func (gd *guardian) checkDecoys(which []int, deep bool) {
	if !gd.cfg.Enabled || len(gd.rt.Decoys) == 0 {
		return
	}
	var ev []DecoyEvent
	if which == nil {
		ev = CheckDecoys(gd.rt.Decoys, gd.cfg.Marker, deep)
	} else {
		for _, i := range which {
			if i < len(gd.rt.Decoys) {
				ev = append(ev, CheckDecoys(gd.rt.Decoys[i:i+1], gd.cfg.Marker, true)...)
			}
		}
	}
	if len(ev) == 0 {
		return
	}
	now := time.Now()
	// ¿es la prueba pedida desde la ventana?
	if gd.testPath != "" {
		for k, e := range ev {
			if strings.EqualFold(e.Path, gd.testPath) {
				ev = append(ev[:k:k], ev[k+1:]...)
				gd.testPath = ""
				if d, err := writeDecoy(e.Path, gd.cfg.Marker); err == nil { // se deja como estaba
					gd.rt.Decoys[gd.dmap[strings.ToLower(e.Path)]] = d
					gd.g.saveRt(gd.rt)
				}
				gd.simulate("prueba", "Prueba de la protección pedida desde BlueShieldAA", []DecoyEvent{e}, nil, gd.testAt)
				break
			}
		}
		if len(ev) == 0 {
			return
		}
	}
	// los que ya no están como se dejaron salen de la lista hasta que se repongan. No se reponen al
	// momento: si alguien está borrando la carpeta, volver a poner el archivo se lo impediría.
	gd.drop(ev)
	if IsAttack(ev) {
		gd.reseed = now.Add(5 * time.Second)
		gd.attack("Documentos trampa cifrados, modificados o renombrados", ev, nil)
		return
	}
	gd.reseed = now.Add(time.Minute)
	for _, e := range ev {
		if e.Kind == "movido" { // se ha borrado o movido la carpeta entera: es normal
			if soon := now.Add(2*time.Minute - subsEvery); gd.lastSub.After(soon) {
				gd.lastSub = soon // en un par de minutos se vuelve a mirar qué carpetas hay
			}
			continue
		}
		if e.Kind == "borrado" {
			gd.mass.DecoyGone(now)
		}
		gd.g.log("Señuelo %s sin señales de cifrado: %s", e.Kind, e.Path)
		if now.Sub(gd.lastAviso) > 10*time.Minute {
			gd.lastAviso = now
			gd.g.addIncident(GuardIncident{ID: randID(), When: now, Kind: "aviso", Reason: "Se ha " + e.Kind + " un documento trampa, pero sin señales de cifrado: puede haber sido una persona o un programa que ordena archivos.", Files: []string{e.Path}, NewNames: nonEmpty(e.NewName)})
		}
	}
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func (gd *guardian) drop(ev []DecoyEvent) {
	bad := map[string]bool{}
	if len(ev) == 0 {
		return
	}
	for _, e := range ev {
		bad[strings.ToLower(e.Path)] = true
		if !e.Soft {
			gd.broken[strings.ToLower(e.Path)] = true
		}
	}
	var l []Decoy
	for _, d := range gd.rt.Decoys {
		if !bad[strings.ToLower(d.Path)] {
			l = append(l, d)
		}
	}
	gd.rt.Decoys = l
	gd.index()
	gd.g.saveRt(gd.rt)
}

// ---------- procesos ----------

// scanProcs mira los procesos nuevos y corta las órdenes previas al cifrado. Devuelve si hay nuevos.
func (gd *guardian) scanProcs() bool {
	gd.gen++
	var fresh []*gInfo
	ok := gd.procs.each(func(p *windows.SYSTEM_PROCESS_INFORMATION) {
		pid := int(p.UniqueProcessID)
		if k := gd.known[pid]; k != nil && k.Start == p.CreateTime {
			k.Write, k.gen = uint64(p.WriteTransferCount), gd.gen
			return
		}
		x := &gInfo{sysProc: procOf(p), gen: gd.gen}
		gd.known[pid] = x
		if gd.started && pid > 4 && pid != gd.self {
			fresh = append(fresh, x)
		}
	})
	if !ok {
		return false
	}
	for _, x := range fresh {
		x.path = gd.pathOf(x.PID)
	}
	now := time.Now()
	for pid, k := range gd.known {
		if k.gen == gd.gen {
			continue
		}
		if k.gone.IsZero() {
			k.gone = now
		} else if now.Sub(k.gone) > time.Minute {
			delete(gd.known, pid)
		}
	}
	gd.started = true
	for _, p := range fresh {
		if RansomTool(p.Name) {
			gd.checkCommand(p)
		}
	}
	return len(fresh) > 0
}

// pushIO guarda cuánto ha escrito cada programa: comparando fotos se sabe quién escribía.
func (gd *guardian) pushIO() {
	m := make(map[int]procIO, len(gd.known))
	for pid, k := range gd.known {
		if k.gone.IsZero() {
			m[pid] = procIO{Name: k.Name, Start: k.Start, Write: k.Write}
		}
	}
	gd.ring = append(gd.ring, m)
	if len(gd.ring) > guardIOKeep {
		gd.ring = append([]map[int]procIO{}, gd.ring[len(gd.ring)-guardIOKeep:]...)
	}
}

func (gd *guardian) pathOf(pid int) string {
	if k := gd.known[pid]; k != nil && k.path != "" {
		return k.path
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	p := windows.UTF16ToString(buf[:n])
	if k := gd.known[pid]; k != nil {
		k.path = p
	}
	return p
}

// checkCommand: órdenes que el ransomware lanza antes de cifrar. Se cortan siempre.
func (gd *guardian) checkCommand(p *gInfo) {
	cmd := cmdLineOf(p.PID)
	k := RansomCommand(cmd)
	if k == "" {
		return
	}
	suspendPID(p.PID)
	_ = KillPID(p.PID)
	// ¿quién la ha lanzado? se sube por los padres hasta el primer programa que no es de Microsoft
	var cul []Culprit
	chain := []string{p.Name}
	cur := p
	for i := 0; i < 6; i++ {
		par := gd.known[cur.PPID]
		if par == nil || par.PID <= 4 || par.Start > cur.Start {
			break
		}
		path := gd.pathOf(par.PID)
		if isOurPath(path, gd.cfg.InstallDir) {
			break
		}
		meta := FileMeta(path)
		if meta.Signed != "Microsoft" {
			cul = append(cul, Culprit{PID: par.PID, Name: par.Name, Path: path, Cmd: cmdLineOf(par.PID), Why: "lanzó «" + k + "»", Action: CulpritAction(par.Name, meta.Signed, meta.vendor())})
			break
		}
		if !inList(par.Name, "contencion_bloquear") {
			break // explorer, services…: no se sube más
		}
		chain = append(chain, par.Name)
		cur = par
	}
	if len(cul) > 0 && cul[0].Action != "" {
		gd.attack("Orden típica de ransomware antes de cifrar: «"+k+"» ("+strings.Join(chain, " ← ")+")", []DecoyEvent{{Path: cmd, Kind: "orden"}}, cul)
		return
	}
	gd.g.addIncident(GuardIncident{ID: randID(), When: time.Now(), Kind: "orden", Reason: "Se ha cortado una orden que borra las copias de seguridad de Windows: «" + k + "». La lanzó un programa de Microsoft o de confianza (quizá alguien a mano), así que no se pone el equipo en contención.", Files: []string{cmd}})
	gd.g.log("Orden cortada (sin culpable fuera de Microsoft): %s", cmd)
	go alertSessions("BlueShieldAA", "Se ha bloqueado una orden que borra las copias de seguridad de Windows:\n\n"+cmd+"\n\nSi no la has lanzado tú, abre BlueShieldAA → Anti-ransomware.")
}

// writers: los programas que más han escrito en los últimos 3 segundos (también los que acaban de
// terminar). No incluye a Windows por dentro ni a BlueShieldAA.
func (gd *guardian) writers() []writerCand {
	gd.scanProcs()
	now := map[int]procIO{}
	for pid, k := range gd.known {
		if pid > 4 && pid != gd.self && (k.gone.IsZero() || time.Since(k.gone) < 5*time.Second) {
			now[pid] = procIO{Name: k.Name, Start: k.Start, Write: k.Write}
		}
	}
	var old map[int]procIO
	if len(gd.ring) > 0 {
		old = gd.ring[0]
	}
	l := rankWriters(now, old, 256<<10)
	if len(l) > 16 {
		l = l[:16]
	}
	return l
}

// freeze congela al instante a los que están escribiendo, antes de pararse a mirar firmas. A los
// inocentes se los reanuda en cuanto se sabe quién ha sido (décimas de segundo).
func (gd *guardian) freeze(l []writerCand) map[int]bool {
	out := map[int]bool{}
	for _, c := range l {
		path := gd.pathOf(c.PID)
		if len(out) >= 6 {
			break
		}
		if path == "" || inSystemDir(path) && !inList(filepath.Base(path), "contencion_bloquear") || isOurPath(path, gd.cfg.InstallDir) || gd.known[c.PID] == nil || !gd.known[c.PID].gone.IsZero() {
			continue
		}
		if suspendPID(c.PID) {
			out[c.PID] = true
		}
	}
	return out
}

// findCulprits: quién estaba escribiendo. Con guess, si nadie destaca, se señalan los programas sin
// firma recién arrancados desde carpetas de usuario.
func (gd *guardian) findCulprits(l []writerCand, guess bool) []Culprit {
	var sus []suspect
	for _, c := range l {
		k := gd.known[c.PID]
		path := gd.pathOf(c.PID)
		if k == nil || path == "" || isOurPath(path, gd.cfg.InstallDir) {
			continue
		}
		meta := FileMeta(path)
		act := CulpritAction(k.Name, meta.Signed, meta.vendor())
		if act == "" {
			continue
		}
		sus = append(sus, suspect{Culprit{PID: c.PID, Name: k.Name, Path: path, Cmd: cmdLineOf(c.PID), Action: act, Why: fmt.Sprintf("escribió %s en disco justo en el momento del ataque", human(int64(c.Delta)))}, c.Delta})
	}
	if out := selectCulprits(sus); len(out) > 0 {
		return out
	}
	if !guess {
		return nil
	}
	var out []Culprit
	for pid, k := range gd.known {
		if pid <= 4 || pid == gd.self || time.Since(ftTime(k.Start)) > 15*time.Minute || len(out) >= 3 {
			continue
		}
		path := gd.pathOf(pid)
		if path == "" || isOurPath(path, gd.cfg.InstallDir) || !hasAny(strings.ToLower(path), `\appdata\`, `\temp\`, `\downloads\`, `\desktop\`, `\documents\`, `\users\public\`, `\programdata\`) {
			continue
		}
		if m := FileMeta(path); m.Signed != "Microsoft" && m.Signed != "Firmado" {
			out = append(out, Culprit{PID: pid, Name: k.Name, Path: path, Cmd: cmdLineOf(pid), Action: actQuarantine, Why: "programa sin firma arrancado hace poco desde una carpeta de usuario"})
		}
	}
	if len(out) > 1 { // no se sabe cuál ha sido: se cierran todos, pero no se toca ningún archivo
		for i := range out {
			out[i].Action = actClose
		}
	}
	return out
}

// ---------- respuesta ----------

func (gd *guardian) attack(reason string, ev []DecoyEvent, hint []Culprit) {
	if time.Since(gd.lastHit) < time.Minute {
		if time.Since(gd.lastLog) > 5*time.Second {
			gd.lastLog = time.Now()
			gd.g.log("Sigue el ataque tras el aviso: %s · %s", reason, ev[0].Path)
		}
		if gd.cont.Active && !gd.cont.Simulated && gd.cfg.Mode == "contener" {
			// quedaba alguien más: ahora solo con pruebas (nada de «el más sospechoso»)
			if len(gd.hunt(hint, false)) > 0 {
				gd.finish()
			}
			gd.settle()
			gd.g.saveCont(gd.cont)
			if gd.cfg.Lockdown {
				gd.lockdownPass(false)
			}
		}
		return
	}
	gd.lastHit = time.Now()
	gd.respond(reason, ev, hint)
}

// settle vacía los avisos que se han acumulado mientras se paraba el ataque.
func (gd *guardian) settle() {
	for {
		select {
		case <-gd.evc:
			continue
		default:
		}
		break
	}
	gd.mass.Reset()
	gd.drop(CheckDecoys(gd.rt.Decoys, gd.cfg.Marker, true)) // las que dañó antes de pararlo
	gd.deaf = time.Now().Add(400 * time.Millisecond)
}

// hunt congela primero y pregunta después; devuelve los culpables, ya parados y apuntados.
func (gd *guardian) hunt(hint []Culprit, guess bool) []Culprit {
	for i := range hint {
		hint[i].Suspended = suspendPID(hint[i].PID)
	}
	l := gd.writers()
	frozen := gd.freeze(l)
	cul := dedupeCulprits(append(append([]Culprit{}, hint...), gd.findCulprits(l, guess && len(hint) == 0)...))
	for i := range cul {
		if frozen[cul[i].PID] {
			cul[i].Suspended = true
			delete(frozen, cul[i].PID)
		} else if !cul[i].Suspended {
			cul[i].Suspended = suspendPID(cul[i].PID)
		}
	}
	for pid := range frozen {
		resumePID(pid) // no era él
	}
	gd.cont.Culprits = dedupeCulprits(append(gd.cont.Culprits, cul...))
	return cul
}

// respond: hay un ataque. En simulacro solo se avisa y se apunta lo que se haría.
func (gd *guardian) respond(reason string, ev []DecoyEvent, hint []Culprit) {
	t0 := time.Now()
	g := gd.g
	if gd.cfg.Mode != "contener" {
		gd.simulate("ataque", reason, ev, dedupeCulprits(append(hint, gd.findCulprits(gd.writers(), len(hint) == 0)...)), t0)
		return
	}
	inc := GuardIncident{ID: randID(), When: t0, Kind: "ataque", Reason: reason, Contained: true}
	if !gd.cont.Active {
		gd.cont = Containment{Active: true, Since: t0, Reason: reason, Incident: inc.ID}
	}
	// 1) congelar al culpable al instante
	cul := gd.hunt(hint, true)
	inc.Culprits = cul
	for _, e := range ev {
		inc.Files = append(inc.Files, e.Path)
		if e.NewName != "" {
			inc.NewNames = append(inc.NewNames, e.NewName)
		}
	}
	stopped := time.Since(t0)
	g.saveCont(gd.cont)
	// 2) solo Windows: primera pasada del bloqueo ya
	if gd.cfg.Lockdown {
		gd.lockdownPass(false)
	}
	// 3) aviso en pantalla (sin esperar)
	did := "- Se ha detenido el programa sospechoso.\n"
	if len(cul) == 0 {
		did = "- No se ha identificado un programa concreto.\n"
	}
	if gd.cfg.Lockdown {
		did += "- Solo pueden ejecutarse programas de Windows.\n"
	}
	if gd.cfg.Isolate {
		did += "- El equipo está desconectado de la red.\n"
	}
	go alertSessions("BlueShieldAA · Posible ransomware", "Se ha detectado un posible ataque de ransomware y el equipo está en MODO CONTENCIÓN:\n\n"+did+
		"\nNo apagues el equipo ni conectes discos o USB. Abre BlueShieldAA → Anti-ransomware para ver qué hacer.")
	// 4) cortar la red y parar los servicios que comparten el equipo
	if gd.cfg.Isolate {
		isolateNetwork(g, &gd.cont)
		inc.Isolated = gd.cont.Isolated
	}
	if gd.cfg.StopSvc {
		stopServices(g, &gd.cont)
	}
	// 5) detener del todo y, si no tiene firma, guardar el ejecutable en cuarentena
	gd.finish()
	gd.settle()
	inc.Culprits = gd.cont.Culprits
	inc.Ms = int(time.Since(t0).Milliseconds())
	g.saveCont(gd.cont)
	g.addIncident(inc)
	g.log("ATAQUE: %s · culpables %d (parados en %d ms) · aislado %v · servicios %d · %d ms en total", reason, len(cul), stopped.Milliseconds(), gd.cont.Isolated, len(gd.cont.Services), inc.Ms)
	writeEventLog("Posible ransomware: " + reason + ". El equipo está en modo contención.")
}

// finish cierra a los culpables. Solo va a la cuarentena el archivo de un programa sin firma: los
// firmados y las herramientas de Windows se detienen, pero su archivo no se toca.
func (gd *guardian) finish() {
	for i := range gd.cont.Culprits {
		x := &gd.cont.Culprits[i]
		if x.Quarantined || x.Path == "" {
			continue
		}
		if x.Action == actFreeze && x.Suspended {
			continue // se queda congelado (si el bloqueo está activado, ya se ha cerrado)
		}
		if samePID(*x) {
			_ = KillPID(x.PID)
		}
		if x.Action != actQuarantine || inSystemDir(x.Path) {
			continue
		}
		msg := ""
		for try := 0; try < 6; try++ { // Windows tarda un momento en soltar el archivo
			time.Sleep(100 * time.Millisecond)
			if msg = Quarantine(gd.st, x.Path, nil); msg == "" {
				break
			}
		}
		if msg == "" {
			x.Quarantined = true
			if l := QuarantineList(gd.st); len(l) > 0 {
				x.QID = l[0].ID
			}
		} else {
			gd.cont.Errors = append(gd.cont.Errors, x.Name+": "+msg)
		}
	}
}

// simulate: modo simulacro y «Probar ahora». No se toca nada.
func (gd *guardian) simulate(kind, reason string, ev []DecoyEvent, cul []Culprit, since time.Time) {
	inc := GuardIncident{ID: randID(), When: time.Now(), Kind: kind, Reason: reason, Simulated: true, Culprits: cul, Ms: int(time.Since(since).Milliseconds())}
	for _, e := range ev {
		inc.Files = append(inc.Files, e.Path)
		if e.NewName != "" {
			inc.NewNames = append(inc.NewNames, e.NewName)
		}
	}
	title, msg := "BlueShieldAA · Prueba superada", "El guardián ha detectado el cambio en el documento trampa en "+fmt.Sprint(inc.Ms)+" ms.\n\nEs solo una prueba: no se ha detenido nada ni se ha cortado la red. En BlueShieldAA → Anti-ransomware verás lo que habría hecho."
	if kind != "prueba" {
		title, msg = "BlueShieldAA · Posible ransomware (simulacro)", "Se ha detectado un posible ataque de ransomware:\n"+reason+".\n\nLa protección está en MODO SIMULACRO: solo se avisa, NO se ha detenido nada. Si no has sido tú, apaga el equipo ahora. Abre BlueShieldAA → Anti-ransomware para ver qué ha pasado."
	}
	go alertSessions(title, msg)
	inc.WouldKill = gd.lockdownPass(true)
	svcs, _ := servicesToStop()
	for _, s := range svcs {
		inc.WouldStop = append(inc.WouldStop, s.Display)
	}
	gd.g.addIncident(inc)
	gd.g.log("SIMULACRO (%s): %s · cerraría %d programas y pararía %d servicios", kind, reason, len(inc.WouldKill), len(inc.WouldStop))
}
