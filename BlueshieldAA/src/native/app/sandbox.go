package main

// Análisis dinámico en Windows Sandbox: interpretación del informe (portable, con tests).

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
)

type SBProc struct {
	PID  int     `json:"pid"`
	PPID int     `json:"ppid"`
	Name string  `json:"name"`
	Cmd  string  `json:"cmd"`
	Path string  `json:"path"`
	T    float64 `json:"t"`
	// rellenado por BuildDynamic
	Depth int    `json:"depth"`
	Flag  string `json:"flag"` // "", "esperado", "ruido", "sospechoso", "peligroso"
	Why   string `json:"why,omitempty"`
}

type SBFile struct {
	P    string `json:"p"`
	S    int64  `json:"s"`
	Flag string `json:"flag,omitempty"`
}

type SBReport struct {
	Name    string   `json:"name"`
	Seconds int      `json:"seconds"`
	Opened  bool     `json:"opened"`
	OpenErr string   `json:"openErr"`
	Procs   []SBProc `json:"procs"`
	Files   []SBFile `json:"files"`
	RunNew  []struct {
		K string `json:"k"`
		V string `json:"v"`
	} `json:"runNew"`
	TasksNew      []string `json:"tasksNew"`
	SvcNew        []string `json:"svcNew"`
	Startup       []string `json:"startup"`
	DecoysChanged int      `json:"decoysChanged"`
	DecoysDeleted int      `json:"decoysDeleted"`
	DecoysTotal   int      `json:"decoysTotal"`
	NewInDocs     []string `json:"newInDocs"`
	Defender      []string `json:"defender"`
	Shots         int      `json:"shots"`
	Conns         []SBConn `json:"conns"`
	DNS           []SBDNS  `json:"dns"`
	Events        []SBEvt  `json:"events"`
	SvcChanged    []SBSvc  `json:"svcChanged"`
}

// SBConn: una conexión de red que intentó un proceso (el entorno no tiene red: no sale).
type SBConn struct {
	Src    string  `json:"src"` // registro (cortafuegos de Windows) | tabla (vista en directo)
	Proto  string  `json:"proto"`
	PID    int     `json:"pid"`
	App    string  `json:"app,omitempty"`
	Proc   string  `json:"proc"`
	Remote string  `json:"remote"`
	RPort  int     `json:"rport"`
	LPort  int     `json:"lport"`
	Dir    string  `json:"dir,omitempty"`
	State  string  `json:"state"`
	T      float64 `json:"t"`
	Mine   bool    `json:"mine"`
	Flag   string  `json:"flag,omitempty"`
}

// SBDNS: un nombre de servidor que alguien buscó (adónde quería conectarse).
type SBDNS struct {
	Name   string  `json:"name"`
	PID    int     `json:"pid"`
	Proc   string  `json:"proc"`
	T      float64 `json:"t"`
	Status string  `json:"status,omitempty"`
	Result string  `json:"result,omitempty"`
	Mine   bool    `json:"mine"`
	Flag   string  `json:"flag,omitempty"`
}

// SBEvt: algo apuntado en los registros de Windows durante la prueba.
type SBEvt struct {
	T    float64 `json:"t"`
	Log  string  `json:"log"`
	ID   int     `json:"id"`
	Msg  string  `json:"msg"`
	PID  int     `json:"pid,omitempty"`
	Flag string  `json:"flag,omitempty"`
}

type SBSvc struct {
	Name    string `json:"name"`
	Display string `json:"display"`
	Before  string `json:"before"`
	After   string `json:"after"`
}

// SBResult: lo que ve la interfaz.
type SBResult struct {
	Verdict  string    `json:"verdict"` // "Limpio", "Sospechoso", "Peligroso", "No concluyente"
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
	Procs    []SBProc  `json:"procs"` // árbol ya ordenado (Depth = sangría)
	Files    []SBFile  `json:"files"`
	Persist  []string  `json:"persist"`
	Decoys   string    `json:"decoys"`
	Viewer   string    `json:"viewer"`
	Conns    []SBConn  `json:"conns"`
	DNS      []SBDNS   `json:"dns"`
	Events   []SBEvt   `json:"events"`
	Services []SBSvc   `json:"services"`
}

func ParseSBReport(b []byte) (SBReport, error) {
	var r SBReport
	b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
	err := json.Unmarshal(b, &r)
	return r, err
}

// visores esperables al abrir cada tipo de archivo en un Windows limpio
func expectedViewers(ext string) []string {
	switch ext {
	case ".pdf", ".htm", ".html", ".svg", ".xml", ".mht":
		return []string{"msedge.exe"}
	case ".txt", ".log", ".csv", ".ps1", ".psm1", ".py", ".ini", ".json", ".md":
		return []string{"notepad.exe"}
	case ".js", ".jse", ".vbs", ".vbe", ".wsf":
		return []string{"wscript.exe"}
	case ".hta":
		return []string{"mshta.exe"}
	case ".bat", ".cmd":
		return []string{"cmd.exe"}
	case ".msi":
		return []string{"msiexec.exe"}
	case ".zip", ".iso", ".img", ".vhd":
		return []string{"explorer.exe"}
	case ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp":
		return []string{"photos.exe", "microsoft.photos.exe", "mspaint.exe"}
	}
	return nil
}

func inList(name, key string) bool {
	n := strings.ToLower(name)
	for _, x := range rule(key) {
		if n == x {
			return true
		}
	}
	return false
}

// BuildDynamic convierte el informe del entorno aislado en hallazgos y un veredicto.
func BuildDynamic(rep SBReport, kind string) SBResult {
	res := SBResult{Findings: []Finding{}}
	ext := strings.ToLower(filepath.Ext(rep.Name))
	sample := strings.ToLower(rep.Name)
	expected := expectedViewers(ext)
	add := func(level string, pts int, title, detail string) {
		res.Findings = append(res.Findings, Finding{Level: level, Points: pts, Title: title, Detail: detail})
	}

	// --- procesos ---
	byPID := map[int]*SBProc{}
	for i := range rep.Procs {
		byPID[rep.Procs[i].PID] = &rep.Procs[i]
	}
	isExpected := func(n string) bool {
		n = strings.ToLower(n)
		if n == sample {
			return true
		}
		for _, x := range expected {
			if n == x {
				return true
			}
		}
		return false
	}
	// procesos que vienen del archivo: él mismo y todo lo que lanza (hijos, nietos…)
	tree := map[int]bool{}
	for _, p := range rep.Procs {
		if strings.EqualFold(p.Name, rep.Name) || isExpected(p.Name) {
			tree[p.PID] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for _, p := range rep.Procs {
			if !tree[p.PID] && tree[p.PPID] && p.PPID != p.PID {
				tree[p.PID] = true
				changed = true
			}
		}
	}
	viewerSeen := ""
	susp, bad := 0, 0
	var cmdText []string
	for i := range rep.Procs {
		p := &rep.Procs[i]
		name := strings.ToLower(p.Name)
		lp := strings.ToLower(p.Path)
		switch {
		case isExpected(name):
			p.Flag = "esperado"
			if viewerSeen == "" {
				viewerSeen = p.Name
			}
		case inList(name, "sandbox_lolbins"):
			p.Flag, p.Why = "sospechoso", "Herramienta de Windows que el malware usa para ejecutar órdenes"
			susp++
			cmdText = append(cmdText, p.Cmd)
		case lp != "" && hasAny(lp, `\appdata\`, `\temp\`, `\users\public\`, `\programdata\`) && !hasAnyR(lp, "sandbox_ruta_ruido"):
			p.Flag, p.Why = "peligroso", "Programa que acaba de aparecer en una carpeta de usuario o temporal y se ha ejecutado"
			bad++
		case inList(name, "sandbox_ruido"):
			p.Flag = "ruido"
		case !tree[p.PID]:
			p.Flag = "ruido" // lo lanza Windows por su cuenta, no el archivo
		default:
			if ext == ".exe" || ext == ".msi" || ext == ".lnk" || ext == ".scr" {
				p.Flag = "esperado" // un instalador lanza sus propios procesos
			} else {
				p.Flag, p.Why = "sospechoso", "Proceso que no es normal al abrir este tipo de archivo"
				susp++
			}
		}
	}
	// la cmd que acompaña a un .bat es lo esperado, pero lo que lanza no
	if len(cmdText) > 0 {
		tmp := &FAResult{Findings: []Finding{}}
		analyzeCode(tmp, strings.Join(cmdText, "\n"), "script", ".cmd")
		for _, f := range tmp.Findings {
			if f.Points >= 20 {
				add(f.Level, f.Points, f.Title+" (visto en el entorno aislado)", f.Detail)
			}
		}
	}
	if bad > 0 {
		add("danger", 60, "Crea y ejecuta programas nuevos", fmt.Sprintf("Durante la prueba se ejecutaron %d programa(s) que acababan de aparecer en carpetas de usuario o temporales. Es lo que hace un «dropper».", bad))
	}
	if susp > 0 {
		add(ternary(susp >= 2, "danger", "warn"), ternary(susp >= 2, 45, 25), "Lanza herramientas de Windows", fmt.Sprintf("Al abrirlo se ejecutaron %d proceso(s) que un documento normal no necesita (consola, PowerShell, scripts…). Mira el árbol de procesos.", susp))
	}

	// --- archivos ---
	exeNew := 0
	for _, f := range rep.Files {
		lp := strings.ToLower(f.P)
		if hasAnyR(lp, "sandbox_ruta_ruido") {
			continue
		}
		fl := ""
		for _, x := range exeExts {
			if strings.HasSuffix(lp, x) || strings.HasSuffix(lp, ".dll") {
				fl = "ejecutable"
				exeNew++
				break
			}
		}
		res.Files = append(res.Files, SBFile{P: f.P, S: f.S, Flag: fl})
	}
	if exeNew > 0 {
		add("danger", 40, "Deja programas o scripts en el equipo", fmt.Sprintf("Ha creado %d archivo(s) ejecutable(s) (.exe, .dll, scripts…). Un documento normal no hace esto.", exeNew))
	}

	// --- persistencia ---
	for _, r := range rep.RunNew {
		res.Persist = append(res.Persist, "Inicio automático: "+r.K+" = "+r.V)
	}
	for _, t := range rep.TasksNew {
		res.Persist = append(res.Persist, "Tarea programada: "+t)
	}
	for _, s := range rep.SvcNew {
		res.Persist = append(res.Persist, "Servicio: "+s)
	}
	for _, s := range rep.Startup {
		res.Persist = append(res.Persist, "Carpeta de inicio: "+s)
	}
	if len(res.Persist) > 0 && ext != ".msi" && ext != ".exe" {
		add("danger", 50, "Se instala para arrancar con Windows", "Ha creado una entrada de inicio automático, una tarea programada o un servicio para volver a ejecutarse.")
	} else if len(res.Persist) > 0 {
		add("info", 5, "Deja algo que arranca con Windows", "Es normal en un instalador; comprueba que es del programa que esperas.")
	}

	// --- señuelos (ransomware) ---
	touched := rep.DecoysChanged + rep.DecoysDeleted
	if rep.DecoysTotal > 0 {
		res.Decoys = fmt.Sprintf("%d de %d documentos de prueba modificados o borrados", touched, rep.DecoysTotal)
	}
	if touched >= 3 {
		add("danger", 95, "Cifra o destruye documentos (ransomware)", fmt.Sprintf("De %d documentos de prueba que había en Documentos e Imágenes, %d se han modificado y %d se han borrado.", rep.DecoysTotal, rep.DecoysChanged, rep.DecoysDeleted))
	} else if touched > 0 {
		add("warn", 25, "Toca documentos del usuario", fmt.Sprintf("Ha modificado o borrado %d documento(s) de prueba.", touched))
	}
	for _, n := range rep.NewInDocs {
		if hasAny(strings.ToLower(n), "readme", "decrypt", "recover", "restore", "how_to", "rescate", ".hta") {
			add("danger", 60, "Deja una nota de rescate", "Ha creado «"+n+"» junto a los documentos.")
			break
		}
	}
	for _, d := range rep.Defender {
		add("danger", 70, "Microsoft Defender lo ha detenido en el entorno aislado", d)
	}

	// --- red, servicios y registros de Windows ---
	sbNetwork(&rep, &res, add)

	// --- árbol de procesos (ordenado por padre) ---
	children := map[int][]*SBProc{}
	var roots []*SBProc
	for i := range rep.Procs {
		p := &rep.Procs[i]
		if _, ok := byPID[p.PPID]; ok && p.PPID != p.PID {
			children[p.PPID] = append(children[p.PPID], p)
		} else {
			roots = append(roots, p)
		}
	}
	var walk func(p *SBProc, d int)
	seen := map[int]bool{}
	walk = func(p *SBProc, d int) {
		if seen[p.PID] || d > 12 {
			return
		}
		seen[p.PID] = true
		p.Depth = d
		res.Procs = append(res.Procs, *p)
		kids := children[p.PID]
		sort.Slice(kids, func(a, b int) bool { return kids[a].T < kids[b].T })
		for _, k := range kids {
			walk(k, d+1)
		}
	}
	sort.Slice(roots, func(a, b int) bool { return roots[a].T < roots[b].T })
	for _, r := range roots {
		walk(r, 0)
	}
	// sin ruido de Windows en el árbol, salvo que tenga hijos interesantes
	clean := res.Procs[:0]
	for _, p := range res.Procs {
		if p.Flag != "ruido" {
			clean = append(clean, p)
		}
	}
	res.Procs = clean
	res.Viewer = viewerSeen

	// --- veredicto ---
	score := 0
	for _, f := range res.Findings {
		score += f.Points
	}
	switch {
	case score >= 60:
		res.Verdict = "Peligroso"
		res.Summary = "En el entorno aislado ha hecho cosas propias de malware."
	case score >= 25:
		res.Verdict = "Sospechoso"
		res.Summary = "En el entorno aislado ha hecho algo poco habitual. Revisa el detalle."
	case !rep.Opened || (viewerSeen == "" && len(expected) > 0):
		res.Verdict = "No concluyente"
		res.Summary = "No se ha podido abrir de forma normal en el entorno aislado" + ternary(rep.OpenErr != "", " ("+sbFirstLine(rep.OpenErr)+")", "") + ternary(kind == "office-zip" || kind == "office-ole", ". Windows Sandbox no trae Office, así que las macros no se pueden ejecutar allí.", ".")
	default:
		res.Verdict = "Limpio"
		res.Summary = fmt.Sprintf("Se abrió%s y durante %d s no hizo nada sospechoso: no lanzó otros programas, no dejó ejecutables, no se instaló para arrancar con Windows y no tocó los documentos de prueba.", ternary(viewerSeen != "", " con "+viewerSeen, ""), rep.Seconds)
		add("ok", 0, "Sin comportamiento malicioso", res.Summary)
	}
	sort.SliceStable(res.Findings, func(a, b int) bool { return levelRank(res.Findings[a].Level) < levelRank(res.Findings[b].Level) })
	return res
}

func sbFirstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i > 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// CombineVerdict junta el análisis estático y el dinámico (el dinámico es la prueba real).
func CombineVerdict(r *FAResult, d SBResult) {
	staticDanger := false
	for _, f := range r.Findings {
		if f.Level == "danger" && f.Points >= 30 {
			staticDanger = true
		}
	}
	for _, f := range d.Findings {
		if f.Points > 0 {
			f.Title = "Entorno aislado: " + f.Title
			r.Findings = append(r.Findings, f)
		}
	}
	switch d.Verdict {
	case "Limpio":
		r.add("ok", 0, "Probado en el entorno aislado: sin comportamiento malicioso", d.Summary)
		if !staticDanger && !r.KnownBad {
			// lo estático solo eran indicios (JavaScript, macros…) y la prueba real no muestra nada
			r.finish()
			if r.Score > 15 {
				r.Score = 15
			}
			r.Verdict = "Sin señales de peligro"
			return
		}
	}
	r.finish()
}

// dominios que el propio Windows consulta en cualquier entorno recién arrancado
var sbWinDomains = []string{"microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com", "live.com",
	"bing.com", "msn.com", "office.com", "office.net", "azureedge.net", "azure.com", "akamaiedge.net", "akamai.net", "skype.com",
	"xboxlive.com", "digicert.com", "msedge.net", "trafficmanager.net", "windows.net", "microsoftonline.com", "msocsp.com", "localhost"}

// servicios que usa mucho el malware para mandar datos o recibir órdenes
var sbBadDomains = []string{"pastebin.com", "paste.ee", "hastebin", "ghostbin", "discord.com/api/webhooks", "discordapp.com", "cdn.discordapp.com",
	"api.telegram.org", "t.me", "ngrok", "duckdns.org", "no-ip", "ddns.net", "hopto.org", "serveo.net", "portmap.io", "transfer.sh",
	"anonfiles", "gofile.io", "mega.nz", "raw.githubusercontent.com", "iplogger", "grabify", "ipify.org", "ip-api.com", "ipinfo.io",
	"checkip.", "icanhazip", ".onion", ".tk", ".top", ".xyz", ".ru", ".su"}

func domainIn(name string, list []string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range list {
		if strings.HasPrefix(d, ".") {
			if strings.HasSuffix(n, d) {
				return true
			}
		} else if n == d || strings.HasSuffix(n, "."+d) || strings.Contains(n, d) && strings.ContainsAny(d, "/") {
			return true
		}
	}
	return false
}

func publicIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}

func sbNetwork(rep *SBReport, res *SBResult, add func(level string, pts int, title, detail string)) {
	// procesos del archivo: los que no son ruido de Windows
	mine := map[int]bool{}
	for _, p := range rep.Procs {
		if p.Flag != "ruido" {
			mine[p.PID] = true
		}
	}
	// --- DNS: adónde quería conectarse ---
	seen := map[string]bool{}
	var doms, bad []string
	for _, q := range rep.DNS {
		q.Name = strings.TrimSuffix(strings.TrimSpace(q.Name), ".")
		if q.Name == "" {
			continue
		}
		q.Mine = mine[q.PID]
		switch {
		case domainIn(q.Name, sbBadDomains):
			q.Flag = "peligroso"
		case domainIn(q.Name, sbWinDomains):
			q.Flag = "windows"
		}
		k := strings.ToLower(q.Name) + "|" + strings.ToLower(q.Proc)
		if seen[k] {
			continue
		}
		seen[k] = true
		res.DNS = append(res.DNS, q)
		if q.Mine && q.Flag != "windows" {
			doms = append(doms, q.Name)
			if q.Flag == "peligroso" {
				bad = append(bad, q.Name)
			}
		}
	}
	if len(bad) > 0 {
		add("danger", 45, "Busca servidores típicos del malware", "Ha intentado conectarse a "+strings.Join(sbFirst(bad, 5), ", ")+": servicios que el malware usa para mandar tus datos o recibir órdenes.")
	} else if len(doms) > 0 {
		add("info", 5, "Intenta conectarse a Internet", fmt.Sprintf("Ha buscado %d servidor(es): %s. El entorno no tiene red, así que no ha llegado a conectarse.", len(doms), strings.Join(sbFirst(doms, 6), ", ")))
	}
	// --- conexiones ---
	cs := map[string]bool{}
	direct, listen := 0, 0
	for _, c := range rep.Conns {
		c.Mine = mine[c.PID]
		if c.Proc == "" && c.App != "" {
			c.Proc = filepath.Base(c.App)
		}
		k := c.Proto + "|" + strings.ToLower(c.Proc) + "|" + c.Remote + "|" + fmt.Sprint(c.RPort) + "|" + fmt.Sprint(c.LPort*ternary(c.Remote == "" || c.State == "Listen" || c.State == "Abierto", 1, 0))
		if cs[k] {
			continue
		}
		cs[k] = true
		switch {
		case c.State == "Listen" || (c.Proto == "UDP" && c.Remote == ""):
			if c.Mine {
				c.Flag = "escucha"
				listen++
			}
		case publicIP(c.Remote) && c.Mine:
			c.Flag = "ip"
			direct++
		}
		res.Conns = append(res.Conns, c)
	}
	sort.SliceStable(res.Conns, func(a, b int) bool { return res.Conns[a].T < res.Conns[b].T })
	if direct > 0 {
		add("warn", 25, "Se conecta directamente a direcciones IP", fmt.Sprintf("Ha intentado %d conexión(es) a IP públicas sin buscar un nombre antes: es típico de malware que habla con su servidor.", direct))
	}
	if listen > 0 {
		add("warn", 25, "Abre puertos para recibir conexiones", fmt.Sprintf("Ha abierto %d puerto(s) en el equipo para que otros se conecten a él (puerta trasera o programa de control remoto).", listen))
	}
	// --- servicios ---
	security := map[string]bool{"windefend": true, "wscsvc": true, "mpssvc": true, "wuauserv": true, "sense": true, "wdnissvc": true, "securityhealthservice": true, "eventlog": true, "vss": false}
	for _, v := range rep.SvcChanged {
		res.Services = append(res.Services, v)
		if security[strings.ToLower(v.Name)] && strings.EqualFold(v.Before, "Running") && !strings.EqualFold(v.After, "Running") {
			add("danger", 55, "Detiene la protección de Windows", "Ha parado el servicio «"+v.Display+"» ("+v.Name+").")
		}
	}
	// --- registros de Windows ---
	for _, e := range rep.Events {
		if strings.Contains(e.Msg, "WDAGUtilityAccount") {
			continue // es Windows Sandbox preparando su propio usuario
		}
		if e.ID == 4104 && !mine[e.PID] {
			continue // PowerShell que no viene del archivo (p. ej. el propio observador)
		}
		switch {
		case e.ID == 1102 || e.ID == 104:
			e.Flag = "peligroso"
			add("danger", 50, "Borra los registros de Windows", "Ha vaciado un registro de eventos para no dejar rastro.")
		case e.ID == 4720:
			e.Flag = "peligroso"
			add("danger", 45, "Crea un usuario nuevo en Windows", sbFirstLine(e.Msg))
		case e.ID == 4732:
			e.Flag = "sospechoso"
			add("warn", 25, "Añade un usuario a un grupo", sbFirstLine(e.Msg))
		case e.ID == 1116 || e.ID == 1117:
			e.Flag = "peligroso"
		case e.ID == 4104:
			e.Flag = "sospechoso"
		}
		res.Events = append(res.Events, e)
	}
	sort.SliceStable(res.Events, func(a, b int) bool { return res.Events[a].T < res.Events[b].T })
	ps := 0
	for _, e := range res.Events {
		if e.ID == 4104 {
			ps++
		}
	}
	if ps > 0 {
		add("warn", 20, "Ejecuta órdenes de PowerShell", fmt.Sprintf("Windows ha registrado %d bloque(s) de PowerShell ejecutados durante la prueba (mira «Registros de Windows»).", ps))
	}
	if res.Conns == nil {
		res.Conns = []SBConn{}
	}
	if res.DNS == nil {
		res.DNS = []SBDNS{}
	}
	if res.Events == nil {
		res.Events = []SBEvt{}
	}
	if res.Services == nil {
		res.Services = []SBSvc{}
	}
}

func sbFirst(l []string, n int) []string {
	if len(l) > n {
		return append(append([]string{}, l[:n]...), fmt.Sprintf("y %d más", len(l)-n))
	}
	return l
}
