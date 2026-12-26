package main

// Anti-ransomware 5.5: detección de cifrado masivo y elección del culpable.
// Todo lo de este archivo es portable y tiene pruebas (guard_detect_test.go); lo que habla con
// Windows (avisos de cambios en las carpetas, procesos) está en guard_watch_windows.go.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// ---------- nombres de los documentos trampa: distintos en cada equipo ----------

const decoyVariants = 6 // nombres posibles por tipo en cada equipo

var decoyKinds = []string{".docx", ".xlsx", ".pdf", ".txt", ".jpg"}

var decoyTitles = map[string][]string{
	".docx": {"Presupuesto", "Curriculum", "Carta banco", "Informe", "Contrato trabajo", "Solicitud", "Notas reunion", "Plan anual", "Carta seguro", "Reclamacion"},
	".xlsx": {"Facturas", "Gastos", "Nominas", "Cuentas casa", "Inventario", "Clientes", "Pagos", "Ingresos", "Presupuesto obra", "Listado"},
	".pdf":  {"Contrato firmado", "Escritura", "Poliza seguro", "Declaracion renta", "Recibo", "Certificado", "Hipoteca", "Garantia", "Justificante", "Factura luz"},
	".txt":  {"Claves", "Cuentas", "Telefonos", "Notas", "Pendiente", "Datos banco", "Accesos", "Numeros serie", "Direcciones", "Recordatorio"},
	".jpg":  {"Foto DNI", "Familia", "Vacaciones", "Pasaporte", "Escaneo", "Carnet", "Cumple", "Boda", "Foto casa", "Recibo foto"},
}

// decoyName: nombre del señuelo de un tipo. Sale del código aleatorio de este equipo, así que un
// programa que conozca BlueShieldAA no puede saber qué nombres saltarse. Unos quedan los primeros
// de la carpeta y otros los últimos, que es por donde suele empezar a cifrar un ransomware.
func decoyName(marker, ext string, variant int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", marker, ext, variant)))
	t := decoyTitles[ext]
	title := t[int(h[0])%len(t)]
	first := []string{"!", "0", "00", "000", "#"}
	last := []string{"zz", "zzz", "_z", "zy", "z"}
	pre := first
	if ext == ".pdf" || ext == ".txt" {
		pre = last
	}
	sep := []string{" ", "_", " - ", "-"}[int(h[2])%4]
	name := pre[int(h[1])%len(pre)] + sep + title
	switch h[3] % 4 {
	case 0:
		name += fmt.Sprintf(" %d", 2019+int(h[4])%8)
	case 1:
		name += fmt.Sprintf(" (%d)", 1+int(h[4])%4)
	case 2:
		name += fmt.Sprintf(" %02d-%d", 1+int(h[4])%12, 2019+int(h[5])%8)
	}
	if sep == "_" {
		name = strings.ReplaceAll(name, " ", "_")
	}
	return name + ext
}

// decoyPool: todos los nombres que BlueShieldAA puede usar en este equipo (para reconocer los suyos).
func decoyPool(marker string) map[string]bool {
	m := map[string]bool{}
	for _, e := range decoyKinds {
		for v := 0; v < decoyVariants; v++ {
			m[strings.ToLower(decoyName(marker, e, v))] = true
		}
	}
	return m
}

func folderHash(marker, folder string) uint32 {
	h := sha256.Sum256([]byte(marker + "|" + strings.ToLower(filepath.Clean(folder))))
	return binary.LittleEndian.Uint32(h[:4])
}

// ---------- subcarpetas donde poner un señuelo ----------

const (
	subsPerRoot  = 40
	subsTotal    = 150
	subsEntries  = 30000 // archivos que se miran como mucho por carpeta principal
	subsMaxDepth = 4
)

var skipDirs = map[string]bool{"node_modules": true, "__pycache__": true, "venv": true, "env": true, "appdata": true, "windows": true, "program files": true, "program files (x86)": true, "programdata": true, "steamlibrary": true, "steamapps": true, "xboxgames": true, "epic games": true, "windowsapps": true, "system volume information": true, "recovery": true, "my games": true}

// pickSubfolders busca las subcarpetas con documentos de verdad (3 o más). Se saltan los programas,
// los proyectos de programación (para no ensuciarlos) y los enlaces a otras carpetas. También
// devuelve los archivos que se llaman como un señuelo (pool), por si se han quedado sueltos.
func pickSubfolders(root string, max int, pool map[string]bool) (l, named []string) {
	type cand struct {
		p     string
		depth int
		docs  int
	}
	var out []cand
	budget := subsEntries
	type item struct {
		p string
		d int
	}
	queue := []item{{root, 0}}
	for len(queue) > 0 && budget > 0 {
		it := queue[0]
		queue = queue[1:]
		es, err := os.ReadDir(it.p)
		if err != nil {
			continue
		}
		budget -= len(es)
		docs, program := 0, false
		var subs []string
		for _, e := range es {
			n := strings.ToLower(e.Name())
			if e.IsDir() {
				if n == ".git" || n == ".svn" || n == ".hg" {
					program = true
					break
				}
				if e.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "$") || skipDirs[n] {
					continue
				}
				subs = append(subs, filepath.Join(it.p, e.Name()))
				continue
			}
			if pool[n] {
				named = append(named, filepath.Join(it.p, e.Name()))
				continue
			}
			switch x := filepath.Ext(n); {
			case x == ".exe" || x == ".dll" || x == ".sln" || x == ".uproject" || n == "package.json" || n == "go.mod" || n == "cargo.toml" || n == "project.godot":
				if it.d > 0 {
					program = true
				}
			case docExt[x] != "":
				docs++
			}
		}
		if program {
			continue // carpeta de un programa o de un proyecto: ni ella ni lo que cuelga
		}
		if it.d > 0 && docs >= 3 {
			if ok, _ := FolderAllowed(it.p); ok {
				out = append(out, cand{it.p, it.d, docs})
			}
		}
		if it.d < subsMaxDepth {
			for _, s := range subs {
				queue = append(queue, item{s, it.d + 1})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].depth != out[j].depth {
			return out[i].depth < out[j].depth
		}
		return out[i].docs > out[j].docs
	})
	if len(out) > max {
		out = out[:max]
	}
	for _, c := range out {
		l = append(l, c.p)
	}
	return l, named
}

// ---------- ¿este archivo está cifrado? ----------

// docExt: documentos que interesan a un ransomware y cuyo contenido se puede comprobar.
var docExt = map[string]string{}

func init() {
	for k, l := range map[string]string{
		"bin": "docx xlsx pptx docm xlsm pptm dotx xltx odt ods odp zip epub doc xls ppt msg vsd pub mdb accdb pdf jpg jpeg png gif bmp tif tiff webp heic heif mp4 mov m4v m4a 3gp avi wav mkv webm wmv rar 7z gz psd ai dwg pst sqlite cdr indd one",
		"txt": "txt csv rtf html htm xml json md log ini srt sql tex yml yaml",
	} {
		for _, e := range strings.Fields(l) {
			docExt["."+e] = k
		}
	}
}

// extensiones que ponen los programas normales al copiar, guardar o descargar
var benignExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields("tmp temp bak old orig backup copia part partial crdownload download opdownload filepart aria2 utpart !ut !qb swp lock lck wbk asd sav c9r c9s bc") {
		benignExt["."+e] = true
	}
}

var magics = [][]byte{
	[]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("PK\x07\x08"), {0xD0, 0xCF, 0x11, 0xE0}, {0xFF, 0xD8, 0xFF}, []byte("\x89PNG"), []byte("GIF8"), []byte("BM"),
	[]byte("II*\x00"), []byte("MM\x00*"), []byte("II+\x00"), []byte("RIFF"), {0x1A, 0x45, 0xDF, 0xA3}, []byte("Rar!"), {'7', 'z', 0xBC, 0xAF}, {0x1F, 0x8B}, []byte("BZh"), {0xFD, '7', 'z', 'X', 'Z'},
	{0x28, 0xB5, 0x2F, 0xFD}, {0x04, 0x22, 0x4D, 0x18}, []byte("ID3"), []byte("OggS"), []byte("fLaC"), []byte("8BPS"), []byte("SQLite format"), []byte("!BDN"), []byte("{\\rtf"), []byte("MZ"),
	{0x30, 0x26, 0xB2, 0x75}, []byte("MSCF"), []byte("AC10"), {0x00, 0x01, 0x00, 0x00}, []byte("%!PS"), {0xC5, 0xD0, 0xD3, 0xC6}, []byte("mozLz40"), {0xE4, 0x52, 0x5C, 0x7B}, {0x06, 0x06, 0xED, 0xF5}, {0x00, 0x00, 0x01, 0xBA}, {0x00, 0x00, 0x01, 0xB3},
}

func knownMagic(b []byte) bool {
	for _, m := range magics {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	if len(b) >= 12 {
		switch string(b[4:8]) { // mp4, mov, heic…
		case "ftyp", "moov", "mdat", "wide", "free", "skip", "pnot":
			return true
		}
	}
	n := len(b)
	if n > 1024 {
		n = 1024
	}
	return bytes.Contains(b[:n], []byte("%PDF"))
}

// looksEncrypted: el principio del archivo es puro ruido y no se parece a ningún formato conocido.
// Un Word, una foto o un zip también son «ruido», pero empiezan por su marca; un texto nunca lo es.
func looksEncrypted(head []byte) bool {
	if len(head) < 512 || knownMagic(head) {
		return false
	}
	lim := 7.5
	if len(head) < 1024 {
		lim = 7.2
	}
	return entropy(head) >= lim
}

// ---------- detector de cifrado masivo ----------

type fsAct int

const (
	fsAdded fsAct = iota
	fsModified
	fsRemoved
	fsRenamed
)

type FsEvent struct {
	Act       fsAct
	Path, Old string
}

const (
	massWindow  = 20 * time.Second
	massSettle  = 40 * time.Millisecond  // se espera a que termine de escribirse
	massSettleX = 250 * time.Millisecond // pero como mucho esto
	massPending = 5000
	massPerStep = 80
)

type massCand struct {
	path, orig string
	derived    bool // Informe.docx → Informe.docx.xyz
	renamed    bool
	unknown    bool // nombre que no se parece a ningún documento
	first, due time.Time
	tries      int
}

type massHit struct {
	at      time.Time
	path    string
	orig    string
	newExt  string
	enc     bool
	derived bool
}

// MassDetector mira los cambios en las carpetas protegidas y avisa si en pocos segundos muchos
// documentos dejan de ser legibles, aunque no se haya tocado ninguna trampa.
type MassDetector struct {
	pend    map[string]*massCand
	hits    map[string]massHit   // documento original → qué le ha pasado
	removed map[string]time.Time // documentos que han desaparecido
	unknown map[string]time.Time // archivos nuevos cifrados con un nombre cualquiera
	decoys  []time.Time          // señuelos borrados
	head    func(string) ([]byte, error)
	exists  func(string) bool
}

func NewMassDetector(head func(string) ([]byte, error), exists func(string) bool) *MassDetector {
	m := &MassDetector{head: head, exists: exists}
	m.Reset()
	return m
}

func (m *MassDetector) Reset() {
	m.pend, m.hits, m.removed, m.unknown, m.decoys = map[string]*massCand{}, map[string]massHit{}, map[string]time.Time{}, map[string]time.Time{}, nil
}

func (m *MassDetector) DecoyGone(now time.Time) { m.decoys = append(m.decoys, now) }

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func lowExt(p string) string { return strings.ToLower(filepath.Ext(winBase(p))) }

func massIgnored(p string) bool {
	l := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	return hasAny(l, `\appdata\`, `\node_modules\`, `\.git\`, `\$recycle.bin\`, `\system volume information\`, `\steamapps\`) || strings.HasPrefix(winBase(l), "~$")
}

func (m *MassDetector) Feed(ev FsEvent, now time.Time) {
	if massIgnored(ev.Path) {
		return
	}
	ext := lowExt(ev.Path)
	if ev.Act == fsRemoved {
		k := strings.ToLower(ev.Path)
		delete(m.pend, k)
		if docExt[ext] != "" && len(m.removed) < massPending {
			m.removed[k] = now
		}
		return
	}
	c := massCand{path: ev.Path, orig: ev.Path}
	switch {
	case ev.Act == fsRenamed && docExt[lowExt(ev.Old)] != "" && docExt[ext] == "":
		if benignExt[ext] {
			return
		}
		c.orig, c.derived, c.renamed = ev.Old, true, true
	case docExt[ext] != "":
		// documento guardado, copiado o descargado: se comprueba que siga siendo lo que dice ser
	case benignExt[ext]:
		return
	default:
		stem := strings.TrimSuffix(ev.Path, filepath.Ext(winBase(ev.Path)))
		if docExt[lowExt(stem)] != "" {
			c.orig, c.derived = stem, true
		} else {
			c.unknown = true
		}
	}
	k := strings.ToLower(ev.Path)
	if o := m.pend[k]; o != nil {
		o.due = now.Add(massSettle)
		if lim := o.first.Add(massSettleX); o.due.After(lim) {
			o.due = lim
		}
		return
	}
	if len(m.pend) >= massPending && !c.derived {
		return
	}
	c.first, c.due = now, now.Add(massSettle)
	if c.renamed {
		c.due = now // al cambiar el nombre ya ha terminado de escribirlo
	}
	m.pend[k] = &c
}

// Step comprueba los archivos pendientes y dice si hay un ataque en marcha.
func (m *MassDetector) Step(now time.Time) (bool, string, []DecoyEvent) {
	m.expire(now)
	if len(m.pend) == 0 {
		return false, "", nil
	}
	n, changed := 0, false
	for k, c := range m.pend {
		if c.due.After(now) {
			continue
		}
		if c.unknown && len(m.removed) < 2 && len(m.decoys) == 0 {
			// un archivo raro suelto no dice nada; solo cuenta si a la vez desaparecen documentos
			if now.Sub(c.first) > 3*time.Second {
				delete(m.pend, k)
			}
			continue
		}
		if n++; n > massPerStep {
			break
		}
		if c.derived && !c.renamed && m.exists(c.orig) {
			// el original sigue: puede ser una copia cifrada a propósito, o que aún no lo haya borrado
			if c.tries++; c.tries > 6 {
				delete(m.pend, k)
			} else {
				c.due = now.Add(500 * time.Millisecond)
			}
			continue
		}
		b, err := m.head(c.path)
		if err != nil {
			if c.tries++; c.tries > 8 || !m.exists(c.path) {
				delete(m.pend, k)
			} else {
				c.due = now.Add(60 * time.Millisecond)
			}
			continue
		}
		delete(m.pend, k)
		enc := looksEncrypted(b)
		switch {
		case c.unknown:
			if enc {
				m.unknown[k] = now
				changed = true
			}
		case enc || c.derived:
			m.hits[strings.ToLower(c.orig)] = massHit{at: now, path: c.path, orig: c.orig, newExt: lowExt(c.path), enc: enc, derived: c.derived}
			changed = true
		default:
			delete(m.hits, strings.ToLower(c.orig)) // vuelve a leerse bien
		}
	}
	if !changed {
		return false, "", nil
	}
	return m.verdict()
}

func (m *MassDetector) expire(now time.Time) {
	for k, h := range m.hits {
		if now.Sub(h.at) > massWindow {
			delete(m.hits, k)
		}
	}
	for _, x := range []map[string]time.Time{m.removed, m.unknown} {
		for k, t := range x {
			if now.Sub(t) > massWindow {
				delete(x, k)
			}
		}
	}
	for len(m.decoys) > 0 && now.Sub(m.decoys[0]) > massWindow {
		m.decoys = m.decoys[1:]
	}
}

// verdict: los umbrales son altos a propósito. Prefiere perder unos pocos archivos antes que
// bloquear el equipo porque alguien haya cambiado el nombre a sus fotos.
func (m *MassDetector) verdict() (bool, string, []DecoyEvent) {
	enc, derived := 0, 0
	kinds, same, sameAny := map[string]bool{}, map[string]int{}, map[string]int{}
	for _, h := range m.hits {
		if h.derived {
			sameAny[h.newExt]++
		}
		if !h.enc {
			continue
		}
		enc++
		kinds[lowExt(h.orig)] = true
		if h.derived {
			derived++
			same[h.newExt]++
		}
	}
	top := func(x map[string]int) (string, int) {
		bk, bn := "", 0
		for k, n := range x {
			if n > bn || (n == bn && k < bk) {
				bk, bn = k, n
			}
		}
		return bk, bn
	}
	why := ""
	se, sn := top(same)
	ae, an := top(sameAny)
	switch {
	case sn >= 5 && enc >= 6:
		why = fmt.Sprintf("Cifrado masivo: %d documentos ilegibles en unos segundos, renombrados a «%s»", enc, se)
	case enc >= 6 && (len(kinds) >= 2 || derived >= 5):
		why = fmt.Sprintf("Cifrado masivo: %d documentos de varios tipos han quedado ilegibles en unos segundos", enc)
	case enc >= 10:
		why = fmt.Sprintf("Cifrado masivo: %d documentos han quedado ilegibles en unos segundos", enc)
	case an >= 15:
		why = fmt.Sprintf("Cambio masivo de nombre: %d documentos renombrados a «%s» en unos segundos", an, ae)
	case (len(m.unknown) >= 8 && len(m.removed) >= 8) || (len(m.decoys) >= 2 && len(m.unknown) >= 2):
		why = fmt.Sprintf("Cifrado masivo: han desaparecido %d documentos y han aparecido %d archivos cifrados con otros nombres", len(m.removed), len(m.unknown))
	default:
		return false, "", nil
	}
	var ev []DecoyEvent
	for _, h := range m.hits {
		e := DecoyEvent{Path: h.orig, Kind: "cifrado"}
		if h.derived {
			e.NewName = winBase(h.path)
		}
		ev = append(ev, e)
	}
	for p := range m.unknown {
		ev = append(ev, DecoyEvent{Path: p, Kind: "cifrado"})
	}
	sort.Slice(ev, func(i, j int) bool { return ev[i].Path < ev[j].Path })
	if len(ev) > 40 {
		ev = ev[:40]
	}
	return true, why, ev
}

// ---------- órdenes previas al cifrado ----------

// normCmd deja la orden en un formato comparable: sin comillas, sin acentos circunflejos de cmd,
// sin «.exe», en minúsculas, y con lo que PowerShell lleva codificado en base64 ya descifrado.
func normCmd(cmd string) string {
	r := strings.NewReplacer(`"`, "", "'", "", "^", "", "`", "")
	c := r.Replace(cmd)
	f := strings.Fields(c)
	for i, a := range f {
		l := strings.ToLower(a)
		if i+1 < len(f) && len(l) >= 2 && (l[0] == '-' || l[0] == '/') && strings.HasPrefix("encodedcommand", l[1:]) || (l == "-ec" && i+1 < len(f)) {
			if b, err := base64.StdEncoding.DecodeString(f[i+1]); err == nil && len(b) >= 4 && len(b)%2 == 0 {
				u := make([]uint16, len(b)/2)
				for j := range u {
					u[j] = binary.LittleEndian.Uint16(b[2*j:])
				}
				f = append(f, strings.Fields(r.Replace(string(utf16.Decode(u))))...)
				break
			}
		}
	}
	return strings.ReplaceAll(strings.ToLower(strings.Join(f, " ")), ".exe", "")
}

// matchParts: «a + b + c» exige que aparezcan las tres en ese orden; «a|b» vale cualquiera.
func matchParts(s, pattern string) bool {
	for _, p := range strings.Split(pattern, " + ") {
		best := -1
		for _, alt := range strings.Split(p, "|") {
			if i := strings.Index(s, alt); i >= 0 && (best < 0 || i+len(alt) < best) {
				best = i + len(alt)
			}
		}
		if best < 0 {
			return false
		}
		s = s[best:]
	}
	return true
}

// RansomCommand: órdenes que el ransomware lanza antes de cifrar (borrar copias, quitar la
// recuperación…). Devuelve cuál, o "" si es una orden normal.
func RansomCommand(cmd string) string {
	if len(cmd) < 8 {
		return ""
	}
	c := normCmd(cmd)
	for _, k := range rule("guardian_ordenes") {
		if matchParts(c, k) {
			return strings.ReplaceAll(strings.ReplaceAll(k, " + ", " "), "|", "/")
		}
	}
	return ""
}

// RansomTool: solo se miran las órdenes de estas herramientas. Así buscar «vssadmin delete shadows»
// en el navegador o abrir un documento con ese nombre no cierra nada.
func RansomTool(name string) bool { return inList(strings.ToLower(name), "guardian_programas") }

// ---------- quién ha sido ----------

type procIO struct {
	Name  string
	Start int64
	Write uint64
}

type writerCand struct {
	PID   int
	Delta uint64
}

// rankWriters: cuánto ha escrito cada programa entre dos fotos, de más a menos.
func rankWriters(now, old map[int]procIO, min uint64) []writerCand {
	var out []writerCand
	for pid, p := range now {
		d := p.Write
		if o, ok := old[pid]; ok && o.Start == p.Start && p.Write >= o.Write {
			d = p.Write - o.Write
		}
		if d >= min {
			out = append(out, writerCand{pid, d})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Delta != out[j].Delta {
			return out[i].Delta > out[j].Delta
		}
		return out[i].PID < out[j].PID
	})
	return out
}

const (
	actQuarantine = "cuarentena" // sin firma: se detiene y el archivo va a la cuarentena
	actClose      = "cerrar"     // herramienta de Windows (PowerShell, cmd…): se cierra, su archivo no se toca
	actFreeze     = "congelar"   // firmado: se congela o se cierra, su archivo no se toca
)

// CulpritAction decide qué se puede hacer con un programa que escribía durante el ataque.
func CulpritAction(name, signed, company string) string {
	if inList(strings.ToLower(name), "contencion_bloquear") {
		return actClose
	}
	switch signed {
	case "Microsoft":
		return ""
	case "Firmado":
		if TrustedVendor(company) {
			return ""
		}
		return actFreeze
	}
	return actQuarantine
}

type suspect struct {
	Culprit
	Delta uint64
}

// selectCulprits: de los que escribían, quién es el culpable. Primero los que no tienen firma y las
// herramientas de Windows; un programa firmado solo se señala si no hay nadie más, y como mucho uno.
func selectCulprits(l []suspect) []Culprit {
	sort.SliceStable(l, func(i, j int) bool { return l[i].Delta > l[j].Delta })
	var top uint64
	for _, s := range l {
		if s.Action != actFreeze && s.Delta > top {
			top = s.Delta
		}
	}
	var out []Culprit
	for _, s := range l {
		if s.Action != actFreeze && s.Delta >= top/4 && len(out) < 3 {
			out = append(out, s.Culprit)
		}
	}
	if len(out) == 0 {
		for _, s := range l {
			if s.Action == actFreeze {
				c := s.Culprit
				c.Why += " (tiene firma digital válida: se detiene, pero su archivo no se toca)"
				return []Culprit{c}
			}
		}
	}
	return out
}
