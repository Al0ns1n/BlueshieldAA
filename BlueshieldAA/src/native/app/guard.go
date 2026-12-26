package main

// Anti-ransomware: documentos trampa, órdenes previas al cifrado y modo contención.
// Parte portable (con tests). El cifrado masivo y la elección del culpable están en
// guard_detect.go; lo que toca Windows, en guard_windows.go y guard_watch_windows.go.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// GuardConfig: lo que decide el administrador desde la ventana (guardian.json).
type GuardConfig struct {
	Enabled    bool     `json:"enabled"`
	Mode       string   `json:"mode"` // "simulacro" (solo avisa y apunta) | "contener"
	Isolate    bool     `json:"isolate"`
	StopSvc    bool     `json:"stopSvc"`
	Lockdown   bool     `json:"lockdown"`
	Custom     []string `json:"custom"`
	InstallDir string   `json:"installDir"`
	Marker     string   `json:"marker"`
}

func DefaultGuardConfig() GuardConfig {
	return GuardConfig{Mode: "simulacro", Isolate: true, StopSvc: true, Lockdown: true, Custom: []string{}}
}

// GuardRuntime: lo que escribe el guardián (guardian-estado.json).
type GuardRuntime struct {
	Beat    time.Time     `json:"beat"`
	PID     int           `json:"pid"`
	Version string        `json:"version"`
	Folders []GuardFolder `json:"folders"`
	Decoys  []Decoy       `json:"decoys"`
	Errors  []string      `json:"errors"`
	Subs    []string      `json:"subs,omitempty"` // subcarpetas con documentos donde también hay señuelo
	Watch   int           `json:"watch"`          // carpetas principales vigiladas al instante
}

type GuardFolder struct {
	Path  string   `json:"path"`
	N     int      `json:"n"`
	Subs  int      `json:"subs"`  // señuelos en sus subcarpetas
	Names []string `json:"names"` // cómo se llaman, para poder reconocerlos
}

type Decoy struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	V     int    `json:"v,omitempty"` // 2 = se puede volver a generar igual y comparar el contenido
}

type Culprit struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Cmd         string `json:"cmd,omitempty"`
	Why         string `json:"why"`
	Suspended   bool   `json:"suspended"`
	Quarantined bool   `json:"quarantined"`
	QID         string `json:"qid,omitempty"`
	Action      string `json:"action,omitempty"` // "cuarentena" | "cerrar" | "congelar"
}

type SvcState struct {
	Name      string `json:"name"`
	Display   string `json:"display"`
	StartType uint32 `json:"startType"`
	Running   bool   `json:"running"`
}

// Containment: estado de la cuarentena del equipo (contencion.json). Sobrevive a reinicios.
type Containment struct {
	Active     bool       `json:"active"`
	Simulated  bool       `json:"simulated"`
	Since      time.Time  `json:"since"`
	Reason     string     `json:"reason"`
	Incident   string     `json:"incident"`
	Culprits   []Culprit  `json:"culprits"`
	Isolated   bool       `json:"isolated"`
	FwBackup   string     `json:"fwBackup,omitempty"`
	Services   []SvcState `json:"services"`
	Killed     []string   `json:"killed"`
	Released   time.Time  `json:"released"`
	ReleasedBy string     `json:"releasedBy,omitempty"`
	Errors     []string   `json:"errors"`
}

type GuardIncident struct {
	ID        string    `json:"id"`
	When      time.Time `json:"when"`
	Reason    string    `json:"reason"`
	Kind      string    `json:"kind"` // "ataque" | "aviso" | "prueba" | "orden"
	Simulated bool      `json:"simulated"`
	Files     []string  `json:"files"`
	NewNames  []string  `json:"newNames"`
	Culprits  []Culprit `json:"culprits"`
	Contained bool      `json:"contained"`
	WouldKill []string  `json:"wouldKill"`
	WouldStop []string  `json:"wouldStop"`
	Isolated  bool      `json:"isolated"`
	Ms        int       `json:"ms"`
	Resolved  bool      `json:"resolved"`
}

// GuardOrder: lo que la ventana pide al guardián (carpeta "ordenes").
type GuardOrder struct {
	Cmd  string    `json:"cmd"` // "prueba" | "liberar" | "resolver" | "resembrar"
	Arg  string    `json:"arg,omitempty"`
	By   string    `json:"by,omitempty"`
	When time.Time `json:"when"`
}

// ---------- documentos trampa ----------

// DecoyBytes genera un documento trampa VÁLIDO (se abre bien) de cada tipo.
func DecoyBytes(name, marker string) []byte {
	ext := strings.ToLower(filepath.Ext(name))
	title := strings.TrimLeft(strings.ReplaceAll(strings.TrimSuffix(winBase(name), filepath.Ext(name)), "_", " "), "!#0z -")
	note := "Documento de control " + marker + ". No lo borres ni lo muevas."
	switch ext {
	case ".docx":
		return ooxml(map[string]string{
			"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
			"_rels/.rels":         `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
			"word/document.xml":   `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` + title + `</w:t></w:r></w:p><w:p><w:r><w:t>` + note + `</w:t></w:r></w:p></w:body></w:document>`,
		})
	case ".xlsx":
		return ooxml(map[string]string{
			"[Content_Types].xml":        `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`,
			"_rels/.rels":                `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
			"xl/workbook.xml":            `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Hoja1" sheetId="1" r:id="rId1"/></sheets></workbook>`,
			"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
			"xl/worksheets/sheet1.xml":   `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>` + note + `</t></is></c></row><row r="2"><c r="A2"><v>1250.5</v></c></row></sheetData></worksheet>`,
		})
	case ".pdf":
		body := "BT /F1 12 Tf 50 750 Td (" + strings.NewReplacer("(", "", ")", "").Replace(title) + " - control " + marker + ") Tj ET"
		var b bytes.Buffer
		offs := []int{}
		w := func(s string) { b.WriteString(s) }
		w("%PDF-1.4\n")
		objs := []string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(body), body),
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		}
		for i, o := range objs {
			offs = append(offs, b.Len())
			w(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", i+1, o))
		}
		x := b.Len()
		w(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1))
		for _, o := range offs {
			w(fmt.Sprintf("%010d 00000 n \n", o))
		}
		w(fmt.Sprintf("trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x))
		return b.Bytes()
	case ".jpg":
		img := image.NewRGBA(image.Rect(0, 0, 320, 200))
		for y := 0; y < 200; y++ {
			for x := 0; x < 320; x++ {
				img.Set(x, y, color.RGBA{uint8(40 + x/4), uint8(80 + y/3), 160, 255})
			}
		}
		var b bytes.Buffer
		_ = jpeg.Encode(&b, img, &jpeg.Options{Quality: 80})
		return b.Bytes()
	}
	t := title + "\r\n\r\n"
	for i := 0; i < 24; i++ { // un texto normal, no uno vacío: hay ransomware que se salta los archivos diminutos
		h := folderHash(marker, fmt.Sprintf("%s-%d", name, i))
		t += fmt.Sprintf("%02d/%02d/%d   %s   ref. %04d-%05d\r\n", 1+h%28, 1+(h>>5)%12, 2018+(h>>9)%8, []string{"pendiente", "revisado", "enviado", "guardar copia", "llamar"}[(h>>12)%5], h>>16%10000, h%100000)
	}
	return []byte(t + "\r\n" + note + "\r\n")
}

func ooxml(parts map[string]string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, n := range []string{"[Content_Types].xml", "_rels/.rels"} {
		w, _ := z.Create(n)
		w.Write([]byte(parts[n]))
	}
	var rest []string // siempre en el mismo orden: así se puede volver a generar idéntico y comparar
	for n := range parts {
		if n != "[Content_Types].xml" && n != "_rels/.rels" {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	for _, n := range rest {
		w, _ := z.Create(n)
		w.Write([]byte(parts[n]))
	}
	z.Close()
	return b.Bytes()
}

// FolderAllowed: solo carpetas locales del equipo (nunca nube, red ni otros perfiles).
func FolderAllowed(p string) (bool, string) {
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, `\\`):
		return false, "es una carpeta de red"
	case hasAny(l, "onedrive", "sharepoint", "dropbox", "google drive", "icloud", "box sync", "nextcloud"):
		return false, "es una carpeta sincronizada con la nube"
	case hasAny(l, `\appdata\`, `\temp`, `\windows\`, `\program files`, `\programdata\`):
		return false, "es una carpeta del sistema o temporal"
	case strings.Contains(l, ".adm"):
		return false, "es el perfil de la cuenta de administración"
	}
	return true, ""
}

type DecoyEvent struct {
	Path    string
	Kind    string // "modificado", "renombrado", "borrado", "movido", "cifrado", "orden"
	NewName string
	Soft    bool // no parece cifrado: puede haber sido una persona o un programa normal
}

// readShared lee un archivo sin estorbar a quien lo esté usando (en Windows, guard_watch_windows.go).
var readShared = func(p string, max int) ([]byte, error) {
	b, err := os.ReadFile(p)
	if len(b) > max {
		b = b[:max]
	}
	return b, err
}

// sameText: ¿sigue siendo el mismo documento con un retoque? El principio está intacto y al menos
// la mitad no ha cambiado (alguien lo ha abierto y guardado, un programa de fotos le ha puesto una
// etiqueta…). Cifrado, el principio deja de parecerse en nada.
func sameText(orig, now []byte) bool {
	head := 16
	if len(orig) < head || len(now) < head || !bytes.Equal(orig[:head], now[:head]) {
		return false
	}
	n := len(orig)
	if len(now) < n {
		n = len(now)
	}
	pre := 0
	for pre < n && orig[pre] == now[pre] {
		pre++
	}
	suf := 0
	for suf < n-pre && orig[len(orig)-1-suf] == now[len(now)-1-suf] {
		suf++
	}
	return (pre+suf)*2 >= len(orig)
}

// same: ¿tiene el tamaño y la fecha que se apuntaron?
func (d Decoy) same(fi os.FileInfo) bool {
	if d.V < 2 {
		return fi.Size() == d.Size && fi.ModTime().Unix() == d.MTime
	}
	return fi.Size() == d.Size && fi.ModTime().UnixNano() == d.MTime
}

// CheckDecoys compara los documentos trampa con cómo se dejaron. Con deep se lee el contenido aunque
// el tamaño y la fecha sean los mismos (hay ransomware que vuelve a poner la fecha original).
func CheckDecoys(list []Decoy, marker string, deep bool) []DecoyEvent {
	var ev []DecoyEvent
	for i := range list {
		d := &list[i]
		fi, err := os.Stat(d.Path)
		if err == nil {
			if d.same(fi) && (!deep || d.V < 2) {
				continue
			}
			e := DecoyEvent{Path: d.Path, Kind: "modificado"}
			if d.V >= 2 {
				orig := DecoyBytes(winBase(d.Path), marker)
				var now []byte
				var rerr error
				for try := 0; try < 4; try++ { // quien lo cambia puede estar a medias
					if now, rerr = readShared(d.Path, len(orig)*2+4096); rerr == nil && len(now) > 0 {
						break
					}
					time.Sleep(15 * time.Millisecond)
				}
				if rerr == nil && bytes.Equal(orig, now) {
					d.Size, d.MTime = fi.Size(), fi.ModTime().UnixNano() // solo ha cambiado la fecha
					continue
				}
				e.Soft = rerr == nil && sameText(orig, now)
			}
			ev = append(ev, e)
			continue
		}
		dir, base := filepath.Dir(d.Path), filepath.Base(d.Path)
		if _, err := os.Stat(dir); err != nil {
			ev = append(ev, DecoyEvent{Path: d.Path, Kind: "movido", Soft: true}) // se ha borrado o movido la carpeta entera
			continue
		}
		// ¿lo han renombrado? (ransomware: Presupuesto.docx → Presupuesto.docx.locked)
		ext := filepath.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		e := DecoyEvent{Path: d.Path, Kind: "borrado", Soft: true}
		if entries, err := os.ReadDir(dir); err == nil {
			for _, x := range entries {
				n := x.Name()
				if n == base || !(strings.HasPrefix(n, base) || strings.HasPrefix(n, stem+".")) {
					continue
				}
				e.Kind, e.NewName = "renombrado", n
				// un programa que ordena archivos conserva la extensión; el ransomware pone la suya
				e.Soft = strings.EqualFold(filepath.Ext(n), ext)
				break
			}
		}
		ev = append(ev, e)
	}
	return ev
}

// IsAttack decide si los cambios son un ataque claro (no algo hecho a mano).
func IsAttack(ev []DecoyEvent) bool {
	for _, e := range ev {
		if !e.Soft {
			return true
		}
	}
	return false
}

// AllowedInLockdown: qué se puede ejecutar mientras el equipo está en contención.
func AllowedInLockdown(name, path, signed, company string, cfg *GuardConfig, parentIsUs bool) bool {
	return lockdownWhy(name, path, signed, company, cfg, parentIsUs) == ""
}

var essential = map[string]bool{}

func init() {
	for _, n := range strings.Fields("csrss wininit winlogon services lsass smss svchost dwm explorer fontdrvhost logonui sihost ctfmon conhost taskhostw runtimebroker searchhost startmenuexperiencehost shellexperiencehost textinputhost lsaiso audiodg spoolsv wudfhost dllhost securityhealthservice securityhealthsystray taskmgr") {
		essential[n+".exe"] = true
	}
}

// inSystemDir: carpetas de Windows en las que solo escriben el sistema y los administradores. Un
// «svchost.exe» en C:\Windows\Temp o en C:\Users\…\windows no es de Windows.
func inSystemDir(path string) bool {
	l := strings.ToLower(path)
	root := strings.ToLower(os.Getenv("SystemRoot"))
	if root == "" {
		root = `c:\windows`
	}
	if !strings.HasPrefix(l, root+`\`) {
		return false
	}
	r := l[len(root)+1:]
	if !strings.Contains(r, `\`) {
		return true // C:\Windows\explorer.exe
	}
	return !hasPrefixAny(r, `temp\`, `tasks\`, `tracing\`, `debug\`, `registration\crmlog\`, `serviceprofiles\`, `system32\tasks\`, `system32\spool\drivers\color\`, `system32\spool\printers\`, `system32\spool\servers\`, `system32\com\dmp\`, `system32\fxstmp\`, `system32\microsoft\crypto\rsa\machinekeys\`, `syswow64\tasks\`, `syswow64\com\dmp\`, `syswow64\fxstmp\`)
}

func hasPrefixAny(s string, l ...string) bool {
	for _, p := range l {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// lockdownWhy devuelve "" si se permite, o el motivo por el que se cierra.
func lockdownWhy(name, path, signed, company string, cfg *GuardConfig, parentIsUs bool) string {
	n := strings.ToLower(name)
	if path == "" || n == "system" || n == "registry" || n == "secure system" || n == "memory compression" {
		return "" // procesos protegidos del sistema
	}
	if cfg.InstallDir != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(cfg.InstallDir)+`\`) {
		return ""
	}
	if parentIsUs {
		return ""
	}
	// procesos imprescindibles de Windows: cerrarlos dejaría el equipo colgado o con pantallazo azul
	if essential[n] && inSystemDir(path) {
		return ""
	}
	if inList(n, "contencion_bloquear") {
		return "herramienta de Windows que usa el ransomware"
	}
	if signed == "Microsoft" {
		return ""
	}
	if signed == "Firmado" && TrustedVendor(company) {
		return ""
	}
	if signed == "Firmado" {
		return "programa que no es de Microsoft"
	}
	return "programa sin firma digital válida"
}

// TrustedVendor: antivirus y fabricantes de hardware que siguen funcionando en contención.
func TrustedVendor(company string) bool {
	lc := strings.ToLower(company)
	if lc == "" {
		return false
	}
	// por palabras completas: «Intelligent Tools Ltd» no es Intel
	words := " " + strings.Join(strings.FieldsFunc(lc, func(r rune) bool { return r != '-' && !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r < 128 }), " ") + " "
	for _, v := range rule("contencion_empresas") {
		if strings.Contains(words, " "+v+" ") {
			return true
		}
	}
	return false
}

// MustStopService: servicios que se paran en contención (red/compartición y los que no son de Microsoft).
func MustStopService(name, signed, company string) string {
	if inList(strings.ToLower(name), "contencion_servicios") {
		return "comparte o abre el equipo a la red"
	}
	if signed == "Microsoft" || signed == "" {
		return ""
	}
	if signed == "Firmado" && TrustedVendor(company) {
		return ""
	}
	return "servicio que no es de Microsoft"
}

// ServiceExe saca la ruta del ejecutable de la línea de un servicio.
func ServiceExe(bin string, sysRoot string) string {
	b := strings.TrimSpace(bin)
	if sysRoot != "" {
		for _, v := range []string{"%systemroot%", "%windir%"} {
			if i := strings.Index(strings.ToLower(b), v); i >= 0 {
				b = b[:i] + sysRoot + b[i+len(v):]
			}
		}
		if strings.HasPrefix(strings.ToLower(b), `\systemroot\`) {
			b = sysRoot + b[len(`\systemroot`):]
		}
	}
	if strings.HasPrefix(b, `"`) {
		if i := strings.Index(b[1:], `"`); i >= 0 {
			return b[1 : i+1]
		}
		return strings.Trim(b, `"`)
	}
	if i := strings.Index(strings.ToLower(b), ".exe"); i >= 0 {
		return b[:i+4]
	}
	if i := strings.IndexByte(b, ' '); i > 0 {
		return b[:i]
	}
	return b
}

// ---------- salir de la cuarentena ----------

type ScanState struct {
	Running bool      `json:"running"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Code    int       `json:"code"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Tail    []string  `json:"tail"`
}

type ReleaseCheck struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Detail string   `json:"detail"`
	OK     bool     `json:"ok"`
	Need   bool     `json:"need"`
	List   []string `json:"list,omitempty"`
}

// ReleaseChecks: la lista de comprobación para liberar el equipo.
func ReleaseChecks(c Containment, scan ScanState, running []string, persist []string, newAttacks int, reviewed, externalAV bool) []ReleaseCheck {
	var out []ReleaseCheck
	cul := ReleaseCheck{ID: "culpable", Title: "El programa culpable está detenido", Need: true, OK: len(running) == 0, List: running}
	switch {
	case len(running) > 0:
		cul.Detail = "Sigue en marcha: " + strings.Join(running, ", ")
	case len(c.Culprits) == 0:
		cul.Detail = "No se identificó un programa concreto; el bloqueo ha cerrado todo lo que no es de Microsoft."
	default:
		q := 0
		for _, x := range c.Culprits {
			if x.Quarantined {
				q++
			}
		}
		cul.Detail = fmt.Sprintf("%d detenido(s), %d en cuarentena.", len(c.Culprits), q)
	}
	out = append(out, cul)

	sc := ReleaseCheck{ID: "analisis", Title: "Análisis completo del antivirus sin amenazas", Need: true}
	switch {
	case externalAV:
		sc.OK, sc.Detail = true, "Indicado por el administrador: analizado con otro antivirus."
	case scan.Running:
		sc.Detail = "Analizando desde " + scan.Start.Format("15:04") + "… (puede tardar más de una hora)"
	case scan.End.IsZero() || scan.End.Before(c.Since):
		sc.Detail = "Falta hacerlo después de la detección."
	case scan.Error != "":
		sc.Detail = scan.Error
	case scan.OK:
		sc.OK, sc.Detail = true, "Microsoft Defender no encontró amenazas ("+scan.End.Format("02/01 15:04")+")."
	default:
		sc.Detail = "Microsoft Defender ha encontrado amenazas: revísalas en Seguridad de Windows y vuelve a analizar."
	}
	out = append(out, sc)

	pe := ReleaseCheck{ID: "inicio", Title: "Sin programas nuevos que arranquen solos", Need: true, List: persist}
	switch {
	case len(persist) == 0:
		pe.OK, pe.Detail = true, "No hay entradas nuevas de inicio automático ni tareas programadas desde el ataque."
	case reviewed:
		pe.OK, pe.Detail = true, fmt.Sprintf("%d cambio(s) revisado(s) por el administrador.", len(persist))
	default:
		pe.Detail = fmt.Sprintf("%d cambio(s) desde el ataque: revísalos y márcalos como revisados.", len(persist))
	}
	out = append(out, pe)

	de := ReleaseCheck{ID: "senuelos", Title: "No ha vuelto a tocarse ningún documento trampa", Need: true, OK: newAttacks == 0}
	if newAttacks == 0 {
		de.Detail = "Desde la contención, ningún señuelo ha cambiado."
	} else {
		de.Detail = fmt.Sprintf("%d detección(es) nuevas durante la contención: algo sigue activo.", newAttacks)
	}
	out = append(out, de)
	return out
}

func CanRelease(l []ReleaseCheck) bool {
	for _, c := range l {
		if c.Need && !c.OK {
			return false
		}
	}
	return true
}
