package main

// Plan B del actualizador de programas: cuando winget no consigue actualizar, se prueba
// (1) a reinstalar la última versión encima, (2) el actualizador propio del fabricante y
// (3) abrir el programa para que se actualice solo, como haría una persona.

import (
	"path/filepath"
	"strings"
)

// VendorUpdater: actualizadores oficiales que se pueden lanzar en silencio.
// Las rutas usan %ProgramFiles(x86)% y comodines; args son los que usa la tarea programada del fabricante.
type VendorUpdater struct {
	Name  string
	Paths []string
	Args  []string
}

var vendorUpdaters = []struct {
	prefix string
	u      VendorUpdater
}{
	{"google.chrome", VendorUpdater{"Google Update", []string{`%ProgramFiles(x86)%\Google\GoogleUpdater\*\updater.exe`, `%ProgramFiles%\Google\GoogleUpdater\*\updater.exe`}, []string{"--wake", "--system"}}},
	{"google.chrome", VendorUpdater{"Google Update", []string{`%ProgramFiles(x86)%\Google\Update\GoogleUpdate.exe`}, []string{"/ua", "/installsource", "scheduler"}}},
	{"microsoft.edge", VendorUpdater{"Microsoft Edge Update", []string{`%ProgramFiles(x86)%\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe`}, []string{"/ua", "/installsource", "scheduler"}}},
	{"brave.brave", VendorUpdater{"Brave Update", []string{`%ProgramFiles(x86)%\BraveSoftware\Update\BraveUpdate.exe`}, []string{"/ua", "/installsource", "scheduler"}}},
	{"adobe.acrobat", VendorUpdater{"Adobe Updater", []string{`%ProgramFiles(x86)%\Common Files\Adobe\ARM\1.0\AdobeARM.exe`, `%ProgramFiles%\Common Files\Adobe\ARM\1.0\AdobeARM.exe`}, nil}},
}

// VendorUpdatersFor devuelve los actualizadores conocidos para un id de winget.
func VendorUpdatersFor(wingetID string) []VendorUpdater {
	id := strings.ToLower(wingetID)
	var l []VendorUpdater
	for _, v := range vendorUpdaters {
		if strings.HasPrefix(id, v.prefix) {
			l = append(l, v.u)
		}
	}
	return l
}

// ForceWorth: ¿tiene sentido reinstalar encima con winget install --force?
// No si el fallo es de seguridad (huella), de espacio, de red, de directiva o cancelado.
func ForceWorth(r WingetResult) bool {
	m := strings.ToLower(r.Message)
	return !r.OK && !r.InUse && !r.Retry && !hasAny(m, "huella", "espacio", "conexión", "directiva", "canceló")
}

// SelfUpdateWorth: ¿se puede intentar que el propio programa se actualice?
// La huella no coincide = descarga de winget mala; el programa usa la suya, así que sí.
func SelfUpdateWorth(r WingetResult) bool {
	m := strings.ToLower(r.Message)
	return !r.OK && !hasAny(m, "espacio", "conexión", "directiva", "canceló")
}

var badExe = []string{"unins", "uninst", "setup", "install", "update", "updater", "crash", "report", "helper", "elevat", "service", "vc_redist", "notification", "launcher_helper"}

func exeLooksOK(p string) bool {
	b := strings.ToLower(filepath.Base(p))
	if !strings.HasSuffix(b, ".exe") {
		return false
	}
	return !hasAny(b, badExe...)
}

// PickAppExe elige el ejecutable principal de un programa: primero el que estaba abierto,
// luego el icono registrado, y si no el .exe de su carpeta que más se parece al nombre.
func PickAppExe(name, running, icon string, files []string) string {
	if running != "" && exeLooksOK(running) {
		return running
	}
	if icon != "" {
		p := strings.Trim(strings.TrimSpace(strings.Split(icon, ",")[0]), `"`)
		if exeLooksOK(p) {
			return p
		}
	}
	key := strings.ReplaceAll(NameKey(name), " ", "")
	first := ""
	if f := strings.Fields(NameKey(name)); len(f) > 0 {
		first = f[0]
	}
	best, score := "", 0
	for _, f := range files {
		if !exeLooksOK(f) {
			continue
		}
		b := strings.TrimSuffix(strings.ToLower(filepath.Base(f)), ".exe")
		s := 1
		switch {
		case b == key || b == first:
			s = 4
		case len(b) >= 3 && (strings.Contains(key, b) || strings.Contains(b, key)):
			s = 3
		case first != "" && len(first) >= 3 && strings.Contains(b, first):
			s = 2
		}
		if s > score {
			best, score = f, s
		}
	}
	if score >= 2 || len(files) == 1 {
		return best
	}
	return ""
}

// ParseHomepage saca de `winget show` la web oficial del programa (no la del instalador),
// para abrirla como último recurso y que la persona descargue la versión nueva.
func ParseHomepage(out string) string {
	pref := []string{"homepage", "página principal", "pagina principal", "publisher url", "dirección url del publicador", "url del publicador", "release notes url", "url de notas de la versión"}
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	for _, k := range pref {
		for _, l := range lines {
			t := strings.TrimSpace(l)
			i := strings.Index(t, ":")
			if i < 0 || strings.ToLower(strings.TrimSpace(t[:i])) != k {
				continue
			}
			if u := strings.TrimSpace(t[i+1:]); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				return u
			}
		}
	}
	return ""
}

// HopelessFail: fallos que ninguna otra vía arregla ahora mismo (sin espacio, sin conexión,
// bloqueado por directiva). Todo lo demás merece seguir probando.
func HopelessFail(r WingetResult) bool {
	return hasAny(strings.ToLower(r.Message), "espacio", "conexión", "directiva")
}

// BadDownload: la descarga de winget no coincide con su huella; las vías que usan esa misma
// descarga (reinstalar encima, instalador a la vista) se saltan.
func BadDownload(r WingetResult) bool { return hasAny(strings.ToLower(r.Message), "huella") }
