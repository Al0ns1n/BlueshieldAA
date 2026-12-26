package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// disco de mentira para probar el detector sin tocar archivos
type fakeDisk map[string][]byte

func (d fakeDisk) head(p string) ([]byte, error) {
	b, ok := d[strings.ToLower(p)]
	if !ok {
		return nil, errors.New("no existe")
	}
	if len(b) > 4096 {
		b = b[:4096]
	}
	return b, nil
}
func (d fakeDisk) exists(p string) bool { _, ok := d[strings.ToLower(p)]; return ok }

type rig struct {
	t   *testing.T
	d   fakeDisk
	m   *MassDetector
	now time.Time
	why string
	at  int // en qué archivo saltó
	n   int
}

func newRig(t *testing.T) *rig {
	d := fakeDisk{}
	return &rig{t: t, d: d, m: NewMassDetector(d.head, d.exists), now: time.Unix(1e9, 0)}
}

func (r *rig) wait(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(25 * time.Millisecond)
		if hit, why, _ := r.m.Step(r.now); hit && r.why == "" {
			r.why, r.at = why, r.n
		}
	}
}
func (r *rig) put(p string, b []byte) {
	act := fsAdded
	if r.d.exists(p) {
		act = fsModified
	}
	r.d[strings.ToLower(p)] = b
	r.m.Feed(FsEvent{Act: act, Path: p}, r.now)
	r.m.Feed(FsEvent{Act: fsModified, Path: p}, r.now)
}
func (r *rig) del(p string) {
	delete(r.d, strings.ToLower(p))
	r.m.Feed(FsEvent{Act: fsRemoved, Path: p}, r.now)
}
func (r *rig) ren(a, b string) {
	r.d[strings.ToLower(b)] = r.d[strings.ToLower(a)]
	delete(r.d, strings.ToLower(a))
	r.m.Feed(FsEvent{Act: fsRenamed, Path: b, Old: a}, r.now)
}

func realDoc(ext string, i int) []byte {
	switch ext {
	case ".docx", ".zip", ".xlsx":
		return append([]byte("PK\x03\x04"), noise(9000, int64(i))...)
	case ".pdf":
		return append([]byte("%PDF-1.7\n"), noise(9000, int64(i))...)
	case ".jpg":
		return append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, noise(9000, int64(i))...)
	case ".mp4":
		return append([]byte("\x00\x00\x00\x18ftypmp42"), noise(9000, int64(i))...)
	}
	return bytes.Repeat([]byte(fmt.Sprintf("Linea %d con ñ y acentos; 12,50 EUR\r\n", i)), 200)
}

var mixed = []string{".docx", ".pdf", ".jpg", ".txt", ".xlsx"}

func (r *rig) fill(n int, exts ...string) (l []string) {
	for i := 0; i < n; i++ {
		x := exts[i%len(exts)]
		p := fmt.Sprintf(`C:\Users\a\Documents\doc%03d%s`, i, x)
		r.d[strings.ToLower(p)] = realDoc(x, i)
		l = append(l, p)
	}
	return
}

func TestMassDetectaAtaques(t *testing.T) {
	cases := map[string]struct {
		exts []string
		max  int // archivos perdidos como mucho hasta que salta
		do   func(r *rig, p string, i int)
	}{
		"cifra y renombra":                  {mixed, 14, func(r *rig, p string, i int) { r.put(p, noise(9000, int64(i+900))); r.ren(p, p+".lockbit") }},
		"cifra sin cambiar el nombre":       {mixed, 14, func(r *rig, p string, i int) { r.put(p, noise(9000, int64(i+900))) }},
		"solo fotos, sin cambiar el nombre": {[]string{".jpg"}, 20, func(r *rig, p string, i int) { r.put(p, noise(9000, int64(i+900))) }},
		"archivo nuevo y borra el original": {mixed, 60, func(r *rig, p string, i int) { r.put(p+".crypt", noise(9000, int64(i+900))); r.del(p) }},
		"nombre al azar al renombrar": {mixed, 14, func(r *rig, p string, i int) {
			r.put(p, noise(9000, int64(i+900)))
			r.ren(p, fmt.Sprintf(`C:\Users\a\Documents\%x.%x`, noise(5, int64(i)), noise(2, int64(i))))
		}},
		"nombre al azar en archivo nuevo": {mixed, 20, func(r *rig, p string, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Documents\%x`, noise(8, int64(i))), noise(9000, int64(i+900)))
			r.del(p)
		}},
		"renombra y deja el principio intacto": {mixed, 30, func(r *rig, p string, i int) { r.ren(p, p+".blackcat") }},
	}
	for name, c := range cases {
		r := newRig(t)
		for i, p := range r.fill(150, c.exts...) {
			c.do(r, p, i)
			r.n++
			r.wait(25 * time.Millisecond)
		}
		r.wait(5 * time.Second)
		if r.why == "" {
			t.Errorf("%s: no se detecta", name)
		} else if r.at > c.max {
			t.Errorf("%s: salta tarde, en el archivo %d", name, r.at)
		} else {
			t.Logf("%-40s salta en el archivo %2d · %s", name, r.at, r.why)
		}
	}
}

func TestMassSinFalsasAlarmas(t *testing.T) {
	doc := func(i int) string { return fmt.Sprintf(`C:\Users\a\Documents\doc%03d%s`, i, mixed[i%5]) }
	gz := func(i int) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write(noise(9000, int64(i)))
		w.Close()
		return b.Bytes()
	}
	cases := map[string]func(r *rig, i int){
		"copiar 300 documentos": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Pictures\n%d%s`, i, mixed[i%5]), realDoc(mixed[i%5], i))
		},
		"poner otro nombre a las fotos": func(r *rig, i int) { r.ren(doc(i), fmt.Sprintf(`C:\Users\a\Documents\Viaje %d%s`, i, mixed[i%5])) },
		"copias .bak":                   func(r *rig, i int) { r.ren(doc(i), doc(i)+".bak") },
		"borrar todo":                   func(r *rig, i int) { r.del(doc(i)) },
		"guardar en Word": func(r *rig, i int) {
			p := `C:\Users\a\Documents\carta.docx`
			r.put(`C:\Users\a\Documents\~WRD0.tmp`, noise(9000, 5))
			r.ren(p, `C:\Users\a\Documents\~WRL1.tmp`)
			r.ren(`C:\Users\a\Documents\~WRD0.tmp`, p)
			r.d[strings.ToLower(p)] = realDoc(".docx", i)
		},
		"comprimir cada archivo":                    func(r *rig, i int) { r.put(doc(i)+".gz", gz(i)); r.del(doc(i)) },
		"cifrar copias con GPG (originales siguen)": func(r *rig, i int) { r.put(doc(i)+".gpg", noise(9000, int64(i))) },
		"zip partido en trozos": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Documents\copia.zip.%03d`, i), noise(9000, int64(i)))
		},
		"descargas del navegador": func(r *rig, i int) {
			p := fmt.Sprintf(`C:\Users\a\Downloads\f%d.pdf`, i)
			r.put(p+".crdownload", noise(9000, 3))
			r.d[strings.ToLower(p+".crdownload")] = realDoc(".pdf", i)
			r.ren(p+".crdownload", p)
		},
		"torrent a medio bajar": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Downloads\v%d.mp4`, i%8), append(make([]byte, 4096), noise(9000, int64(i))...))
		},
		"partidas y cachés de juegos": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Documents\My Games\save%d.dat`, i), noise(9000, int64(i)))
		},
		"bóveda de Cryptomator": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Documents\Boveda\%x.c9r`, noise(6, int64(i))), noise(9000, int64(i)))
			r.del(doc(i))
		},
		"Word con contraseña (formato OLE)": func(r *rig, i int) { r.put(doc(i), append([]byte{0xD0, 0xCF, 0x11, 0xE0}, noise(9000, int64(i))...)) },
		"foto PNG con nombre .jpg": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Pictures\w%d.jpg`, i), append([]byte("\x89PNG\r\n"), noise(9000, int64(i))...))
		},
		"compilar un proyecto": func(r *rig, i int) {
			r.put(fmt.Sprintf(`C:\Users\a\Documents\app\obj\m%d.o`, i), noise(9000, int64(i)))
			r.put(fmt.Sprintf(`C:\Users\a\Documents\app\src\m%d.json`, i), realDoc(".txt", i))
		},
	}
	for name, do := range cases {
		r := newRig(t)
		r.fill(300, mixed...)
		r.d[`c:\users\a\documents\carta.docx`] = realDoc(".docx", 1)
		for i := 0; i < 300; i++ {
			do(r, i)
			r.n++
			r.wait(25 * time.Millisecond)
		}
		r.wait(6 * time.Second)
		if r.why != "" {
			t.Errorf("falsa alarma al %s (en el %d): %s", name, r.at, r.why)
		}
	}
}

func TestLooksEncrypted(t *testing.T) {
	for i, x := range []string{".docx", ".pdf", ".jpg", ".mp4", ".txt"} {
		b := realDoc(x, i)
		if looksEncrypted(b[:4096]) {
			t.Errorf("%s normal tomado por cifrado", x)
		}
		for k := range b {
			b[k] ^= noise(len(b), 77)[k%100]
			if k > 4200 {
				break
			}
		}
	}
	for _, n := range []int{512, 700, 1024, 4096} {
		miss := 0
		for s := 0; s < 300; s++ {
			if !looksEncrypted(noise(n, int64(s))) {
				miss++
			}
		}
		if miss > 6 {
			t.Errorf("ruido de %d bytes: %d de 300 no reconocidos", n, miss)
		}
	}
	if looksEncrypted(noise(300, 1)) || looksEncrypted(make([]byte, 4096)) {
		t.Error("archivo diminuto o vacío")
	}
}

func TestNombresPorEquipo(t *testing.T) {
	a, b := decoyPool("AAAA1111"), decoyPool("BBBB2222")
	common := 0
	for n := range a {
		if b[n] {
			common++
		}
		if strings.ContainsAny(n, `\/:*?"<>|`) || strings.TrimSpace(n) != n || len(n) > 60 {
			t.Errorf("nombre no válido: %q", n)
		}
	}
	if len(a) < 24 || common > 3 {
		t.Errorf("%d nombres, %d en común entre dos equipos", len(a), common)
	}
	for _, v := range []int{0, 1, 2} {
		if n := decoyName("AAAA1111", ".docx", v); n > "1" {
			t.Errorf("%q no queda de los primeros", n)
		}
		if n := decoyName("AAAA1111", ".pdf", v); n[0] != 'z' && n[0] != '_' {
			t.Errorf("%q no queda de los últimos", n)
		}
	}
}

func TestPickSubfolders(t *testing.T) {
	root := t.TempDir()
	if ok, _ := FolderAllowed(root); !ok { // en Windows la carpeta temporal está excluida
		root, _ = os.MkdirTemp(".", "prueba")
		root, _ = filepath.Abs(root)
		defer os.RemoveAll(root)
	}
	mk := func(dir string, files ...string) {
		os.MkdirAll(filepath.Join(root, dir), 0o755)
		for _, f := range files {
			os.WriteFile(filepath.Join(root, dir, f), []byte("x"), 0o644)
		}
	}
	mk(".", "a.docx", "b.docx", "c.docx")
	mk("Trabajo", "a.docx", "b.pdf", "c.xlsx")
	mk("Trabajo/2024", "a.docx", "b.pdf", "c.xlsx", "d.xlsx")
	mk("Poco", "a.docx")
	mk("Programa", "app.exe", "a.txt", "b.txt", "c.txt")
	mk("Programa/docs", "a.pdf", "b.pdf", "c.pdf")
	mk("Repo/.git", "HEAD")
	mk("Repo", "a.md", "b.md", "c.md")
	mk("Web", "package.json", "a.html", "b.html", "c.html")
	mk("node_modules/x", "a.md", "b.md", "c.md")
	os.WriteFile(filepath.Join(root, "Trabajo", "00 Trampa.docx"), []byte("x"), 0o644)
	got, named := pickSubfolders(root, 40, map[string]bool{"00 trampa.docx": true})
	if len(named) != 1 {
		t.Errorf("señuelos sueltos: %v", named)
	}
	want := []string{filepath.Join(root, "Trabajo"), filepath.Join(root, "Trabajo", "2024")}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("subcarpetas: %v", got)
	}
	if l, _ := pickSubfolders(root, 1, nil); len(l) != 1 {
		t.Errorf("límite: %v", l)
	}
}

func TestCulpables(t *testing.T) {
	now := map[int]procIO{10: {"brave.exe", 1, 90 << 20}, 11: {"factura.exe", 2, 60 << 20}, 12: {"svchost.exe", 1, 9 << 20}, 13: {"nuevo.exe", 50, 3 << 20}, 14: {"quieto.exe", 1, 500 << 20}}
	old := map[int]procIO{10: {"brave.exe", 1, 80 << 20}, 11: {"factura.exe", 2, 0}, 12: {"svchost.exe", 1, 8 << 20}, 13: {"viejo.exe", 7, 900 << 20}, 14: {"quieto.exe", 1, 500 << 20}}
	l := rankWriters(now, old, 256<<10)
	if len(l) != 4 || l[0].PID != 11 || l[1].PID != 10 || l[2].PID != 13 {
		t.Fatalf("orden: %+v", l)
	}
	mk := func(name, act string, d uint64) suspect {
		return suspect{Culprit{PID: int(d), Name: name, Action: act}, d}
	}
	names := func(l []Culprit) (s string) {
		for _, c := range l {
			s += c.Name + ":" + c.Action + " "
		}
		return
	}
	// el navegador escribía a la vez: no se le toca
	if s := names(selectCulprits([]suspect{mk("brave.exe", actFreeze, 100), mk("factura.exe", actQuarantine, 60), mk("otro.exe", actQuarantine, 5)})); s != "factura.exe:cuarentena " {
		t.Errorf("culpables: %s", s)
	}
	if s := names(selectCulprits([]suspect{mk("brave.exe", actFreeze, 100), mk("steam.exe", actFreeze, 60)})); s != "brave.exe:congelar " {
		t.Errorf("solo firmados: %s", s)
	}
	if len(selectCulprits(nil)) != 0 {
		t.Error("nadie")
	}
	for _, c := range [][4]string{{"factura.exe", "Sin firmar", "", actQuarantine}, {"factura.exe", "Firma no válida", "Microsoft", actQuarantine}, {"brave.exe", "Firmado", "Brave Software, Inc.", actFreeze},
		{"powershell.exe", "Microsoft", "Microsoft Windows", actClose}, {"OneDrive.exe", "Microsoft", "Microsoft Corporation", ""}, {"ekrn.exe", "Firmado", "ESET, spol. s r.o.", ""}} {
		if got := CulpritAction(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v → %q", c, got)
		}
	}
}
