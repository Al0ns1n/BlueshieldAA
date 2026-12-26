package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"image/jpeg"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestDecoysValidos(t *testing.T) {
	for _, n := range []string{decoyName("PC1", ".docx", 0), decoyName("PC1", ".xlsx", 1), decoyName("PC1", ".pdf", 2), decoyName("PC1", ".txt", 3), decoyName("PC1", ".jpg", 4)} {
		b := DecoyBytes(n, "PC1")
		if !bytes.Equal(b, DecoyBytes(n, "PC1")) {
			t.Errorf("%s no sale siempre igual", n)
		}
		if looksEncrypted(b) || len(b) < 500 {
			t.Errorf("%s: %d bytes, parece cifrado %v", n, len(b), looksEncrypted(b))
		}
		switch filepath.Ext(n) {
		case ".docx", ".xlsx":
			if _, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err != nil {
				t.Errorf("%s no es un zip válido", n)
			}
		case ".jpg":
			if _, err := jpeg.Decode(bytes.NewReader(b)); err != nil {
				t.Errorf("%s no es un JPEG válido", n)
			}
		case ".pdf":
			if !bytes.HasPrefix(b, []byte("%PDF")) || !bytes.Contains(b, []byte("%%EOF")) {
				t.Errorf("pdf")
			}
		}
		// el motor de análisis no debe ver nada raro en un señuelo
		if r := AnalyzeBytes(n, b, int64(len(b))); r.Score > 0 {
			t.Errorf("%s puntúa %d", n, r.Score)
		}
	}
}

func putDecoys(t *testing.T, d string, exts ...string) []Decoy {
	var list []Decoy
	for _, x := range exts {
		p := filepath.Join(d, decoyName("M", x, 0))
		if err := os.WriteFile(p, DecoyBytes(filepath.Base(p), "M"), 0o644); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		list = append(list, Decoy{Path: p, Size: fi.Size(), MTime: fi.ModTime().UnixNano() - 1e11, V: 2})
	}
	return list
}

func noise(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

func TestCheckDecoys(t *testing.T) {
	list := putDecoys(t, t.TempDir(), ".docx", ".txt", ".pdf", ".xlsx", ".jpg")
	if ev := CheckDecoys(list, "M", false); len(ev) != 0 {
		t.Fatalf("solo ha cambiado la fecha: %+v", ev)
	}
	if ev := CheckDecoys(list, "M", false); len(ev) != 0 {
		t.Fatalf("la fecha nueva no se ha apuntado: %+v", ev)
	}
	one := func(i int) DecoyEvent {
		t.Helper()
		ev := CheckDecoys(list[i:i+1], "M", false)
		if len(ev) != 1 {
			t.Fatalf("señuelo %d: %+v", i, ev)
		}
		return ev[0]
	}
	// alguien abre el de texto y le añade una línea: no es un ataque
	b, _ := os.ReadFile(list[1].Path)
	os.WriteFile(list[1].Path, append(b, "comprar pan\r\n"...), 0o644)
	if e := one(1); e.Kind != "modificado" || !e.Soft {
		t.Errorf("retoque a mano: %+v", e)
	}
	// un programa de fotos mete una etiqueta en el JPG
	j, _ := os.ReadFile(list[4].Path)
	os.WriteFile(list[4].Path, append(append(append([]byte{}, j[:20]...), bytes.Repeat([]byte("exif"), 60)...), j[20:]...), 0o644)
	if e := one(4); !e.Soft {
		t.Errorf("etiqueta en una foto: %+v", e)
	}
	// cifrado en su sitio
	d, _ := os.ReadFile(list[2].Path)
	os.WriteFile(list[2].Path, noise(len(d), 1), 0o644)
	if e := one(2); e.Kind != "modificado" || e.Soft {
		t.Errorf("cifrado en su sitio: %+v", e)
	}
	// cifrado conservando tamaño y fecha: solo se ve leyendo el contenido
	list[2].Size, list[2].MTime = int64(len(d)), func() int64 { fi, _ := os.Stat(list[2].Path); return fi.ModTime().UnixNano() }()
	if len(CheckDecoys(list[2:3], "M", false)) != 0 || !IsAttack(CheckDecoys(list[2:3], "M", true)) {
		t.Error("cifrado con la fecha original")
	}
	// cifrado y renombrado
	os.WriteFile(list[0].Path+".locked", noise(900, 2), 0o644)
	os.Remove(list[0].Path)
	if e := one(0); e.Kind != "renombrado" || e.Soft {
		t.Errorf("renombrado: %+v", e)
	}
	// renombrado a mano sin cambiar de tipo, y borrado a mano
	os.Rename(list[3].Path, strings.TrimSuffix(list[3].Path, ".xlsx")+".copia.xlsx")
	if e := one(3); e.Kind != "renombrado" || !e.Soft {
		t.Errorf("renombrado a mano: %+v", e)
	}
	os.Remove(list[1].Path)
	os.WriteFile(strings.TrimSuffix(list[1].Path, ".txt")+" de Ana.docx", []byte("otro documento"), 0o644)
	if e := one(1); e.Kind != "borrado" || !e.Soft {
		t.Errorf("borrado a mano (con otro archivo de nombre parecido): %+v", e)
	}
	// borrar o mover una carpeta entera no es un ataque
	sub := filepath.Join(t.TempDir(), "Viaje")
	os.Mkdir(sub, 0o755)
	list = putDecoys(t, sub, ".docx", ".txt")
	os.Rename(sub, sub+" 2025")
	if ev := CheckDecoys(list, "M", false); len(ev) != 2 || ev[0].Kind != "movido" || IsAttack(ev) {
		t.Errorf("carpeta movida: %+v", ev)
	}
}

func TestRansomCommandYContencion(t *testing.T) {
	if RansomCommand(`C:\Windows\system32\vssadmin.exe  Delete Shadows /All /Quiet`) == "" {
		t.Error("vssadmin")
	}
	if RansomCommand(`bcdedit /set {default} recoveryenabled No`) == "" {
		t.Error("bcdedit")
	}
	ps := func(c string) string { // powershell -EncodedCommand
		var b []byte
		for _, r := range utf16.Encode([]rune(c)) {
			b = append(b, byte(r), byte(r>>8))
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	for _, c := range []string{
		`"C:\Windows\System32\vssadmin.exe" delete shadows /for=C: /oldest`, `"vssadmin.exe" Delete Shadows /Quiet /All`, `"vssadmin.EXE" resize shadowstorage /for=c: /on=c: /maxsize=401MB`,
		`C:\Windows\SysNative\vssadmin.exe resize shadowstorage /for=c: /maxsize=401MB`, `wmic.exe SHADOWCOPY DELETE /nointeractive`, `wmic shadowcopy where "ID like '%'" delete`,
		`powershell Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}`, `powershell "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"`,
		`powershell.exe -NoP -enc ` + ps(`Get-WmiObject Win32_Shadowcopy | Remove-WmiObject`), `powershell -e ` + ps(`vssadmin delete shadows /all /quiet`),
		`"bcdedit.exe" /set "{default}" recoveryenabled No`, `bcdedit /set {current} bootstatuspolicy ignoreallfailures`, `"wbadmin.exe" delete catalog -quiet`, `wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0`,
		`cmd.exe /c "vss^admin del^ete shad^ows /all /quiet & bcdedit /set {default} recoveryenabled no"`, `fsutil.exe usn deletejournal /D C:`, `cipher /w:C:\`, `diskshadow.exe /s c:\x.txt`,
	} {
		if RansomCommand(c) == "" {
			t.Errorf("no se reconoce: %s", c)
		}
	}
	for _, c := range []string{
		`vssadmin list shadows`, `powershell Get-CimInstance Win32_ShadowCopy | Select DeviceObject`, `wmic shadowcopy list brief`, `bcdedit /enum`, `bcdedit /set {default} recoveryenabled yes`, `wbadmin get versions`,
		`fsutil usn queryjournal C:`, `cipher /e C:\Docs`, `powershell -e ` + ps(`Get-Date`), `cmd /c dir C:\Users`, `powershell -ExecutionPolicy Bypass -File C:\x.ps1`, `wmic diskdrive get status`, ``,
	} {
		if k := RansomCommand(c); k != "" {
			t.Errorf("orden normal tomada por ataque (%s): %s", k, c)
		}
	}
	if RansomTool("chrome.exe") || RansomTool("notepad.exe") || !RansomTool("VSSADMIN.EXE") || !RansomTool("cmd.exe") {
		t.Error("herramientas que se vigilan")
	}
	cfg := &GuardConfig{InstallDir: `C:\Program Files\BlueShieldAA`}
	cases := []struct {
		n, p, s, c string
		us, want   bool
	}{
		{"explorer.exe", `C:\Windows\explorer.exe`, "Microsoft", "Microsoft Corporation", false, true},
		{"powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Microsoft", "Microsoft Corporation", false, false},
		{"powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Microsoft", "Microsoft Corporation", true, true},
		{"chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "Firmado", "Google LLC", false, false},
		{"ekrn.exe", `C:\Program Files\ESET\ESET Security\ekrn.exe`, "Firmado", "ESET, spol. s r.o.", false, true},
		{"BlueShieldAA.exe", `C:\Program Files\BlueShieldAA\BlueShieldAA.exe`, "Sin firmar", "", false, true},
		{"cifrador.exe", `C:\Users\a\AppData\Local\Temp\cifrador.exe`, "Sin firmar", "", false, false},
		{"csrss.exe", "", "", "", false, true},
		{"svchost.exe", `C:\Windows\System32\svchost.exe`, "Sin firmar", "", false, true},
		{"svchost.exe", `C:\Windows\Temp\svchost.exe`, "Sin firmar", "", false, false},
		{"svchost.exe", `C:\Users\a\windows\system32\svchost.exe`, "Sin firmar", "", false, false},
		{"notcsrss.exe", `C:\Windows\System32\notcsrss.exe`, "Sin firmar", "", false, false},
		{"SearchHost.exe", `C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe`, "Sin firmar", "", false, true},
		{"ia.exe", `C:\Users\a\ia.exe`, "Firmado", "Intelligent Tools Ltd", false, false},
		{"igfx.exe", `C:\Windows\System32\DriverStore\igfx.exe`, "Firmado", "Intel(R) Corporation", false, true},
	}
	for _, c := range cases {
		if got := AllowedInLockdown(c.n, c.p, c.s, c.c, cfg, c.us); got != c.want {
			t.Errorf("%s (%s): %v", c.n, c.p, got)
		}
	}
	if ok, _ := FolderAllowed(`C:\Users\usuario\OneDrive - Personal\Documentos`); ok {
		t.Error("OneDrive")
	}
	if ok, _ := FolderAllowed(`C:\Users\usuario\Documents`); !ok {
		t.Error("Documentos")
	}
	_ = strings.ToLower
}

func TestServiceExeYLiberar(t *testing.T) {
	cases := map[string]string{
		`"C:\Program Files\Foo\foo svc.exe" -k run`:       `C:\Program Files\Foo\foo svc.exe`,
		`%SystemRoot%\system32\svchost.exe -k netsvcs -p`: `C:\Windows\system32\svchost.exe`,
		`\SystemRoot\System32\drivers\x.sys`:              `C:\Windows\System32\drivers\x.sys`,
		`C:\Program Files\Bar\bar.exe /service`:           `C:\Program Files\Bar\bar.exe`,
	}
	for in, want := range cases {
		if got := ServiceExe(in, `C:\Windows`); got != want {
			t.Errorf("%q → %q", in, got)
		}
	}
	if MustStopService("LanmanServer", "Microsoft", "Microsoft Corporation") == "" || MustStopService("WinDefend", "Microsoft", "Microsoft Corporation") != "" {
		t.Error("servicios de Microsoft")
	}
	if MustStopService("ekrn", "Firmado", "ESET, spol. s r.o.") != "" || MustStopService("AnyDesk", "Firmado", "philandro Software GmbH") == "" {
		t.Error("servicios de terceros")
	}
	since := time.Now().Add(-time.Hour)
	c := Containment{Active: true, Since: since, Culprits: []Culprit{{Name: "x.exe", Quarantined: true}}}
	scan := ScanState{End: time.Now(), OK: true}
	if !CanRelease(ReleaseChecks(c, scan, nil, nil, 0, false, false)) {
		t.Error("todo bien debería poder liberarse")
	}
	if CanRelease(ReleaseChecks(c, ScanState{End: since.Add(-time.Minute), OK: true}, nil, nil, 0, false, false)) {
		t.Error("análisis anterior al ataque no vale")
	}
	if CanRelease(ReleaseChecks(c, scan, nil, []string{"HKLM Run: x"}, 0, false, false)) || !CanRelease(ReleaseChecks(c, scan, nil, []string{"x"}, 0, true, false)) {
		t.Error("inicio automático")
	}
	if CanRelease(ReleaseChecks(c, scan, []string{"x.exe"}, nil, 0, false, false)) || CanRelease(ReleaseChecks(c, scan, nil, nil, 1, false, false)) {
		t.Error("culpable o señuelos")
	}
}
