package main

import "testing"

func TestVendorUpdaters(t *testing.T) {
	if len(VendorUpdatersFor("Google.Chrome")) != 2 || len(VendorUpdatersFor("Microsoft.Edge")) != 1 || len(VendorUpdatersFor("Notepad++.Notepad++")) != 0 {
		t.Fatal("actualizadores mal elegidos")
	}
}

func TestPickAppExe(t *testing.T) {
	if p := PickAppExe("OBS Studio", `C:\P\obs-studio\bin\64bit\obs64.exe`, "", nil); p == "" {
		t.Fatal("debe usar el proceso abierto")
	}
	if p := PickAppExe("Notepad++ (64-bit x64)", "", `"C:\Program Files\Notepad++\notepad++.exe",0`, nil); p != `C:\Program Files\Notepad++\notepad++.exe` {
		t.Fatal("icono:", p)
	}
	if p := PickAppExe("Discord", "", `C:\U\Discord\Update.exe`, []string{`C:\U\Discord\Update.exe`, `C:\U\Discord\Discord.exe`}); p != `C:\U\Discord\Discord.exe` {
		t.Fatal("carpeta:", p)
	}
	if p := PickAppExe("Zoom Workplace", "", `C:\Z\uninstall.exe`, []string{`C:\Z\Installer.exe`, `C:\Z\Zoom.exe`, `C:\Z\CptHost.exe`}); p != `C:\Z\Zoom.exe` {
		t.Fatal("zoom:", p)
	}
	if p := PickAppExe("Algo Raro", "", "", []string{`C:\a\x.exe`, `C:\a\y.exe`}); p != "" {
		t.Fatal("no debe adivinar:", p)
	}
}

func TestFallbackWorth(t *testing.T) {
	if ForceWorth(WingetResult{Message: "El instalador descargado no coincide con la huella publicada"}) {
		t.Fatal("huella: no forzar")
	}
	if !SelfUpdateWorth(WingetResult{Message: "El instalador descargado no coincide con la huella publicada"}) {
		t.Fatal("huella: sí que se actualice solo")
	}
	if ForceWorth(WingetResult{InUse: true}) || !ForceWorth(WingetResult{Message: "winget no encuentra una versión nueva aplicable"}) {
		t.Fatal("force")
	}
}

func TestParseHomepage(t *testing.T) {
	es := "Encontrado OBS Studio [OBSProject.OBSStudio]\nVersión: 32.0.2\nDirección URL del publicador: https://obsproject.com\nInstalador:\n  Dirección URL del instalador: https://github.com/x/y.exe\n"
	if u := ParseHomepage(es); u != "https://obsproject.com" {
		t.Fatal(u)
	}
	en := "Version: 1\nHomepage: https://www.7-zip.org/\nInstaller Url: https://www.7-zip.org/a/7z.exe\n"
	if u := ParseHomepage(en); u != "https://www.7-zip.org/" {
		t.Fatal(u)
	}
	if ParseHomepage("Installer Url: https://x/y.exe") != "" {
		t.Fatal("no debe usar la URL del instalador")
	}
}
