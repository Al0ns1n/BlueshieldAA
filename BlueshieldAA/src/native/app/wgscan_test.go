package main

import (
	"reflect"
	"testing"
)

func TestParseUpgradeUnOrigen(t *testing.T) {
	raw := "   - \r   \\ \rNombre                 Id                          Versión        Disponible\n" +
		"---------------------------------------------------------------------------------\n" +
		"ChatGPT                OpenAI.ChatGPT              26.1212.4238.0 26.1215.2850.0\n" +
		"Herramienta            Acme.Tool                   23             v24\n" +
		"2 actualizaciones disponibles.\n"
	l := ParseWingetUpgrade(raw, "winget")
	want := []WingetPkg{
		{Name: "ChatGPT", ID: "OpenAI.ChatGPT", Version: "26.1212.4238.0", Available: "26.1215.2850.0", Source: "winget"},
		{Name: "Herramienta", ID: "Acme.Tool", Version: "23", Available: "v24", Source: "winget"},
	}
	if !reflect.DeepEqual(l, want) {
		t.Errorf("%+v", l)
	}
	// con las cinco columnas de siempre no cambia nada
	if a, b := ParseWingetTable(wingetES), ParseWingetUpgrade(wingetES, "x"); len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Errorf("cinco columnas: %+v / %+v", a, b)
	}
}

func TestParseSources(t *testing.T) {
	raw := "Nombre      Argumento                                     Explícito\n" +
		"-------------------------------------------------------------------\n" +
		"msstore     https://storeedgefd.dsp.mp.microsoft.com/v9.0 false\n" +
		"winget      https://cdn.winget.microsoft.com/cache        false\n" +
		"winget-font https://cdn.winget.microsoft.com/fonts        true\n"
	if l := ParseWingetSources(raw); !reflect.DeepEqual(l, []string{"msstore", "winget"}) {
		t.Error(l)
	}
	old := "Nombre  Argumento\n-----------------------------------------------\nwinget  https://cdn.winget.microsoft.com/cache\nempresa https://winget.example.com/\n"
	if l := ParseWingetSources(old); !reflect.DeepEqual(l, []string{"winget", "empresa"}) {
		t.Error(l)
	}
}

func TestMergePkgs(t *testing.T) {
	m := MergePkgs([]WingetPkg{{Name: "Spotify", ID: "Spotify.Spotify"}}, []WingetPkg{{Name: "Spotify", ID: "9NCBCSZSJRSB"}, {Name: "WhatsApp", ID: "9NKSQGP7F2NH"}, {Name: "WhatsApp", ID: "9NKSQGP7F2NH"}})
	if len(m) != 2 || m[1].Name != "WhatsApp" {
		t.Errorf("%+v", m)
	}
}

func TestMsix(t *testing.T) {
	l := []MsixPkg{
		{Name: "Microsoft.WindowsCalculator", Version: "11.2405.2.0", Publisher: "8wekyb3d8bbwe"},
		{Name: "OpenAI.ChatGPT-Desktop", Version: "26.1212.4238.0", Publisher: "2p2nqsd0c76g0"},
		{Name: "Microsoft.OutlookForWindows", Version: "1.2026.1026.100", Publisher: "8wekyb3d8bbwe"},
		{Name: "Uno", Version: "1.0.0.0", Publisher: "a"},
	}
	p, ok := MsixFor(l, "OpenAI.ChatGPT", "ChatGPT", "26.1212.4238.0")
	if !ok || p.Name != "OpenAI.ChatGPT-Desktop" {
		t.Fatalf("%+v %v", p, ok)
	}
	if p, ok := MsixFor(l, "Microsoft.Outlook", "Outlook for Windows", "1.2026.1026.100"); !ok || p.Name != "Microsoft.OutlookForWindows" {
		t.Errorf("%+v %v", p, ok)
	}
	if _, ok := MsixFor(l, "Acme.Otro", "Otro", "1.0.0.0"); ok {
		t.Error("1.0.0.0 no identifica a nadie")
	}
	if _, ok := MsixFor(l, "Docker.DockerDesktop", "Docker Desktop", "4.102.0"); ok {
		t.Error("Docker no es un paquete")
	}
	l = append(l, MsixPkg{Name: "OpenAI.ChatGPT-Desktop", Version: "26.1215.2850.0", Publisher: "2p2nqsd0c76g0"})
	if v := MsixVersion(l, p); v != "26.1215.2850.0" {
		t.Error(v)
	}
}

func TestDeferred(t *testing.T) {
	mk := func(av string) *Item {
		return &Item{Name: "ChatGPT", Arg: "OpenAI.ChatGPT", Action: "winget", Status: "Actualizar", Available: av}
	}
	def := map[string]string{"OpenAI.ChatGPT": "2", "Otro": "1"}
	it := mk("2")
	MarkDeferred([]*Item{it}, def)
	if it.Status != "Pendiente" || it.Alt != "closeupdate" || len(def) != 1 {
		t.Errorf("%+v %v", it, def)
	}
	it = mk("3") // ha salido otra más nueva: se vuelve a ofrecer
	MarkDeferred([]*Item{it}, def)
	if it.Status != "Actualizar" || len(def) != 0 {
		t.Errorf("%+v %v", it, def)
	}
}

func TestInterpretMsix(t *testing.T) {
	for _, o := range []string{
		"Encontrado ChatGPT [OpenAI.ChatGPT] Versión 26.1215.2850.0\nIniciando instalación de paquete...\nSe instaló correctamente. Reinicie la aplicación para completar la actualización.\n",
		"Starting package install...\nSuccessfully installed. Restart the application to complete the upgrade.\n",
	} {
		if r := InterpretWinget(o, 0); !r.OK || !r.AppRestart || r.Reboot {
			t.Errorf("%+v", r)
		}
	}
	if r := InterpretWinget("Instalado correctamente\n", 0); !r.OK || r.AppRestart {
		t.Errorf("%+v", r)
	}
	if r := InterpretWinget("Se ha producido un error inesperado al ejecutar el comando:\n0x80073d02 : paquetes en uso", -2147009278); r.OK || !r.InUse {
		t.Errorf("%+v", r)
	}
}
