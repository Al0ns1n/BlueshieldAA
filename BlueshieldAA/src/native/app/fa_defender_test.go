package main

import "testing"

func TestParseMpScan(t *testing.T) {
	clean := "Scan starting...\nScan finished.\nScanning C:\\x\\a.conf found no threats.\n"
	if s := ParseMpScan(clean, 0); s != "Sin amenazas" {
		t.Fatal(s)
	}
	fail := "Scan starting...\nCmdTool: Failed with hr = 0x80508023. Check C:\\Users\\u\\AppData\\Local\\Temp\\MpCmdRun.log for more information\n"
	if s := ParseMpScan(fail, 2); s != "No pudo analizarlo (0x80508023)" {
		t.Fatal("código 2 sin amenaza no es amenaza:", s)
	}
	bad := "Scanning C:\\x\\eicar.com found 1 threats.\n\n<===========================LIST OF DETECTED THREATS==========================>\n----------------------------- Threat information ------------------------------\nThreat                  : Virus:DOS/EICAR_Test_File\nResources               : 1 total\n"
	if s := ParseMpScan(bad, 2); s != "AMENAZA: Virus:DOS/EICAR_Test_File" {
		t.Fatal(s)
	}
	if s := ParseMpScan("Scanning x found 2 threats.", 2); s != "AMENAZA detectada" {
		t.Fatal(s)
	}
	if s := ParseMpScan("", 2); s != "No pudo analizarlo (código 2)" {
		t.Fatal(s)
	}
}

func TestConfigKind(t *testing.T) {
	fc := []byte("<?xml version=\"1.0\"?>\n<forticlient_configuration>\n<vpn><sslvpn><connections><connection><server>vpn.ejemplo.com:443</server>")
	if k := ConfigKind("vpns.conf", ".conf", fc); k != "configuración de VPN de FortiClient" {
		t.Fatal(k)
	}
	if k := ConfigKind("a.ovpn", ".ovpn", []byte("client\ndev tun\nremote 203.0.113.5 1194")); k != "configuración de OpenVPN" {
		t.Fatal(k)
	}
	if ConfigKind("a.txt", ".txt", []byte("hola")) != "" {
		t.Fatal("texto normal no es configuración")
	}
}

func TestConfigFileNotSuspicious(t *testing.T) {
	fc := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<forticlient_configuration>\n<vpn><sslvpn><connections><connection><name>Oficina</name><server>https://vpn.ejemplo.com:10443/acceso</server><username>usuario</username></connection></connections></sslvpn>\n<ipsecvpn><gateway>203.0.113.7</gateway><gateway>198.51.100.20</gateway></ipsecvpn></vpn>\n</forticlient_configuration>\n")
	r := AnalyzeBytes(`C:\Users\u\Downloads\vpns.conf`, fc, int64(len(fc)))
	if r.Score > 10 {
		t.Fatalf("una configuración de VPN no debe salir sospechosa: %d %+v", r.Score, r.Findings)
	}
}
