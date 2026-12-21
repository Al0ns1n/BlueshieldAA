package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func rHas(a *RouterAudit, st, title string) bool {
	for _, c := range a.Checks {
		if c.Status == st && strings.Contains(c.Title, title) {
			return true
		}
	}
	return false
}

func TestRouterEval(t *testing.T) {
	a := &RouterAudit{Wifi: WifiInfo{Connected: true, AuthCode: 2, Auth: "WEP", Cipher: "WEP"},
		Ports:    []RPort{{Port: 23}, {Port: 80}, {Port: 1900}},
		Mappings: []RMapping{{Proto: "TCP", Ext: 3389, Internal: "192.168.1.20", IntPort: 3389, Mine: true}},
		Devices:  []RDevice{{IP: "192.168.1.50", MAC: "aa:bb:cc:dd:ee:ff", New: true}}}
	evalRouter(a)
	for _, w := range [][2]string{{"bad", "Wi-Fi con WEP"}, {"bad", "Telnet"}, {"warn", "sin cifrar"}, {"warn", "UPnP activado"}, {"warn", "nuevo"}} {
		if !rHas(a, w[0], w[1]) {
			t.Errorf("falta %v: %+v", w, a.Checks)
		}
	}
	if a.Grade != "F" && a.Grade != "D" {
		t.Errorf("nota %s (%d)", a.Grade, a.Score)
	}
	b := &RouterAudit{Wifi: WifiInfo{Connected: true, AuthCode: 9, Auth: "WPA3-Personal", Cipher: "AES (CCMP)"}, Ports: []RPort{{Port: 53}, {Port: 443}}}
	evalRouter(b)
	if b.Grade != "A" || !rHas(b, "ok", "WPA3") || !rHas(b, "ok", "UPnP desactivado") {
		t.Errorf("router bien configurado: %s %+v", b.Grade, b.Checks)
	}
	if !macRandom("da:a1:19:00:00:01") || macRandom("00:1a:2b:00:00:01") {
		t.Error("MAC aleatoria")
	}
}

func TestRouterUPnP(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>Livebox Fibra</friendlyName><manufacturer>Sagemcom</manufacturer><modelName>F@st 5670</modelName>
			<deviceList><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>`)
			return
		}
		act := r.Header.Get("SOAPAction")
		switch {
		case strings.Contains(act, "GetExternalIPAddress"):
			fmt.Fprint(w, `<s:Envelope><s:Body><u:R><NewExternalIPAddress>100.70.1.2</NewExternalIPAddress></u:R></s:Body></s:Envelope>`)
		case strings.Contains(act, "GetGenericPortMappingEntry"):
			b := make([]byte, 2048)
			n, _ := r.Body.Read(b)
			if strings.Contains(string(b[:n]), "<NewPortMappingIndex>0<") {
				fmt.Fprint(w, `<s:Envelope><s:Body><u:R><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.1.33</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Xbox</NewPortMappingDescription></u:R></s:Body></s:Envelope>`)
				return
			}
			w.WriteHeader(500)
			fmt.Fprint(w, `<errorCode>713</errorCode>`)
		}
	}))
	defer srv.Close()
	a := &RouterAudit{}
	readUPnP(a, srv.URL+"/desc.xml")
	if !a.UPnP || a.Maker != "Sagemcom" || a.WANIP != "100.70.1.2" || len(a.Mappings) != 1 || a.Mappings[0].Ext != 3074 || a.Mappings[0].Desc != "Xbox" {
		t.Fatalf("UPnP: %+v", a)
	}
	n, _ := routerKEV("TP-Link Technologies", []KEVEntry{{CVE: "CVE-2023-1389", Vendor: "TP-Link", Product: "Archer AX21", Name: "TP-Link Archer AX21 Command Injection"}, {CVE: "CVE-X", Vendor: "Microsoft", Product: "Windows"}})
	if n != 1 {
		t.Fatalf("KEV de la marca: %d", n)
	}
}
