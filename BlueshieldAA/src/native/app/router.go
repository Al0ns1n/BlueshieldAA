package main

// Auditoría del router y de la red de casa. Solo LEE: no cambia nada del router, no prueba
// contraseñas y solo mira el router (la puerta de enlace), no los demás equipos.
//   - Wi-Fi a la que estás conectado: cifrado (abierta, WEP, WPA, WPA2, WPA3).
//   - Puertos de administración abiertos en el router (Telnet, FTP, SMB, web sin cifrar…).
//   - UPnP: si está activado y qué puertos ha abierto el router hacia dentro de tu casa.
//   - Marca y modelo (por UPnP o su página) y fallos muy explotados de esa marca (CISA KEV).
//   - DNS: qué servidores usas y si redirigen dominios que no existen.
//   - Dispositivos que hay en tu red (tabla ARP) y cuáles son nuevos desde la última vez.

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type RCheck struct {
	Status string `json:"status"` // ok | warn | bad | info
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"` // qué hacer
}

type RPort struct {
	Port  int    `json:"port"`
	Name  string `json:"name"`
	Risk  string `json:"risk"` // ok | warn | bad | info
	Note  string `json:"note"`
	Title string `json:"title,omitempty"` // título de la web, si la hay
}

type RMapping struct {
	Proto    string `json:"proto"`
	Ext      int    `json:"ext"`
	Internal string `json:"internal"`
	IntPort  int    `json:"intPort"`
	Desc     string `json:"desc"`
	Enabled  bool   `json:"enabled"`
	Mine     bool   `json:"mine"` // hacia este equipo
}

type RDevice struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // router | este equipo | dispositivo
	New    bool   `json:"new"`
	Random bool   `json:"random"` // MAC aleatoria (móviles con privacidad)
	Vendor string `json:"vendor,omitempty"`
	Alias  string `json:"alias,omitempty"` // nombre que le has puesto tú
	First  int64  `json:"first,omitempty"`
	Last   int64  `json:"last,omitempty"`
}

type WifiInfo struct {
	Connected bool   `json:"connected"`
	SSID      string `json:"ssid"`
	Auth      string `json:"auth"`   // texto: WPA2-Personal…
	Cipher    string `json:"cipher"` // AES (CCMP)…
	AuthCode  int    `json:"authCode"`
	Signal    int    `json:"signal"`
	Channel   int    `json:"channel"`
	Band      string `json:"band"`
	Phy       string `json:"phy"`
	Iface     string `json:"iface"`
}

type RouterAudit struct {
	Gateway    string     `json:"gateway"`
	GWVendor   string     `json:"gwVendor"`
	PublicIP   string     `json:"publicIp"`
	PublicOrg  string     `json:"publicOrg"`
	PublicCC   string     `json:"publicCc"`
	GatewayMAC string     `json:"gatewayMac"`
	MyIP       string     `json:"myIp"`
	Subnet     string     `json:"subnet"`
	DNS        []string   `json:"dns"`
	Wifi       WifiInfo   `json:"wifi"`
	Maker      string     `json:"maker"`
	Model      string     `json:"model"`
	Friendly   string     `json:"friendly"`
	AdminURL   string     `json:"adminUrl"`
	AdminTitle string     `json:"adminTitle"`
	UPnP       bool       `json:"upnp"`
	WANIP      string     `json:"wanIp"`
	CGNAT      bool       `json:"cgnat"`
	Ports      []RPort    `json:"ports"`
	Mappings   []RMapping `json:"mappings"`
	Devices    []RDevice  `json:"devices"`
	Checks     []RCheck   `json:"checks"`
	Score      int        `json:"score"`
	Grade      string     `json:"grade"` // A…F
	When       int64      `json:"when"`
	Err        string     `json:"err,omitempty"`
}

// ---- puertos del router ----

var routerPorts = []struct {
	Port int
	Name string
	Risk string
	Note string
}{
	{21, "FTP", "warn", "Compartir archivos sin cifrar (un disco USB en el router). Si no lo usas, desactívalo."},
	{22, "SSH", "info", "Acceso de administración por consola (cifrado). Normal en algunos routers."},
	{23, "Telnet", "bad", "Administración SIN cifrar y blanco favorito de botnets (Mirai). Desactívalo."},
	{53, "DNS", "ok", "El router resuelve nombres para tu red. Normal."},
	{80, "Web (HTTP)", "info", "Página de administración del router."},
	{139, "NetBIOS", "warn", "Compartir archivos antiguo (SMBv1)."},
	{443, "Web (HTTPS)", "ok", "Página de administración cifrada."},
	{445, "SMB", "warn", "Disco compartido en el router. Que tenga contraseña y no esté abierto a Internet."},
	{554, "RTSP", "info", "Vídeo (cámaras o grabador)."},
	{1900, "UPnP", "warn", "UPnP: los programas pueden abrir puertos en el router sin preguntarte."},
	{5000, "UPnP / web", "info", "Servicio web o UPnP del router."},
	{7547, "TR-069", "info", "Gestión remota de tu operadora. Normal en routers de operadora."},
	{8080, "Web alternativa", "info", "Otra página web del router."},
	{8291, "Winbox (MikroTik)", "warn", "Administración de MikroTik: que no esté abierta a Internet."},
	{8443, "Web alternativa (HTTPS)", "info", "Otra página web cifrada del router."},
	{49152, "UPnP", "warn", "Servicio UPnP del router."},
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// scanRouterPorts: comprobación de conexión a los puertos típicos del router (como abrir su web).
var scanRouterPorts = func(gw string) []RPort {
	var mu sync.Mutex
	var out []RPort
	var wg sync.WaitGroup
	for _, p := range routerPorts {
		wg.Add(1)
		go func(p struct {
			Port int
			Name string
			Risk string
			Note string
		}) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(gw, strconv.Itoa(p.Port)), 900*time.Millisecond)
			if err != nil {
				return
			}
			c.Close()
			mu.Lock()
			out = append(out, RPort{Port: p.Port, Name: p.Name, Risk: p.Risk, Note: p.Note})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(out, func(a, b int) bool { return out[a].Port < out[b].Port })
	return out
}

// adminPage: la web del router (título y si responde por HTTPS).
var routerHTTP = &http.Client{Timeout: 5 * time.Second}

var fetchAdmin = func(u string) (title, server string, ok bool) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BlueShieldAA")
	res, err := routerHTTP.Do(req)
	if err != nil {
		return "", "", false
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	if m := titleRe.FindSubmatch(b); m != nil {
		title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
	}
	return title, res.Header.Get("Server"), true
}

// ---- UPnP (IGD) ----

type upnpDev struct {
	Friendly string    `xml:"friendlyName"`
	Maker    string    `xml:"manufacturer"`
	Model    string    `xml:"modelName"`
	Number   string    `xml:"modelNumber"`
	Services []upnpSvc `xml:"serviceList>service"`
	Devices  []upnpDev `xml:"deviceList>device"`
}

type upnpSvc struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

type upnpRoot struct {
	URLBase string  `xml:"URLBase"`
	Device  upnpDev `xml:"device"`
}

// ssdpDiscover busca el router por UPnP (SSDP) y devuelve la dirección de su descripción.
var ssdpDiscover = func(gw string) string {
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return ""
	}
	defer c.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	for _, dst := range []string{"239.255.255.250:1900", net.JoinHostPort(gw, "1900")} {
		if a, err := net.ResolveUDPAddr("udp4", dst); err == nil {
			_, _ = c.WriteTo([]byte(msg), a)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return ""
		}
		if h, _, _ := net.SplitHostPort(from.String()); h != gw {
			continue // solo el router, no otros aparatos de la red
		}
		for _, l := range strings.Split(string(buf[:n]), "\r\n") {
			if strings.HasPrefix(strings.ToLower(l), "location:") {
				return strings.TrimSpace(l[9:])
			}
		}
	}
}

func findWANService(d upnpDev) (upnpSvc, bool) {
	for _, s := range d.Services {
		if strings.Contains(s.Type, "WANIPConnection") || strings.Contains(s.Type, "WANPPPConnection") {
			return s, true
		}
	}
	for _, c := range d.Devices {
		if s, ok := findWANService(c); ok {
			return s, ok
		}
	}
	return upnpSvc{}, false
}

func upnpSOAP(ctl, svcType, action, args string) ([]byte, error) {
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` + action + ` xmlns:u="` + svcType + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	req, _ := http.NewRequest("POST", ctl, strings.NewReader(body))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+svcType+`#`+action+`"`)
	res, err := routerHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != 200 {
		return b, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return b, nil
}

var xmlTagRe sync.Map // etiqueta → expresión ya compilada

func xmlTag(b []byte, tag string) string {
	v, ok := xmlTagRe.Load(tag)
	if !ok {
		v, _ = xmlTagRe.LoadOrStore(tag, regexp.MustCompile(`(?s)<(?:\w+:)?`+tag+`[^>]*>(.*?)</(?:\w+:)?`+tag+`>`))
	}
	re := v.(*regexp.Regexp)
	if m := re.FindSubmatch(b); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

// readUPnP: marca, modelo, IP de Internet y puertos abiertos hacia dentro (solo lectura).
func readUPnP(a *RouterAudit, loc string) {
	// la descripción solo se pide si está en la red de casa (no a una dirección de Internet)
	if lu, err := url.Parse(loc); err != nil || (lu.Scheme != "http" && lu.Scheme != "https") {
		return
	} else if ip := net.ParseIP(lu.Hostname()); ip == nil || !(ip.IsPrivate() || ip.IsLinkLocalUnicast() || (allowLocalForTests && ip.IsLoopback())) {
		return
	}
	res, err := routerHTTP.Get(loc)
	if err != nil {
		return
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	res.Body.Close()
	var r upnpRoot
	if xml.NewDecoder(bytes.NewReader(b)).Decode(&r) != nil {
		return
	}
	a.UPnP = true
	a.Friendly, a.Maker = r.Device.Friendly, r.Device.Maker
	a.Model = strings.TrimSpace(r.Device.Model + " " + r.Device.Number)
	svc, ok := findWANService(r.Device)
	if !ok {
		return
	}
	base, _ := url.Parse(loc)
	if r.URLBase != "" {
		if u, err := url.Parse(r.URLBase); err == nil {
			base = u
		}
	}
	cu, err := base.Parse(svc.Control)
	if err != nil {
		return
	}
	if ip := net.ParseIP(cu.Hostname()); ip == nil || !(ip.IsPrivate() || ip.IsLinkLocalUnicast() || (allowLocalForTests && ip.IsLoopback())) {
		return
	}
	ctl := cu.String()
	if x, err := upnpSOAP(ctl, svc.Type, "GetExternalIPAddress", ""); err == nil {
		a.WANIP = xmlTag(x, "NewExternalIPAddress")
	}
	for i := 0; i < 200; i++ {
		x, err := upnpSOAP(ctl, svc.Type, "GetGenericPortMappingEntry", "<NewPortMappingIndex>"+strconv.Itoa(i)+"</NewPortMappingIndex>")
		if err != nil {
			break
		}
		ext, _ := strconv.Atoi(xmlTag(x, "NewExternalPort"))
		ip, _ := strconv.Atoi(xmlTag(x, "NewInternalPort"))
		a.Mappings = append(a.Mappings, RMapping{Proto: xmlTag(x, "NewProtocol"), Ext: ext, Internal: xmlTag(x, "NewInternalClient"), IntPort: ip,
			Desc: xmlTag(x, "NewPortMappingDescription"), Enabled: xmlTag(x, "NewEnabled") != "0"})
	}
}

// ---- DNS ----

var knownDNS = map[string]string{
	"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
	"208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard", "76.76.2.0": "Control D",
}

// nxHijack: ¿el DNS da una dirección para un dominio que no existe? (las operadoras lo usan para
// poner publicidad; también algunos ataques al router)
var nxHijack = func() (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	name := fmt.Sprintf("bs-%d-no-existe.com", time.Now().UnixNano()%1e9)
	ips, err := net.DefaultResolver.LookupHost(ctx, name)
	if err == nil && len(ips) > 0 {
		return true, ips[0]
	}
	return false, ""
}

// ---- dispositivos ----

func macRandom(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&0x02 != 0
}

// ---- veredicto ----

func evalRouter(a *RouterAudit) {
	add := func(st, t, d, fix string) { a.Checks = append(a.Checks, RCheck{st, t, d, fix}) }
	// Wi-Fi
	w := a.Wifi
	if w.Connected {
		switch {
		case w.AuthCode == 1 && !strings.Contains(strings.ToLower(w.Cipher), "wep"):
			add("bad", "Wi-Fi abierta, sin contraseña", "Cualquiera cerca puede usar tu red y, si no usas HTTPS, ver lo que haces.", "Ponle WPA2 o WPA3 con una contraseña larga en la configuración Wi-Fi del router.")
		case w.AuthCode == 2 || strings.Contains(strings.ToLower(w.Cipher), "wep"):
			add("bad", "Wi-Fi con WEP", "WEP se rompe en minutos. Es como no tener contraseña.", "Cámbiala a WPA2-Personal (AES) o WPA3 en el router.")
		case w.AuthCode == 3 || w.AuthCode == 4:
			add("warn", "Wi-Fi con WPA (antiguo)", "WPA de primera generación con TKIP tiene fallos conocidos.", "Cámbiala a WPA2-Personal (AES) o WPA3.")
		case w.AuthCode == 6 || w.AuthCode == 7:
			if strings.Contains(w.Cipher, "TKIP") {
				add("warn", "WPA2 con TKIP", "TKIP está obsoleto y además hace la Wi-Fi más lenta.", "En el router, pon el cifrado en «AES» (o «CCMP»).")
			} else {
				add("ok", "Wi-Fi con "+w.Auth, "Cifrado correcto ("+w.Cipher+"). Lo importante ahora es que la contraseña sea larga y no la de la pegatina si es corta.", "")
			}
		case w.AuthCode >= 8:
			add("ok", "Wi-Fi con "+w.Auth, "El cifrado más moderno.", "")
		}
	}
	// puertos
	has := map[int]bool{}
	for _, p := range a.Ports {
		has[p.Port] = true
	}
	if has[23] {
		add("bad", "Telnet abierto en el router", "Administración sin cifrar; las botnets (Mirai y similares) entran por aquí con contraseñas por defecto.", "Desactiva Telnet en la administración del router (suele estar en «Gestión» o «Mantenimiento»).")
	}
	if has[21] {
		add("warn", "FTP abierto en el router", "Comparte archivos sin cifrar. Suele ser un disco USB conectado al router.", "Si no lo usas, desactiva el servidor FTP o el «USB compartido».")
	}
	if has[445] || has[139] {
		add("warn", "Disco compartido (SMB) en el router", "Que tenga contraseña y que no esté accesible desde Internet.", "Revisa «USB / almacenamiento» en el router.")
	}
	if has[80] && !has[443] && !has[8443] {
		add("warn", "La administración del router va sin cifrar", "Su página solo responde por HTTP: la contraseña viaja en claro por tu red.", "Si el router permite HTTPS para la administración, actívalo; y no entres a configurarlo desde una Wi-Fi de invitados.")
	}
	// UPnP
	if a.UPnP || has[1900] || has[49152] {
		mine := 0
		for _, m := range a.Mappings {
			if m.Mine {
				mine++
			}
		}
		d := "Cualquier programa de tu red puede abrir puertos en el router hacia Internet sin preguntarte (también el malware)."
		if len(a.Mappings) > 0 {
			d += fmt.Sprintf(" Ahora mismo hay %d puerto(s) abiertos así%s.", len(a.Mappings), ternary(mine > 0, fmt.Sprintf(", %d hacia este equipo", mine), ""))
		}
		add(ternary(len(a.Mappings) > 0, "warn", "info"), "UPnP activado", d, "Si no juegas online ni usas programas que lo necesiten, desactiva UPnP en el router. Si lo usas, revisa la lista de puertos abiertos de abajo.")
	} else {
		add("ok", "UPnP desactivado", "Los programas no pueden abrir puertos en el router por su cuenta.", "")
	}
	// DNS
	if a.CGNAT {
		add("info", "Tu operadora usa CG-NAT", "Tu router no tiene IP pública propia ("+a.WANIP+"): desde Internet no se puede llegar a tu red directamente. Es más seguro, aunque complica abrir puertos.", "")
	}
	// marca
	if a.Maker != "" {
		add("info", "Router: "+strings.TrimSpace(a.Maker+" "+a.Model), "Mantén su firmware al día: en la administración, busca «Actualizar firmware» o deja activadas las actualizaciones automáticas. Si es de tu operadora, se actualiza sola.", "")
	}
	// dispositivos
	nn := 0
	for _, d := range a.Devices {
		if d.New {
			nn++
		}
	}
	if nn > 0 {
		add("warn", fmt.Sprintf("%d dispositivo(s) nuevo(s) en tu red", nn), "No estaban en la última auditoría. Si no los reconoces, cambia la contraseña de la Wi-Fi.", "")
	}
	add("info", "Contraseña de administración del router", "BlueShieldAA no prueba contraseñas. Si la de entrar al router es la que venía de fábrica («admin», «1234»…) o la de la pegatina, cámbiala.", "")

	// nota
	score := 100
	for _, c := range a.Checks {
		switch c.Status {
		case "bad":
			score -= 30
		case "warn":
			score -= 10
		}
	}
	a.Score = max(score, 0)
	a.Grade = map[bool]string{true: "A"}[a.Score >= 90]
	switch {
	case a.Score >= 90:
		a.Grade = "A"
	case a.Score >= 75:
		a.Grade = "B"
	case a.Score >= 60:
		a.Grade = "C"
	case a.Score >= 40:
		a.Grade = "D"
	default:
		a.Grade = "F"
	}
	order := map[string]int{"bad": 0, "warn": 1, "info": 2, "ok": 3}
	sort.SliceStable(a.Checks, func(i, j int) bool { return order[a.Checks[i].Status] < order[a.Checks[j].Status] })
}

var routerProdRe = regexp.MustCompile(`(?i)router|gateway|firmware|wireless|wi-?fi|dsl|modem|access point|\brt-|small business rv|\brv\d|edgerouter|airos|unifi`)

// routerKEV: fallos muy explotados (CISA KEV) en routers de esa marca.
func routerKEV(maker string, list []KEVEntry) (n int, cves []string) {
	m := strings.ToLower(strings.Fields(maker + " x")[0])
	m = strings.Trim(m, ",.")
	alias := map[string]string{"tp-link": "tp-link", "tplink": "tp-link", "d-link": "d-link", "dlink": "d-link", "netgear": "netgear", "zyxel": "zyxel", "asus": "asus", "asustek": "asus", "huawei": "huawei", "zte": "zte", "linksys": "linksys", "mikrotik": "mikrotik", "draytek": "draytek", "tenda": "tenda", "sagemcom": "sagemcom", "arcadyan": "arcadyan", "avm": "avm", "ubiquiti": "ubiquiti", "cisco": "cisco", "totolink": "totolink", "fritz!box": "avm", "askey": "askey", "mitrastar": "mitrastar", "observa": "observa", "comtrend": "comtrend", "technicolor": "technicolor", "sercomm": "sercomm", "xiaomi": "xiaomi"}
	v, ok := alias[m]
	if !ok || len(list) == 0 {
		return 0, nil
	}
	for _, k := range list {
		// marcas que hacen sobre todo routers: cuenta todo; las que hacen de todo, solo routers
		mixed := v == "asus" || v == "huawei" || v == "zte" || v == "cisco" || v == "ubiquiti" || v == "xiaomi"
		if strings.Contains(strings.ToLower(k.Vendor), v) && (!mixed || routerProdRe.MatchString(k.Product+" "+k.Name)) {
			n++
			if len(cves) < 6 {
				cves = append(cves, k.CVE+" ("+k.Product+")")
			}
		}
	}
	return
}

// macVendor: fabricante de una tarjeta de red por su MAC (api.macvendors.com, sin claves; solo
// se envía la primera mitad de la MAC, que identifica al fabricante, no al aparato).
var macVendorHTTP = &http.Client{Timeout: 4 * time.Second}

var macVendor = func(mac string) string {
	if len(mac) < 8 || macRandom(mac) {
		return ""
	}
	res, err := macVendorHTTP.Get("https://api.macvendors.com/" + url.PathEscape(strings.ToUpper(mac[:8])))
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
	return strings.TrimSpace(string(b))
}

// publicIP: tu IP en Internet (api.ipify.org, sin claves).
var fetchPublicIP = func() string {
	res, err := routerHTTP.Get("https://api.ipify.org")
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64))
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}
