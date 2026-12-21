package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlp          = windows.NewLazySystemDLL("iphlpapi.dll")
	pGetIpNetTable = iphlp.NewProc("GetIpNetTable")
	wlanapi        = windows.NewLazySystemDLL("wlanapi.dll")
	pWlanOpen      = wlanapi.NewProc("WlanOpenHandle")
	pWlanClose     = wlanapi.NewProc("WlanCloseHandle")
	pWlanEnum      = wlanapi.NewProc("WlanEnumInterfaces")
	pWlanQuery     = wlanapi.NewProc("WlanQueryInterface")
	pWlanFree      = wlanapi.NewProc("WlanFreeMemory")
	routerMu       sync.Mutex
	routerBusy     bool
	routerLast     *RouterAudit
)

type netInfo struct {
	gw, myIP, subnet, iface string
	dns                     []string
	prefix                  int
}

// mainNet: la conexión que se usa para salir a Internet (la de puerta de enlace con menos métrica).
func mainNet() (netInfo, error) {
	var best netInfo
	bestMetric := uint32(1 << 31)
	size := uint32(15000)
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_ANYCAST, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return best, err
		}
		for a := aa; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil || a.FirstUnicastAddress == nil {
				continue
			}
			gw := a.FirstGatewayAddress.Address.IP()
			if gw == nil || gw.To4() == nil || gw.IsUnspecified() {
				continue
			}
			if a.Ipv4Metric >= bestMetric {
				continue
			}
			bestMetric = a.Ipv4Metric
			n := netInfo{gw: gw.String(), iface: windows.UTF16PtrToString(a.FriendlyName)}
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				if ip := u.Address.IP(); ip != nil && ip.To4() != nil {
					n.myIP, n.prefix = ip.String(), int(u.OnLinkPrefixLength)
					_, ipn, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", ip, u.OnLinkPrefixLength))
					if ipn != nil {
						n.subnet = ipn.String()
					}
					break
				}
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip := d.Address.IP(); ip != nil {
					n.dns = append(n.dns, ip.String())
				}
			}
			best = n
		}
		break
	}
	if best.gw == "" {
		return best, fmt.Errorf("no hay conexión a ninguna red con router")
	}
	return best, nil
}

// arpTable: los aparatos que este equipo ha visto en la red (IP → MAC).
func arpTable() map[string]string {
	out := map[string]string{}
	var size uint32
	pGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 1)
	if size == 0 {
		return out
	}
	buf := make([]byte, size)
	if r, _, _ := pGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1); r != 0 {
		return out
	}
	n := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	for i := 0; i < n && 4+(i+1)*24 <= len(buf); i++ {
		o := 4 + i*24
		l := int(*(*uint32)(unsafe.Pointer(&buf[o+4])))
		typ := *(*uint32)(unsafe.Pointer(&buf[o+20]))
		if typ != 3 && typ != 4 || l != 6 { // 3 = dinámica, 4 = estática; 2 = no válida
			continue
		}
		ip := net.IPv4(buf[o+16], buf[o+17], buf[o+18], buf[o+19])
		mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", buf[o+8], buf[o+9], buf[o+10], buf[o+11], buf[o+12], buf[o+13])
		if mac == "ff:ff:ff:ff:ff:ff" || ip.IsMulticast() || ip.Equal(net.IPv4bcast) || buf[o+8] == 0x01 && buf[o+9] == 0x00 && buf[o+10] == 0x5e {
			continue
		}
		out[ip.String()] = mac
	}
	return out
}

// wakeSubnet: manda un paquete UDP vacío a cada dirección de la red (/24 como mucho) para que
// Windows aprenda qué aparatos hay (rellena la tabla ARP). No se conecta a nada.
func wakeSubnet(subnet string) {
	_, ipn, err := net.ParseCIDR(subnet)
	if err != nil {
		return
	}
	ones, bits := ipn.Mask.Size()
	if bits-ones > 8 { // redes grandes: solo la /24 propia
		return
	}
	base := ipn.IP.To4()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 1; i < 255; i++ {
		ip := net.IPv4(base[0], base[1], base[2], byte(i))
		if !ipn.Contains(ip) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip net.IP) {
			defer wg.Done()
			defer func() { <-sem }()
			if c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 300*time.Millisecond); err == nil {
				_, _ = c.Write([]byte{0})
				c.Close()
			}
		}(ip)
	}
	wg.Wait()
	time.Sleep(1500 * time.Millisecond)
}

// wifiNow: la Wi-Fi conectada ahora mismo (API de Windows, no depende del idioma).
func wifiNow() WifiInfo {
	var w WifiInfo
	var ver uint32
	var h windows.Handle
	if r, _, _ := pWlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return w
	}
	defer pWlanClose.Call(uintptr(h), 0)
	var list uintptr
	if r, _, _ := pWlanEnum.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == 0 {
		return w
	}
	defer pWlanFree.Call(list)
	lb := unsafe.Slice((*byte)(ptrOf(list)), 8)
	n := int(*(*uint32)(unsafe.Pointer(&lb[0])))
	all := unsafe.Slice((*byte)(ptrOf(list)), 8+n*532)
	for i := 0; i < n; i++ {
		o := 8 + i*532
		guid := (*windows.GUID)(unsafe.Pointer(&all[o]))
		state := *(*uint32)(unsafe.Pointer(&all[o+528]))
		if state != 1 { // wlan_interface_state_connected
			continue
		}
		desc := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&all[o+16])), 256))
		var sz uint32
		var data uintptr
		if r, _, _ := pWlanQuery.Call(uintptr(h), uintptr(unsafe.Pointer(guid)), 7, 0, uintptr(unsafe.Pointer(&sz)), uintptr(unsafe.Pointer(&data)), 0); r != 0 || data == 0 || sz < 604 {
			continue
		}
		c := unsafe.Slice((*byte)(ptrOf(data)), sz)
		sl := int(*(*uint32)(unsafe.Pointer(&c[520])))
		if sl > 32 {
			sl = 32
		}
		w = WifiInfo{Connected: true, Iface: desc, SSID: string(c[524 : 524+sl])}
		phy := *(*uint32)(unsafe.Pointer(&c[568]))
		w.Signal = int(*(*uint32)(unsafe.Pointer(&c[576])))
		w.AuthCode = int(*(*uint32)(unsafe.Pointer(&c[596])))
		ci := *(*uint32)(unsafe.Pointer(&c[600]))
		pWlanFree.Call(data)
		w.Auth = map[int]string{1: "abierta (sin contraseña)", 2: "WEP", 3: "WPA-Enterprise", 4: "WPA-Personal", 5: "WPA", 6: "WPA2-Enterprise", 7: "WPA2-Personal", 8: "WPA3-Enterprise 192", 9: "WPA3-Personal", 10: "OWE", 11: "WPA3-Enterprise"}[w.AuthCode]
		w.Cipher = map[uint32]string{0: "ninguno", 1: "WEP", 2: "TKIP", 4: "AES (CCMP)", 5: "WEP", 8: "AES (GCMP)", 9: "AES-256 (GCMP)", 0x101: "WEP"}[ci]
		w.Phy = map[uint32]string{4: "Wi-Fi 1/2 (b)", 5: "Wi-Fi 3 (g)", 6: "Wi-Fi 2 (a)", 7: "Wi-Fi 4 (n)", 8: "Wi-Fi 5 (ac)", 9: "WiGig (ad)", 10: "Wi-Fi 6 (ax)", 11: "Wi-Fi 7 (be)"}[phy]
		var ch uint32
		var chp uintptr
		if r, _, _ := pWlanQuery.Call(uintptr(h), uintptr(unsafe.Pointer(guid)), 8, 0, uintptr(unsafe.Pointer(&sz)), uintptr(unsafe.Pointer(&chp)), 0); r == 0 && chp != 0 {
			ch = *(*uint32)(ptrOf(chp))
			pWlanFree.Call(chp)
		}
		w.Channel = int(ch)
		switch {
		case ch >= 1 && ch <= 14:
			w.Band = "2,4 GHz"
		case ch >= 32 && ch <= 177:
			w.Band = "5 GHz"
		case ch > 0:
			w.Band = "6 GHz"
		}
		break
	}
	return w
}

// RouterAuditRun hace la auditoría (tarda unos 10-20 s).
func RouterAuditRun(a *App, findDevices bool) *RouterAudit {
	routerMu.Lock()
	if routerBusy {
		routerMu.Unlock()
		return &RouterAudit{Err: "Ya hay una auditoría en marcha."}
	}
	routerBusy = true
	routerMu.Unlock()
	defer func() { routerMu.Lock(); routerBusy = false; routerMu.Unlock() }()

	ra := &RouterAudit{When: time.Now().Unix(), Ports: []RPort{}, Mappings: []RMapping{}, Devices: []RDevice{}, Checks: []RCheck{}, DNS: []string{}}
	n, err := mainNet()
	if err != nil {
		ra.Err = "No estás conectado a ninguna red con router."
		return ra
	}
	a.E.Log("title", "━━ Auditoría del router (%s) ━━", n.gw)
	ra.Gateway, ra.MyIP, ra.Subnet, ra.DNS = n.gw, n.myIP, n.subnet, append(ra.DNS, n.dns...)
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); ra.Wifi = wifiNow() }()
	go func() { defer wg.Done(); ra.Ports = scanRouterPorts(n.gw) }()
	go func() {
		defer wg.Done()
		if loc := ssdpDiscover(n.gw); loc != "" {
			readUPnP(ra, loc)
		}
	}()
	var hij bool
	var hijIP string
	go func() { defer wg.Done(); hij, hijIP = nxHijack() }()
	if findDevices {
		wg.Add(1)
		go func() { defer wg.Done(); wakeSubnet(n.subnet) }()
	}
	wg.Wait()
	// página de administración
	for _, p := range ra.Ports {
		if p.Port == 443 || p.Port == 80 || p.Port == 8080 || p.Port == 8443 {
			scheme := ternary(p.Port == 443 || p.Port == 8443, "https", "http")
			u := scheme + "://" + net.JoinHostPort(n.gw, fmt.Sprint(p.Port)) + "/"
			if p.Port == 80 || p.Port == 443 {
				u = scheme + "://" + n.gw + "/"
			}
			if t, srv, ok := fetchAdmin(u); ok {
				if ra.AdminURL == "" || scheme == "https" {
					ra.AdminURL, ra.AdminTitle = u, t
				}
				if ra.Maker == "" && srv != "" {
					ra.Maker = srv
				}
			}
		}
	}
	if ra.PublicIP = fetchPublicIP(); ra.PublicIP != "" {
		ra.PublicOrg, ra.PublicCC = ownerNow(ra.PublicIP)
		if ra.WANIP == "" {
			ra.WANIP = ra.PublicIP
		}
	}
	if ip := net.ParseIP(ra.WANIP); ip != nil && ra.WANIP != ra.PublicIP {
		_, cg, _ := net.ParseCIDR("100.64.0.0/10")
		ra.CGNAT = ip.IsPrivate() || cg.Contains(ip)
	}
	for i := range ra.Mappings {
		ra.Mappings[i].Mine = ra.Mappings[i].Internal == n.myIP
	}
	// dispositivos
	devMu.Lock()
	kd := loadKnown(a)
	devMu.Unlock()
	first := len(kd) == 0
	now := time.Now().Unix()
	arp := arpTable()
	_, ipn, _ := net.ParseCIDR(n.subnet)
	for ip, mac := range arp {
		if ipn != nil && !ipn.Contains(net.ParseIP(ip)) {
			continue
		}
		d := RDevice{IP: ip, MAC: mac, Random: macRandom(mac), Kind: "dispositivo"}
		if ip == n.gw {
			d.Kind = "router"
			ra.GatewayMAC = mac
		}
		k := kd[mac]
		d.New = !first && k == nil && d.Kind != "router"
		if k != nil {
			d.Alias, d.Vendor, d.First = k.Alias, k.Vendor, k.First
		}
		if d.First == 0 {
			d.First = now
		}
		d.Last = now
		ra.Devices = append(ra.Devices, d)
	}
	ra.Devices = append(ra.Devices, RDevice{IP: n.myIP, Kind: "este equipo", Name: hostName()})
	// nombres (el DNS del router suele saberlos)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	var nwg sync.WaitGroup
	for i := range ra.Devices {
		if ra.Devices[i].Name != "" {
			continue
		}
		nwg.Add(1)
		go func(d *RDevice) {
			defer nwg.Done()
			if names, err := net.DefaultResolver.LookupAddr(ctx, d.IP); err == nil && len(names) > 0 {
				d.Name = strings.TrimSuffix(names[0], ".")
			}
		}(&ra.Devices[i])
	}
	nwg.Wait()
	cancel()
	sort.Slice(ra.Devices, func(x, y int) bool {
		ox := map[string]int{"router": 0, "este equipo": 1}
		kx, ky := ox[ra.Devices[x].Kind], ox[ra.Devices[y].Kind]
		if ra.Devices[x].Kind == "dispositivo" {
			kx = 2
		}
		if ra.Devices[y].Kind == "dispositivo" {
			ky = 2
		}
		if kx != ky {
			return kx < ky
		}
		return ipLess(ra.Devices[x].IP, ra.Devices[y].IP)
	})
	// fabricante de cada aparato por su MAC (1 consulta por segundo como mucho; se guarda)
	asked := 0
	for i := range ra.Devices {
		d := &ra.Devices[i]
		if d.Vendor != "" || d.MAC == "" || d.Random || asked >= 12 {
			continue
		}
		if asked > 0 {
			time.Sleep(1100 * time.Millisecond)
		}
		asked++
		d.Vendor = macVendor(d.MAC)
	}
	for _, d := range ra.Devices {
		if d.Kind == "router" {
			ra.GWVendor = d.Vendor
		}
	}
	devMu.Lock()
	kd = loadKnown(a)
	for _, d := range ra.Devices {
		if d.MAC == "" {
			continue
		}
		k := kd[d.MAC]
		if k == nil {
			k = &knownDev{First: d.First}
			kd[d.MAC] = k
		}
		k.Last, k.IP = now, d.IP
		if d.Vendor != "" {
			k.Vendor = d.Vendor
		}
		if d.Name != "" {
			k.Name = d.Name
		}
	}
	saveKnown(a, kd)
	devMu.Unlock()

	if ra.Maker == "" && ra.GWVendor != "" {
		ra.Maker = ra.GWVendor // por el fabricante de su tarjeta de red
	}
	evalRouter(ra)
	if hij {
		ra.Checks = append([]RCheck{{Status: "warn", Title: "Tu DNS redirige dominios que no existen", Detail: "Al buscar un dominio inventado, el DNS ha contestado con " + hijIP + " en vez de «no existe». Lo hacen algunas operadoras para poner publicidad, y también es lo que haría un router atacado.", Fix: "Si no es cosa de tu operadora, revisa los DNS en la configuración del router o usa unos públicos (1.1.1.1 o 9.9.9.9)."}}, ra.Checks...)
	}
	var dnsTxt []string
	for _, d := range ra.DNS {
		if k := knownDNS[d]; k != "" {
			dnsTxt = append(dnsTxt, d+" ("+k+")")
		} else if d == n.gw {
			dnsTxt = append(dnsTxt, d+" (el router)")
		} else {
			dnsTxt = append(dnsTxt, d)
		}
	}
	if len(dnsTxt) > 0 {
		ra.Checks = append(ra.Checks, RCheck{Status: "info", Title: "Servidores DNS", Detail: "Tu equipo usa " + strings.Join(dnsTxt, ", ") + "."})
	}
	thrLoad()
	thr.Lock()
	kn, kc := routerKEV(ra.Maker, thr.feed.List)
	thr.Unlock()
	if kn > 0 {
		ra.Checks = append([]RCheck{{Status: "warn", Title: fmt.Sprintf("Hay %d fallos muy explotados en routers %s", kn, strings.Fields(ra.Maker)[0]), Detail: "Según el catálogo de CISA (KEV), por ejemplo: " + strings.Join(kc, "; ") + ". No quiere decir que el tuyo los tenga, pero sí que esa marca es objetivo frecuente.", Fix: "Actualiza el firmware del router (o pide a tu operadora que lo haga)."}}, ra.Checks...)
	}
	routerMu.Lock()
	routerLast = ra
	routerMu.Unlock()
	a.E.Log("ok", "Auditoría del router: nota %s (%d/100), %d dispositivo(s) en la red", ra.Grade, ra.Score, len(ra.Devices))
	return ra
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

func hostName() string { h, _ := os.Hostname(); return h }

type knownDev struct {
	Alias  string `json:"alias,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	IP     string `json:"ip,omitempty"`
	Name   string `json:"name,omitempty"`
}

var devMu sync.Mutex

// dispositivos-red.json: MAC → lo que se sabe (antes era una lista de MAC: se convierte).
func loadKnown(a *App) map[string]*knownDev {
	m := map[string]*knownDev{}
	b, err := os.ReadFile(a.St.Path("dispositivos-red.json"))
	if err != nil {
		return m
	}
	if json.Unmarshal(b, &m) == nil {
		return m
	}
	var l []string
	if json.Unmarshal(b, &l) == nil {
		for _, x := range l {
			m[x] = &knownDev{}
		}
	}
	return m
}

func saveKnown(a *App, m map[string]*knownDev) {
	b, _ := json.MarshalIndent(m, "", " ")
	_ = os.WriteFile(a.St.Path("dispositivos-red.json"), b, 0o600)
}

// RouterSetAlias: el nombre que le pones a un aparato de tu red.
func RouterSetAlias(a *App, mac, alias string) string {
	devMu.Lock()
	defer devMu.Unlock()
	m := loadKnown(a)
	k := m[mac]
	if k == nil {
		k = &knownDev{First: time.Now().Unix(), Last: time.Now().Unix()}
		m[mac] = k
	}
	k.Alias = strings.TrimSpace(alias)
	if len([]rune(k.Alias)) > 40 {
		k.Alias = string([]rune(k.Alias)[:40])
	}
	saveKnown(a, m)
	routerMu.Lock()
	if routerLast != nil {
		for i := range routerLast.Devices {
			if routerLast.Devices[i].MAC == mac {
				routerLast.Devices[i].Alias = k.Alias
			}
		}
	}
	routerMu.Unlock()
	return ""
}

// ownerNow: dueño y país de una IP pública, esperando un poco a la consulta (DNS de Team Cymru).
func ownerNow(ip string) (string, string) {
	for i := 0; i < 15; i++ {
		if o, c := ipOwner(ip); o != "" || c != "" {
			return o, c
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", ""
}
