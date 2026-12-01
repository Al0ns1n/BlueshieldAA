package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	reMpFound = regexp.MustCompile(`(?i)found\s+(\d+)\s+threats?`)
	reMpNone  = regexp.MustCompile(`(?i)found\s+no\s+threats?`)
	reMpHR    = regexp.MustCompile(`(?i)hr\s*=\s*(0x[0-9a-f]+)`)
)

// ParseMpScan interpreta la salida de «MpCmdRun -Scan -ScanType 3 -File …».
// El código de salida 2 NO significa siempre «amenaza»: MpCmdRun también devuelve 2 cuando no
// ha podido analizar el archivo (p. ej. «CmdTool: Failed with hr = 0x80508023»). Solo se da
// por detectado si la propia salida lo dice («found 1 threats» o la lista de amenazas).
func ParseMpScan(out string, code int) string {
	threat := ""
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "Threat ") && strings.Contains(t, ":") && !strings.Contains(strings.ToLower(t), "information") {
			threat = strings.TrimSpace(t[strings.Index(t, ":")+1:])
			break
		}
	}
	n := -1
	if m := reMpFound.FindStringSubmatch(out); m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	switch {
	case threat != "":
		return "AMENAZA: " + threat
	case n > 0 || strings.Contains(strings.ToUpper(out), "LIST OF DETECTED THREATS"):
		return "AMENAZA detectada"
	case n == 0 || reMpNone.MatchString(out) || code == 0:
		return "Sin amenazas"
	}
	if m := reMpHR.FindStringSubmatch(out); m != nil {
		return "No pudo analizarlo (" + strings.ToLower(m[1]) + ")"
	}
	return fmt.Sprintf("No pudo analizarlo (código %d)", code)
}

// ConfigKind reconoce archivos de configuración conocidos. Es normal que lleven direcciones IP,
// servidores y puertos: no son indicio de nada malo.
func ConfigKind(name, ext string, data []byte) string {
	head := strings.ToLower(string(data[:min(len(data), 4096)]))
	switch {
	case strings.Contains(head, "<forticlient_configuration"):
		return "configuración de VPN de FortiClient"
	case ext == ".ovpn" || (strings.Contains(head, "\nremote ") && strings.Contains(head, "client") && strings.Contains(head, "dev tun")):
		return "configuración de OpenVPN"
	case ext == ".conf" && strings.Contains(head, "[interface]") && strings.Contains(head, "privatekey"):
		return "configuración de VPN de WireGuard"
	case ext == ".pbk" || ext == ".sstp":
		return "conexión VPN de Windows"
	}
	switch ext {
	case ".conf", ".cfg", ".ini", ".config", ".yaml", ".yml", ".toml", ".properties", ".env":
		return "configuración"
	}
	return ""
}
