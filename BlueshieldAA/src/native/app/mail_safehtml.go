package main

import (
	"regexp"
	"strings"
)

var (
	reMailScript = regexp.MustCompile(`(?is)<script\b.*?</script\s*>|<script\b[^>]*>`)
	reMailEmbed  = regexp.MustCompile(`(?is)<(iframe|object|embed|frame|frameset|base|meta\s+http-equiv\s*=\s*["']?refresh)\b[^>]*>`)
	reMailOnAttr = regexp.MustCompile(`(?i)(\s)on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reMailHead   = regexp.MustCompile(`(?i)<head[^>]*>`)
	reMailJSURL  = regexp.MustCompile(`(?i)(href|src|action|formaction)\s*=\s*(["']?)\s*(javascript|vbscript|data):`)
)

// mailHTMLForBrowser prepara un correo para abrirlo en el navegador: sin scripts ni nada que
// ejecute código (el remitente sí verá que lo has abierto si carga imágenes, eso se avisa antes).
func mailHTMLForBrowser(h string) string {
	h = reMailScript.ReplaceAllString(h, "")
	h = reMailEmbed.ReplaceAllString(h, "")
	h = reMailOnAttr.ReplaceAllString(h, "$1data-x=$2")
	h = reMailJSURL.ReplaceAllString(h, "$1=$2#bloqueado:")
	csp := `<meta http-equiv="Content-Security-Policy" content="script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'">`
	if strings.Contains(strings.ToLower(h[:min(len(h), 4096)]), "<head") {
		return reMailHead.ReplaceAllStringFunc(h, func(m string) string { return m + csp })
	}
	return "<!doctype html><meta charset=\"utf-8\">" + csp + h
}
