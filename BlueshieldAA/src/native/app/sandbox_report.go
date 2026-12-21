package main

// Informe del entorno aislado en una página HTML que se guarda en Documentos: todo lo que hizo
// el archivo (procesos, a qué intentó conectarse, servicios, inicio automático, archivos,
// registros de Windows y capturas), para guardarlo, imprimirlo o enseñárselo a alguien.

import (
	"fmt"
	"html"
	"strings"
	"time"
)

func SandboxReportHTML(name, sha string, when time.Time, r SBResult, final *FAResult, shots []string) string {
	e := html.EscapeString
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	col := map[string]string{"Peligroso": "#dc2626", "Sospechoso": "#d97706", "Limpio": "#059669", "No concluyente": "#64748b"}[r.Verdict]
	if col == "" {
		col = "#64748b"
	}
	w(`<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Informe del entorno aislado · %s</title><style>
body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#1e293b;max-width:1100px;margin:30px auto;padding:0 24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px;padding-bottom:6px;border-bottom:2px solid #e2e8f0}
.sub{color:#64748b}.v{border-left:6px solid %s;background:#f8fafc;padding:14px 18px;border-radius:8px;margin:18px 0}.v b{font-size:20px;color:%s}
table{border-collapse:collapse;width:100%%;font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f1f5f9;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#475569}
code{font:11.5px Consolas,monospace;word-break:break-all;color:#334155}.f{padding:8px 12px;border-radius:6px;margin:6px 0;background:#f8fafc;border-left:4px solid #94a3b8}
.danger{border-color:#dc2626}.warn{border-color:#d97706}.ok{border-color:#059669}.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;font-weight:600}
.t-p{background:#fee2e2;color:#b91c1c}.t-s{background:#fef3c7;color:#92400e}.t-w{background:#e2e8f0;color:#475569}.t-m{background:#dbeafe;color:#1d4ed8}
.shots{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:10px}.shots img{width:100%%;border:1px solid #e2e8f0;border-radius:6px}
.empty{color:#94a3b8;font-style:italic}footer{margin:40px 0 10px;color:#94a3b8;font-size:12px}
@media print{.shots{grid-template-columns:1fr 1fr}}</style></head><body>`, e(name), col, col)
	w(`<h1>Informe del entorno aislado</h1><div class="sub">Archivo: <b>%s</b> · analizado el %s · %s</div>`, e(name), when.Format("02/01/2006 15:04"), "BlueShieldAA "+AppVersion)
	if sha != "" {
		w(`<div class="sub">SHA-256: <code>%s</code></div>`, e(sha))
	}
	w(`<div class="v"><b>%s</b><br>%s</div>`, e(r.Verdict), e(r.Summary))
	if final != nil {
		w(`<p><b>Veredicto combinado</b> (análisis del archivo + entorno aislado): %s</p>`, e(final.Verdict))
	}
	w(`<p class="sub">Windows Sandbox: máquina desechable y <b>sin red</b>. Las conexiones de abajo son las que el archivo <b>intentó</b> hacer; no llegaron a salir.</p>`)

	w(`<h2>Qué se ha encontrado</h2>`)
	for _, f := range r.Findings {
		w(`<div class="f %s"><b>%s</b><br>%s</div>`, e(f.Level), e(f.Title), e(f.Detail))
	}

	tag := func(f string) string {
		switch f {
		case "peligroso", "ip":
			return ` <span class="tag t-p">` + map[string]string{"peligroso": "peligroso", "ip": "IP directa"}[f] + `</span>`
		case "sospechoso", "escucha":
			return ` <span class="tag t-s">` + map[string]string{"sospechoso": "sospechoso", "escucha": "abre puerto"}[f] + `</span>`
		case "windows":
			return ` <span class="tag t-w">Windows</span>`
		}
		return ""
	}
	w(`<h2>Procesos (%d)</h2>`, len(r.Procs))
	if len(r.Procs) == 0 {
		w(`<p class="empty">No se lanzó ningún proceso.</p>`)
	} else {
		w(`<table><tr><th>Proceso</th><th>Cuándo</th><th>PID</th><th>Línea de órdenes</th></tr>`)
		for _, p := range r.Procs {
			w(`<tr><td style="padding-left:%dpx"><b>%s</b>%s%s</td><td>+%.1f s</td><td>%d</td><td><code>%s</code></td></tr>`, 8+p.Depth*18, e(p.Name), tag(p.Flag), ternary(p.Why != "", `<br><small>`+e(p.Why)+`</small>`, ""), p.T, p.PID, e(p.Cmd))
		}
		w(`</table>`)
	}

	w(`<h2>A qué intentó conectarse (DNS)</h2>`)
	if len(r.DNS) == 0 {
		w(`<p class="empty">No buscó ningún servidor.</p>`)
	} else {
		w(`<table><tr><th>Servidor</th><th>Quién lo buscó</th><th>Cuándo</th><th></th></tr>`)
		for _, q := range r.DNS {
			w(`<tr><td><b>%s</b>%s</td><td>%s%s</td><td>+%.1f s</td><td>%s</td></tr>`, e(q.Name), tag(q.Flag), e(q.Proc), ternary(q.Mine, ` <span class="tag t-m">del archivo</span>`, ""), q.T, e(q.Result))
		}
		w(`</table>`)
	}
	w(`<h2>Conexiones de red (%d)</h2>`, len(r.Conns))
	if len(r.Conns) == 0 {
		w(`<p class="empty">Ninguna conexión de los procesos del archivo.</p>`)
	} else {
		w(`<table><tr><th>Proceso</th><th>Protocolo</th><th>Destino</th><th>Puerto local</th><th>Estado</th><th>Cuándo</th></tr>`)
		for _, c := range r.Conns {
			dst := "—"
			if c.Remote != "" {
				dst = c.Remote + ":" + fmt.Sprint(c.RPort)
			}
			w(`<tr><td>%s%s</td><td>%s</td><td><code>%s</code>%s</td><td>%d</td><td>%s</td><td>+%.1f s</td></tr>`, e(c.Proc), ternary(c.Mine, ` <span class="tag t-m">del archivo</span>`, ""), e(c.Proto), e(dst), tag(c.Flag), c.LPort, e(c.State), c.T)
		}
		w(`</table>`)
	}

	w(`<h2>Servicios de Windows que cambiaron</h2>`)
	if len(r.Services) == 0 {
		w(`<p class="empty">Ninguno.</p>`)
	} else {
		w(`<table><tr><th>Servicio</th><th>Antes</th><th>Después</th></tr>`)
		for _, s := range r.Services {
			w(`<tr><td><b>%s</b> <small>(%s)</small></td><td>%s</td><td>%s</td></tr>`, e(s.Display), e(s.Name), e(s.Before), e(s.After))
		}
		w(`</table>`)
	}
	w(`<h2>Inicio automático</h2>`)
	if len(r.Persist) == 0 {
		w(`<p class="empty">No ha dejado nada que arranque con Windows.</p>`)
	}
	for _, p := range r.Persist {
		w(`<div><code>%s</code></div>`, e(p))
	}
	w(`<h2>Documentos señuelo</h2><p>%s</p>`, e(ternary(r.Decoys != "", r.Decoys, "—")))
	w(`<h2>Archivos creados o cambiados (%d)</h2>`, len(r.Files))
	if len(r.Files) == 0 {
		w(`<p class="empty">Ninguno fuera de lo normal.</p>`)
	} else {
		w(`<table><tr><th>Archivo</th><th>Tamaño</th></tr>`)
		for _, f := range r.Files {
			w(`<tr><td><code>%s</code>%s</td><td>%d bytes</td></tr>`, e(f.P), ternary(f.Flag != "", ` <span class="tag t-p">ejecutable</span>`, ""), f.S)
		}
		w(`</table>`)
	}
	w(`<h2>Registros de Windows durante la prueba (%d)</h2>`, len(r.Events))
	if len(r.Events) == 0 {
		w(`<p class="empty">Nada destacable.</p>`)
	} else {
		w(`<table><tr><th>Cuándo</th><th>Registro</th><th>Evento</th><th>Detalle</th></tr>`)
		for _, ev := range r.Events {
			w(`<tr><td>+%.1f s</td><td>%s</td><td>%d%s</td><td><code>%s</code></td></tr>`, ev.T, e(ev.Log), ev.ID, tag(ev.Flag), e(ev.Msg))
		}
		w(`</table>`)
	}
	if len(shots) > 0 {
		w(`<h2>Capturas de pantalla</h2><div class="shots">`)
		for _, s := range shots {
			w(`<img src="%s" alt="captura">`, s)
		}
		w(`</div>`)
	}
	w(`<footer>Generado por BlueShieldAA en este equipo. Ningún dato se ha enviado fuera.</footer></body></html>`)
	return b.String()
}
