# 4.9.4: el entorno aislado enseña a qué intenta conectarse cada proceso, servicios que cambian
# y registros de Windows, y guarda un informe completo (HTML) en Documentos.

rep("""        <h4 style="margin-top:16px">Archivos creados o cambiados (${(R.files || []).length})</h4>${(R.files || []).slice(0, 30).map(f => `<code class="sb-line ${f.flag ? 'bad' : ''}">${esc(f.p)} · ${fBytes(f.s)}</code>`).join('') || '<div class="fa-empty">Ninguno fuera de lo normal.</div>'}</div>
    </div>
    <div class="sb-go"><span class="sp"></span><button class="btn sm" onclick="SB.id=null;SB.poll=null;sbDraw()">Volver a probar</button></div></div>`;""",
"""        <h4 style="margin-top:16px">Archivos creados o cambiados (${(R.files || []).length})</h4>${(R.files || []).slice(0, 30).map(f => `<code class="sb-line ${f.flag ? 'bad' : ''}">${esc(f.p)} · ${fBytes(f.s)}</code>`).join('') || '<div class="fa-empty">Ninguno fuera de lo normal.</div>'}</div>
    </div>
    ${sbNetHTML(R)}
    <div class="sb-go"><span class="sp"></span><button class="btn sm" onclick="SB.id=null;SB.poll=null;sbDraw()">Volver a probar</button><button class="btn sm pri" onclick="sbReport(this)"><i class="ic">${ic('save')}</i>Guardar informe completo</button></div></div>`;""")

rep("""function sbResultHTML(R){""", """const SBTAG = {peligroso:'<span class="st st-r">Peligroso</span>', ip:'<span class="st st-r">IP directa</span>', sospechoso:'<span class="st st-a">Sospechoso</span>', escucha:'<span class="st st-a">Abre puerto</span>', windows:'<span class="st st-n">Windows</span>'};
function sbNetHTML(R){
  const dns = R.dns || [], cs = R.conns || [], sv = R.services || [], ev = R.events || [];
  const mineDns = dns.filter(q => q.mine || q.flag === 'peligroso'), winDns = dns.length - mineDns.length;
  return `<div class="sb-net">
    <div><h4>A qué intenta conectarse${winDns ? ` <small class="th-mut">(+${winDns} de Windows)</small>` : ''}</h4>
      ${mineDns.length ? `<table class="sb-t"><tr><th>Servidor</th><th>Proceso</th><th>Cuándo</th></tr>${mineDns.map(q => `<tr><td><b>${esc(q.name)}</b> ${SBTAG[q.flag] || ''}</td><td>${esc(q.proc)}</td><td>+${(q.t || 0).toFixed(1)} s</td></tr>`).join('')}</table>` : '<div class="fa-empty">El archivo no ha buscado ningún servidor de Internet.</div>'}
      <h4 style="margin-top:16px">Conexiones (${cs.length})</h4>
      ${cs.length ? `<table class="sb-t"><tr><th>Proceso</th><th>Destino</th><th>Estado</th></tr>${cs.slice(0, 40).map(c => `<tr><td>${esc(c.proc || '—')}${c.mine ? '' : ' <small class="th-mut">(Windows)</small>'}</td><td><code>${c.remote ? esc(c.remote) + ':' + c.rport : 'puerto local ' + c.lport}</code> ${esc(c.proto)} ${SBTAG[c.flag] || ''}</td><td>${esc(c.state)}</td></tr>`).join('')}</table>` : '<div class="fa-empty">Ninguna conexión.</div>'}
      <p class="help">El entorno no tiene red: son las conexiones que <b>intentó</b> hacer, no llegaron a salir.</p></div>
    <div><h4>Servicios que cambiaron</h4>${sv.length ? sv.map(s => `<code class="sb-line">${esc(s.display)} (${esc(s.name)}): ${esc(s.before)} → ${esc(s.after)}</code>`).join('') : '<div class="fa-empty">Ninguno.</div>'}
      <h4 style="margin-top:16px">Registros de Windows (${ev.length})</h4>${ev.length ? ev.slice(0, 30).map(e => `<div class="sb-ev"><span>+${(e.t || 0).toFixed(1)} s · ${esc(e.log)} ${e.id}</span> ${SBTAG[e.flag] || ''}<code>${esc(e.msg)}</code></div>`).join('') + (ev.length > 30 ? `<div class="fa-empty">…y ${ev.length - 30} más en el informe completo.</div>` : '') : '<div class="fa-empty">Nada destacable.</div>'}</div>
  </div>`;
}
async function sbReport(btn){
  if (btn) btn.disabled = true;
  let p = ''; try { p = await caSbReport(SB.id); } catch (e) { p = 'ERROR:' + e; }
  if (btn) btn.disabled = false;
  if (String(p).startsWith('ERROR:')) toast(esc(p.slice(6))); else toast(`<b>Informe guardado</b><br>${esc(p)}`);
}
function sbResultHTML(R){""")
