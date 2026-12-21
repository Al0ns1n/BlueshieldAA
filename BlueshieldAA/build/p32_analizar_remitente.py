# 4.9.0: analizador de remitente (como el «Email Header Analyzer» de MXToolbox, pero dentro del
# programa y sin subir el correo a ninguna web).

rep("""        <button class="btn sm" onclick="mlSeenOne(false)">Marcar no leído</button>""",
"""        <button class="btn sm" onclick="mlSeenOne(false)">Marcar no leído</button>
        <button class="btn sm" onclick="mlAnalyzeOne()"><i class="ic">${ic('shield')}</i>¿Quién lo envía?</button>""")
rep("""      <button class="btn sm" onclick="mlCompose()"><i class="ic">${ic('mail')}</i>Redactar</button>""",
"""      <button class="btn sm" onclick="mlAnalyzePaste()" title="Pega las cabeceras de un correo de cualquier sitio"><i class="ic">${ic('shield')}</i>Analizar cabeceras</button>
      <button class="btn sm" onclick="mlCompose()"><i class="ic">${ic('mail')}</i>Redactar</button>""")

rep("/* ---------- borrar mi cuenta ---------- */", r"""/* ---------- analizador de remitente ---------- */
const MA_ST = {ok:['g','check','Bien'], warn:['a','alert','Ojo'], bad:['r','alert','Peligro'], info:['n','info','Info']};
async function mlAnalyzeOne(){
  if (!ML.sel) return;
  modal('¿Quién lo envía de verdad?', mlWait('Analizando el correo: cabeceras, firmas, servidores y enlaces…'), []);
  $('#modal .dialog').classList.add('ml-wide');
  let r; try { r = await mlAnalyze(ML.sel); } catch (e) { r = {error: String(e)}; }
  if (r.error) { modal('No se ha podido analizar', `<p>${esc(r.error)}</p>`, [{t:'Vale', c:'pri'}]); return; }
  mlAnalysisShow(r.result);
}
function mlAnalyzePaste(){
  modal('Analizar las cabeceras de un correo', `<p class="help">Sirve para correos de cualquier sitio (otra cuenta, el móvil, el trabajo). En Gmail: abre el correo → ⋮ → <b>Mostrar original</b> → «Copiar al portapapeles». En Outlook: ⋯ → Ver → <b>Ver detalles del mensaje</b>. Pégalo aquí: se analiza en tu equipo, no se sube a ninguna web.</p>
    <textarea id="maRaw" class="ma-raw" rows="12" placeholder="Received: from …&#10;Authentication-Results: …&#10;From: …"></textarea>`,
    [{t:'Cancelar'}, {t:'Analizar', c:'pri', f: async () => {
      const raw = ($('#maRaw') || {}).value || ML.maRaw || '';
      if (!raw.trim()) return;
      modal('¿Quién lo envía de verdad?', mlWait('Analizando las cabeceras…'), []); $('#modal .dialog').classList.add('ml-wide');
      let r = null; try { r = await mlAnalyzeRaw(raw); } catch (e) {}
      if (!r) { modal('No se ha podido analizar', '<p>Revisa que has pegado las cabeceras completas.</p>', [{t:'Vale', c:'pri'}]); return; }
      mlAnalysisShow(r); }}]);
  $('#modal .dialog').classList.add('ml-wide');
  const t = $('#maRaw'); if (t) { t.oninput = () => ML.maRaw = t.value; setTimeout(() => t.focus(), 50); }
}
function mlAnalysisShow(a){
  const V = {ok:['g','check','Parece legítimo'], warn:['a','alert','Revísalo'], bad:['r','alert','Peligroso']}[a.verdict] || ['n','info','Sin datos'];
  const kv = (k, v) => v ? `<span>${k}</span><b>${v}</b>` : '';
  const hops = a.hops.length ? `<h4>Por dónde ha pasado</h4><div class="ma-hops">${a.hops.map((h, i) => `<div class="ma-hop"><span class="ma-n">${i + 1}</span><div><b>${esc(h.rdns || h.from || '¿?')}</b>${h.ip ? `<small> · ${esc(h.ip)}</small>` : ''}<br><small class="th-mut">→ ${esc(h.by || '¿?')}</small></div><div class="ma-t">${h.when ? mlDate(h.when, true) : ''}${i && h.delay > 0 ? `<small class="${h.delay > 600 ? 'ma-slow' : ''}">+${h.delay < 120 ? h.delay + ' s' : Math.round(h.delay / 60) + ' min'}</small>` : ''}</div></div>`).join('')}</div>` : '';
  modal('¿Quién lo envía de verdad?', `<div class="ma">
    <div class="ma-v t-${V[0]}"><i class="ic">${ic(V[1])}</i><div><b>${V[2]}</b><span>${esc(a.summary)}</span></div></div>
    <div class="th-kv ma-kv">${kv('Nombre que ves', esc(a.fromName || '—'))}${kv('Dirección («De»)', esc(a.fromAddr || '—'))}${a.replyTo && a.replyTo !== a.fromAddr ? kv('Si respondes, va a', esc(a.replyTo)) : ''}${a.returnPath && a.returnPath !== a.fromAddr ? kv('Remitente técnico', esc(a.returnPath)) : ''}${kv('Servidor de origen', a.originIp ? esc(a.originIp) + (a.originHost ? ` <small class="th-mut">(${esc(a.originHost)})</small>` : '') : '')}</div>
    <h4>Comprobaciones</h4><div class="ma-cks">${a.checks.map(c => { const x = MA_ST[c.status] || MA_ST.info; return `<div class="ma-ck"><span class="tsv t-${x[0]}"><i class="ic">${ic(x[1])}</i>${x[2]}</span><div><b>${esc(c.title)}</b><small>${esc(c.detail)}</small></div></div>`; }).join('')}</div>
    ${hops}
    ${a.links.length ? `<h4>Webs a las que llevan sus enlaces</h4><div class="ma-links">${a.links.slice(0, 30).map(l => `<span>${esc(l)}</span>`).join('')}${a.links.length > 30 ? `<span>+${a.links.length - 30}</span>` : ''}</div>` : ''}
    <details class="ma-raw-d"><summary>Ver las cabeceras completas</summary><pre>${esc(a.headers)}</pre></details>
    <p class="help">Se analiza en tu equipo. Solo se consultan datos públicos: el DNS del dominio (SPF, DMARC), listas negras de spam y la fecha de alta del dominio (RDAP). El correo no se sube a ninguna web.</p></div>`,
    [{t:'Copiar cabeceras', f: () => {}}, {t:'Cerrar', c:'pri'}]);
  $('#modal .dialog').classList.add('ml-wide');
  const cp = $('#mActs').querySelector('button'); if (cp) cp.onclick = () => { try { navigator.clipboard.writeText(a.headers); toast('Cabeceras copiadas'); } catch (e) {} };
}

/* ---------- borrar mi cuenta ---------- */""")
