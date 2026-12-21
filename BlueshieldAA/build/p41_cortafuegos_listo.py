# 5.3.0: el cortafuegos avisa solo cuando hay un motivo (listas de malware + reglas lógicas).
rep("""function fwSusp(x){ return fwOdd(x.path) || (x.signed === 'Sin firmar' && !x.system && !/microsoft/i.test(x.company || '')); }""",
    """function fwSusp(x){ return x.risk ? (x.risk === 'warn' || x.risk === 'danger') : fwOdd(x.path); }""")
rep("""+ k('Sospechosos', nSusp, nSusp ? 'sin firmar o en Temp' : 'todo normal',""", """+ k('Para revisar', nSusp, nSusp ? 'con un motivo concreto' : 'todo normal',""")
rep("""[['all','Todos',d.apps.length],['live','Conectados ahora',live.length],['new','Nuevos',nNew],['susp','Sospechosos',nSusp],['blocked','Bloqueados',nBlk]]""",
    """[['all','Todos',d.apps.length],['live','Conectados ahora',live.length],['new','Nuevos',nNew],['susp','Para revisar',nSusp],['blocked','Bloqueados',nBlk]]""")
# motivo bajo el nombre y etiqueta según el riesgo
rep("""        <div class="trg-n"><b>${esc(x.name)}</b><small>${esc(x.company || x.path)}</small></div>
        <span class="tcat sm\"""", """        <div class="trg-n"><b>${esc(x.name)}</b><small>${susp && x.why && x.why.length ? `<span class="fw-why ${x.risk === 'danger' ? 'r' : 'a'}">${esc(x.why[x.why.length - 1])}</span>` : esc(x.company || x.path)}</small></div>
        <span class="tcat sm\"""")
rep("""${susp ? `<span class="tsv t-r" title="${fwOdd(x.path) ? 'Se ejecuta desde Temp, Descargas o Público' : 'No tiene una firma digital válida'}">${fwOdd(x.path) ? 'Ubicación rara' : 'Sin firmar'}</span>` : ''}""",
    """${susp ? `<span class="tsv ${x.risk === 'danger' ? 't-r' : 't-a'}" title="${esc((x.why || []).join(' '))}">${x.risk === 'danger' ? 'Peligro' : 'Revisar'}</span>` : ''}""")
rep("""<span>Firma digital</span><b>${esc(x.signed || '—')}${x.system ? ' · componente de Windows' : ''}</b>""",
    """<span>Firma digital</span><b>${esc(x.signed || '—')}${x.system ? ' · componente de Windows' : ''}</b>${x.why && x.why.length ? `<span>Por qué se avisa</span><b class="fw-whyl">${x.why.map(w => `<i>${esc(w)}</i>`).join('')}</b>` : ''}""")
# destinos peligrosos
rep("""  return `<div class="fw-d ${z.live ? 'live' : ''}" onclick="fwDest(${esc(JSON.stringify(z))})"><span class="fw-dl"></span><div class="fw-dn"><b>${esc(z.host || z.ip)}</b><small>${z.host ? esc(z.ip) + ' · ' : ''}${esc(z.svc || '')} (puerto ${z.port})</small></div>""",
    """  return `<div class="fw-d ${z.live ? 'live' : ''} ${z.threat ? 'bad' : ''}" onclick="fwDest(${esc(JSON.stringify(z))})"><span class="fw-dl"></span><div class="fw-dn"><b>${esc(z.host || z.ip)}${z.threat ? ' <span class="tsv t-r">Servidor de malware</span>' : ''}</b><small>${z.threat ? esc(z.threat) : `${z.host ? esc(z.ip) + ' · ' : ''}${esc(z.svc || '')} (puerto ${z.port})`}</small></div>""")
# listas de amenazas en el estado
rep("""      <div class="fw-sc"><span class="fw-si ${d.cut ? 'r' : 'n'}"><i class="ic">${ic('alert')}</i></span><div><b>Cortar Internet</b>""",
    """      <div class="fw-sc"><span class="fw-si ${d.intel && (d.intel.ips + d.intel.nets) ? 'g' : 'n'}"><i class="ic">${ic('target')}</i></span><div><b>Listas de servidores de malware</b><small>${d.intel && (d.intel.ips + d.intel.nets) ? `${(d.intel.ips + d.intel.nets).toLocaleString('es-ES')} direcciones y redes (${esc((d.intel.sources || []).join(' · '))}) · actualizadas ${esc(d.intel.updated)}` : 'Descargando las listas de abuse.ch y Spamhaus…'}</small></div></div>
      <div class="fw-sc"><span class="fw-si ${d.cut ? 'r' : 'n'}"><i class="ic">${ic('alert')}</i></span><div><b>Cortar Internet</b>""")
# avisos: solo con motivo, y según su gravedad
a = doc.t.index("function fwNote(x){")
b = doc.t.index("\n}\n", a) + 3
doc.t = doc.t[:a] + """function fwNote(x){
  let box = $('#fwNotes'); if (!box) { document.body.insertAdjacentHTML('beforeend', '<div id="fwNotes"></div>'); box = $('#fwNotes'); }
  const id = 'fwn' + Math.random().toString(36).slice(2), bad = x.risk === 'danger';
  const why = (x.why || []).slice(-2);
  box.insertAdjacentHTML('beforeend', `<div class="fw-n ${bad ? 'bad' : 'warn'}" id="${id}"><span class="fw-ni">${bad ? `<i class="ic">${ic('alert')}</i>` : rtGlyph('inet', 18)}</span><div class="fw-nt">
    <b>${esc(x.name)}: ${bad ? 'conexión peligrosa' : 'revisa esta conexión'}</b>${why.map(w => `<small class="fw-nw">${esc(w)}</small>`).join('')}
    ${x.lastDest ? `<small class="th-mut">Destino: ${esc(x.lastDest)}</small>` : ''}<small class="th-mut fw-np">${esc(x.path)}</small></div>
    <div class="fw-nb"><button class="btn sm" data-a="see">Ver detalles</button><span class="sp"></span><button class="btn sm" data-a="ok">Es mío, permitir</button><button class="btn sm ${bad ? 'pri danger' : 'danger'}" data-a="block">Bloquear</button></div></div>`);
  const el = $('#' + id);
  el.querySelectorAll('button').forEach(b => b.onclick = async () => { const a2 = b.dataset.a; if (a2 === 'block') { const e = await caFwSetApp(x.path, 'block'); toast(e ? esc(e) : 'Bloqueado.'); } else if (a2 === 'ok') await caFwSetApp(x.path, 'allow'); else { FW.f = 'susp'; showPage('fw'); } el.classList.add('out'); setTimeout(() => el.remove(), 260); });
  setTimeout(() => { if (el && el.isConnected) { el.classList.add('out'); setTimeout(() => el.remove(), 260); } }, bad ? 180000 : 60000);
}
""" + doc.t[b:]
doc.t = doc.t.replace("Qué programas se conectan a Internet, con aviso cuando uno lo hace por primera vez. Bloquéalos con un clic, cierra la puerta a conexiones de fuera o corta Internet entero si algo va mal.",
  "Qué programas se conectan a Internet. Solo avisa si hay un motivo: un servidor de malware conocido, un programa sin firmar en una carpeta rara o una herramienta que usa el malware. Bloquea con un clic o corta Internet entero si algo va mal.")
