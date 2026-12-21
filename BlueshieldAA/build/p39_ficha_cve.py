# 5.2.3: ficha de vulnerabilidad dentro de la app (la web del NIST a veces se cae).

rep("""function closeModal(){ $('#modal').classList.remove('on'); }""", """function closeModal(){ $('#modal').classList.remove('on'); }

const CVE_SEV = {CRITICAL:['Crítica','#b91c1c'], HIGH:['Alta','#c2410c'], MEDIUM:['Media','#a16207'], LOW:['Baja','#15803d'], NONE:['Ninguna','#64748b']};
function firstProd(a){ const i = a.indexOf(' ('); return i > 0 ? a.slice(0, i) : a; }
async function cveCard(id){
  id = String(id || '').toUpperCase();
  const links = [{t:'Ver en CVE.org', c:'', f:() => caOpenURL('https://www.cve.org/CVERecord?id=' + encodeURIComponent(id))},
    {t:'INCIBE-CERT (español)', c:'', f:() => caOpenURL('https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades/' + encodeURIComponent(id.toLowerCase()))},
    {t:'NVD (NIST)', c:'', f:() => caOpenURL('https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id))},
    {t:'Cerrar', c:'pri'}];
  modal(id, `<div class="cvc-load"><span class="spin"></span>Descargando la ficha de ${esc(id)}…</div>`, links);
  let c; try { c = await caCVECard(id); } catch (e) { c = {id, err: 'No se ha podido descargar la ficha.'}; }
  if (!$('#modal').classList.contains('on') || $('#mTitle').textContent !== id) return;
  if (c.err) { $('#mBody').innerHTML = `<div class="cvc-err">${esc(c.err)}</div>`; return; }
  const sv = CVE_SEV[(c.severity || '').toUpperCase()] || ['Sin nota', '#64748b'];
  const epss = c.epss ? Math.round(c.epss * 1000) / 10 : 0;
  const ransom = c.kev && c.kev.knownRansomwareCampaignUse === 'Known';
  const avm = (c.vector || '').match(/AV:([NALP])/);
  const av = {N:['Por Internet','sin estar en tu red'], A:['Desde tu red','alguien conectado a tu wifi o red'], L:['En el propio equipo','abriendo un archivo o con acceso al PC'], P:['Con el equipo en la mano','hace falta acceso físico']}[avm ? avm[1] : ''] || ['No indicado', c.cvssVer ? 'CVSS ' + c.cvssVer : 'sin datos'];
  const fecha = d => { if (!d) return '—'; const [y, m, dd] = d.split('-'); return `${+dd} ${['ene','feb','mar','abr','may','jun','jul','ago','sep','oct','nov','dic'][+m - 1] || ''} ${y}`; };
  const host = u => u.replace(/^https?:\/\//, '').replace(/\/$/, '');
  $('#modal .dialog').classList.add('cvc-wide');
  $('#mTitle').textContent = id;
  $('#mBody').innerHTML = `<div class="cvc">
    <div class="cvc-head">
      <div class="cvc-score" style="--c:${sv[1]}">${c.score ? `<b>${esc(c.score.toFixed(1))}</b>` : '<b>–</b>'}<span>${esc(sv[0])}</span></div>
      <div class="cvc-hd"><div class="cvc-t">${esc(c.title || 'Vulnerabilidad sin título')}</div>
        <div class="cvc-sub">${c.affected && c.affected.length ? esc(firstProd(c.affected[0])) + ' · ' : ''}publicada el ${esc(fecha(c.published))}${c.state === 'REJECTED' ? ' · <b class="cvc-bad">retirada</b>' : ''}</div></div>
    </div>
    <div class="cvc-stats">
      <div class="cvc-st ${c.kev ? 'bad' : 'ok'}"><small>¿Se está usando en ataques?</small><b>${c.kev ? (ransom ? 'Sí, también ransomware' : 'Sí, se está explotando') : 'No consta'}</b><em>${c.kev ? 'desde el ' + esc(fecha(c.kev.dateAdded)) : 'según el catálogo de CISA'}</em></div>
      <div class="cvc-st"><small>Probabilidad en 30 días</small><b>${epss ? esc(epss) + ' %' : '—'}</b><i class="cvc-bar"><i style="width:${Math.min(100, epss)}%;background:${epss >= 10 ? '#dc2626' : epss >= 1 ? '#d97706' : '#16a34a'}"></i></i></div>
      <div class="cvc-st"><small>Cómo se puede atacar</small><b>${esc(av[0])}</b><em>${esc(av[1])}</em></div>
    </div>
    ${c.kev && (c.actionEs || c.kev.requiredAction) ? `<div class="cvc-sec cvc-todo"><div class="cvc-h">Qué hacer</div><p>${esc(c.actionEs || c.kev.requiredAction)}</p></div>` : ''}
    <div class="cvc-sec"><div class="cvc-h">Qué es${c.auto ? '<span class="cvc-tag">traducción automática</span>' : ''}</div><p class="cvc-d">${esc(c.desc || 'Sin descripción.')}</p>
      ${c.auto && c.descEn ? `<details class="cvc-en"><summary>Ver el texto original en inglés</summary>${c.titleEn ? `<b>${esc(c.titleEn)}</b><br>` : ''}${esc(c.descEn)}</details>` : ''}</div>
    <div class="cvc-cols">
      <div class="cvc-sec"><div class="cvc-h">Afecta a</div>${c.affected && c.affected.length ? `<ul class="cvc-list">${c.affected.map(a => { const m = a.match(/^(.*?) \((.*)\)$/); return `<li><b>${esc(m ? m[1] : a)}</b>${m ? `<span>${esc(m[2])}</span>` : ''}</li>`; }).join('')}</ul>` : '<p class="cvc-mut">No indicado</p>'}</div>
      <div class="cvc-sec"><div class="cvc-h">Datos</div><dl class="cvc-dl">
        <dt>Tipo de fallo</dt><dd>${c.cwe && c.cwe.length ? c.cwe.map(esc).join(', ') : '—'}</dd>
        <dt>Publicada</dt><dd>${esc(fecha(c.published))}</dd>
        <dt>Actualizada</dt><dd>${esc(fecha(c.updated))}</dd>
        <dt>Nota CVSS</dt><dd>${c.score ? esc(c.score.toFixed(1)) + ' / 10' + (c.cvssVer ? ' (v' + esc(c.cvssVer) + ')' : '') : '—'}</dd>
      </dl></div>
    </div>
    ${c.refs && c.refs.length ? `<div class="cvc-sec"><div class="cvc-h">Avisos y parches</div><div class="cvc-links">${c.refs.map(r => `<a onclick="caOpenURL(${jsq(r.url)})" title="${esc(r.url)}"><i class="ic">${ic('ext')}</i><span>${esc(r.name && /\s/.test(r.name) && !/^https?:/.test(r.name) ? r.name : host(r.url))}</span></a>`).join('')}</div></div>` : ''}
    <div class="cvc-src">Datos: ${esc(c.source || '')}${c.kev ? ' · CISA' : ''}${epss ? ' · FIRST EPSS' : ''}${c.auto ? ' · traducción MyMemory' : ''}</div>
  </div>`;
}""")

# los enlaces a CVE abren la ficha propia
rep("""(it.cves||[]).slice(0,8).map(c => `<a onclick="caOpenURL('https://nvd.nist.gov/vuln/detail/${esc(c)}')">${esc(c)}</a>`).join('');""",
    """(it.cves||[]).slice(0,8).map(c => `<a onclick="cveCard(${jsq(c)})">${esc(c)}</a>`).join('');""")
rep("""<button class="btn sm" onclick="caThreatOpen(${jsq(x.cve)})"><i class="ic">${ic('ext')}</i>Ficha completa (NVD)</button>""",
    """<button class="btn sm" onclick="cveCard(${jsq(x.cve)})"><i class="ic">${ic('file')}</i>Ficha completa</button>""")
rep("""function modal(title, html, acts){ $('#modal .dialog').classList.remove('ml-wide');""", """function modal(title, html, acts){ $('#modal .dialog').classList.remove('ml-wide', 'cvc-wide');""")
