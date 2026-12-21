# iconos que faltaban
rep(""" trash:'<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',""", """ trash:'<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
 plus:'<path d="M12 5v14M5 12h14"/>',
 tag:'<path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9z"/><circle cx="7.5" cy="7.5" r="1.5"/>',""")
# 4.8.7: poner y quitar etiquetas (en el correo abierto y a varios a la vez).

rep("""function mlLabelHTML(l){ const h = ML_TABS[l] || mlColor(l); return `<span class="ml-lbl" style="--lc:${h}" title="Etiqueta: ${esc(l)}">${esc(l)}</span>`; }""",
"""function mlLabelHTML(l, key){ const h = ML_TABS[l] || mlColor(l);
  const x = key && !ML_TABS[l] ? `<button class="ml-lx" title="Quitar la etiqueta" onclick="event.stopPropagation();mlLabelsApply(['${key}'], [], [${JSON.stringify(l).replace(/"/g, '&quot;')}])">×</button>` : '';
  return `<span class="ml-lbl" style="--lc:${h}" title="${ML_TABS[l] ? 'Pestaña de Gmail' : 'Etiqueta'}: ${esc(l)}">${esc(l)}${x}</span>`; }
// todas las etiquetas que se conocen (para sugerirlas), las más usadas primero
function mlAllLabels(){ const c = {}; (ML.inbox ? ML.inbox.messages : []).forEach(m => (m.labels || []).forEach(l => { if (!ML_TABS[l]) c[l] = (c[l] || 0) + 1; })); return Object.keys(c).sort((a, b) => c[b] - c[a] || a.localeCompare(b)); }
async function mlLabelsApply(keys, add, remove){
  let r; try { r = await mlSetLabels(keys, add, remove); } catch (e) { r = {error: String(e)}; }
  if (r && r.labels) Object.entries(r.labels).forEach(([k, ls]) => { const m = mlMsgOf(k); if (m) m.labels = ls; });
  if (r && r.error) modal('No se han podido cambiar las etiquetas', `<p>${esc(r.error)}</p>`, [{t:'Vale', c:'pri'}]);
  else toast(add.length ? `Etiqueta «${esc(add.join(', '))}» puesta` : `Etiqueta «${esc(remove.join(', '))}» quitada`);
  mlRenderInbox();
}
function mlLabelEdit(keys){
  const ms = keys.map(mlMsgOf).filter(Boolean); if (!ms.length) return;
  const cur = [...new Set(ms.flatMap(m => (m.labels || []).filter(l => !ML_TABS[l])))];
  const sug = mlAllLabels().filter(l => !ms.every(m => (m.labels || []).includes(l)));
  modal(ms.length === 1 ? 'Etiquetas del correo' : `Etiquetas de ${ms.length} correos`, `<div class="ml-le">
    <label>Poner una etiqueta</label>
    <div class="ml-lein"><input id="leNew" list="leList" placeholder="Escribe una nueva o elige una de abajo" maxlength="60"><button class="btn sm pri" id="leAdd">Poner</button></div>
    <datalist id="leList">${mlAllLabels().map(l => `<option value="${esc(l)}">`).join('')}</datalist>
    ${sug.length ? `<div class="ml-les">${sug.slice(0, 16).map(l => `<button class="ml-lbl ml-lsg" style="--lc:${mlColor(l)}" data-l="${esc(l)}">+ ${esc(l)}</button>`).join('')}</div>` : ''}
    ${cur.length ? `<label>Quitar</label><div class="ml-les">${cur.map(l => `<button class="ml-lbl ml-lrm" style="--lc:${mlColor(l)}" data-l="${esc(l)}">${esc(l)} ×</button>`).join('')}</div>` : ''}
    <p class="help">Se guardan en tu correo (en Gmail, como etiquetas de Gmail), así que las verás también en el móvil y en la web. Las pestañas de Gmail (Promociones, Social…) no se pueden cambiar desde aquí.</p></div>`, [{t:'Cerrar'}]);
  const go = (a, r) => { closeModal(); mlLabelsApply(keys, a, r); };
  $('#leAdd').onclick = () => { const v = $('#leNew').value.trim(); if (v) go([v], []); };
  $('#leNew').onkeydown = e => { if (e.key === 'Enter') { const v = e.target.value.trim(); if (v) go([v], []); } };
  document.querySelectorAll('.ml-lsg').forEach(b => b.onclick = () => go([b.dataset.l], []));
  document.querySelectorAll('.ml-lrm').forEach(b => b.onclick = () => go([], [b.dataset.l]));
  setTimeout(() => $('#leNew') && $('#leNew').focus(), 50);
}""")

# en el correo abierto: etiquetas con × y botón para poner
rep("""${(m.labels || []).length ? `<div class="ml-lbls">${m.labels.map(mlLabelHTML).join('')}</div>` : ''}""",
"""<div class="ml-lbls">${(m.labels || []).map(l => mlLabelHTML(l, x.key)).join('')}<button class="ml-ladd" onclick="mlLabelEdit(['${x.key}'])"><i class="ic">${ic('plus')}</i>Etiqueta</button></div>""")

# a varios a la vez
rep("""<button class="btn sm" onclick="mlBulkSeen(true)">Marcar leídos</button>""",
"""<button class="btn sm" onclick="mlLabelEdit([...ML.checked])"><i class="ic">${ic('tag')}</i>Etiquetar</button><button class="btn sm" onclick="mlBulkSeen(true)">Marcar leídos</button>""")
