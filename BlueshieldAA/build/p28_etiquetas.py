# 4.8.5: etiquetas de los correos (Gmail: sus etiquetas; resto: palabras clave IMAP / Thunderbird),
# en la lista, en el correo abierto y como filtro.

rep("""function mlFiltered(){
  return (ML.inbox ? ML.inbox.messages : []).filter(m => (!ML.acc || m.accId === ML.acc) && (!ML.unread || !m.seen)""",
"""const ML_TABS = {Promociones:'#188038', Social:'#1a73e8', Notificaciones:'#e37400', Foros:'#7e57c2'};
function mlLabelHTML(l){ const h = ML_TABS[l] || mlColor(l); return `<span class="ml-lbl" style="--lc:${h}" title="Etiqueta: ${esc(l)}">${esc(l)}</span>`; }
function mlFiltered(){
  return (ML.inbox ? ML.inbox.messages : []).filter(m => (!ML.acc || m.accId === ML.acc) && (!ML.unread || !m.seen)
    && (!ML.lab || (m.labels || []).includes(ML.lab))""")

# filtro por etiqueta (con cuántos correos tiene cada una)
rep("""        <span class="sp"></span><small>${l.length} correo${l.length === 1 ? '' : 's'}</small>
      </div>""",
"""        ${(() => { const c = {}; all.forEach(m => (!ML.acc || m.accId === ML.acc) && (m.labels || []).forEach(x => c[x] = (c[x] || 0) + 1)); const ks = Object.keys(c).sort((a, b) => c[b] - c[a] || a.localeCompare(b));
          if (ML.lab && !c[ML.lab]) ML.lab = '';
          return ks.length ? `<select class="ml-sel" title="Filtrar por etiqueta" onchange="ML.lab=this.value;mlRenderInbox()"><option value="">Todas las etiquetas</option>${ks.map(k => `<option value="${esc(k)}" ${ML.lab === k ? 'selected' : ''}>${esc(k)} (${c[k]})</option>`).join('')}</select>` : ''; })()}
        <span class="sp"></span><small>${l.length} correo${l.length === 1 ? '' : 's'}</small>
      </div>""")

# en cada fila
rep("""            <div class="ml-r3">${accs.length > 1 ? `<span class="ml-acc">${esc(m.account)}</span>` : ''}""",
"""            <div class="ml-r3">${(m.labels || []).map(l => mlLabelHTML(l)).join('')}${accs.length > 1 ? `<span class="ml-acc">${esc(m.account)}</span>` : ''}""")

# en el correo abierto
rep("""  box.innerHTML = `<div class="ml-rh"><h3>${esc(x.subject || '(sin asunto)')}</h3>""",
"""  box.innerHTML = `<div class="ml-rh"><h3>${esc(x.subject || '(sin asunto)')}</h3>${(m.labels || []).length ? `<div class="ml-lbls">${m.labels.map(mlLabelHTML).join('')}</div>` : ''}""")
