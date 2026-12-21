# 4.8.7: papelera del correo: verla, restaurar correos, borrarlos para siempre y vaciarla.
# Todo lo que borra para siempre pide confirmación antes y dice cuántos correos son.

rep("""  let r; try { r = await mlInbox(); } catch (e) { r = {messages:[], errors:[{account:'', error:String(e)}]}; }""",
"""  let r; try { r = await mlInbox(ML.view || 'inbox'); } catch (e) { r = {messages:[], errors:[{account:'', error:String(e)}]}; }""")

# selector Recibidos / Papelera
rep("""      <div class="ml-lh">
        <div class="seg"><button class="${ML.unread ? '' : 'on'}" onclick="ML.unread=false;mlRenderInbox()">Todos</button>""",
"""      <div class="ml-views"><div class="seg"><button class="${ML.view === 'trash' ? '' : 'on'}" onclick="mlSetView('inbox')"><i class="ic">${ic('mail')}</i>Recibidos</button><button class="${ML.view === 'trash' ? 'on' : ''}" onclick="mlSetView('trash')"><i class="ic">${ic('trash')}</i>Papelera</button></div>
        ${ML.view === 'trash' && all.length ? `<span class="sp"></span><button class="btn sm danger" onclick="mlEmptyTrashDlg()"><i class="ic">${ic('trash')}</i>Vaciar papelera</button>` : ''}</div>
      <div class="ml-lh">
        <div class="seg"><button class="${ML.unread ? '' : 'on'}" onclick="ML.unread=false;mlRenderInbox()">Todos</button>""")

# selección múltiple en la papelera: restaurar / borrar para siempre
rep("""      ${nch ? `<div class="ml-bulk"><b>${nch} seleccionado${nch === 1 ? '' : 's'}</b>""",
"""      ${nch && ML.view === 'trash' ? `<div class="ml-bulk"><b>${nch} seleccionado${nch === 1 ? '' : 's'}</b><button class="btn sm" onclick="mlRestoreDo([...ML.checked])">Restaurar</button><button class="btn sm danger" onclick="mlPurgeDlg([...ML.checked])"><i class="ic">${ic('trash')}</i>Borrar para siempre</button><span class="sp"></span><button class="btn sm ghost" onclick="ML.checked.clear();mlRenderInbox()">Quitar selección</button></div>` : ''}
      ${nch && ML.view !== 'trash' ? `<div class="ml-bulk"><b>${nch} seleccionado${nch === 1 ? '' : 's'}</b>""")

# correo abierto en la papelera
rep("""        <button class="btn sm danger" onclick="mlDeleteOne()"><i class="ic">${ic('trash')}</i>Eliminar</button>""",
"""        ${ML.view === 'trash' ? `<button class="btn sm" onclick="mlRestoreDo([ML.sel])">Restaurar</button><button class="btn sm danger" onclick="mlPurgeDlg([ML.sel])"><i class="ic">${ic('trash')}</i>Borrar para siempre</button>` : `<button class="btn sm danger" onclick="mlDeleteOne()"><i class="ic">${ic('trash')}</i>Eliminar</button>`}""")

rep("""function mlDeleteOne(){ mlDoDelete([ML.sel]); }""",
"""function mlDeleteOne(){ mlDoDelete([ML.sel]); }
function mlSetView(v){ if ((ML.view || 'inbox') === v) return; ML.view = v; ML.inbox = null; ML.sel = null; ML.msg = null; ML.checked.clear(); ML.lab = ''; mlRenderInbox(); mlLoadInbox(); }
async function mlRestoreDo(keys){
  const e = await mlRestore(keys); if (e) { toast(esc(e)); return; }
  ML.inbox.messages = ML.inbox.messages.filter(m => !keys.includes(m.key)); keys.forEach(k => ML.checked.delete(k));
  if (keys.includes(ML.sel)) { ML.sel = null; ML.msg = null; }
  mlRenderInbox(); toast(`${keys.length} correo(s) devueltos a Recibidos.`);
}
function mlPurgeDlg(keys){
  modal('Borrar para siempre', `<p>¿Borrar <b>${keys.length}</b> correo${keys.length === 1 ? '' : 's'} para siempre?</p><div class="ml-w"><b>No se puede deshacer:</b> desaparecen de tu correo (también del móvil y de la web).</div>`,
    [{t:'Cancelar'}, {t:'Borrar para siempre', c:'danger-pri', f: async () => {
      const e = await mlDelete(keys); if (e) { toast(esc(e)); return; }
      ML.inbox.messages = ML.inbox.messages.filter(m => !keys.includes(m.key)); keys.forEach(k => ML.checked.delete(k));
      if (keys.includes(ML.sel)) { ML.sel = null; ML.msg = null; }
      mlRenderInbox(); toast(`${keys.length} correo(s) borrados para siempre.`); }}]);
}
function mlEmptyTrashDlg(){
  const accs = ML.st.accounts || [], by = {}; (ML.inbox.messages || []).forEach(m => by[m.accId] = (by[m.accId] || 0) + 1);
  const ids = ML.acc ? [ML.acc] : accs.map(a => a.id);
  const lines = ids.map(id => { const a = accs.find(x => x.id === id); return `<li><b>${esc(a ? a.email : id)}</b>: ${by[id] || 0}${(by[id] || 0) >= (ML.st.settings && ML.st.settings.inboxLimit || 100) ? ' o más' : ''} correo${(by[id] || 0) === 1 ? '' : 's'}</li>`; }).join('');
  modal('Vaciar la papelera', `<p>Se borrará <b>todo</b> lo que hay en la papelera de:</p><ul>${lines}</ul><div class="ml-w"><b>No se puede deshacer:</b> los correos desaparecen para siempre de tu cuenta (también del móvil y de la web). Gmail ya los borra solo a los 30 días.</div>`,
    [{t:'Cancelar'}, {t:'Vaciar papelera', c:'danger-pri', f: async () => {
      modal('Vaciando la papelera…', mlWait('Borrando los correos de la papelera…'), []);
      let r; try { r = await mlEmptyTrash(ids); } catch (e) { r = {deleted:0, error:String(e)}; }
      closeModal(); if (r.error) modal('No se ha podido vaciar del todo', `<p>${esc(r.error)}</p>`, [{t:'Vale', c:'pri'}]);
      else toast(`<b>Papelera vaciada</b><br>${r.deleted} correo(s) borrados para siempre.`);
      mlLoadInbox(); }}]);
}""")

rep("""<div class="hw-wait"><b>${ML.q || ML.unread ? 'Nada coincide con el filtro' : 'La bandeja está vacía'}</b></div>""",
"""<div class="hw-wait"><b>${ML.q || ML.unread || ML.lab ? 'Nada coincide con el filtro' : ML.view === 'trash' ? 'La papelera está vacía' : 'La bandeja está vacía'}</b></div>""")
