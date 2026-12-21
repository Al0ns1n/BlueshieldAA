# 5.3.0: sin punto de restauración automático antes de actualizar.
rep("""        <div class="sw" data-k="restore"><div class="track"></div><div><b>Punto de restauración antes de actualizar</b><small>Si algo sale mal, puedes volver atrás desde Restaurar sistema.</small></div></div>""",
    """        <div class="rp-row" id="rpRow"><div><b>Puntos de restauración de BlueShieldAA</b><small id="rpInfo">Las versiones anteriores creaban uno antes de actualizar. Ya no se crean.</small></div><button class="btn sm" id="rpBtn" onclick="rpClean()" hidden>Borrarlos</button></div>""")
rep("""  ['wu','restore','secrets'].forEach(k => $(`.sw[data-k="${esc(k)}"]`).classList.toggle('on', !!S.init.settings[k]));""",
    """  ['wu','secrets'].forEach(k => $(`.sw[data-k="${esc(k)}"]`).classList.toggle('on', !!S.init.settings[k]));
  rpLoad();""")
rep("""  caSaveSettings({wu:g('wu'), pip:g('pip'), scout:g('scout'), restore:g('restore'), secrets:g('secrets')});""",
    """  caSaveSettings({wu:g('wu'), pip:g('pip'), scout:g('scout'), restore:false, secrets:g('secrets')});""")
rep("""function closeModal(){""", """async function rpLoad(){
  if (typeof caRestorePoints !== 'function') return;
  let l = []; try { l = (await caRestorePoints()) || []; } catch (e) { return; }
  const ours = l.filter(p => p.ours);
  $('#rpInfo').textContent = ours.length ? `Hay ${ours.length} creado(s) por versiones anteriores (el último, ${ours[ours.length - 1].when}). Ya no se crean más; los de Windows y otros programas no se tocan.` : 'No hay ninguno. Ya no se crea un punto antes de cada actualización.';
  $('#rpBtn').hidden = !ours.length;
}
async function rpClean(){
  $('#rpBtn').disabled = true;
  try { const r = await caRestoreClean(); toast(r.err ? 'No se han podido borrar: ' + esc(r.err) : `Borrado(s) ${r.n} punto(s) de restauración`); } catch (e) {}
  $('#rpBtn').disabled = false; rpLoad();
}
function closeModal(){""")
