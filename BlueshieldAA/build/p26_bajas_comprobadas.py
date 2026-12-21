# 4.7.3: las bajas se COMPRUEBAN en el buzón (correo de confirmación del remitente, o que no
# llegue más publicidad) y, cuando está confirmada, el tipo del sitio cambia.

rep("""const ML_KIND = {'Cuenta + publicidad':'v',""", """const ML_KIND = {'Dado de baja':'g', 'Cuenta + publicidad':'v',""")
rep("""    <div><span class="tsv t-${ML_KIND[s.kind] || 'n'}">${esc(s.kind)}</span></div>""",
"""    <div><span class="tsv t-${ML_KIND[s.kind] || 'n'}">${esc(s.kind)}</span>${s.kindNote ? `<span class="tsv-d ml-kn${s.kindPending ? ' pend' : ''}" title="${s.kindPending ? 'Baja hecha, pendiente de confirmar en tu buzón' : 'Baja confirmada'}"><i class="ic">${ic(s.kindPending ? 'clock' : 'check')}</i>${esc(s.kindNote)}</span>` : ''}</div>""")

rep("""const ML_JOB_ST = {ok:['g','check','Hecha'],""", """const ML_JOB_ST = {confirmed:['g','check','Confirmada'], ok:['g','check','Hecha'],""")

# fila: qué se sabe de verdad
rep("""  const sub = c === 'siguen' ? 'siguen escribiendo' : c === 'confirmada' ? 'confirmada' : c === 'inactivo' ? 'ya no te escribía' : m === 'web' ? 'confírmala en su web' : 'esperando a que la procesen';""",
"""  const sub = c === 'siguen' ? 'siguen escribiendo' : c === 'confirmada' ? (s.state.confirmHow ? 'confirmada por el remitente' : 'confirmada: sin publicidad nueva') : c === 'inactivo' ? (m === 'auto' ? 'aceptada · no te escribe desde ' : 'no te escribe desde ') + mlDate(s.last) : m === 'web' ? 'confírmala en su web' : m === 'auto' ? 'aceptada · se comprueba en 3 días' : 'se comprueba en 7 días';""")
rep("""  const how = m === 'auto' ? 'Baja hecha' : m === 'email' ? 'Email de baja enviado' : 'Página de baja abierta';""",
"""  const how = c === 'confirmada' ? 'Baja confirmada' : m === 'auto' ? 'Baja hecha' : m === 'email' ? 'Email de baja enviado' : 'Página de baja abierta';""")

# detalle: cómo se ha confirmado + «Comprobar ahora»
rep("""<span>¿Ha funcionado?</span><b>${esc(ML_CHECK_TXT[s.check] || '')}${s.lastPromo ? ' · última publicidad: ' + mlDate(s.lastPromo) : ''}</b>` : ''}</div>""",
"""<span>¿Ha funcionado?</span><b>${esc(s.check === 'confirmada' && s.state.confirmHow ? 'Sí: ' + s.state.confirmHow : s.check === 'inactivo' ? mlInactiveTxt(s) : s.check === 'pendiente' && s.state.method === 'auto' ? 'Casi seguro: su servidor ha aceptado la baja al momento y por ley tiene 2 días para aplicarla. Si en 3 días no llega más publicidad (o te mandan la confirmación), se marca como confirmada' : ML_CHECK_TXT[s.check] || '')}${s.lastPromo ? ' · última publicidad: ' + mlDate(s.lastPromo) : ''}${s.state.checked ? ' · comprobado ' + mlDate(s.state.checked, true) : ''}</b>` : ''}</div>""")
rep("""    <div class="ml-acts">${s.unsubPromo.length || s.unsubNotice.length ? `<button class="btn sm pri" onclick="mlUnsubSites(['${d}'])">Darme de baja</button>` : ''}""",
"""    <div class="ml-acts">${s.unsubPromo.length || s.unsubNotice.length ? `<button class="btn sm pri" onclick="mlUnsubSites(['${d}'])">Darme de baja</button>` : ''}${s.state && s.check !== 'confirmada' ? `<button class="btn sm" onclick="mlVerifyNow(['${d}'], this)"><i class="ic">${ic('search')}</i>Comprobar ahora</button>` : ''}""")

rep("/* ---------- bajas y borrados en tiempo real ---------- */", """/* ---------- bajas y borrados en tiempo real ---------- */
function mlInactiveTxt(s){
  const m = s.state.method, ok = m === 'auto' ? `Sí, en lo que se puede saber: ${s.domain} aceptó la baja al momento` : m === 'email' ? `Se le ha pedido la baja por email a ${s.domain}` : `Se abrió la página de baja de ${s.domain}`;
  return `${ok}. No se puede comprobar con correos nuevos porque no te escribe desde ${mlDate(s.last)}; si vuelve a mandarte publicidad, aquí saldrá en rojo.`;
}
async function mlVerifyNow(doms, btn){
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="cl-spin"></span>Mirando tu buzón…'; }
  let r = {}; try { r = await mlVerifyUnsubs(doms); } catch (e) {}
  await mlLoadSites();
  if (doms && doms.length === 1) { const c = r[doms[0]]; toast(c === 'confirmada' ? '<b>Baja confirmada</b>' : c === 'siguen' ? '<b>No ha funcionado</b><br>Te siguen mandando publicidad' : '<b>Aún sin confirmar</b><br>No ha llegado ni confirmación ni publicidad nueva'); }
}
// al abrir la lista, las bajas pendientes se comprueban solas (en segundo plano)
ML.verifiedAt = 0;
function mlAutoVerify(){
  const s = ML.sites; if (!s || !s.sites || Date.now() - ML.verifiedAt < 15 * 60000) return;
  if (!s.sites.some(x => x.state && x.check === 'pendiente')) return;
  ML.verifiedAt = Date.now();
  mlVerifyUnsubs([]).then(mlLoadSites).catch(() => {});
}""")
rep("""  if (p === 'mailsites') { mlRenderSites(); mlLoadSites().then(() => { const s = ML.sites;""",
"""  if (p === 'mailsites') { mlRenderSites(); mlLoadSites().then(() => { mlAutoVerify(); const s = ML.sites;""")
