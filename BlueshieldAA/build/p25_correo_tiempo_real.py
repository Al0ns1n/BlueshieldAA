# 4.6.2: bajas y borrados de correo en TIEMPO REAL. Se hacen en segundo plano y la ventana va
# enseñando el resultado de cada sitio según ocurre; la lista de sitios y la bandeja se
# actualizan a la vez. Y el estado de cada baja dice lo que de verdad ha pasado:
# hecha (un clic) / email enviado / página abierta → confirmada · siguen escribiendo · pendiente.

rep("""    mlBusy('Pidiendo las bajas…');
    const r = await mlUnsub(domains, mode); mlUnsubDone(r, mode);""", """    mlJobRun('unsub', domains, mode);""")
rep("""      mlBusy('Moviendo correos a la papelera…');
      const r = await mlDeleteDomains(domains, mode); closeModal();
      if (ML.st.settings) ML.st.settings.deleteMode = mode;
      modal('Correos eliminados', `<p><b>${r.moved}</b> correos movidos a la papelera.</p>${r.error ? `<div class="ml-w">${esc(r.error)}</div>` : ''}<p class="help">Las cifras de la lista se actualizan al «Escanear desde cero».</p>`, [{t:'Vale', c:'pri'}]);
      ML.inbox = null;""", """      if (ML.st.settings) ML.st.settings.deleteMode = mode;
      mlJobRun('delete', domains, mode);""")

# estado de la baja en la fila: método real + comprobación
rep("""  const st = s.state ? `<span class="tsv t-g"><i class="ic">${ic('check')}</i>${s.state.scope === 'todo' ? 'Baja total' : s.state.scope === 'publicidad' ? 'Sin publicidad' : 'Baja'}${s.state.method === 'web' ? ' (web)' : ''}</span><span class="tsv-d">${mlDate(s.state.date)}</span>` : '';""",
"""  const st = s.state ? mlStateHTML(s) : '';""")
rep("""        ${s.state ? `<span>Estado</span><b>${esc(s.state.detail)} · ${mlDate(s.state.date, true)}</b>` : ''}</div>""",
"""        ${s.state ? `<span>Estado</span><b>${esc(s.state.detail)} · ${mlDate(s.state.date, true)}</b><span>¿Ha funcionado?</span><b>${esc(ML_CHECK_TXT[s.check] || '')}${s.lastPromo ? ' · última publicidad: ' + mlDate(s.lastPromo) : ''}</b>` : ''}</div>""")

# al abrir «Sitios y bajas», si el último escaneo tiene más de 6 h se mira lo nuevo solo
rep("""  if (p === 'mailsites') { mlRenderSites(); mlLoadSites(); mlPollScan(); }""",
"""  if (p === 'mailsites') { mlRenderSites(); mlLoadSites().then(() => { const s = ML.sites; if (s && s.scannedAt && Date.now() / 1000 - s.scannedAt > 6 * 3600 && !(ML.scan && ML.scan.running)) mlScanStart(false); }); mlPollScan(); }""")

rep("/* ---------- sitios ---------- */", r"""/* ---------- bajas y borrados en tiempo real ---------- */
const ML_CHECK_TXT = {confirmada:'Sí: no ha vuelto a mandar publicidad en una semana', inactivo:'No hacía falta: este sitio no te escribe desde hace más de 6 meses', pendiente:'Aún no se sabe: el remitente tiene que procesarla (suele tardar hasta 10 días). Si en una semana no llega más publicidad, se marca como confirmada', siguen:'No: te ha seguido mandando publicidad después de la baja'};
function mlStateHTML(s){
  const m = s.state.method, c = s.check;
  const how = m === 'auto' ? 'Baja hecha' : m === 'email' ? 'Email de baja enviado' : 'Página de baja abierta';
  const done = c === 'confirmada' || c === 'inactivo';
  const cls = c === 'siguen' ? 'r' : done ? 'g' : m === 'auto' ? 'g' : 'a';
  const icon = c === 'siguen' ? 'alert' : done || m === 'auto' ? 'check' : 'clock';
  const sub = c === 'siguen' ? 'siguen escribiendo' : c === 'confirmada' ? 'confirmada' : c === 'inactivo' ? 'ya no te escribía' : m === 'web' ? 'confírmala en su web' : 'esperando a que la procesen';
  return `<span class="tsv t-${cls}" title="${esc(s.state.detail)}"><i class="ic">${ic(icon)}</i>${how}</span><span class="tsv-d">${sub} · ${mlDate(s.state.date)}</span>`;
}
const ML_JOB_ST = {ok:['g','check','Hecha'], sent:['a','mail','Email enviado'], manual:['a','ext','Confirmar en su web'], error:['r','alert','No se pudo'], skip:['n','info','Sin baja'], deleted:['g','trash','A la papelera']};
async function mlJobRun(kind, domains, mode){
  const e = kind === 'unsub' ? await mlJobUnsub(domains, mode) : await mlJobDelete(domains, mode);
  if (e) { modal('No se puede empezar', `<p>${esc(e)}</p>`, [{t:'Vale', c:'pri'}]); return; }
  ML.job = {seq:-1, kind, mode, doms:new Set(domains), lastSites:0};
  modal(kind === 'unsub' ? 'Dándote de baja' : 'Eliminando correos', `<div class="ml-job">${mlJobScene(kind)}<div class="ml-jh"><span class="cl-spin" id="mjSpin"></span><b id="mjText">Empezando…</b><small id="mjCount"></small></div>
    <span class="pst-bar" style="--c:var(--accent)"><i id="mjBar" style="width:0%"></i></span><div class="ml-jl" id="mjList"></div></div>`, [{t:'Seguir en segundo plano', f:() => { if (ML.job) ML.job.bg = true; toast('Sigue en segundo plano: te aviso al terminar.'); }}]);
  mlJobPollLoop();
}
// Escena animada (como la de actualizaciones): los correos salen de tu buzón hacia el destino:
// bajas → un escudo que los corta; borrado → la papelera. Al terminar, un «hecho» se dibuja.
function mlJobScene(kind){
  const env = (x, y, cls = '') => `<g class="mje ${cls}" transform="translate(${x} ${y})"><rect x="-11" y="-7.5" width="22" height="15" rx="2.5"/><path d="M-10 -6 L0 1.5 L10 -6"/></g>`;
  const fly = d => `<g class="mjf">${env(0, 0)}<animateMotion dur="1.8s" begin="${d}s" repeatCount="indefinite" path="M92 66 C140 30 190 30 232 62" rotate="0"/><animate attributeName="opacity" values="0;1;1;0" keyTimes="0;.15;.8;1" dur="1.8s" begin="${d}s" repeatCount="indefinite"/></g>`;
  const dest = kind === 'unsub'
    ? `<g class="mjd"><path class="mjsh" d="M258 30 L284 40 V60 C284 78 272 89 258 95 C244 89 232 78 232 60 V40 Z"/><g class="mjno"><circle cx="258" cy="61" r="11"/><path d="M250.5 68.5 L265.5 53.5"/></g></g>`
    : `<g class="mjd"><g class="mjlid"><path d="M236 44 H280"/><path d="M251 44 V40 H265 V44"/></g><path class="mjbin" d="M239 49 H277 L273 94 H243 Z"/><path class="mjbl" d="M251 57 V86 M258 57 V86 M265 57 V86"/></g>`;
  return `<svg class="ml-scene mjs-${kind}" id="mjScene" viewBox="0 0 320 118" aria-hidden="true">
    <defs><filter id="mjGlow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="2.4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>
    <ellipse class="mjfloor" cx="160" cy="104" rx="140" ry="10"/>
    <path class="mjtrail" d="M92 66 C140 30 190 30 232 62"/>
    <g class="mjbox"><path class="mjtray" d="M36 58 H96 L90 96 H42 Z"/>${env(66, 62, 'st s3')}${env(64, 54, 'st s2')}${env(67, 46, 'st s1')}<path class="mjfront" d="M33 70 H99 L92 98 H40 Z"/><path class="mjslot" d="M50 80 H82"/></g>
    ${fly(0)}${fly(.6)}${fly(1.2)}
    ${dest}
    <g class="mjok"><circle cx="160" cy="58" r="30"/><path d="M146 59 L156 69 L175 48"/></g>
  </svg>`;
}
async function mlJobPollLoop(){
  if (!ML.job) return;
  // nunca se queda parado: si una consulta falla o tarda, se vuelve a preguntar
  let j; try { j = await Promise.race([mlJobPoll(), new Promise((_, no) => setTimeout(() => no('lento'), 8000))]); } catch (e) { setTimeout(mlJobPollLoop, 1000); return; }
  if (!j || !ML.job) return;
  j.items = j.items || []; j.manual = j.manual || [];
  try { mlJobPaint(j); } catch (e) { console.error(e); }
  mlJobAfter(j);
}
function mlJobPaint(j){
  if (j.seq !== ML.job.seq) {
    ML.job.seq = j.seq;
    const pct = j.total ? Math.round(j.done / j.total * 100) : 0;
    const t = $('#mjText'); if (t) t.textContent = j.running ? j.text : (j.kind === 'unsub' ? 'Bajas terminadas' : 'Borrado terminado');
    const c = $('#mjCount'); if (c) c.textContent = `${j.done} de ${j.total} sitio${j.total === 1 ? '' : 's'}${j.kind === 'delete' ? ` · ${j.moved} correos a la papelera` : ''}`;
    const b = $('#mjBar'); if (b) b.style.width = pct + '%';
    const l = $('#mjList'); if (l) l.innerHTML = j.items.slice().reverse().map(it => { const x = ML_JOB_ST[it.status] || ML_JOB_ST.skip;
      return `<div class="ml-ji"><span class="tsv t-${x[0]}"><i class="ic">${ic(x[1])}</i>${x[2]}</span><b>${esc(it.domain)}</b><small title="${esc(it.detail)}">${esc(it.status === 'deleted' ? `${it.moved} correo${it.moved === 1 ? '' : 's'} · ${it.detail}` : it.detail)}</small></div>`; }).join('');
    // la bandeja y la lista de sitios, al momento
    if (j.kind === 'delete' && ML.inbox) { const gone = new Set(j.items.filter(i => i.moved > 0).map(i => i.domain));
      ML.inbox.messages = ML.inbox.messages.filter(m => { const d = (m.fromAddr.split('@')[1] || ''); const hit = [...gone].some(g => d === g || d.endsWith('.' + g)); return !hit || (j.mode !== 'todo' && m.notice); }); }
    if (Date.now() - ML.job.lastSites > 1200 || !j.running) { ML.job.lastSites = Date.now(); mlLoadSites().catch(() => {}); if (S.page === 'mail') mlRenderInbox(); }
  }
}
function mlJobAfter(j){
  if (j.running) {
    const secs = j.started ? Math.max(0, Math.round(Date.now() / 1000 - j.started)) : 0;
    const c = $('#mjCount'); if (c) c.textContent = `${j.done} de ${j.total} sitio${j.total === 1 ? '' : 's'}${j.kind === 'delete' ? ` · ${j.moved} correos a la papelera` : ''}${secs ? ` · ${secs} s` : ''}`;
    setTimeout(mlJobPollLoop, 400); return;
  }
  const sp = $('#mjSpin'); if (sp) sp.remove();
  const sc = $('#mjScene'); if (sc) sc.classList.add('done');
  if (ML.st.settings) ML.st.settings[j.kind === 'unsub' ? 'unsubMode' : 'deleteMode'] = j.mode;
  const bg = ML.job.bg; ML.ssel.clear(); ML.job = null; mlLoadSites().catch(() => {});
  if (bg || !$('#mjText')) {
    const okN = j.items.filter(i => i.status === 'ok').length, bad = j.items.filter(i => i.status === 'error').length;
    toast(j.kind === 'unsub' ? `<b>Bajas terminadas</b><br>${okN} hecha${okN === 1 ? '' : 's'}${j.items.some(i => i.status === 'sent') ? ` · ${j.items.filter(i => i.status === 'sent').length} por email (pendientes de que las procesen)` : ''}${j.manual.length ? ` · ${j.manual.length} por confirmar en su web` : ''}${bad ? ` · ${bad} sin poder` : ''}` : `<b>Borrado terminado</b><br>${j.moved} correos a la papelera`);
    if (j.kind === 'unsub' && j.manual.length) modal('Bajas por confirmar', `<p>${j.manual.length} sitio${j.manual.length === 1 ? '' : 's'} solo permite${j.manual.length === 1 ? '' : 'n'} darse de baja desde su web.</p>`, [{t:'Más tarde'}, {t:'Abrir las páginas', c:'pri', f:() => mlOpenManual(j.manual, j.mode)}]);
    return;
  }
  const acts = $('#mActs'); if (!acts) return; acts.innerHTML = '';
  try { mlJobButtons(j, acts); } catch (e) { console.error(e); }
  if (!acts.querySelector('button')) { const b = document.createElement('button'); b.className = 'btn pri'; b.textContent = 'Cerrar'; b.onclick = closeModal; acts.appendChild(b); }
}
function mlJobButtons(j, acts){
  const add = (t, cls, f) => { const b = document.createElement('button'); b.className = 'btn ' + cls; b.textContent = t; b.onclick = () => { closeModal(); f && f(); }; acts.appendChild(b); };
  if (j.kind === 'unsub' && j.manual.length) add(`Abrir ${Math.min(10, j.manual.length)} página${j.manual.length === 1 ? '' : 's'} de baja`, 'pri', () => mlOpenManual(j.manual, j.mode));
  if (j.error) $('#mjList').insertAdjacentHTML('afterbegin', `<div class="ml-w">${esc(j.error)}</div>`);
  if (j.items.some(i => i.status === 'sent')) $('#mjList').insertAdjacentHTML('afterend', `<p class="ml-jn"><b>Email enviado</b>: le hemos pedido la baja por correo y ahora la tiene que procesar el remitente (suele tardar hasta 10 días). BlueShieldAA lo comprueba solo: si en una semana no te llega más publicidad, pasa a «confirmada».</p>`);
  add('Cerrar', j.manual && j.manual.length ? '' : 'pri');
}

/* ---------- sitios ---------- */""")
