# 5.4.0: varias actualizaciones a la vez en la ventana de progreso, cada una con su barra.
rep("""<div class="sc-subtask" id="scSubtask"><span id="scSubTxt"></span><i><b id="scSubBar"></b></i></div>""",
    """<div class="sc-subtask" id="scSubtask"><span id="scSubTxt"></span><i><b id="scSubBar"></b></i></div>
    <div class="sc-jobs" id="scJobs"></div>""")
rep("""  $('#scSubtask').classList.toggle('on', !!(st.sub || scanMode));""", """  const jobs = st.jobs || [], multi = !scanMode && jobs.length > 1;
  scJobs(multi ? jobs : []);
  if (multi) $('#scTask').textContent = `${jobs.length} a la vez`;
  $('#scSubtask').classList.toggle('on', !multi && !!(st.sub || scanMode));""")
rep("""function scFinish(st){""", """// una fila por cada cosa en marcha: nombre, qué está haciendo y su barra
function scJobs(l){
  const box = $('#scJobs'); if (!box) return;
  box.classList.toggle('on', l.length > 0);
  while (box.children.length > l.length) box.lastChild.remove();
  while (box.children.length < l.length) { const d = document.createElement('div'); d.className = 'sc-job'; d.innerHTML = '<b></b><span></span><i><u></u></i><em></em>'; box.appendChild(d); }
  l.forEach((j, k) => {
    const d = box.children[k], ind = !(j.pct >= 0);
    d.children[0].textContent = j.name; d.children[1].textContent = j.sub || 'Preparando…';
    d.classList.toggle('ind', ind); d.querySelector('u').style.width = (ind ? 30 : j.pct) + '%'; d.children[3].textContent = ind ? '' : j.pct + ' %';
  });
}
function scFinish(st){
  scJobs([]);""")
rep("""  $('#scCount').textContent = scanMode ? (steps ? `${done.length} de ${steps} comprobaciones` : '') : (steps ? `Elemento ${Math.min(step+1, steps)} de ${steps}` : 'Trabajo en segundo plano…');""",
    """  $('#scCount').textContent = scanMode ? (steps ? `${done.length} de ${steps} comprobaciones` : '') : (steps ? (multi || steps > 1 ? `${done.length} de ${steps} terminados` : 'Elemento 1 de 1') : 'Trabajo en segundo plano…');""")
rep("""  const cur = scanMode ? running.map((_, i) => done.length + i) : [step];""", """  const cur = running.length ? running.map((_, i) => done.length + i) : [step];""")
rep("""  else chips = queue.map((n, i) => [i < done.length ? 'ok' : (i === step && act !== 'restore' ? 'run' : 'wait'), n]);""",
    """  else { // ya no van en orden: se mira qué ha terminado y qué está en marcha
    const cnt = l => l.reduce((m, n) => (m[n] = (m[n] || 0) + 1, m), Object.create(null)), dn = cnt(done), rn = cnt(running);
    chips = queue.map(n => [dn[n] ? (dn[n]--, 'ok') : rn[n] ? (rn[n]--, 'run') : 'wait', n]);
    if (multi) chips = chips.filter(c => c[0] !== 'run'); // ya salen arriba, con su barra
  }""")
# al terminar, la ventana se cierra antes: ya no hay nada que esperar
rep("""  setTimeout(() => { scanner(false); SC.scene = ''; $('#scLog').innerHTML=''; }, 2600);""",
    """  clearTimeout(SC.finT); SC.finT = setTimeout(() => { scanner(false); SC.scene = ''; $('#scLog').innerHTML=''; }, 1200);""")
# si se lanza otra cosa justo entonces, ese cierre ya no toca
rep("""  if (st.busy && !wasBusy && !SC.userClosed) scanner(true);""", """  if (st.busy) clearTimeout(SC.finT);
  if (st.busy && !wasBusy && !SC.userClosed) scanner(true);""")
# qué se sigue buscando en segundo plano
rep("""S.busy = st.busy; if (S.bgUpd !== !!st.bgUpd) { S.bgUpd = !!st.bgUpd;""", """S.busy = st.busy; const bg = (st.bg || []).join(); if (S.bgUpd !== !!st.bgUpd || S.bg !== bg) { S.bgUpd = !!st.bgUpd; S.bg = bg;""")
rep("""const wuBg = items.some(i => i.category === 'Windows' && i.group === 'Búsqueda'); const pBg = !!S.bgUpd;""",
    """const bgL = (S.bg || '').split(','); const wuBg = !S.busy && bgL.includes('Windows Update'); const pBg = !S.busy && bgL.includes('programas');""")
rep("""pBg ? 'buscando versiones nuevas en segundo plano…' : '', wuBg ? 'Windows Update: buscando en segundo plano' : ''""",
    """pBg && wuBg ? 'comprobando programas y Windows Update en segundo plano…' : pBg ? 'comprobando el resto de programas en segundo plano…' : wuBg ? 'preguntando a Windows Update en segundo plano…' : ''""")
