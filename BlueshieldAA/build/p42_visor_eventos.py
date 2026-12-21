# 5.3.0: visor de eventos en directo (todos los eventos de los registros principales de Windows).
rep("sub:[['events','Visor de eventos'],['procs','Procesos']]", "sub:[['evlive','Visor de eventos'],['events','Avisos importantes'],['procs','Procesos']]")
rep("const PAGE_ALIAS = {evgrp:'events',", "const PAGE_ALIAS = {evgrp:'evlive',")
rep("const TITLES = {router:'Router y Wi-Fi',", "const TITLES = {evlive:'Visor de eventos', router:'Router y Wi-Fi',")
rep("const SUBS = {router:", "const SUBS = {evlive:'Todo lo que va apuntando Windows, en directo: sistema, programas, seguridad, Defender, Windows Update, cortafuegos, PowerShell y escritorio remoto. Con una explicación en español de los eventos más habituales y si son graves o no.', router:")
doc.t = doc.t.replace("events:'Visor de eventos de Windows'", "events:'Avisos importantes de eventos'")
rep("  if (p === 'router') rtInit();", "  if (p === 'router') rtInit();\n  if (p === 'evlive') evInit(); else evStop();")

rep('  <div class="page fill" id="p-router">', r'''  <div class="page fill" id="p-evlive">
    <div class="phead"><div class="grow"><h1>Visor de eventos</h1><div class="sub">${SUBS.evlive}</div></div>
      <label class="lsearch" style="max-width:280px"><i class="ic">${ic('search')}</i><input id="evq" placeholder="Texto, origen, número de evento…" autocomplete="off" oninput="EV.q=this.value.toLowerCase().trim();EV.max=300;evDraw()"></label>
      <div class="seg" id="evHours">${[[1,'1 h'],[6,'6 h'],[24,'24 h'],[72,'3 días']].map(([h, t]) => `<button data-h="${h}" class="${h === 24 ? 'on' : ''}" onclick="evSetHours(${h})">${t}</button>`).join('')}</div>
      <button class="btn sm" id="evPause" onclick="evTogglePause()"><i class="ic">${ic('pause')}</i>Pausar</button></div>
    <div class="ev-wrap">
      <div class="tr-scroll ev-main" id="evScroll">
        <div class="ev-top">
          <div class="ev-kpis" id="evKpis"></div>
          <div class="card ev-hist"><div class="ev-hh"><b>Eventos por hora</b><small id="evHistSub"></small></div><div class="ev-bars" id="evBars"></div></div>
        </div>
        <div class="tr-filters ev-filters" id="evFilters"></div>
        <div class="card ev-list"><div class="ev-head"><span>Hora</span><span>Tipo</span><span>Origen</span><span>Qué ha pasado</span></div><div id="evList"></div></div>
      </div>
      <aside class="card ev-det" id="evDet"></aside>
    </div>
  </div>
  <div class="page fill" id="p-router">''')

rep("/* ---------- router y Wi-Fi ---------- */", r"""/* ---------- visor de eventos en directo ---------- */
const EV = {all:[], last:{}, ch:[], errs:{}, hours:24, q:'', lv:'all', chan:'all', paused:false, timer:null, sel:null, max:300, loading:false, fresh:new Set(), init:false};
const EV_LV = {1:['Crítico','crit'], 2:['Error','err'], 3:['Advertencia','warn'], 4:['Información','info'], 5:['Detalle','info'], 6:['Auditoría correcta','aok'], 7:['Auditoría errónea','afail']};
const EV_SEV = {normal:['Normal','n'], inofensivo:['Inofensivo','g'], revisar:['Revisar','a'], grave:['Grave','r']};
const evKey = e => e.chan + ':' + e.rec;
function evStop(){ clearTimeout(EV.timer); EV.timer = null; }
async function evInit(){ if (!EV.init) { EV.init = true; await evLoad(true); } else evDraw(); evSchedule(); }
function evSchedule(){ clearTimeout(EV.timer); EV.timer = setTimeout(async () => { if (S.page !== 'evlive') return; if (!EV.paused && !document.hidden) await evLoad(false); evSchedule(); }, document.body.classList.contains('bs-away') ? 8000 : 3000); }
async function evLoad(full){
  if (EV.loading || typeof caEvLive !== 'function') return; EV.loading = true;
  if (full) { $('#evList').innerHTML = `<div class="ev-wait"><span class="cl-spin"></span>Leyendo los registros de Windows de las últimas ${EV.hours === 1 ? 'hora' : EV.hours + ' horas'}…</div>`; }
  let r = null; try { r = await caEvLive(full ? {} : EV.last, EV.hours); } catch (e) {}
  EV.loading = false; if (!r) return;
  EV.last = r.last || EV.last; EV.ch = r.channels || EV.ch; EV.errs = r.errs || {};
  const evs = r.events || [];
  if (full) { EV.all = evs; EV.fresh = new Set(); }
  else if (evs.length) {
    const seen = new Set(EV.all.slice(0, 2000).map(evKey));
    const nu = evs.filter(e => !seen.has(evKey(e)));
    nu.forEach(e => EV.fresh.add(evKey(e)));
    EV.all = nu.concat(EV.all).sort((a, b) => b.t - a.t).slice(0, 6000);
    setTimeout(() => { nu.forEach(e => EV.fresh.delete(evKey(e))); }, 2500);
    if (!nu.length) return;
  } else if (!full) return;
  evDraw();
}
function evSetHours(h){ EV.hours = h; document.querySelectorAll('#evHours button').forEach(b => b.classList.toggle('on', +b.dataset.h === h)); EV.max = 300; evLoad(true); }
function evTogglePause(){ EV.paused = !EV.paused; const b = $('#evPause'); b.innerHTML = EV.paused ? `<i class="ic">${ic('play')}</i>Seguir en directo` : `<i class="ic">${ic('pause')}</i>Pausar`; b.classList.toggle('pri', EV.paused); evDraw(); }
function evChName(k){ const c = EV.ch.find(x => x.key === k); return c ? c.name : k; }
function evRows(){
  const cut = Date.now() - EV.hours * 3600e3;
  return EV.all.filter(e => e.t >= cut && (EV.chan === 'all' || e.chan === EV.chan)
    && (EV.lv === 'all' || (EV.lv === 'bad' ? (e.lv <= 2 || e.lv === 7) : EV.lv === 'warn' ? e.lv === 3 : EV.lv === 'grave' ? (e.help && (e.help.sev === 'grave' || e.help.sev === 'revisar')) : EV.lv === 'info' ? e.lv >= 4 && e.lv !== 7 : true))
    && (!EV.q || (e.prov + ' ' + e.id + ' ' + e.msg + ' ' + (e.help ? e.help.what : '')).toLowerCase().includes(EV.q)));
}
function evTime(t){ const d = new Date(t), now = new Date(); const hm = d.toLocaleTimeString('es-ES', {hour:'2-digit', minute:'2-digit', second:'2-digit'});
  return d.toDateString() === now.toDateString() ? hm : d.toLocaleDateString('es-ES', {day:'numeric', month:'short'}) + ' ' + hm.slice(0, 5); }
function evShortMsg(e){ const h = e.help ? e.help.what : ''; const m = (e.msg || '').split('\n').map(x => x.trim()).find(Boolean) || ''; return h || m; }
function evDraw(){
  if (!$('#evList')) return;
  const cut = Date.now() - EV.hours * 3600e3, inRange = EV.all.filter(e => e.t >= cut);
  const n = f => inRange.filter(f).length;
  const nCrit = n(e => e.lv === 1), nErr = n(e => e.lv === 2), nWarn = n(e => e.lv === 3), nFail = n(e => e.lv === 7), nGrave = n(e => e.help && e.help.sev === 'grave');
  const k = (lbl, v, hint, col, f) => `<button class="tk ${EV.lv === f ? 'on' : ''}" style="--c:${col}" onclick="EV.lv=EV.lv===${jsq(f)}?'all':${jsq(f)};EV.max=300;evDraw()"><small>${lbl}</small><b>${v.toLocaleString('es-ES')}</b><em>${hint}</em></button>`;
  $('#evKpis').innerHTML = k('Eventos', inRange.length, EV.paused ? 'en pausa' : 'en directo', 'var(--accent)', 'all')
    + k('Errores y críticos', nCrit + nErr + nFail, nCrit ? `${nCrit} crítico${nCrit === 1 ? '' : 's'}` : nFail ? `${nFail} acceso${nFail === 1 ? '' : 's'} fallido${nFail === 1 ? '' : 's'}` : 'errores de programas o del sistema', nCrit + nErr ? 'var(--red)' : 'var(--green)', 'bad')
    + k('Advertencias', nWarn, 'avisos de Windows', nWarn ? 'var(--amber)' : 'var(--text-4)', 'warn')
    + k('Para revisar', n(e => e.help && (e.help.sev === 'grave' || e.help.sev === 'revisar')), nGrave ? `${nGrave} grave${nGrave === 1 ? '' : 's'}` : 'según su explicación', nGrave ? 'var(--red)' : 'var(--vio)', 'grave');
  // barras por hora (o por 10 min si es 1 h)
  const slots = EV.hours === 1 ? 12 : Math.min(EV.hours, 72), size = EV.hours * 3600e3 / slots, now = Date.now();
  const bins = Array.from({length: slots}, () => [0, 0, 0]);
  inRange.forEach(e => { const i = Math.min(slots - 1, Math.floor((e.t - (now - EV.hours * 3600e3)) / size)); if (i < 0) return; bins[i][e.lv <= 2 || e.lv === 7 ? 0 : e.lv === 3 ? 1 : 2]++; });
  const mx = Math.max(1, ...bins.map(b => b[0] + b[1] + b[2]));
  $('#evBars').innerHTML = bins.map((b, i) => { const tot = b[0] + b[1] + b[2], st = new Date(now - EV.hours * 3600e3 + i * size);
    return `<div class="ev-bar" title="${esc(st.toLocaleString('es-ES', {weekday:'short', hour:'2-digit', minute:'2-digit'}))}: ${tot} eventos (${b[0]} errores, ${b[1]} advertencias)"><i style="height:${tot / mx * 100}%">${b[0] ? `<s class="r" style="flex:${b[0]}"></s>` : ''}${b[1] ? `<s class="a" style="flex:${b[1]}"></s>` : ''}${b[2] ? `<s class="n" style="flex:${b[2]}"></s>` : ''}</i></div>`; }).join('');
  $('#evHistSub').textContent = EV.hours === 1 ? 'última hora, cada 5 min' : `últimas ${EV.hours} h`;
  // canales
  const cc = {}; inRange.forEach(e => cc[e.chan] = (cc[e.chan] || 0) + 1);
  $('#evFilters').innerHTML = `<div class="chips"><button class="chip ${EV.chan === 'all' ? 'on' : ''}" onclick="EV.chan='all';EV.max=300;evDraw()">Todos<span class="n">${inRange.length}</span></button>${EV.ch.map(c => `<button class="chip ${EV.chan === c.key ? 'on' : ''} ${EV.errs[c.key] ? 'dis' : ''}" title="${esc(EV.errs[c.key] || '')}" onclick="EV.chan=${jsq(c.key)};EV.max=300;evDraw()">${esc(c.name)}<span class="n">${cc[c.key] || 0}</span></button>`).join('')}</div>
    <span class="ev-live ${EV.paused ? 'off' : ''}"><i></i>${EV.paused ? 'En pausa' : 'En directo'}</span>`;
  // lista
  const rows = evRows();
  $('#evList').innerHTML = rows.length ? rows.slice(0, EV.max).map(e => { const L = EV_LV[e.lv] || EV_LV[4], h = e.help, sv = h && h.sev !== 'normal' ? EV_SEV[h.sev] : null;
    return `<div class="ev-r ${EV.sel === evKey(e) ? 'sel' : ''} ${EV.fresh.has(evKey(e)) ? 'new' : ''}" data-k="${esc(evKey(e))}" onclick="evOpen(this.dataset.k)">
      <span class="ev-t">${esc(evTime(e.t))}</span><span class="ev-lv ${L[1]}"><i></i>${L[0]}</span>
      <span class="ev-src"><b>${esc(e.prov.replace(/^Microsoft-Windows-/, ''))}</b><small>${esc(evChName(e.chan))} · ${e.id}</small></span>
      <span class="ev-m">${sv ? `<em class="ev-sv ${sv[1]}">${sv[0]}</em>` : ''}${esc(evShortMsg(e))}</span></div>`; }).join('')
    + (rows.length > EV.max ? `<button class="btn ev-more" onclick="EV.max+=300;evDraw()">Mostrar ${Math.min(300, rows.length - EV.max)} más (de ${rows.length.toLocaleString('es-ES')})</button>` : '')
    : `<div class="empty">${EV.all.length ? 'Nada coincide con el filtro.' : 'Sin eventos en este periodo.'}</div>`;
  evDetail();
}
function evOpen(k){ EV.sel = k; document.querySelectorAll('.ev-r.sel').forEach(x => x.classList.remove('sel')); const r = document.querySelector(`.ev-r[data-k="${CSS.escape(k)}"]`); if (r) r.classList.add('sel'); evDetail(); }
function evDetail(){
  const box = $('#evDet'); if (!box) return;
  const e = EV.all.find(x => evKey(x) === EV.sel);
  if (!e) { box.innerHTML = `<div class="ev-det-empty"><i class="ic">${ic('pulse')}</i><b>Elige un evento</b><span>Verás qué significa, si es grave y todos sus datos.</span></div>`; return; }
  const L = EV_LV[e.lv] || EV_LV[4], h = e.help, sv = h ? EV_SEV[h.sev] : null;
  box.innerHTML = `<div class="ev-dh"><span class="ev-lv ${L[1]} big"><i></i>${L[0]}</span><h3>${esc(e.prov.replace(/^Microsoft-Windows-/, ''))} <small>· evento ${e.id}</small></h3>
      <small class="th-mut">${esc(new Date(e.t).toLocaleString('es-ES', {weekday:'long', day:'numeric', month:'long', hour:'2-digit', minute:'2-digit', second:'2-digit'}))} · ${esc(evChName(e.chan))}</small></div>
    ${h ? `<div class="ev-help ${sv[1]}"><div class="ev-hs"><span>¿Es grave?</span><b>${sv[0]}</b></div><p>${esc(h.what)}</p>${h.hint ? `<p class="ev-hint">${esc(h.hint)}</p>` : ''}</div>` : `<div class="ev-help n"><p>No tenemos una explicación propia para este evento. El texto de abajo es el de Windows.</p></div>`}
    <div class="ev-sec"><div class="cvc-h">Mensaje de Windows</div><div class="ev-msg">${esc(e.msg || '')}</div></div>
    ${e.data && e.data.length ? `<div class="ev-sec"><div class="cvc-h">Datos</div><dl class="ev-dl">${e.data.map(d => `<dt>${esc(d.n || '·')}</dt><dd>${esc(d.v || '—')}</dd>`).join('')}</dl></div>` : ''}
    <div class="ev-acts"><button class="btn sm" onclick="copyText(${jsq(`${e.prov} ${e.id}\n${new Date(e.t).toLocaleString('es-ES')}\n${e.msg}`)}, 'Evento copiado')"><i class="ic">${ic('copy')}</i>Copiar</button>
      <button class="btn sm" onclick="caOpenURL(${jsq('https://duckduckgo.com/?q=' + encodeURIComponent('Windows evento ' + e.id + ' ' + e.prov))})"><i class="ic">${ic('ext')}</i>Buscar en Internet</button>
      <button class="btn sm" onclick="EV.q=${jsq(String(e.id))};$('#evq').value=${jsq(String(e.id))};EV.max=300;evDraw()"><i class="ic">${ic('search')}</i>Ver todos los ${e.id}</button></div>`;
}
/* ---------- router y Wi-Fi ---------- */""")
rep("const P_ = {", """const P_ = {
  pause:'<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>',
  play:'<path d="M7 5v14l11-7z"/>',""")
