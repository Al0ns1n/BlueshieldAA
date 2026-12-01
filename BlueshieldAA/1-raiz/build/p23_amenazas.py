# 4.5: Amenazas en vivo. Catálogo de fallos que se están explotando ahora (CISA KEV) cruzado con
# los programas instalados y su versión exacta, más Windows. Misma estructura y estilo que
# «Tráfico en vivo»: gráfica con leyenda, panel lateral con indicadores, avisos críticos, filtros
# y tabla agrupada por programa. Títulos y resúmenes en español (traducidos en el programa).

rep("{id:'protgrp', t:'Protección', i:'shield', sub:[['protect','Ajustes'],",
    "{id:'protgrp', t:'Protección', i:'shield', sub:[['threats','Amenazas en vivo'],['protect','Ajustes'],")
rep("${['changes','protect','net','clean','events'].includes(x[0])?", "${['threats','changes','protect','net','clean','events'].includes(x[0])?")
rep("const TITLES = {procs:'Procesos en marcha',", "const TITLES = {threats:'Amenazas en vivo', procs:'Procesos en marcha',")
rep("const SUBS = {clean:", "const SUBS = {threats:'Los fallos que los atacantes están explotando ahora mismo en el mundo, comprobados contra la versión exacta de tus programas y de Windows.', clean:")
rep("  setB('#b-protgrp', np + nch, np + nch);", "  const nt = THR.d ? THR.d.vulnerable + THR.d.probable : 0; setB('#b-threats', nt, nt);\n  setB('#b-protgrp', np + nch + nt, np + nch + nt);")
rep("  if (p === 'apps') apInit(); else apStop();", "  if (p === 'apps') apInit(); else apStop();\n  if (p === 'threats') thInit(); else thStop();")

rep('  <div class="page fill" id="p-apps">', r'''  <div class="page fill" id="p-threats">
    <div class="phead"><div class="grow"><h1>Amenazas en vivo</h1><div class="sub">${SUBS.threats}</div></div>
      <label class="lsearch" style="max-width:300px"><i class="ic">${ic('search')}</i><input id="thq" placeholder="CVE, programa, fabricante…" autocomplete="off" oninput="THR.q=this.value.toLowerCase().trim();this.parentElement.classList.toggle('has',!!this.value);thTable()"><button class="lsx" tabindex="-1" onclick="const i=$('#thq');i.value='';THR.q='';this.parentElement.classList.remove('has');thTable()">×</button></label>
      <div class="seg" id="thView"><button data-v="mine" class="on" onclick="thSetView('mine')">En tu equipo</button><button data-v="world" onclick="thSetView('world')">En el mundo</button></div>
      <button class="btn sm" id="thBtn" onclick="thRefresh()"><i class="ic">${ic('refresh')}</i>Comprobar ahora</button></div>
    <div class="tr-scroll" id="thScroll">
      <div class="tr-top">
        <div class="card tr-chart">
          <div class="tr-ch"><div><b>Fallos explotados nuevos cada semana</b><small id="thSub">últimas 26 semanas · todo el mundo</small></div><div class="tr-leg" id="thLeg"></div></div>
          <div class="tr-cv"><canvas id="thCanvas"></canvas><div class="tr-tip" id="thTip"></div></div>
        </div>
        <div class="card tr-side">
          <div class="tr-kpis" id="thKpis"></div>
          <div class="tr-dest"><small>Tus programas frente al catálogo</small><div class="tr-stack" id="thStack"></div><div class="tr-sleg" id="thStackLeg"></div></div>
        </div>
      </div>
      <div id="thAlert"></div>
      <div class="tr-filters" id="thFilters"></div>
      <div class="card tr-table th-table">
        <div class="trh"><div>Programa · fallo</div><div>Añadido</div><div>Prob. de ataque</div><div>Estado</div></div>
        <div id="thList"></div>
      </div>
      <div class="th-src" id="thSrc"></div>
    </div>
  </div>

  <div class="page fill" id="p-apps">''')

rep("/* ====================== Aplicaciones ====================== */", r"""/* ====================== Amenazas en vivo ====================== */
const THR = {d:null, v:'mine', f:'all', q:'', open:{}, sel:null, en:{}, poll:0, hover:-1};
const THCAT = {'Windows':['var(--accent)','win'], 'Navegadores':['var(--vio)','browser'], 'Office y PDF':['#d97706','file'], 'Compresores':['#0d9488','box'], 'Otros programas':['var(--text-3)','grid']};
function thCatOf(x){
  const p = ((x.vendor || '') + ' ' + (x.product || '') + ' ' + (x.app || '')).toLowerCase();
  if (x.kind === 'windows' || x.win) return 'Windows';
  if (x.browser || /chrom|firefox|edge|brave|opera|vivaldi|safari/.test(p)) return 'Navegadores';
  if (/office|word|excel|outlook|powerpoint|acrobat|reader|365/.test(p)) return 'Office y PDF';
  if (/winrar|7-zip|7zip|winzip|rarlab/.test(p)) return 'Compresores';
  return 'Otros programas';
}
function thInit(){ thRender(); thLoad(); }
function thStop(){ clearTimeout(THR.poll); THR.poll = 0; }
async function thLoad(){
  try { THR.d = await caThreats(); } catch (e) {}
  if (S.page === 'threats') thRender();
  updateBadges();
  clearTimeout(THR.poll);
  if (THR.d && THR.d.busy && S.page === 'threats') THR.poll = setTimeout(thLoad, 3000);
  thNotify();
}
async function thRefresh(){
  const b = $('#thBtn'); if (b) { b.disabled = true; b.innerHTML = `<i class="ic spin">${ic('refresh')}</i>Comprobando…`; }
  try { THR.d = await caThreatsRefresh(); } catch (e) {}
  if (b) { b.disabled = false; b.innerHTML = `<i class="ic">${ic('refresh')}</i>Comprobar ahora`; }
  thRender(); updateBadges(); thNotify();
  if (THR.d && !THR.d.err) toast(`Comprobado: ${THR.d.total.toLocaleString('es-ES')} fallos explotados frente a ${THR.d.apps} programas y Windows.`);
}
async function thNotify(){
  try { const n = await caThreatsNew(true) || []; if (n.length) toast(`<b>Nuevo fallo explotado que afecta a tu equipo</b><br>${n.slice(0, 3).map(esc).join('<br>')}${n.length > 3 ? `<br>y ${n.length - 3} más` : ''}`); } catch (e) {}
}
setTimeout(function thBg(){ thLoad(); setTimeout(thBg, 10 * 60e3); }, 45e3);
function thSetView(v){ THR.v = v; THR.f = 'all'; document.querySelectorAll('#thView button').forEach(b => b.classList.toggle('on', b.dataset.v === v)); thRender(); }
function thSetF(f){ THR.f = THR.f === f ? 'all' : f; thRender(); }

function thAgo(iso){ if (!iso) return ''; const m = Math.round((Date.now() - new Date(iso)) / 6e4); return m < 1 ? 'ahora mismo' : m < 60 ? `hace ${m} min` : m < 1440 ? `hace ${Math.round(m / 60)} h` : `hace ${Math.round(m / 1440)} d`; }
function thDate(s, y){ if (!s) return '—'; const d = new Date(s + 'T00:00:00'); return d.toLocaleDateString('es-ES', {day:'2-digit', month:'short'}) + (y || d.getFullYear() !== new Date().getFullYear() ? ' ' + d.getFullYear() : ''); }
function thAppName(n){ return (n || '').replace(/\s*\((x64|x86|64-bit|32-bit)[^)]*\)/ig, '').replace(/\s+-\s+[a-z]{2}-[a-z]{2}$/i, '').trim(); }
function thEpss(v){ if (!v) return '<span class="th-na">sin dato</span>'; const p = Math.round(v * 100); return `<span class="th-ep ${p >= 50 ? 'hi' : p >= 10 ? 'md' : ''}" title="Probabilidad de que se use en ataques en los próximos 30 días (EPSS)"><i style="width:${Math.max(4, p)}%"></i></span><span class="th-epn">${p}%</span>`; }
const TH_ST = {vulnerable:['r','Vulnerable','Te afecta'], probable:['a','Revisar','Probable'], ok:['g','Corregida','Corregido'], uptodate:['g','Al día','Al día'], none:['n','Info','No lo tienes']};
function thPill(s){ const x = TH_ST[s] || TH_ST.none; return `<span class="st st-${x[0]}">${stIcon(x[1])}<span>${x[2]}</span></span>`; }
function thSt(m){ return m.status === 'ok' && !m.sure ? 'uptodate' : m.status; }

function thRender(){
  const d = THR.d, sc = $('#thScroll'); if (!sc) return;
  if (!d || (!d.total && d.busy)) { $('#thAlert').innerHTML = `<div class="tan-card th-load"><div class="tan-hd"><i class="ic spin">${ic('refresh')}</i>Descargando el catálogo de fallos explotados…</div><small>Es una lista pública de la agencia de ciberseguridad de EE. UU. (CISA). De tu equipo no se envía nada.</small></div>`; $('#thList').innerHTML = ''; thTop(null); return; }
  if (!d.total) { $('#thAlert').innerHTML = `<div class="tan-card crit"><div class="tan-hd"><i class="ic">${ic('alert')}</i>No se ha podido descargar el catálogo</div><small>${esc(d.err || 'Comprueba la conexión a Internet y pulsa «Comprobar ahora».')}</small></div>`; $('#thList').innerHTML = ''; thTop(null); return; }
  thTop(d); thAlerts(d); thFilters(d); thTable();
  $('#thSrc').innerHTML = `${d.checked ? `Comprobado ${thAgo(d.checked)}${d.source ? ' con ' + esc(d.source) : ''} · ` : ''}Fuentes públicas y sin clave: catálogo KEV de CISA, fichas oficiales de cada CVE (programa CVE) y probabilidad de ataque EPSS de FIRST. De tu equipo no sale nada: solo se piden datos por número de CVE.`;
}

function thTop(d){
  const w = d ? d.weekly || [] : [], wk = w.length ? w[w.length - 1] : {n:0};
  $('#thSub').textContent = d && d.checked ? `últimas ${w.length || 26} semanas · todo el mundo · sincronizado ${thAgo(d.checked)}` : 'últimas 26 semanas · todo el mundo';
  const leg = (c, k, v, h) => `<span class="tl-i" style="--c:${c}"><i></i><span><small>${k}</small><b>${v}</b><em>${h}</em></span></span>`;
  $('#thLeg').innerHTML = d ? leg('var(--accent)', 'Nuevos', d.last7, `esta semana · ${d.last30} en 30 días`) + leg('var(--red)', 'Ransomware', w.reduce((a, x) => a + x.ransom, 0), `en ${w.length} semanas`) : '';
  const mine = d ? d.vulnerable + d.probable : 0;
  const k = (label, v, hint, col, f) => `<button class="tk ${THR.f === f && f !== 'none' ? 'on' : ''}" style="--c:${col}" onclick="${f === 'none' ? '' : `THR.v='${f === 'world' ? 'world' : 'mine'}';thSetView(THR.v);thSetF('${f}')`}"><small>${label}</small><b>${v}</b><em>${hint}</em></button>`;
  $('#thKpis').innerHTML = d ? k('Te afectan', mine, mine ? `${d.vulnerable} confirmado${d.vulnerable === 1 ? '' : 's'} · ${d.probable} probable${d.probable === 1 ? '' : 's'}` : 'nada de lo explotado', mine ? (d.vulnerable ? 'var(--red)' : 'var(--amber)') : 'var(--green)', 'affects')
    + k('Ransomware', d.ransomAll, 'usados por ransomware', 'var(--red)', 'rw')
    + k('En el catálogo', d.total.toLocaleString('es-ES'), 'explotados en el mundo', 'var(--accent)', 'world')
    + k('Comprobación', `${d.matchMs < 1 ? '<1' : Math.round(d.matchMs)} ms`, `${d.apps} programas y Windows`, 'var(--vio)', 'none') : '';
  const tot = d ? d.vulnerable + d.probable + d.covered : 0, unc = d ? (d.matches || []).filter(m => m.status === 'ok' && !m.sure).length : 0;
  const parts = d ? [['Te afecta', d.vulnerable, 'var(--red)'], ['Probable', d.probable, 'var(--amber)'], ['Corregido (versión comprobada)', Math.max(0, d.covered - unc), 'var(--green)'], ['Al día (sin versión exacta)', unc, 'color-mix(in srgb,var(--green) 45%,var(--track))']] : [];
  $('#thStack').innerHTML = tot ? parts.filter(p => p[1]).map(([, n, c]) => `<i style="width:${Math.max(2, n / tot * 100)}%;background:${c}"></i>`).join('') : '';
  $('#thStackLeg').innerHTML = d ? parts.map(([t, n, c]) => `<span><i style="background:${c}"></i>${t}<b>${n}</b></span>`).join('')
    + `<span class="th-win"><i class="ic">${ic('win')}</i>${esc(d.host.os || 'Windows')} · último parche ${d.host.lastPatch ? thDate(d.host.lastPatch) : '<span class="th-amb">desconocido</span>'}${d.host.noSupport ? ' · <span class="th-red">sin soporte</span>' : ''}${d.host.pendingWU ? ` · <a onclick="caThreatOpen('wu')">${d.host.pendingWU} pendiente${d.host.pendingWU > 1 ? 's' : ''}</a>` : ''}</span>` : '';
  thDraw();
}

function thAlerts(d){
  const conf = (d.matches || []).filter(m => m.status === 'vulnerable');
  const byApp = new Map(); conf.forEach(m => { const k = m.kind === 'windows' ? 'Windows' : m.app; if (!byApp.has(k)) byApp.set(k, []); byApp.get(k).push(m); });
  if (!byApp.size) { $('#thAlert').innerHTML = d.probable ? '' : `<div class="tan-ok"><i class="ic">${ic('check')}</i>Ninguno de los fallos que se están explotando afecta a tu versión de los programas ni a tu Windows. Se vuelve a comprobar cada 6 horas.</div>`; return; }
  $('#thAlert').innerHTML = `<div class="tan-card crit"><div class="tan-hd"><i class="ic">${ic('alert')}</i>${conf.length} fallo${conf.length > 1 ? 's' : ''} explotado${conf.length > 1 ? 's' : ''} confirmado${conf.length > 1 ? 's' : ''} en tu versión</div>
    ${[...byApp.entries()].map(([app, l]) => { const m = l[0]; return `<div class="tan-item th-ai"><span class="tdot"></span><div class="ti"><b>${esc(thAppName(app))} <span class="th-mut">· tienes la ${esc(m.version || '?')}${m.fixed ? `, se corrige en la ${esc(m.fixed)}` : ''}</span></b><small>${l.map(x => esc(x.cve) + ' · ' + esc(x.titleEs || x.title)).slice(0, 3).join(' — ')}${l.some(x => x.ransom) ? ' · <b class="th-red">usado en ransomware</b>' : ''}</small></div>
      ${m.kind === 'windows' ? `<button class="btn sm pri" onclick="caThreatOpen('wu')">Abrir Windows Update</button>` : m.update ? `<button class="btn sm pri" onclick="showPage('updates')">Actualizar a ${esc(m.update)}</button>` : `<button class="btn sm" onclick="showPage('apps')">Ver el programa</button>`}</div>`; }).join('')}</div>`;
}

function thRows(d){
  if (THR.v === 'world') return (d.latest || []).map(x => ({...x, st: x.mine || 'none', cat: thCatOf(x)}));
  return (d.matches || []).map(m => ({...m, st: thSt(m), cat: thCatOf(m)}));
}
function thFilters(d){
  const all = thRows(d), cnt = f => all.filter(f).length;
  const fl = THR.v === 'world' ? [['all','Todos',all.length],['affects','En tu equipo',cnt(x => x.st === 'vulnerable' || x.st === 'probable')],['rw','Ransomware',cnt(x => x.ransom)]]
    : [['all','Todos',all.length],['affects','Te afectan',cnt(x => x.st === 'vulnerable' || x.st === 'probable')],['fixed','Corregidos',cnt(x => x.st === 'ok' || x.st === 'uptodate')],['rw','Ransomware',cnt(x => x.ransom)]];
  const cats = Object.keys(THCAT).map(c => [c, cnt(x => x.cat === c)]).filter(c => c[1]);
  $('#thFilters').innerHTML = `<div class="chips">${fl.map(([f, n, c]) => `<button class="chip ${THR.f === f ? 'on' : ''}" onclick="thSetF('${f}')">${n}<span class="n">${c}</span></button>`).join('')}</div>
    <div class="tr-cats">${cats.map(([c, n]) => `<button class="tcat ${THR.f === 'cat:' + c ? 'on' : ''}" style="--c:${THCAT[c][0]}" onclick="thSetF('cat:${c}')"><i class="ic">${ic(THCAT[c][1])}</i>${c}<b>${n}</b></button>`).join('')}</div>`;
}

function thTable(){
  const d = THR.d, box = $('#thList'); if (!box || !d || !d.total) return;
  let rows = thRows(d);
  const f = THR.f;
  if (f === 'affects') rows = rows.filter(x => x.st === 'vulnerable' || x.st === 'probable');
  else if (f === 'fixed') rows = rows.filter(x => x.st === 'ok' || x.st === 'uptodate');
  else if (f === 'rw') rows = rows.filter(x => x.ransom);
  else if (f.startsWith('cat:')) rows = rows.filter(x => x.cat === f.slice(4));
  if (THR.q) rows = rows.filter(x => [x.cve, x.vendor, x.product, x.title, x.titleEs, x.app].join(' ').toLowerCase().includes(THR.q));
  if (!rows.length) { box.innerHTML = `<div class="empty">${THR.q || f !== 'all' ? 'Nada coincide con el filtro.' : THR.v === 'mine' ? 'Ningún programa de tu equipo aparece en el catálogo de los últimos meses.' : 'Sin datos.'}</div>`; return; }
  if (THR.v === 'world') { box.innerHTML = rows.map(x => thRow(x, false)).join(''); return; }
  // en tu equipo: agrupado por programa, lo peor primero
  const g = new Map(), rank = {vulnerable:0, probable:1, uptodate:2, ok:3};
  rows.forEach(x => { const k = x.kind === 'windows' ? 'Windows' : x.app; if (!g.has(k)) g.set(k, []); g.get(k).push(x); });
  const groups = [...g.entries()].map(([k, l]) => ({k, l: l.sort((a, b) => rank[a.st] - rank[b.st] || b.added.localeCompare(a.added)), w: Math.min(...l.map(x => rank[x.st]))}))
    .sort((a, b) => a.w - b.w || b.l.length - a.l.length);
  box.innerHTML = groups.map(({k, l, w}) => {
    const m0 = l[0], open = THR.open[k] ?? w <= 1, bad = l.filter(x => x.st === 'vulnerable').length, prob = l.filter(x => x.st === 'probable').length, c = THCAT[m0.cat] || THCAT['Otros programas'];
    const key = esc(k).replace(/'/g, "\\'"), fix = l.map(x => x.fixed).filter(Boolean).sort().pop();
    const act = w > 1 ? '' : m0.kind === 'windows' ? `<button class="btn sm" onclick="event.stopPropagation();caThreatOpen('wu')">Windows Update</button>` : m0.update ? `<button class="btn sm pri" onclick="event.stopPropagation();showPage('updates')">Actualizar</button>` : '';
    return `<div class="trg ${w === 0 ? 'risk r' : w === 1 ? 'risk a' : ''} ${open ? 'open' : ''}">
      <div class="trg-h" onclick="THR.open['${key}']=${!open};thTable()">
        <i class="ic chev">${ic('chev')}</i><span class="pr-av" style="background:${hashC(k)}">${esc((k[0] || '?').toUpperCase())}</span>
        <div class="trg-n"><b>${esc(thAppName(k))}</b><small>${m0.kind === 'windows' ? 'compilación ' + esc(m0.version || '?') : 'versión ' + esc(m0.version || '?')}${m0.update ? ` · hay una nueva: ${esc(m0.update)}` : ''}</small></div>
        <span class="tcat sm" style="--c:${c[0]}"><i class="ic">${ic(c[1])}</i>${esc(m0.cat)}</span>
        <span class="trg-m"><b>${l.length}</b> fallo${l.length === 1 ? '' : 's'} explotado${l.length === 1 ? '' : 's'}${bad ? ` · <b class="th-red">${bad} te afecta${bad > 1 ? 'n' : ''}</b>` : prob ? ` · <b class="th-amb">${prob} probable${prob > 1 ? 's' : ''}</b>` : ''}${fix ? ` · se corrige en la ${esc(fix)}` : ''}</span>
        ${thPill(['vulnerable','probable','uptodate','ok'][w])}${act}</div>
      ${open ? `<div class="trg-b">${l.map(x => thRow(x, true)).join('')}</div>` : ''}</div>`;
  }).join('');
}

function thRow(x, child){
  const sel = THR.sel === x.cve + (child ? '|' + (x.app || '') : ''), id = (x.cve + (child ? '|' + (x.app || '') : '')).replace(/'/g, '');
  const en = THR.en[x.cve];
  return `<div class="trr th-r ${sel ? 'sel' : ''}" onclick="THR.sel=THR.sel==='${id}'?null:'${id}';thTable()">
      <div class="pc th-fc"><span class="mono th-cve">${esc(x.cve)}</span>${x.ransom ? '<span class="th-rw">ransomware</span>' : ''}<div class="td"><b>${esc(x.titleEs || x.title)}</b><small>${esc(child ? (x.why || '') : (x.vendor + ' · ' + x.product))}</small></div></div>
      <div class="th-d">${thDate(x.added, true)}</div>
      <div class="th-e">${thEpss(x.epss)}</div>
      <div>${thPill(x.st)}</div></div>
    ${sel ? `<div class="th-det"><p>${esc(en ? x.desc : (x.descEs || x.desc))}</p>
      <p class="th-en">${en ? 'Texto original de CISA (en inglés).' : 'Resumen en español.'} <a onclick="event.stopPropagation();THR.en['${x.cve}']=${!en};thTable()">${en ? 'Ver en español' : 'Ver el original en inglés'}</a></p>
      ${child && x.why ? `<div class="th-dm ${x.status}"><b>En tu equipo</b><span>${esc(x.why)}</span></div>` : ''}
      <div class="th-kv"><span>Fallo</span><b>${esc(x.title)}</b><span>Añadido al catálogo</span><b>${thDate(x.added, true)}</b>${x.due ? `<span>Plazo de CISA para parchear</span><b>${thDate(x.due, true)}</b>` : ''}${x.cvss ? `<span>Gravedad (CVSS)</span><b>${x.cvss.toFixed(1)}</b>` : ''}</div>
      <div class="pr-acts" onclick="event.stopPropagation()"><button class="btn sm" onclick="caThreatOpen('${x.cve}')"><i class="ic">${ic('ext')}</i>Ficha completa (NVD)</button></div></div>` : ''}`;
}

function thDraw(){
  const cv = $('#thCanvas'), d = THR.d; if (!cv) return;
  const W = cv.clientWidth, H = cv.clientHeight; if (!W || !H) return;
  const dpr = window.devicePixelRatio || 1; if (cv.width !== W * dpr || cv.height !== H * dpr) { cv.width = W * dpr; cv.height = H * dpr; }
  const g = cv.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, H);
  const w = d && d.weekly || []; if (w.length < 2) return;
  const pad = {l: 34, r: 10, t: 10, b: 20}, cw = W - pad.l - pad.r, ch = H - pad.t - pad.b;
  const max = Math.max(4, Math.ceil(Math.max(...w.map(p => p.n)) / 4) * 4);
  const grid = cssv('--line') || '#e5e7eb', txt = cssv('--text-4') || '#999';
  g.font = '10.5px Inter, sans-serif'; g.fillStyle = txt; g.strokeStyle = grid; g.lineWidth = 1;
  for (let i = 0; i <= 4; i++) { const y = pad.t + ch * i / 4; g.beginPath(); g.moveTo(pad.l, Math.round(y) + .5); g.lineTo(W - pad.r, Math.round(y) + .5); g.stroke(); g.textAlign = 'right'; g.fillText(String(max * (4 - i) / 4), pad.l - 8, y + 3.5); }
  const X = i => pad.l + cw * i / (w.length - 1), Y = v => pad.t + ch - ch * Math.min(1, v / max);
  [[0, 'left'], [Math.floor((w.length - 1) / 2), 'center'], [w.length - 1, 'right']].forEach(([i, al]) => { g.textAlign = al; g.fillText(i === w.length - 1 ? 'esta semana' : thDate(w[i].from), X(i), H - 5); });
  const line = (k, col, fill) => {
    const grad = g.createLinearGradient(0, pad.t, 0, pad.t + ch); grad.addColorStop(0, col + '55'); grad.addColorStop(1, col + '05');
    g.beginPath(); g.moveTo(X(0), Y(w[0][k]));
    for (let i = 1; i < w.length; i++) { const x0 = X(i - 1), x1 = X(i), y0 = Y(w[i - 1][k]), y1 = Y(w[i][k]), mx = (x0 + x1) / 2; g.bezierCurveTo(mx, y0, mx, y1, x1, y1); }
    g.strokeStyle = col; g.lineWidth = 2; g.stroke();
    if (fill) { g.lineTo(X(w.length - 1), pad.t + ch); g.lineTo(X(0), pad.t + ch); g.closePath(); g.fillStyle = grad; g.fill(); }
  };
  const cN = cssHex('--accent', '#2f7de1'), cR = cssHex('--red', '#d92d20'), cM = cssHex('--amber', '#d99a1b');
  line('n', cN, true); line('ransom', cR, false);
  w.forEach((p, i) => { if (p.mine) { g.beginPath(); g.arc(X(i), Y(p.n), 5, 0, 7); g.fillStyle = cM; g.fill(); g.lineWidth = 2; g.strokeStyle = cssv('--card') || '#fff'; g.stroke(); } });
  const li = w.length - 1; g.beginPath(); g.arc(X(li), Y(w[li].n), 3.5, 0, 7); g.fillStyle = cN; g.fill();
  const tip = $('#thTip');
  if (THR.hover >= 0) {
    const i = Math.max(0, Math.min(w.length - 1, Math.round((THR.hover * W - pad.l) / cw * (w.length - 1)))), p = w[i], x = X(i);
    g.strokeStyle = txt; g.setLineDash([3, 3]); g.beginPath(); g.moveTo(x + .5, pad.t); g.lineTo(x + .5, pad.t + ch); g.stroke(); g.setLineDash([]);
    tip.style.display = 'block'; tip.style.left = Math.min(W - 170, Math.max(0, x + 10)) + 'px';
    tip.innerHTML = `<small>Semana del ${thDate(p.from, true)}</small><span style="color:${cN}">${p.n} fallo${p.n === 1 ? '' : 's'} nuevo${p.n === 1 ? '' : 's'}</span>${p.ransom ? `<span style="color:${cR}">${p.ransom} de ransomware</span>` : ''}${p.mine ? `<span style="color:${cM}">${p.mine} te afecta${p.mine > 1 ? 'n' : ''}</span>` : ''}`;
  } else tip.style.display = 'none';
}
document.addEventListener('mousemove', e => { const cv = $('#thCanvas'); if (!cv || S.page !== 'threats') return; const r = cv.getBoundingClientRect(); const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom; const h = inside ? (e.clientX - r.left) / r.width : -1; if (h !== THR.hover) { THR.hover = h; thDraw(); } });
window.addEventListener('resize', () => { if (S.page === 'threats') thDraw(); });

/* ====================== Aplicaciones ====================== */""")
