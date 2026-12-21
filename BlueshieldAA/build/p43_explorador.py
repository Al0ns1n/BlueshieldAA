# 5.3.0: explorador de carpetas (mapa de cuadrados) más cómodo: clic para ver, doble clic para
# entrar, lista compacta con nombres completos, «Otros» para lo diminuto, tooltip y animaciones.
a = doc.t.index("function clTreeHTML(){")
b = doc.t.index("function clDetail(e){")
doc.t = doc.t[:a] + r"""function clTreeHTML(){
  const v = CL.view;
  const crumbs = v.crumbs.map((c, i) => `<button onclick="clGo(this.dataset.p)" data-p="${esc(c.path)}" class="${i === v.crumbs.length - 1 ? 'on' : ''}">${i ? esc(c.name) : `<i class="ic">${ic('disk')}</i>${esc(c.name.slice(0, 2))}`}</button>`).join('<i class="cx-sep">›</i>');
  const f = CL.focus && v.entries.find(e => e.path === CL.focus);
  const max = v.entries.length ? v.entries[0].size : 0;
  return `<div class="cx">
    <div class="card cx-mapc">
      <div class="cx-bar"><button class="cx-up" ${v.crumbs.length > 1 ? '' : 'disabled'} title="Subir un nivel (Retroceso)" onclick="clUp()"><i class="ic">${ic('chev')}</i></button><div class="cx-crumbs">${crumbs}</div>
        <span class="cx-tot"><b>${fBytes(v.self.size)}</b>${v.self.files ? ` · ${(v.self.files).toLocaleString('es-ES')} archivos` : ''}</span></div>
      ${v.self.class.why ? `<div class="cx-why">${clBadge(v.self.class)}<span>${esc(v.self.class.why)}</span></div>` : ''}
      <div id="clMap" class="cx-map"></div>
      <div class="cx-foot"><span><b>Clic</b> para ver qué es · <b>doble clic</b> en una carpeta para entrar</span></div>
    </div>
    <div class="cx-side">
      <div class="card cx-list"><div class="cx-lh"><b>Contenido</b><small>${v.entries.length} elemento${v.entries.length === 1 ? '' : 's'}</small></div>
        <div class="cx-rows">${v.entries.length ? v.entries.map(e => cxRow(e, max, v.self.size)).join('') : '<div class="fa-empty" style="padding:20px">Carpeta vacía.</div>'}</div></div>
      <div class="card cl-det cx-det">${f ? clDetail(f) : `<div class="cx-det-empty"><i class="ic">${ic('folder')}</i><b>Elige una carpeta o un archivo</b><span>Te diremos qué es y si se puede borrar sin miedo.</span></div>`}</div>
    </div></div>`;
}
function cxRow(e, max, tot){
  const v = CLV[e.class.level || ''] || CLV[''];
  const can = !e.rest && e.class.level !== 'sistema' && !e.class.action && !e.denied && !clProtected(e.path);
  const pct = tot ? 100 * e.size / tot : 0;
  return `<div class="cx-row ${CL.focus === e.path ? 'focus' : ''} ${e.rest ? 'rest' : ''}" data-p="${esc(e.path)}" onclick="clClick(this.dataset.p, ${e.dir ? 1 : 0}, ${e.rest ? 1 : 0})" ondblclick="${e.dir && !e.rest ? 'clGo(this.dataset.p)' : ''}" onmouseenter="cxHover(this.dataset.p, true)" onmouseleave="cxHover(this.dataset.p, false)">
    <label class="cl-ck ${can ? '' : 'off'}" onclick="event.stopPropagation()">${can ? `<input type="checkbox" ${CL.sel[e.path] ? 'checked' : ''} onchange="clToggle(this.closest('.cx-row').dataset.p, ${e.size}, this.checked)">` : ''}</label>
    <span class="cx-ic" style="--c:${v[2]}"><i class="ic">${ic(e.dir ? 'folder' : 'file')}</i></span>
    <div class="cx-nm"><b title="${esc(e.name)}">${esc(e.name)}</b><span class="cx-pb"><i style="width:${Math.max(1, max ? 100 * e.size / max : 0)}%;background:${v[2]}"></i></span></div>
    <div class="cx-sz"><b>${fBytes(e.size)}</b><small>${pct >= 0.1 ? pct.toFixed(pct < 10 ? 1 : 0).replace('.', ',') + ' %' : '<0,1 %'}</small></div>
    ${e.dir && !e.rest ? `<button class="cx-go" title="Entrar" onclick="event.stopPropagation();clGo(this.closest('.cx-row').dataset.p)"><i class="ic">${ic('chev')}</i></button>` : '<span></span>'}</div>`;
}
function clUp(){ const c = CL.view && CL.view.crumbs; if (c && c.length > 1) clGo(c[c.length - 2].path); }
function cxHover(p, on){ document.querySelectorAll('.cx-tile').forEach(t => { if (t.dataset.p === p) t.classList.toggle('hl', on); }); }
document.addEventListener('keydown', e => { if (S.page === 'clean' && CL.tab === 'tree' && e.key === 'Backspace' && !e.target.closest('input,textarea')) { e.preventDefault(); clUp(); } });
""" + doc.t[b:]

# clic: en el explorador solo selecciona (entrar es doble clic o la flecha)
rep("""function clClick(p, dir, rest){ if (rest) return; if (CL.tab === 'tree' && dir && CL.focus === p) { clGo(p); return; } CL.focus = p; if (CL.tab === 'tree') clDrawBody(); else""",
    """function clClick(p, dir, rest){ if (rest) return; CL.focus = p; if (CL.tab === 'tree') { cxSelect(p); return; } else""")
rep("""async function clGo(p){ CL.path = p; CL.focus = null; const v = await caDiskView(p); if (v && v.ok) CL.view = v.view; clDrawBody(); }""",
    """async function clGo(p){ CL.path = p; CL.focus = null; const v = await caDiskView(p); if (v && v.ok) CL.view = v.view; CL.anim = true; clDrawBody(); }
function cxSelect(p){
  document.querySelectorAll('.cx-row.focus,.cx-tile.focus').forEach(x => x.classList.remove('focus'));
  document.querySelectorAll('.cx-row,.cx-tile').forEach(x => { if (x.dataset.p === p) x.classList.add('focus'); });
  const f = CL.view && CL.view.entries.find(e => e.path === p), d = document.querySelector('.cx-det');
  if (d && f) { d.innerHTML = clDetail(f); d.classList.remove('pop'); void d.offsetWidth; d.classList.add('pop'); }
  const r = document.querySelector(`.cx-row.focus`); if (r) r.scrollIntoView({block:'nearest', behavior:'smooth'});
}""")

a = doc.t.index("function clTreemap(){")
b = doc.t.index("window.addEventListener('resize', () => { if (S.page === 'clean' && CL.tab === 'tree') clTreemap(); });")
doc.t = doc.t[:a] + r"""function clTreemap(){
  const box = $('#clMap'); if (!box || !CL.view) return;
  const W = box.clientWidth, H = box.clientHeight; if (!W || !H) return;
  const all = CL.view.entries.filter(e => e.size > 0), total = all.reduce((a, e) => a + e.size, 0);
  if (!total) { box.innerHTML = '<div class="fa-empty">Esta carpeta está vacía.</div>'; return; }
  // lo diminuto se junta en «Otros» para que no salgan cuadraditos imposibles de pulsar
  let items = [], rest = [];
  all.forEach((e, i) => (i < 40 && e.size / total >= 0.004 ? items : rest).push(e));
  if (rest.length) items.push({name: rest.length === 1 ? rest[0].name : `Otros ${rest.length} elementos`, size: rest.reduce((a, e) => a + e.size, 0), rest: true, others: rest.length, class: {}, path: rest.length === 1 ? rest[0].path : ''});
  const G = 4, area = W * H, nodes = items.map(e => ({e, a: e.size / total * area})), rects = [];
  let x = 0, y = 0, w = W, h = H, row = [];
  const worst = (r, s) => { const sum = r.reduce((a, n) => a + n.a, 0), mx = Math.max(...r.map(n => n.a)), mn = Math.min(...r.map(n => n.a)); return Math.max(s * s * mx / (sum * sum), sum * sum / (s * s * mn)); };
  const lay = r => { const sum = r.reduce((a, n) => a + n.a, 0); if (w >= h) { const cw = sum / h; let cy = y; r.forEach(n => { const ch = n.a / cw; rects.push([n.e, x, cy, cw, ch]); cy += ch; }); x += cw; w -= cw; } else { const rh = sum / w; let cx = x; r.forEach(n => { const cw = n.a / rh; rects.push([n.e, cx, y, cw, rh]); cx += cw; }); y += rh; h -= rh; } };
  for (const n of nodes) { const s = Math.min(w, h); if (!row.length || worst([...row, n], s) <= worst(row, s)) row.push(n); else { lay(row); row = [n]; } }
  if (row.length) lay(row);
  const anim = CL.anim; CL.anim = false;
  box.innerHTML = rects.map(([e, rx, ry, rw, rh], i) => {
    const v = CLV[(e.class && e.class.level) || ''] || CLV[''], tw = Math.max(0, rw - G), th = Math.max(0, rh - G), pct = 100 * e.size / total;
    const big = tw > 92 && th > 50, mid = !big && tw > 46 && th > 24, showPct = tw > 120;
    const col = e.others ? 'var(--text-4)' : v[2];
    return `<div class="cx-tile ${e.dir ? 'dir' : ''} ${e.others ? 'oth' : ''} ${CL.focus === e.path ? 'focus' : ''} ${anim ? 'in' : ''}" data-p="${esc(e.path || '')}" data-i="${i}" style="left:${rx + G / 2}px;top:${ry + G / 2}px;width:${tw}px;height:${th}px;--c:${col};--d:${Math.min(i, 24) * 18}ms"
      onclick="${e.others ? '' : 'clClick(this.dataset.p, ' + (e.dir ? 1 : 0) + ', 0)'}" ondblclick="${e.dir && !e.rest ? 'clGo(this.dataset.p)' : ''}" onmousemove="cxTip(event, ${i})" onmouseleave="cxTip(null)">
      ${big ? `<div class="cx-tl"><i class="ic">${ic(e.others ? 'grid' : e.dir ? 'folder' : 'file')}</i><b>${esc(e.name)}</b></div><div class="cx-ts"><b>${fBytes(e.size)}</b>${showPct ? `<span>${pct.toFixed(pct < 10 ? 1 : 0).replace('.', ',')} %</span>` : ''}</div>`
        : mid ? `<div class="cx-tl sm"><b>${esc(e.name)}</b></div>` : ''}
      ${e.dir && !e.rest && tw > 40 && th > 30 ? `<button class="cx-in" title="Entrar" onclick="event.stopPropagation();clGo(this.parentNode.dataset.p)"><i class="ic">${ic('chev')}</i></button>` : ''}</div>`;
  }).join('') + '<div class="cx-tip" id="cxTip"></div>';
  CL.rects = rects; CL.rtotal = total;
}
function cxTip(ev, i){
  const t = $('#cxTip'); if (!t) return;
  if (!ev) { t.classList.remove('on'); return; }
  const r = CL.rects && CL.rects[i]; if (!r) return; const e = r[0], v = CLV[(e.class && e.class.level) || ''] || CLV[''];
  t.innerHTML = `<b>${esc(e.name)}</b><span>${fBytes(e.size)} · ${(100 * e.size / CL.rtotal).toFixed(1).replace('.', ',')} % de esta carpeta</span>${e.dir && e.files ? `<span>${e.files.toLocaleString('es-ES')} archivo${e.files === 1 ? '' : 's'}</span>` : ''}${e.others ? '<span>Elementos pequeños agrupados: los ves todos en la lista</span>' : v[1] ? `<span class="cx-tc"><i style="background:${v[2]}"></i>${v[1]}</span>` : ''}${e.dir && !e.rest ? '<em>Doble clic para entrar</em>' : ''}`;
  const box = $('#clMap').getBoundingClientRect(); let x = ev.clientX - box.left + 14, y = ev.clientY - box.top + 14;
  t.classList.add('on'); const tw = t.offsetWidth, th = t.offsetHeight;
  if (x + tw > box.width) x = ev.clientX - box.left - tw - 12; if (y + th > box.height) y = ev.clientY - box.top - th - 12;
  t.style.transform = `translate(${Math.max(4, x)}px, ${Math.max(4, y)}px)`;
}
""" + doc.t[b:]

# 5.3.0: al entrar en una página, sus tarjetas y filas aparecen con una pequeña cascada
rep("""function showPage(p, keepChip){
  if (S.page !== p) S.sel = null;""", """function showPage(p, keepChip){
  if (S.page !== p) { S.sel = null; setTimeout(() => { const pg = $('#p-' + (PAGE_ALIAS[p] || p)) || document.querySelector('.page.on'); if (pg) { pg.classList.add('pg-enter'); clearTimeout(pg._pe); pg._pe = setTimeout(() => pg.classList.remove('pg-enter'), 900); } }, 0); }
  if (S.page !== p) S.sel = null;""")
# iconos que se usaban sin existir (salía el de «info»)
rep("const P_ = {", """const P_ = {
  bolt:'<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  user:'<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/>',
  up:'<path d="M12 19V5M5 12l7-7 7 7"/>',""")
