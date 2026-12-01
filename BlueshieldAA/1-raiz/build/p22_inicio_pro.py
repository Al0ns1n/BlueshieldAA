# 4.4: Inicio rediseñado, más sobrio y profesional.
# - Cabecera con anillo de puntuación, estado en una frase, qué resta puntos y acciones.
# - Evolución como línea con área (no barras gigantes) y diferencia con el análisis anterior.
# - Cuatro indicadores con icono (actualizaciones, protección, red, basura).
# - Recomendado, almacenamiento y actividad sin huecos; la actividad no repite entradas.

old_start = '    <div class="kpis">\n      <div class="card kt" id="ktScore"'
a = doc.t.index(old_start)
b = doc.t.index('   </div>\n  </div>', a)
doc.t = doc.t[:a] + r'''    <div class="hm-top">
      <div class="card hm-hero" id="ktScore">
        <div class="hm-ring" id="hRing"></div>
        <div class="hm-main">
          <div class="k">Puntuación de seguridad</div>
          <div class="hm-title" id="kScoreD">Analizando…</div>
          <div class="hm-sub" id="hSub"></div>
          <div class="chips-f" id="hBreak"></div>
          <div class="hm-acts"><button class="btn pri" id="bFix" onclick="resolveRecommended()"><i class="ic">${ic('bolt')}</i>Proteger ahora</button><button class="btn" id="hmScan" onclick="scan()"><i class="ic">${ic('refresh')}</i>Analizar de nuevo</button></div>
        </div>
        <div class="hm-trend"><div class="hm-th"><span>Evolución</span><b id="hDelta"></b></div><div id="chartBox"></div><div class="hm-cs" id="chartSub"></div></div>
      </div>
      <div class="card hm-sec"><h3 class="ct">Estado por apartado</h3><div class="cs">pulsa uno para ir a él</div><div id="secList"></div></div>
    </div>
    <div class="kpis hm-kpis">
      <div class="card kt" id="ktUpd" onclick="showPage('updates')"><span class="hm-ki" style="--c:var(--accent)"><i class="ic">${ic('dl')}</i></span><div><div class="k">Actualizaciones</div><div class="big" id="kUpd">–</div><div class="d" id="kUpdD">buscando…</div></div></div>
      <div class="card kt" id="ktProt" onclick="showPage('protect')"><span class="hm-ki" style="--c:var(--green)"><i class="ic">${ic('shield')}</i></span><div><div class="k">Protección</div><div class="big" id="kProt">–</div><div class="d" id="kProtD">antivirus, firewall, cifrado…</div></div></div>
      <div class="card kt" id="ktNet" onclick="showPage('net')"><span class="hm-ki" style="--c:var(--vio)"><i class="ic">${ic('net')}</i></span><div><div class="k">Red y ataques</div><div class="big" id="kNet">–</div><div class="d" id="kNetD">puertos e intrusiones</div></div></div>
      <div class="card kt" id="ktClean" onclick="showPage('clean')"><span class="hm-ki" style="--c:var(--amber)"><i class="ic">${ic('trash')}</i></span><div><div class="k">Basura liberable</div><div class="big" id="kClean">–</div><div class="d" id="kCleanD">temporales y cachés</div></div></div>
    </div>
    <div class="hm-bottom">
      <div class="card"><h3 class="ct">Recomendado para ti</h3><div class="cs">lo que más puntos recupera, de más a menos importante</div><div id="homeRecs"></div></div>
      <div class="card clickable" onclick="showPage('clean')"><h3 class="ct">Almacenamiento</h3><div class="cs">disco del sistema y basura liberable</div><div class="ul" id="stoList"></div></div>
      <div class="card"><h3 class="ct">Actividad reciente</h3><div class="cs">últimas acciones en este equipo</div><div class="tl" id="tl"></div></div>
    </div>
''' + doc.t[b:]

# ---- puntuación: anillo + frase de estado
rep("""  $('#kScore').innerHTML = ready ? `${H.score}<small>/ 100</small>` : '–';
  $('#kScoreD').textContent = ready ? (H.score >= 85 ? 'Excelente · todo bajo control' : H.score >= 60 ? 'Mejorable · hay cosas que resolver' : 'En riesgo · actúa cuanto antes') : S.busy ? 'Analizando el equipo…' : 'Sin analizar todavía';
  $('#ktScore').className = 'card kt' + (ready ? (H.score >= 85 ? '' : H.score >= 60 ? ' warn' : ' bad') : '');""",
"""  const lvl = !ready ? '' : H.score >= 85 ? 'good' : H.score >= 60 ? 'warn' : 'bad';
  $('#hRing').innerHTML = scoreRing(ready ? H.score : null, lvl);
  $('#kScoreD').textContent = ready ? (lvl === 'good' ? 'Tu equipo está bien protegido' : lvl === 'warn' ? 'Hay cosas que conviene resolver' : 'Tu equipo está en riesgo') : S.busy ? 'Analizando el equipo…' : 'Todavía no se ha analizado';
  const pend = H.v + H.u;
  $('#hSub').textContent = !ready ? (S.busy ? 'Revisando seguridad, programas, red y hardware.' : 'Pulsa «Analizar de nuevo» para empezar.')
    : [pend ? `${pend} aviso${pend > 1 ? 's' : ''} pendiente${pend > 1 ? 's' : ''}` : 'Nada pendiente', 'último análisis ' + hoursAgo(S.lastScan)].join(' · ');
  $('#ktScore').className = 'card hm-hero' + (lvl ? ' ' + lvl : '');""")
rep("""  $('#bFix').style.display = fix ? '' : 'none'; $('#hFix').style.display = fix ? '' : 'none';""",
"""  $('#bFix').style.display = fix ? '' : 'none'; $('#hFix').style.display = fix ? '' : 'none';
  $('#hmScan').disabled = S.busy;""")

# ---- evolución: línea con área
rep("""  $('#chartSub').textContent = pts.length ? `Puntuación de seguridad (0–100) en los últimos ${pts.length} análisis` : 'Puntuación de seguridad en los últimos análisis';
  $('#chartBox').innerHTML = pts.length ? barChart(pts.map((p, i) => ({v: p.s, l: dup ? `${days[i]} ${hmLbl(p.t)}` : days[i]})), 100, 236)
    : `<div class="empty-c">${ready ? 'El historial se irá llenando con cada análisis.' : 'Aún no hay análisis. Pulsa «Escanear» para empezar.'}</div>`;""",
"""  const lbl = i => dup ? `${days[i]} ${hmLbl(pts[i].t)}` : days[i];
  $('#chartSub').innerHTML = pts.length > 1 ? `<span>${esc(lbl(0))}</span><span>${esc(lbl(pts.length - 1))}</span>` : pts.length ? '<span>Primer análisis</span>' : '';
  $('#chartBox').innerHTML = pts.length ? scoreSpark(pts.map(p => p.s)) : `<div class="hm-empty">${ready ? 'Se irá llenando con cada análisis.' : 'Sin datos todavía.'}</div>`;
  const dl = pts.length > 1 ? pts[pts.length - 1].s - pts[pts.length - 2].s : 0;
  $('#hDelta').innerHTML = pts.length > 1 ? `<span class="${dl > 0 ? 'up' : dl < 0 ? 'dn' : ''}">${dl > 0 ? '+' : ''}${dl}</span> desde el anterior` : '';""")

# ---- basura como indicador
rep("""  $('#stoList').innerHTML = usageList(sto, S.busy ? 'Analizando…' : 'Aún no hay análisis.');""",
"""  $('#stoList').innerHTML = usageList(sto, S.busy ? 'Analizando…' : 'Aún no hay análisis.');
  $('#kClean').textContent = ready ? (junk ? bytes(junk) : '0') : '–';
  $('#ktClean').className = 'card kt' + (ready && junk > 2 * 1024 ** 3 ? ' warn' : '');
  $('#kCleanD').textContent = !ready ? 'temporales y cachés' : junk ? 'sin tocar nada personal' : 'nada que merezca la pena';""")

# ---- recomendado: hasta 5, con número

# ---- actividad sin duplicados (lo que acaba de pasar y el historial dicen lo mismo)
rep("""  ACT = [...LIVE.slice(-4).reverse(), ...hist];""",
"""  const live = LIVE.slice(-4).reverse();
  ACT = [...live, ...hist.filter((x, i) => !live.some(l => l.m.startsWith(h[i].name + ':')))];""")
# la actividad es para personas: fuera las líneas técnicas «red: 3 elemento(s) en 0.0 s»
rep("""  $('#tl').innerHTML = ACT.slice(0, 6).map(""", """  $('#tl').innerHTML = ACT.filter(a => !/elemento\\(s\\) en [\\d.,]+ ?s/.test(a.m)).slice(0, 6).map(""")

# ---- funciones de dibujo
rep("function renderHome(){", r"""function scoreRing(v, lvl){
  const r = 52, c = 2 * Math.PI * r, p = v === null ? 0 : Math.max(0, Math.min(100, v)) / 100;
  const col = lvl === 'good' ? 'var(--green)' : lvl === 'warn' ? 'var(--amber)' : lvl === 'bad' ? 'var(--red)' : 'var(--text-4)';
  return `<svg viewBox="0 0 128 128" width="128" height="128"><circle cx="64" cy="64" r="${r}" fill="none" stroke="var(--track)" stroke-width="10"/>`
    + `<circle cx="64" cy="64" r="${r}" fill="none" stroke="${col}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(c * p).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 64 64)" style="transition:stroke-dasharray .6s ease"/></svg>`
    + `<div class="hm-rv"><b id="kScore">${v === null ? '–' : v}</b><span>de 100</span></div>`;
}
function scoreSpark(vals){
  const W = 280, Hh = 92, top = 12, bot = 10, n = vals.length;
  const x = i => n === 1 ? W / 2 : 6 + i * (W - 12) / (n - 1), y = v => top + (100 - v) / 100 * (Hh - top - bot);
  const pts = vals.map((v, i) => [x(i), y(v)]);
  const line = n === 1 ? `M6 ${pts[0][1]} L${W - 6} ${pts[0][1]}` : 'M' + pts.map(p => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' L');
  const area = line + ` L${n === 1 ? W - 6 : pts[n - 1][0].toFixed(1)} ${Hh} L6 ${Hh} Z`;
  const grid = [100, 50, 0].map(g => `<line x1="0" x2="${W}" y1="${y(g)}" y2="${y(g)}" stroke="var(--line)" stroke-dasharray="3 4"/>`).join('');
  const last = pts[n - 1];
  return `<svg viewBox="0 0 ${W} ${Hh}" width="100%" height="${Hh}" class="hm-spark"><defs><linearGradient id="hmg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".28"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>${grid}`
    + `<path d="${area}" fill="url(#hmg)"/><path d="${line}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`
    + pts.slice(0, -1).map(p => `<circle cx="${p[0]}" cy="${p[1]}" r="2.5" fill="var(--card)" stroke="var(--accent)" stroke-width="1.5"/>`).join('')
    + `<circle cx="${last[0]}" cy="${last[1]}" r="4.5" fill="var(--accent)" stroke="var(--card)" stroke-width="2"/></svg>`;
}
function renderHome(){""")
rep("""  document.querySelectorAll('#bScan, #hScan').forEach(b => b.disabled = S.busy);""",
"""  document.querySelectorAll('#bScan, #hScan, #hmScan').forEach(b => b.disabled = S.busy);""")
rep("""    if ((l.l === 'ok' && /^(✔|Liberad|Extensión|.*desinstalad)/.test(l.m)) || l.l === 'err') {""",
"""    if (((l.l === 'ok' && /^(✔|Liberad|Extensión|.*desinstalad)/.test(l.m)) || l.l === 'err') && !/elemento\\(s\\) en [\\d.,]+ ?s/.test(l.m)) {""")
