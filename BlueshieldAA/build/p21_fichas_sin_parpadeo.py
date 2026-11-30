# 4.3.3: las fichas de la pantalla de progreso («Microsoft GameInput»…) se volvían a pintar en
# cada consulta y su animación de entrada se repetía sin parar (parpadeo). Ahora solo se
# repintan cuando cambia algo.
rep("""  $('#scBlips').innerHTML = view.map(([k, n]) => `<span class="blip b-${k}">${icoB[k]}${esc(cap(n))}</span>`).join('') + (chips.length > view.length ? `<span class="blip b-more">+${chips.length - view.length}</span>` : '');""",
"""  const blipsHTML = view.map(([k, n]) => `<span class="blip b-${k}">${icoB[k]}${esc(cap(n))}</span>`).join('') + (chips.length > view.length ? `<span class="blip b-more">+${chips.length - view.length}</span>` : '');
  const bl = $('#scBlips'); if (bl.dataset.h !== blipsHTML) { bl.innerHTML = blipsHTML; bl.dataset.h = blipsHTML; }""")
rep("""  $('#scBlips').innerHTML = `<span class="blip b-ok"><svg viewBox="0 0 16 16"><path d="m4 8.4 2.6 2.6L12 5.4"/></svg>Terminado</span>`;""",
"""  $('#scBlips').innerHTML = `<span class="blip b-ok"><svg viewBox="0 0 16 16"><path d="m4 8.4 2.6 2.6L12 5.4"/></svg>Terminado</span>`; $('#scBlips').dataset.h = '';""")
