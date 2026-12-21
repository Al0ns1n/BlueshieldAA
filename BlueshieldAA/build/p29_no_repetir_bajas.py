# 4.8.6: no repetir bajas ya hechas (no acelera nada) y animación de «hecho» que se ve siempre.

rep("""async function mlUnsubSites(domains){
  if (!domains.length) return;""",
"""async function mlUnsubSites(domains, force){
  if (!domains.length) return;
  // las que ya están hechas (o esperando confirmación) no se repiten: no acelera nada
  if (!force) {
    const S_ = (ML.sites && ML.sites.sites) || [], done = domains.filter(d => { const x = S_.find(z => z.domain === d); return x && x.state && x.check !== 'siguen'; });
    if (done.length) {
      const rest = domains.filter(d => !done.includes(d));
      const one = done.length === 1 ? S_.find(z => z.domain === done[0]) : null;
      const why = one ? `<p>Ya te diste de baja de <b>${esc(one.domain)}</b> el ${mlDate(one.state.date, true)} (${esc(one.state.detail)}).</p><p>${one.check === 'confirmada' || one.check === 'inactivo' ? 'Está <b>confirmada</b>: no hace falta repetirla.' : 'Está <b>esperando confirmación</b>: el sitio ya la ha recibido y repetirla no la acelera. BlueShieldAA mira tu buzón y la confirmará sola; si te vuelven a mandar publicidad, te avisará en rojo.'}</p>`
        : `<p><b>${done.length}</b> de los sitios elegidos ya tienen la baja pedida (${esc(done.slice(0, 5).join(', '))}${done.length > 5 ? '…' : ''}). Repetirla no la acelera: se comprueban solas en tu buzón.</p>`;
      const acts = [{t:'Cerrar'}];
      if (one) acts.push({t:'Comprobar ahora', f: () => mlVerifyNow([one.domain])});
      if (rest.length) acts.push({t:`Seguir con los otros ${rest.length}`, c:'pri', f: () => mlUnsubSites(rest, true)});
      else acts.push({t:'Repetirla igualmente', f: () => mlUnsubSites(domains, true)});
      modal(done.length === 1 && !rest.length ? 'Ya está pedida' : 'Algunas ya están pedidas', why, acts);
      return;
    }
  }""")

# en el detalle: si ya está pedida, lo principal es comprobarla
rep("""    <div class="ml-acts">${s.unsubPromo.length || s.unsubNotice.length ? `<button class="btn sm pri" onclick="mlUnsubSites(['${d}'])">Darme de baja</button>` : ''}${s.state && s.check !== 'confirmada' ? `<button class="btn sm" onclick="mlVerifyNow(['${d}'], this)"><i class="ic">${ic('search')}</i>Comprobar ahora</button>` : ''}""",
"""    <div class="ml-acts">${s.state && s.check !== 'siguen' ? (s.check !== 'confirmada' && s.check !== 'inactivo' ? `<button class="btn sm pri" onclick="mlVerifyNow(['${d}'], this)"><i class="ic">${ic('search')}</i>Comprobar ahora</button>` : '') : s.unsubPromo.length || s.unsubNotice.length ? `<button class="btn sm pri" onclick="mlUnsubSites(['${d}'])">${s.check === 'siguen' ? 'Volver a darme de baja' : 'Darme de baja'}</button>` : ''}""")
