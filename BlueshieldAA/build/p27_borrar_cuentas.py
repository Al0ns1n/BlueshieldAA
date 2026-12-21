# 4.8.0: «Borrar mi cuenta» en cada sitio. Directorio libre JustDeleteMe (MIT) con más de 2.600
# webs: enlace directo a la página de borrado, dificultad e instrucciones; si el sitio solo lo
# hace por email, BlueShieldAA prepara la petición (RGPD art. 17) para que la envíes tú. Luego
# comprueba en el buzón si te confirman el borrado. Nunca borra nada por su cuenta.

rep("""      ${s.kind.startsWith('Cuenta') ? `<button class="btn sm" onclick="mlOpenURL('https://duckduckgo.com/?q=' + encodeURIComponent('cómo eliminar cuenta ${d}'))"><i class="ic">${ic('user')}</i>Cómo borrar mi cuenta</button>""",
"""      ${s.kind !== 'Persona' && !(s.accDel && s.accDel.confirmed) ? `<button class="btn sm danger" onclick="mlAccDel('${d}')"><i class="ic">${ic('user')}</i>${s.accDel ? 'Borrar mi cuenta (seguir)' : 'Borrar mi cuenta'}</button>` : ''}${s.accDel && !s.accDel.confirmed ? `<button class="btn sm" onclick="mlAccDelVerify(['${d}'], this)"><i class="ic">${ic('search')}</i>¿La han borrado?</button><button class="btn sm ghost" onclick="mlAccDelDone('${d}')">Ya la he borrado</button>` : ''}
      ${s.kind.startsWith('Cuenta') ? `""")

# detalle: estado del borrado
rep("""<span>¿Ha funcionado?</span><b>${esc(s.check === 'confirmada' && s.state.confirmHow""",
"""<span>¿Ha funcionado?</span><b>${esc(s.check === 'confirmada' && s.state.confirmHow""")
rep("""        <span>Baja de los avisos</span><b class="ml-u">${u(s.unsubNotice, 'No se pueden cortar (bien: te llegan siempre)')}</b>""",
"""        <span>Baja de los avisos</span><b class="ml-u">${u(s.unsubNotice, 'No se pueden cortar (bien: te llegan siempre)')}</b>
        ${s.accDel ? `<span>Tu cuenta</span><b>${s.accDel.confirmed ? '<span class="ml-okt">Borrada</span> · ' + esc(s.accDel.confirmHow || '') : esc(s.accDel.detail) + ' · ' + mlDate(s.accDel.date, true) + (s.accDel.replied ? `<br><span class="ml-wt">Te han respondido el ${mlDate(s.accDel.replied, true)}: «${esc(s.accDel.replySubj || '')}». Normalmente piden verificar tu identidad o rellenar su formulario de privacidad: ábrelo en la Bandeja y sigue su enlace. Cuando confirmen el borrado, se marcará solo.</span>` : ' · <span class="th-mut">esperando respuesta del sitio</span>')}</b>` : ''}""")

# columna Estado: el borrado de la cuenta manda sobre la baja
rep("""  const st = s.state ? mlStateHTML(s) : '';""",
"""  const st = s.accDel ? mlAccDelState(s) : s.state ? mlStateHTML(s) : '';""")

# barra de selección: borrar varias cuentas, una tras otra
rep("""<button class="btn sm danger" onclick="mlDeleteSites([...ML.ssel])"><i class="ic">${ic('trash')}</i>Eliminar sus correos</button>""",
"""<button class="btn sm danger" onclick="mlDeleteSites([...ML.ssel])"><i class="ic">${ic('trash')}</i>Eliminar sus correos</button><button class="btn sm" onclick="mlAccDelMany([...ML.ssel])"><i class="ic">${ic('user')}</i>Borrar mis cuentas</button>""")

rep("/* ---------- bajas y borrados en tiempo real ---------- */", r"""/* ---------- borrar mi cuenta ---------- */
const AD_DIFF = {easy:['g','Fácil','Se borra desde su web en pocos pasos.'], medium:['a','Media','Hay algún paso más: confirmar por email, dejar el saldo a cero, esperar unos días…'],
  hard:['r','Difícil','No se puede desde su web: hay que pedírselo a su soporte (por email o formulario).'],
  impossible:['r','Imposible','Este sitio no permite borrar la cuenta desde su web. En la UE el RGPD (art. 17) te da derecho a pedir que borren tus datos: escríbeles a su contacto de privacidad.'],
  limited:['a','Limitada','Solo se puede borrar en parte (por ejemplo, desde la app o en algunos países).']};
function mlAccDelState(s){
  const a = s.accDel;
  if (a.confirmed) return `<span class="tsv t-g" title="${esc(a.confirmHow || '')}"><i class="ic">${ic('check')}</i>Cuenta borrada</span><span class="tsv-d">${esc(a.confirmHow && a.confirmHow.startsWith('lo has') ? 'marcada por ti' : 'confirmada por el sitio')} · ${mlDate(a.confirmed)}</span>`;
  if (a.replied) return `<span class="tsv t-a" title="${esc(a.replySubj || '')}"><i class="ic">${ic('mail')}</i>Te han respondido</span><span class="tsv-d">piden un paso más · ${mlDate(a.replied)}</span>`;
  return `<span class="tsv t-a" title="${esc(a.detail)}"><i class="ic">${ic('clock')}</i>Borrado pedido</span><span class="tsv-d">${a.method === 'email' ? 'petición enviada' : 'página abierta'} · ${mlDate(a.date)}</span>`;
}
async function mlAccDel(d, queue){
  queue = queue || [];
  const x = await mlAccDelInfo(d);
  const next = () => { if (queue.length) setTimeout(() => mlAccDel(queue[0], queue.slice(1)), 150); else mlLoadSites(); };
  const df = AD_DIFF[x.difficulty];
  const head = x.known
    ? `<div class="ad-h"><span class="tsv t-${df ? df[0] : 'n'}">${df ? df[1] : 'Desconocida'}</span><b>${esc(x.name)}</b>${x.approx ? `<small class="th-mut">· parece ${esc(x.name)} por el nombre del remitente: compruébalo</small>` : ''}</div><p class="help">${df ? df[2] : ''}</p>
       ${x.notes ? `<div class="ad-n"><h4>Cómo se hace</h4><p>${esc(x.notes)}</p>${x.notesLang === 'en' ? '<small class="th-mut">Instrucciones en inglés del directorio libre JustDeleteMe.</small>' : ''}</div>` : ''}`
    : `<div class="ad-h"><span class="tsv t-n">Sin datos</span><b>${esc(x.name || d)}</b></div><p class="help">Este sitio no está en el directorio de borrado de cuentas, así que no sé dónde está su página de borrado. «Buscar cómo borrarla» te lleva a las instrucciones en la web.</p>`;
  const prev = x.state ? `<div class="ml-w">Ya pediste el borrado el ${mlDate(x.state.date, true)} (${esc(x.state.detail)}).</div>` : '';
  const acts = [{t: queue.length ? 'Saltar' : 'Cancelar', f: next}];
  if (x.known && x.difficulty !== 'impossible' && x.url) acts.push({t:'Abrir la página de borrado', c:'pri', f: async () => { mlOpenURL(x.url); await mlAccDelMark(d, 'web', 'página de borrado abierta'); toast('<b>Página de borrado abierta</b><br>Cuando el sitio te confirme el borrado por email, BlueShieldAA lo verá.'); next(); }});
  // por email SOLO a la dirección oficial que publica el directorio (nunca a una adivinada)
  if (x.email) acts.push({t:'Pedirlo por email', c: x.known && x.difficulty !== 'impossible' && x.url ? '' : 'pri', f: () => mlAccDelCompose(x, next)});
  if (!x.known || (!x.email && (x.difficulty === 'impossible' || !x.url))) acts.push({t:'Buscar cómo borrarla', c:'pri', f: () => { mlOpenURL('https://duckduckgo.com/?q=' + encodeURIComponent('cómo eliminar cuenta ' + (x.name || d))); next(); }});
  modal(`Borrar tu cuenta de ${x.name || d}${queue.length ? ` · quedan ${queue.length}` : ''}`, `${head}${prev}
    <div class="ml-w ad-warn"><b>Es irreversible.</b> Perderás compras, saldo, suscripciones e historial de esa cuenta. Si quieres guardar algo, descárgalo antes desde su web. BlueShieldAA no borra nada por su cuenta: solo te lleva a su página o te prepara el email para su dirección oficial.</div>
    ${x.accounts.length ? `<p class="help">Sus correos te llegan a: <b>${esc(x.accounts.join(', '))}</b> — esa es la cuenta que tienes que borrar.</p>` : ''}`, acts);
  $('#modal .dialog').classList.add('ml-wide');
}
function mlAccDelCompose(x, next){
  const accs = (ML.st.accounts || []).map(a => a.email);
  const from = x.accounts[0] || accs[0] || '';
  modal('Petición de borrado por email', `<div class="ad-f">
    <label>Desde</label><select id="adFrom">${accs.map(e => `<option${e === from ? ' selected' : ''}>${esc(e)}</option>`).join('')}</select>
    <label>Para</label><input id="adTo" value="${esc(x.email || '')}" readonly>
    <label>Asunto</label><input id="adSubj" value="${esc(x.subject)}">
    <label>Mensaje</label><textarea id="adBody" rows="9">${esc(x.body)}</textarea></div>
    <div class="help" id="adHelp">Dirección oficial de borrado del sitio (directorio JustDeleteMe). Puedes cambiar el asunto y el mensaje antes de enviarlo.</div>`,
    [{t:'Cancelar', f: next}, {t:'Copiar el texto', f: () => { navigator.clipboard && navigator.clipboard.writeText($('#adSubj').value + '\n\n' + $('#adBody').value); toast('Texto copiado'); }},
     {t:'Enviar petición', c:'pri', f: async () => {
       const to = $('#adTo').value, subj = $('#adSubj').value, body = $('#adBody').value, acc = $('#adFrom').value;
       const e = await mlAccDelSend(x.domain, acc, to, subj, body);
       if (e) { modal('No se ha enviado', `<p>${esc(e)}</p>`, [{t:'Vale', c:'pri', f: () => mlAccDelCompose(Object.assign({}, x, {email: to, subject: subj, body}), next)}]); return; }
       toast(`<b>Petición enviada</b><br>a ${esc(to)}. Tienen un mes para responder (RGPD).`); next(); }}]);
  // que «Copiar el texto» no cierre la ventana
  const bs = $('#mActs').querySelectorAll('button'); const cp = bs[1]; if (cp) cp.onclick = () => { try { navigator.clipboard.writeText($('#adSubj').value + '\n\n' + $('#adBody').value); toast('Texto copiado'); } catch (e) {} };
  $('#modal .dialog').classList.add('ml-wide');
}
function mlAccDelMany(doms){ if (doms.length) mlAccDel(doms[0], doms.slice(1)); }
async function mlAccDelVerify(doms, btn){
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="cl-spin"></span>Mirando tu buzón…'; }
  let r = {}; try { r = await mlVerifyAccDel(doms); } catch (e) {}
  await mlLoadSites();
  if (doms.length === 1) { const x = (ML.sites.sites || []).find(z => z.domain === doms[0]); toast(r[doms[0]] ? '<b>Cuenta borrada</b><br>El sitio lo ha confirmado por email.' : x && x.accDel && x.accDel.replied ? '<b>Te han respondido</b><br>Piden un paso más: mira su respuesta en la Bandeja.' : '<b>Aún sin confirmar</b><br>No ha llegado ningún correo del sitio sobre el borrado.'); }
}
function mlAccDelDone(d){
  modal('¿Ya has borrado la cuenta?', `<p>Márcala como borrada si ya lo has hecho en <b>${esc(d)}</b> (por ejemplo, desde su app). Se quitará de tus cuentas.</p>`,
    [{t:'Cancelar'}, {t:'Sí, ya está borrada', c:'pri', f: async () => { await mlAccDelMark(d, 'manual', 'borrada por ti'); mlLoadSites(); }}]);
}

/* ---------- bajas y borrados en tiempo real ---------- */""")

# comprobación automática también de los borrados pendientes
rep("""  if (!s.sites.some(x => x.state && x.check === 'pendiente')) return;
  ML.verifiedAt = Date.now();
  mlVerifyUnsubs([]).then(mlLoadSites).catch(() => {});""",
"""  const pu = s.sites.some(x => x.state && x.check === 'pendiente'), pa = s.sites.some(x => x.accDel && !x.accDel.confirmed);
  if (!pu && !pa) return;
  ML.verifiedAt = Date.now();
  if (pu) mlVerifyUnsubs([]).then(mlLoadSites).catch(() => {});
  if (pa) mlVerifyAccDel([]).then(mlLoadSites).catch(() => {});""")
rep("""const ML_KIND = {'Dado de baja':'g',""", """const ML_KIND = {'Borrada':'n', 'Dado de baja':'g',""")
