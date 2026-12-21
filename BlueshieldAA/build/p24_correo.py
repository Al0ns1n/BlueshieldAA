# 4.6: Correo. Bandeja unificada de todas tus cuentas (Gmail, Outlook/Hotmail y cualquier IMAP),
# sitios donde estás registrado y bajas de publicidad (un clic, email o web), eligiendo entre
# quitar solo la publicidad (conservando los avisos de cuenta) o todo. Contraseñas cifradas con
# una contraseña maestra. Funciones en Go: mail_*.go (window.mlXxx).

rep("  {id:'netgrp', t:'Red', i:'net',",
    "  {id:'mailgrp', t:'Correo', i:'mail', sub:[['mail','Bandeja'],['mailsites','Sitios y bajas'],['mailacc','Cuentas de correo']]},\n  {id:'netgrp', t:'Red', i:'net',")
rep("const TITLES = {threats:", "const TITLES = {mail:'Bandeja de correo', mailsites:'Sitios y suscripciones', mailacc:'Cuentas de correo', threats:")
rep("const SUBS = {threats:", "const SUBS = {mail:'Los correos de todas tus cuentas juntos. Se muestran sin cargar imágenes, para que nadie sepa cuándo los abres.', mailsites:'En qué sitios estás registrado según tu correo, y de cuáles recibes publicidad. Date de baja de golpe, conservando si quieres los avisos de tus cuentas.', mailacc:'Tus cuentas de correo. Las contraseñas se guardan cifradas con tu contraseña maestra y no salen de este equipo.', threats:")
rep("  if (p === 'accounts') acInit();", "  if (p === 'accounts') acInit();\n  if (p === 'mail' || p === 'mailsites' || p === 'mailacc') mlInit(p); else mlStop();")
rep("function modal(title, html, acts){", "function modal(title, html, acts){ $('#modal .dialog').classList.remove('ml-wide');")

rep('  <div class="page fill" id="p-accounts">', r'''  <div class="page fill" id="p-mail">
    <div class="phead"><div class="grow"><h1>Bandeja de correo</h1><div class="sub">${SUBS.mail}</div></div>
      <label class="lsearch" style="max-width:280px"><i class="ic">${ic('search')}</i><input id="mlq" placeholder="Buscar remitente o asunto…" autocomplete="off" oninput="ML.q=this.value.toLowerCase().trim();this.parentElement.classList.toggle('has',!!this.value);mlRenderInbox()"><button class="lsx" onclick="const i=$('#mlq');i.value='';i.oninput()">×</button></label>
      <button class="btn sm" onclick="mlCompose()"><i class="ic">${ic('mail')}</i>Redactar</button>
      <button class="btn sm" id="mlRefBtn" onclick="mlLoadInbox(true)"><i class="ic">${ic('refresh')}</i>Actualizar</button></div>
    <div class="ml-body" id="mlBody-mail"></div>
  </div>

  <div class="page fill" id="p-mailsites">
    <div class="phead"><div class="grow"><h1>Sitios y suscripciones</h1><div class="sub">${SUBS.mailsites}</div></div>
      <label class="lsearch" style="max-width:260px"><i class="ic">${ic('search')}</i><input id="mlsq" placeholder="Buscar sitio o remitente…" autocomplete="off" oninput="ML.sq=this.value.toLowerCase().trim();this.parentElement.classList.toggle('has',!!this.value);mlRenderSites()"><button class="lsx" onclick="const i=$('#mlsq');i.value='';i.oninput()">×</button></label>
      <button class="btn sm" onclick="mlExport()"><i class="ic">${ic('dl')}</i>Exportar CSV</button>
      <button class="btn sm" onclick="mlScanStart(true)" title="Borra los resultados y vuelve a analizarlo todo">Desde cero</button>
      <button class="btn sm pri" id="mlScanBtn" onclick="mlScanStart(false)"><i class="ic">${ic('search')}</i>Escanear cuentas</button></div>
    <div class="ml-body" id="mlBody-mailsites"></div>
  </div>

  <div class="page fill" id="p-mailacc">
    <div class="phead"><div class="grow"><h1>Cuentas de correo</h1><div class="sub">${SUBS.mailacc}</div></div>
      <button class="btn sm" onclick="mlChangeMasterDlg()"><i class="ic">${ic('key')}</i>Cambiar contraseña maestra</button>
      <button class="btn sm" onclick="mlLockNow()"><i class="ic">${ic('lock')}</i>Bloquear</button></div>
    <div class="ml-body" id="mlBody-mailacc"></div>
  </div>

  <div class="page fill" id="p-accounts">''')

rep("/* ====================== Mis cuentas ====================== */", r"""/* ====================== Correo ====================== */
const ML = {st:null, page:'mail', inbox:null, sel:null, msg:null, imgs:false, checked:new Set(), q:'', acc:'', unread:false,
  sites:null, sf:'all', sq:'', ssel:new Set(), open:null, sort:['count',-1], scan:null, poll:0, form:null, more:0};
const ML_PROV = {gmail:['#ea4335','G','Gmail'], outlook:['#0078d4','O','Outlook / Hotmail'], imap:['#64748b','@','Otro (IMAP)']};
const ML_KIND = {'Cuenta + publicidad':'v', 'Cuenta':'b', 'Publicidad':'a', 'Persona':'n', 'Otro':'n'};
const ML_HOW = {'1 clic':'g', 'Email':'b', 'Web':'a', 'Solo avisos':'n'};
const mlBox = () => $('#mlBody-' + ML.page);
const mlWait = t => `<div class="card hw-wait"><span class="cl-spin"></span><b>${t}</b></div>`;
const mlDate = (ts, time) => ts ? new Date(ts * 1000).toLocaleString('es-ES', time ? {day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit'} : {day:'2-digit', month:'2-digit', year:'numeric'}) : '';
function mlShort(ts){ if (!ts) return ''; const d = new Date(ts * 1000), n = new Date(); if (d.toDateString() === n.toDateString()) return d.toLocaleTimeString('es-ES', {hour:'2-digit', minute:'2-digit'}); if (d.getFullYear() === n.getFullYear()) return d.toLocaleDateString('es-ES', {day:'numeric', month:'short'}); return d.toLocaleDateString('es-ES', {day:'2-digit', month:'2-digit', year:'2-digit'}); }
function mlColor(s){ let h = 0; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return `hsl(${h % 360} 45% 46%)`; }
const mlInitial = s => (String(s || '?').replace(/^[^a-z0-9áéíóúñ]+/i, '')[0] || '?').toUpperCase();

async function mlInit(p){
  ML.page = p;
  if (!ML.st) mlBox().innerHTML = mlWait('Abriendo el correo…');
  try { ML.st = await mlStatus(); } catch (e) { ML.st = {exists:false, unlocked:false}; }
  if (!ML.st.unlocked) { mlRenderLock(); return; }
  if (p === 'mail') { mlRenderInbox(); if (!ML.inbox) mlLoadInbox(); }
  if (p === 'mailsites') { mlRenderSites(); mlLoadSites(); mlPollScan(); }
  if (p === 'mailacc') mlRenderAcc();
}
function mlStop(){ clearTimeout(ML.poll); ML.poll = 0; }

/* ---------- contraseña maestra ---------- */
function mlRenderLock(){
  const ex = ML.st.exists;
  mlBox().innerHTML = `<div class="ml-center"><div class="card ml-lock">
    <span class="ml-lk"><i class="ic">${ic('lock')}</i></span>
    <b>${ex ? 'Tu correo está protegido' : 'Protege tu correo con una contraseña maestra'}</b>
    <span>${ex ? 'Escribe la contraseña maestra para ver tus cuentas.' : 'Las contraseñas de tus cuentas de correo se guardan cifradas (AES-256) con ella, en la carpeta de datos de BlueShieldAA. Sin ella nadie puede leerlas, ni copiando la carpeta.'}</span>
    <div class="field" style="width:100%"><input type="password" id="mlPw" placeholder="${ex ? 'Contraseña maestra' : 'Nueva contraseña (mínimo 8 caracteres)'}" onkeydown="if(event.key==='Enter')${ex ? 'mlDoUnlock()' : "$('#mlPw2').focus()"}">
    ${ex ? '' : `<input type="password" id="mlPw2" placeholder="Repítela" style="margin-top:8px" onkeydown="if(event.key==='Enter')mlDoCreate()">`}</div>
    <div class="ml-err" id="mlPwErr"></div>
    <button class="btn pri" style="width:100%" onclick="${ex ? 'mlDoUnlock()' : 'mlDoCreate()'}">${ex ? 'Desbloquear' : 'Crear y continuar'}</button>
    ${ex ? `<button class="btn ghost" onclick="mlForgot()">He olvidado la contraseña</button>` : `<small>Si la olvidas no se puede recuperar: tendrías que volver a añadir tus cuentas.</small>`}
  </div></div>`;
  setTimeout(() => { const i = $('#mlPw'); if (i) i.focus(); }, 50);
}
async function mlDoUnlock(){
  const b = event && event.target; const pw = $('#mlPw').value; if (!pw) return;
  $('#mlPwErr').innerHTML = '<span class="cl-spin"></span>';
  const e = await mlUnlock(pw);
  if (e) { $('#mlPwErr').textContent = e; $('#mlPw').select(); return; }
  mlInit(ML.page);
}
async function mlDoCreate(){
  const a = $('#mlPw').value, b = $('#mlPw2').value;
  if (a.length < 8) { $('#mlPwErr').textContent = 'Debe tener al menos 8 caracteres.'; return; }
  if (a !== b) { $('#mlPwErr').textContent = 'No coinciden.'; return; }
  $('#mlPwErr').innerHTML = '<span class="cl-spin"></span>';
  const e = await mlCreate(a); if (e) { $('#mlPwErr').textContent = e; return; }
  toast('Contraseña maestra creada. Ahora añade tus cuentas.');
  ML.page = 'mailacc'; showPage('mailacc');
}
function mlForgot(){
  modal('¿Has olvidado la contraseña maestra?', `<p>No se puede recuperar: está pensada para que nadie pueda leer tus contraseñas sin ella.</p><p>Puedes <b>empezar de cero</b>: se borran las cuentas guardadas aquí y los resultados de los escaneos. <b>Tus buzones no se tocan</b>; solo tendrás que volver a añadir las cuentas.</p>`,
    [{t:'Cancelar'}, {t:'Empezar de cero', c:'danger-pri', f:async () => { await mlForgetAll(); ML.st = null; ML.inbox = null; ML.sites = null; mlInit(ML.page); }}]);
}
async function mlLockNow(){ await mlLock(); ML.inbox = null; ML.sites = null; ML.msg = null; ML.sel = null; mlInit(ML.page); toast('Correo bloqueado.'); }
function mlChangeMasterDlg(){
  modal('Cambiar la contraseña maestra', `<div class="field"><label>Contraseña actual</label><input type="password" id="mcOld"><label>Nueva contraseña (mínimo 8 caracteres)</label><input type="password" id="mcNew"><label>Repítela</label><input type="password" id="mcNew2"></div>`,
    [{t:'Cancelar'}, {t:'Cambiar', c:'pri', f:async () => {
      const o = $('#mcOld').value, n = $('#mcNew').value;
      if (n !== $('#mcNew2').value) { toast('Las contraseñas nuevas no coinciden.'); return; }
      const e = await mlChangeMaster(o, n); toast(e ? esc(e) : 'Contraseña maestra cambiada.'); }}]);
}

/* ---------- bandeja ---------- */
async function mlLoadInbox(manual){
  if (!ML.st || !ML.st.unlocked) return;
  const b = $('#mlRefBtn'); if (b) b.disabled = true;
  if (!ML.inbox) mlRenderInbox();
  let r; try { r = await mlInbox(); } catch (e) { r = {messages:[], errors:[{account:'', error:String(e)}]}; }
  if (b) b.disabled = false;
  ML.inbox = r; ML.checked.clear();
  if (ML.sel && !r.messages.some(m => m.key === ML.sel)) { ML.sel = null; ML.msg = null; }
  if (S.page === 'mail') mlRenderInbox();
  if (manual) toast(`Bandeja actualizada: ${r.messages.length} correos.`);
}
function mlFiltered(){
  return (ML.inbox ? ML.inbox.messages : []).filter(m => (!ML.acc || m.accId === ML.acc) && (!ML.unread || !m.seen)
    && (!ML.q || (m.subject + ' ' + m.fromName + ' ' + m.fromAddr).toLowerCase().includes(ML.q)));
}
function mlRenderInbox(){
  const box = $('#mlBody-mail'); if (!box || !ML.st || !ML.st.unlocked) return;
  const accs = ML.st.accounts || [];
  if (!accs.length) { box.innerHTML = `<div class="ml-center"><div class="card ml-lock"><span class="ml-lk"><i class="ic">${ic('mail')}</i></span><b>Aún no has añadido ninguna cuenta</b><span>Añade tus cuentas de Gmail, Outlook/Hotmail u otro correo para verlas aquí juntas.</span><button class="btn pri" onclick="showPage('mailacc')">Añadir una cuenta</button></div></div>`; return; }
  if (!ML.inbox) { box.innerHTML = mlWait('Descargando las bandejas de entrada de ' + accs.length + ' cuenta(s)…'); return; }
  const all = ML.inbox.messages, l = mlFiltered(), nUn = all.filter(m => !m.seen && (!ML.acc || m.accId === ML.acc)).length;
  const errs = (ML.inbox.errors || []).map(e => `<div class="ml-warn"><i class="ic">${ic('alert')}</i><span><b>${esc(e.account)}</b>: ${esc(e.error)}</span>${e.relogin === 'true' ? `<button class="btn sm" onclick="mlRelogin('${esc(e.id)}')">Iniciar sesión</button>` : `<button class="btn sm ghost" onclick="showPage('mailacc')">Revisar la cuenta</button>`}</div>`).join('');
  const nch = ML.checked.size;
  box.innerHTML = errs + `<div class="ml-split">
    <div class="card ml-list">
      <div class="ml-lh">
        <div class="seg"><button class="${ML.unread ? '' : 'on'}" onclick="ML.unread=false;mlRenderInbox()">Todos</button><button class="${ML.unread ? 'on' : ''}" onclick="ML.unread=true;mlRenderInbox()">No leídos${nUn ? ` <b class="ml-n">${nUn}</b>` : ''}</button></div>
        ${accs.length > 1 ? `<select class="ml-sel" onchange="ML.acc=this.value;mlRenderInbox()"><option value="">Todas las cuentas</option>${accs.map(a => `<option value="${esc(a.id)}" ${ML.acc === a.id ? 'selected' : ''}>${esc(a.email)}</option>`).join('')}</select>` : ''}
        <span class="sp"></span><small>${l.length} correo${l.length === 1 ? '' : 's'}</small>
      </div>
      ${nch ? `<div class="ml-bulk"><b>${nch} seleccionado${nch === 1 ? '' : 's'}</b><button class="btn sm" onclick="mlBulkSeen(true)">Marcar leídos</button><button class="btn sm" onclick="mlBulkSeen(false)">No leídos</button><button class="btn sm danger" onclick="mlBulkDelete()"><i class="ic">${ic('trash')}</i>Eliminar</button><span class="sp"></span><button class="btn sm ghost" onclick="ML.checked.clear();mlRenderInbox()">Quitar selección</button></div>` : ''}
      <div class="ml-rows">${l.length ? l.slice(0, 1500).map(m => `<div class="ml-r ${m.seen ? '' : 'unr'} ${ML.sel === m.key ? 'on' : ''}" onclick="mlOpen('${m.key}')">
          <label class="ml-ck" onclick="event.stopPropagation()"><input type="checkbox" ${ML.checked.has(m.key) ? 'checked' : ''} onchange="mlCheck('${m.key}',this.checked)"></label>
          <span class="ml-av" style="background:${mlColor(m.fromAddr.split('@')[1] || m.fromAddr)}">${esc(mlInitial(m.fromName || m.fromAddr))}</span>
          <div class="ml-rt"><div class="ml-r1"><b>${esc(m.fromName || m.fromAddr)}</b><time>${mlShort(m.ts)}</time></div>
            <div class="ml-r2">${esc(m.subject || '(sin asunto)')}</div>
            <div class="ml-r3">${accs.length > 1 ? `<span class="ml-acc">${esc(m.account)}</span>` : ''}${m.notice ? '<span class="ml-tag n">Aviso de cuenta</span>' : m.unsub ? '<span class="ml-tag p">Publicidad</span>' : ''}</div></div>
        </div>`).join('') : `<div class="hw-wait"><b>${ML.q || ML.unread ? 'Nada coincide con el filtro' : 'La bandeja está vacía'}</b></div>`}</div>
    </div>
    <div class="card ml-read" id="mlRead"></div>
  </div>`;
  mlRenderRead();
}
function mlCheck(k, on){ on ? ML.checked.add(k) : ML.checked.delete(k); mlRenderInbox(); }
const mlMsgOf = k => ML.inbox && ML.inbox.messages.find(m => m.key === k);
async function mlOpen(k){
  ML.sel = k; ML.msg = null; ML.imgs = false; mlRenderInbox();
  const r = await mlMessage(k);
  if (ML.sel !== k) return;
  ML.msg = r.error ? {key:k, error:r.error} : r.msg;
  const m = mlMsgOf(k); if (m && !r.error) m.seen = true;
  mlRenderInbox();
}
function mlDoc(html){
  return `<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data: cid:${ML.imgs ? ' https: http:' : ''}">
<style>html{background:#fff}body{font:14px/1.5 'Segoe UI',Inter,sans-serif;margin:16px;color:#1d2b3a;word-wrap:break-word;overflow-wrap:anywhere}img{max-width:100%;height:auto}a{pointer-events:none;color:#2f7de1}table{max-width:100%}<\/style>${html}`;
}
function mlRenderRead(){
  const box = $('#mlRead'); if (!box) return;
  if (!ML.sel) { box.innerHTML = `<div class="ml-empty"><i class="ic">${ic('mail')}</i><b>Elige un correo para leerlo</b><span>Las imágenes y los enlaces quedan bloqueados: así el remitente no sabe cuándo lo abres.</span></div>`; return; }
  if (!ML.msg) { box.innerHTML = mlWait('Abriendo el correo…'); return; }
  if (ML.msg.error) { box.innerHTML = `<div class="ml-empty"><i class="ic">${ic('alert')}</i><b>No se ha podido abrir</b><span>${esc(ML.msg.error)}</span></div>`; return; }
  const x = ML.msg, m = mlMsgOf(x.key) || {};
  box.innerHTML = `<div class="ml-rh"><h3>${esc(x.subject || '(sin asunto)')}</h3>
      <div class="ml-meta"><span><b>De</b>${esc(x.from)}</span><span><b>Para</b>${esc(x.to)}${x.cc ? ', ' + esc(x.cc) : ''}</span><span><b>Fecha</b>${mlDate(x.ts, true)} · en ${esc(x.account)}</span></div>
      ${x.attachments && x.attachments.length ? `<div class="ml-att">${x.attachments.map(a => `<span><i class="ic">${ic('file')}</i>${esc(a)}</span>`).join('')}</div>` : ''}
      <div class="ml-acts"><button class="btn sm" onclick="mlReply()"><i class="ic">${ic('mail')}</i>Responder</button>
        <button class="btn sm" onclick="mlSeenOne(false)">Marcar no leído</button>
        <button class="btn sm danger" onclick="mlDeleteOne()"><i class="ic">${ic('trash')}</i>Eliminar</button>
        ${m.unsub ? `<button class="btn sm" onclick="mlUnsubMsg()">Darme de baja</button>` : ''}
        <span class="sp"></span>${x.html ? `<button class="btn sm ghost" onclick="mlOpenHTMLDlg()" title="Abre el correo original en tu navegador"><i class="ic">${ic('ext')}</i>Abrir en el navegador</button>` : ''}</div></div>
    ${x.html ? `<div class="ml-imgbar ${ML.imgs ? 'on' : ''}"><i class="ic">${ic(ML.imgs ? 'info' : 'shield')}</i><span>${ML.imgs ? 'Se están mostrando las imágenes del remitente.' : 'Imágenes bloqueadas para que el remitente no sepa que lo has abierto.'}</span>${ML.imgs ? '' : `<button class="btn sm ghost" onclick="ML.imgs=true;mlRenderRead()">Mostrar imágenes</button>`}</div>
      <iframe id="mlFrame" class="ml-frame" sandbox=""></iframe>` : `<pre class="ml-txt">${esc(x.text || '(mensaje vacío)')}</pre>`}`;
  const f = $('#mlFrame'); if (f) f.srcdoc = mlDoc(x.html);
}
async function mlSeenOne(seen){ const e = await mlSeen([ML.sel], seen); if (e) { toast(esc(e)); return; } const m = mlMsgOf(ML.sel); if (m) m.seen = seen; if (!seen) { ML.sel = null; ML.msg = null; } mlRenderInbox(); }
function mlDeleteOne(){ mlDoDelete([ML.sel]); }
function mlBulkDelete(){ const k = [...ML.checked]; modal('Eliminar correos', `<p>¿Mover <b>${k.length}</b> correo(s) a la papelera?</p>`, [{t:'Cancelar'}, {t:'Mover a la papelera', c:'danger-pri', f:() => mlDoDelete(k)}]); }
async function mlDoDelete(keys){
  const e = await mlDelete(keys); if (e) { toast(esc(e)); return; }
  ML.inbox.messages = ML.inbox.messages.filter(m => !keys.includes(m.key)); keys.forEach(k => ML.checked.delete(k));
  if (keys.includes(ML.sel)) { ML.sel = null; ML.msg = null; }
  mlRenderInbox(); toast(`${keys.length} correo(s) a la papelera.`);
}
async function mlBulkSeen(seen){ const k = [...ML.checked]; const e = await mlSeen(k, seen); if (e) { toast(esc(e)); return; } k.forEach(x => { const m = mlMsgOf(x); if (m) m.seen = seen; }); ML.checked.clear(); mlRenderInbox(); }
function mlOpenHTMLDlg(){
  modal('Abrir en el navegador', '<p>Al abrir el correo original se cargan sus imágenes y enlaces, y el remitente puede saber que lo has abierto.</p>', [{t:'Cancelar'}, {t:'Abrir', c:'pri', f:() => mlOpenHTML(ML.msg.html)}]);
}
function mlReply(){
  const x = ML.msg, m = mlMsgOf(x.key) || {};
  const quoted = (x.text || '').split('\n').map(l => '> ' + l).join('\n');
  mlCompose({acc:m.accId, to:x.replyTo || x.from, subject:/^re:/i.test(x.subject) ? x.subject : 'Re: ' + x.subject,
    body:`\n\nEl ${mlDate(x.ts, true)}, ${x.from} escribió:\n${quoted}`, inReplyTo:x.messageId});
}
function mlCompose(o){
  o = o || {}; const accs = (ML.st && ML.st.accounts) || [];
  if (!accs.length) { toast('Primero añade una cuenta de correo.'); showPage('mailacc'); return; }
  modal(o.inReplyTo ? 'Responder' : 'Nuevo correo', `<div class="field ml-cf"><label>De</label><select class="ml-sel" id="mcFrom">${accs.map(a => `<option value="${esc(a.id)}">${esc(a.email)}</option>`).join('')}</select>
    <label>Para</label><input id="mcTo" placeholder="nombre@ejemplo.com (separa varios con comas)"><label>Asunto</label><input id="mcSubj"><label>Mensaje</label><textarea id="mcBody" rows="11"></textarea></div>`,
    [{t:'Cancelar'}, {t:'Enviar', c:'pri', f:() => mlDoSend(o)}]);
  $('#modal .dialog').classList.add('ml-wide');
  if (o.acc) $('#mcFrom').value = o.acc; else if (ML.acc) $('#mcFrom').value = ML.acc;
  $('#mcTo').value = o.to || ''; $('#mcSubj').value = o.subject || ''; $('#mcBody').value = o.body || '';
  setTimeout(() => (o.to ? $('#mcBody') : $('#mcTo')).focus(), 50);
  if (o.to) { const t = $('#mcBody'); t.setSelectionRange(0, 0); }
}
async function mlDoSend(o){
  const v = {acc:$('#mcFrom').value, to:$('#mcTo').value.trim(), subject:$('#mcSubj').value, body:$('#mcBody').value, inReplyTo:o.inReplyTo || ''};
  if (!v.to) { toast('Falta el destinatario.'); mlCompose(v); return; }
  toast('Enviando…');
  const e = await mlSend(v.acc, v.to, v.subject, v.body, v.inReplyTo);
  if (e) { toast('No se ha enviado: ' + esc(e)); mlCompose(v); return; }
  toast('Correo enviado a ' + esc(v.to) + '.');
}

/* ---------- elegir: solo publicidad o todo ---------- */
function mlChoose(title, question, opts, def, sum, okText, cb){
  modal(title, `<p class="ml-q">${question}</p>${opts.map(o => `<label class="ml-opt"><input type="radio" name="mlMode" value="${o.v}" ${o.v === def ? 'checked' : ''} onchange="mlSumUpd()"><span><b>${o.t}</b><small>${o.d}</small></span></label>`).join('')}<div class="ml-sum" id="mlSum"></div>`,
    [{t:'Cancelar'}, {t:okText, c:'pri', f:() => cb(document.querySelector('input[name=mlMode]:checked').value)}]);
  window.mlSumUpd = () => { $('#mlSum').innerHTML = sum(document.querySelector('input[name=mlMode]:checked').value); };
  mlSumUpd();
}
const ML_UNSUB_OPTS = [
  {v:'publicidad', t:'Solo publicidad y boletines (recomendado)', d:'Sigues recibiendo los avisos de tu cuenta: seguridad, inicios de sesión, contraseñas, códigos, pedidos y facturas.'},
  {v:'todo', t:'Todo lo que se pueda', d:'También los avisos de la cuenta que permitan darse de baja. Podrías dejar de recibir alertas importantes.'}];
function mlBusy(t){ modal(t, mlWait('Un momento…'), []); }
async function mlUnsubSites(domains){
  if (!domains.length) return;
  const pv = await mlUnsubPreview(domains);
  const sum = mode => { const x = pv[mode];
    let s = `<b>Qué va a pasar</b><span>Se pedirá la baja en <b>${x.sites}</b> de ${pv.sites} sitio(s):</span><ul><li><b>${x.oneClick}</b> automáticas (un clic)</li><li><b>${x.email}</b> enviando un email de baja desde tu cuenta</li><li><b>${x.web}</b> abriendo su página de baja para que confirmes</li></ul>`;
    if (x.onlyNotices.length) s += `<span class="ml-w">${x.onlyNotices.length} solo tienen baja en sus avisos de cuenta y no se tocan: ${esc(x.onlyNotices.slice(0, 6).join(', '))}${x.onlyNotices.length > 6 ? '…' : ''}</span>`;
    if (x.none) s += `<span>${x.none} no tienen baja estándar y se omiten (usa «Cómo borrar mi cuenta»).</span>`;
    return s; };
  mlChoose('Darse de baja', '¿De qué quieres darte de baja?', ML_UNSUB_OPTS, (ML.st.settings || {}).unsubMode || 'publicidad', sum, 'Darme de baja', async mode => {
    if (!pv[mode].sites) { modal('Nada que hacer', '<p>Con esa opción no hay nada de lo que darse de baja: estos sitios solo tienen baja en sus avisos de cuenta, o no tienen baja estándar.</p>', [{t:'Vale', c:'pri'}]); return; }
    mlBusy('Pidiendo las bajas…');
    const r = await mlUnsub(domains, mode); mlUnsubDone(r, mode);
  });
}
function mlUnsubMsg(){
  const m = mlMsgOf(ML.sel); if (!m) return;
  const sum = mode => m.notice && mode === 'publicidad' ? '<b>Qué va a pasar</b><span class="ml-w">Este correo es un aviso de cuenta: con «Solo publicidad» no se toca. Elige «Todo» si de verdad quieres dejar de recibirlos.</span>'
    : `<b>Qué va a pasar</b><span>Se pedirá la baja de <b>${esc(m.fromAddr.split('@')[1] || m.fromAddr)}</b> usando el enlace de este correo.</span>`;
  mlChoose('Darse de baja de este remitente', '¿De qué quieres darte de baja?', ML_UNSUB_OPTS, (ML.st.settings || {}).unsubMode || 'publicidad', sum, 'Darme de baja', async mode => {
    if (m.notice && mode === 'publicidad') return;
    mlBusy('Pidiendo la baja…');
    const r = await mlUnsubMessage(m.key, mode);
    if (r.error) { closeModal(); toast(esc(r.error)); return; }
    mlUnsubDone(r.result, mode);
  });
}
function mlUnsubDone(r, mode){
  closeModal();
  if (ML.st.settings) ML.st.settings.unsubMode = mode;
  let h = `<p>Bajas hechas automáticamente: <b>${r.ok}</b></p>`;
  if (r.errors.length) h += `<div class="ml-w">No se pudo con ${r.errors.length}:<ul>${r.errors.slice(0, 8).map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>`;
  if (r.manual.length) modal('Bajas', h + `<p>${r.manual.length} necesitan que confirmes en su web. Se abrirán en tu navegador, de 10 en 10.</p>`, [{t:'Ahora no'}, {t:'Abrir las páginas', c:'pri', f:() => mlOpenManual(r.manual, mode)}]);
  else modal('Bajas', h, [{t:'Vale', c:'pri'}]);
  if (ML.sites) mlLoadSites();
}
async function mlOpenManual(items, mode){
  await mlOpenUnsubPages(items.slice(0, 10), mode);
  const rest = items.slice(10); mlLoadSites();
  if (rest.length) modal('Quedan páginas de baja', `<p>Quedan <b>${rest.length}</b> páginas por abrir.</p>`, [{t:'Más tarde'}, {t:'Abrir las siguientes 10', c:'pri', f:() => mlOpenManual(rest, mode)}]);
}
function mlDeleteSites(domains){
  const recs = ML.sites.sites.filter(s => domains.includes(s.domain));
  const names = esc(domains.slice(0, 5).join(', ')) + (domains.length > 5 ? '…' : '');
  const promo = recs.reduce((a, s) => a + s.promo, 0), all = recs.reduce((a, s) => a + s.count, 0);
  const sum = mode => mode === 'publicidad' ? `<b>Qué va a pasar</b><span>${names}</span><span>Irán a la papelera unos <b>${promo}</b> correos de publicidad. Se conservan unos <b>${all - promo}</b> avisos de cuenta, seguridad y compras.</span>`
    : `<b>Qué va a pasar</b><span>${names}</span><span>Irán a la papelera unos <b>${all}</b> correos, incluidos los avisos de cuenta, códigos y facturas.</span>`;
  mlChoose('Eliminar correos', '¿Qué correos quieres eliminar de estos sitios?', [
    {v:'publicidad', t:'Solo la publicidad (recomendado)', d:'Conserva los avisos de cuenta: seguridad, contraseñas, códigos, pedidos y facturas.'},
    {v:'todo', t:'Todos sus correos', d:'Todo lo que te ha enviado el sitio, en todas tus cuentas y carpetas.'}],
    (ML.st.settings || {}).deleteMode || 'publicidad', sum, 'Mover a la papelera', async mode => {
      mlBusy('Moviendo correos a la papelera…');
      const r = await mlDeleteDomains(domains, mode); closeModal();
      if (ML.st.settings) ML.st.settings.deleteMode = mode;
      modal('Correos eliminados', `<p><b>${r.moved}</b> correos movidos a la papelera.</p>${r.error ? `<div class="ml-w">${esc(r.error)}</div>` : ''}<p class="help">Las cifras de la lista se actualizan al «Escanear desde cero».</p>`, [{t:'Vale', c:'pri'}]);
      ML.inbox = null;
    });
}

/* ---------- sitios ---------- */
async function mlLoadSites(){
  try { ML.sites = await mlSites(); } catch (e) { ML.sites = {sites:[]}; }
  if (S.page === 'mailsites') mlRenderSites();
}
async function mlScanStart(full){
  if (!ML.st || !ML.st.unlocked) return;
  if (!(ML.st.accounts || []).length) { toast('Primero añade alguna cuenta de correo.'); showPage('mailacc'); return; }
  const go = async () => { const e = await mlScan(full); if (e) { toast(esc(e)); return; } ML.scan = {running:true, text:'Conectando…', frac:0}; mlRenderSites(); mlPollScan(); };
  if (full) modal('Escanear desde cero', '<p>Se borran los resultados guardados y se vuelve a analizar todo. Puede tardar unos minutos si tienes muchos correos.</p>', [{t:'Cancelar'}, {t:'Escanear desde cero', c:'pri', f:go}]);
  else go();
}
async function mlPollScan(){
  clearTimeout(ML.poll);
  let p; try { p = await mlScanPoll(); } catch (e) { return; }
  const was = ML.scan && ML.scan.running; ML.scan = p;
  if (p.running) { if (S.page === 'mailsites') { mlRenderScanBar(); ML.poll = setTimeout(mlPollScan, 700); } return; }
  if (was) { await mlLoadSites(); const s = ML.sites.sites;
    toast(`Escaneo terminado: ${s.length} remitentes, ${s.filter(x => x.kind.startsWith('Cuenta')).length} sitios con cuenta probable.`);
    if (p.errors.length) modal('Escaneo con errores', `<ul>${p.errors.map(e => `<li>${esc(e)}</li>`).join('')}</ul>`, [{t:'Vale', c:'pri'}]); }
  if (S.page === 'mailsites') mlRenderSites();
}
function mlRenderScanBar(){
  const b = $('#mlScanBar'); if (!b) { mlRenderSites(); return; }
  b.innerHTML = `<span class="cl-spin"></span><div><b>Escaneando…</b><small>${esc(ML.scan.text || '')}</small><span class="pst-bar" style="--c:var(--accent)"><i style="width:${Math.round((ML.scan.frac || 0) * 100)}%"></i></span></div><button class="btn sm" onclick="mlScanStop()">Detener</button>`;
}
const ML_FILTERS = [['all','Todos','var(--accent)'], ['acc','Con cuenta','var(--blue)'], ['promo','Publicidad','var(--amber)'], ['unsub','Con baja disponible','var(--green)'], ['done','Ya dados de baja','var(--green)'], ['people','Personas','var(--text-3)'], ['hidden','Ocultos','var(--text-3)']];
function mlSiteMatch(s, f){
  if (f === 'hidden') return s.hidden; if (s.hidden) return false;
  switch (f) {
    case 'all': return s.kind !== 'Persona';
    case 'acc': return s.kind.startsWith('Cuenta');
    case 'promo': return s.kind === 'Publicidad' || s.kind === 'Cuenta + publicidad';
    case 'unsub': return s.unsubPromo.length > 0 || s.unsubNotice.length > 0;
    case 'done': return !!s.state;
    case 'people': return s.kind === 'Persona';
  }
  return true;
}
function mlRenderSites(){
  const box = $('#mlBody-mailsites'); if (!box || !ML.st || !ML.st.unlocked) return;
  const bt = $('#mlScanBtn'); if (bt) bt.disabled = !!(ML.scan && ML.scan.running);
  if (!ML.sites) { box.innerHTML = mlWait('Cargando…'); return; }
  const all = ML.sites.sites, scanning = ML.scan && ML.scan.running;
  let head = '';
  if (scanning) head = `<div class="card ml-scan" id="mlScanBar"></div>`;
  else if (!ML.sites.scannedAt && !all.length) {
    box.innerHTML = `<div class="ml-center"><div class="card ml-lock"><span class="ml-lk"><i class="ic">${ic('search')}</i></span><b>Descubre dónde estás registrado</b><span>BlueShieldAA revisa quién te ha escrito (en todas tus cuentas, también en archivados y spam) y agrupa por sitio: dónde tienes cuenta, quién te manda publicidad y cómo darte de baja. Solo se leen las cabeceras; nada sale del equipo.</span><button class="btn pri" onclick="mlScanStart(false)">Escanear mis cuentas</button></div></div>`; return; }
  else if (ML.sites.stale) head = `<div class="ml-warn"><i class="ic">${ic('info')}</i><span>Hay resultados de una versión anterior. Pulsa <b>Escanear cuentas</b> una vez para separar la publicidad de los avisos de cuenta.</span></div>`;
  const vis = all.filter(s => !s.hidden), k = {
    all: vis.filter(s => s.kind !== 'Persona').length, acc: vis.filter(s => s.kind.startsWith('Cuenta')).length,
    promo: vis.filter(s => mlSiteMatch(s, 'promo')).length, unsub: vis.filter(s => mlSiteMatch(s, 'unsub')).length,
    done: vis.filter(s => s.state).length, people: vis.filter(s => s.kind === 'Persona').length, hidden: all.filter(s => s.hidden).length};
  const kpi = (f, t, em, c) => `<button class="tk ${ML.sf === f ? 'on' : ''}" style="--c:${c}" onclick="ML.sf='${f}';ML.more=0;mlRenderSites()"><small>${t}</small><b>${k[f]}</b><em>${em}</em></button>`;
  let l = all.filter(s => mlSiteMatch(s, ML.sf) && (!ML.sq || (s.domain + ' ' + s.names.join(' ') + ' ' + s.addresses.join(' ')).toLowerCase().includes(ML.sq)));
  const [sk, sd] = ML.sort, val = s => sk === 'domain' ? s.domain : sk === 'kind' ? s.kind : sk === 'last' ? s.last : sk === 'unsub' ? s.unsubLabel : sk === 'state' ? (s.state ? s.state.date : 0) : s.count;
  l.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * sd || b.count - a.count; });
  const lim = 400 + ML.more, shown = l.slice(0, lim), nsel = ML.ssel.size;
  const th = (key, t) => `<div class="ml-sh ${sk === key ? 'on' : ''}" onclick="mlSortBy('${key}')">${t}${sk === key ? (sd < 0 ? ' ↓' : ' ↑') : ''}</div>`;
  box.innerHTML = head + `<div class="ml-kpis">${kpi('all', 'Sitios', 'sin contar personas', 'var(--accent)')}${kpi('acc', 'Con cuenta', 'bienvenidas, códigos, pedidos…', 'var(--blue)')}${kpi('promo', 'Te mandan publicidad', 'boletines y ofertas', 'var(--amber)')}${kpi('unsub', 'Con baja disponible', 'un clic, email o web', 'var(--green)')}${kpi('done', 'Ya dados de baja', 'desde BlueShieldAA', 'var(--vio)')}</div>
    <div class="ml-fbar"><div class="tr-cats">${ML_FILTERS.slice(5).map(f => `<button class="tcat ${ML.sf === f[0] ? 'on' : ''}" style="--c:${f[2]}" onclick="ML.sf='${f[0]}';mlRenderSites()">${f[1]} <b>${k[f[0]]}</b></button>`).join('')}${ML.sf !== 'all' ? `<button class="tcat" style="--c:var(--accent)" onclick="ML.sf='all';mlRenderSites()">Ver todos</button>` : ''}</div>
      <span class="sp"></span><small class="ml-ls">${ML.sites.scannedAt ? 'Último escaneo: ' + mlDate(ML.sites.scannedAt, true) : ''}</small></div>
    ${nsel ? `<div class="ml-bulk sites"><b>${nsel} sitio${nsel === 1 ? '' : 's'}</b><button class="btn sm pri" onclick="mlUnsubSites([...ML.ssel])">Darme de baja</button><button class="btn sm danger" onclick="mlDeleteSites([...ML.ssel])"><i class="ic">${ic('trash')}</i>Eliminar sus correos</button><button class="btn sm" onclick="mlHideSel(${ML.sf !== 'hidden'})">${ML.sf === 'hidden' ? 'Volver a mostrar' : 'Ocultar'}</button><span class="sp"></span><button class="btn sm ghost" onclick="ML.ssel.clear();mlRenderSites()">Quitar selección</button></div>` : ''}
    <div class="card tr-table ml-table">
      <div class="trh"><div><input type="checkbox" title="Seleccionar todos" ${shown.length && shown.every(s => ML.ssel.has(s.domain)) ? 'checked' : ''} onchange="mlSelAll(this.checked)"></div>${th('domain', 'Sitio')}${th('kind', 'Tipo')}${th('count', 'Correos')}${th('last', 'Último')}${th('unsub', 'Baja de publicidad')}${th('state', 'Estado')}</div>
      ${shown.length ? shown.map(mlSiteRow).join('') : `<div class="hw-wait"><b>Nada que mostrar con este filtro</b></div>`}
      ${l.length > lim ? `<div class="ml-more"><button class="btn sm" onclick="ML.more+=400;mlRenderSites()">Mostrar más (${l.length - lim} más)</button></div>` : ''}
    </div>`;
  if (scanning) mlRenderScanBar();
}
function mlSortBy(k){ const [sk, sd] = ML.sort; ML.sort = [k, sk === k ? -sd : (k === 'domain' || k === 'kind' || k === 'unsub' ? 1 : -1)]; mlRenderSites(); }
function mlSelAll(on){ const l = [...document.querySelectorAll('.ml-table .trr')].map(r => r.dataset.d); l.forEach(d => on ? ML.ssel.add(d) : ML.ssel.delete(d)); mlRenderSites(); }
function mlSelSite(d, on){ on ? ML.ssel.add(d) : ML.ssel.delete(d); mlRenderSites(); }
async function mlHideSel(hide){ await mlHide([...ML.ssel], hide); ML.ssel.clear(); await mlLoadSites(); toast(hide ? 'Ocultados. Están en el filtro «Ocultos».' : 'Vuelven a mostrarse.'); }
function mlSiteRow(s){
  const st = s.state ? `<span class="tsv t-g"><i class="ic">${ic('check')}</i>${s.state.scope === 'todo' ? 'Baja total' : s.state.scope === 'publicidad' ? 'Sin publicidad' : 'Baja'}${s.state.method === 'web' ? ' (web)' : ''}</span><span class="tsv-d">${mlDate(s.state.date)}</span>` : '';
  const d = esc(s.domain);
  return `<div class="trr ${ML.open === s.domain ? 'open' : ''} ${s.state ? 'done' : ''}" data-d="${d}" onclick="mlToggle('${d}')">
    <div><input type="checkbox" ${ML.ssel.has(s.domain) ? 'checked' : ''} onclick="event.stopPropagation()" onchange="mlSelSite('${d}',this.checked)"></div>
    <div class="ml-site"><span class="ml-av sm" style="background:${mlColor(s.domain)}">${esc(mlInitial(s.domain))}</span><div class="td"><b>${d}</b><small>${esc(s.names.slice(0, 3).join(' · ') || s.addresses[0] || '')}</small></div></div>
    <div><span class="tsv t-${ML_KIND[s.kind] || 'n'}">${esc(s.kind)}</span></div>
    <div class="td"><b>${s.count}</b><small>${s.kind === 'Persona' ? (s.unread ? s.unread + ' sin leer' : '') : `${s.promo} publi · ${s.notices} avisos`}</small></div>
    <div class="th-d">${mlDate(s.last)}</div>
    <div>${s.unsubLabel ? `<span class="tsv t-${ML_HOW[s.unsubLabel] || 'g'}">${esc(s.unsubLabel)}</span>` : '<span class="th-na">—</span>'}</div>
    <div>${st}</div>
  </div>${ML.open === s.domain ? mlSiteDetail(s) : ''}`;
}
function mlToggle(d){ ML.open = ML.open === d ? null : d; mlRenderSites(); }
function mlSiteDetail(s){
  const u = (l, empty) => l.length ? l.map(x => `<span>${esc(x.account)}: <b>${esc(x.how)}</b></span>`).join('') : `<span class="th-mut">${empty}</span>`;
  const d = esc(s.domain);
  return `<div class="th-det ml-det">
    <div class="ml-dg">
      <div><h4>Últimos asuntos</h4>${s.subjects.map(x => `<div class="ml-subj"><time>${mlDate(x.t)}</time><span>${esc(x.s || '(sin asunto)')}</span></div>`).join('') || '<span class="th-mut">—</span>'}</div>
      <div class="th-kv"><span>Recibido en</span><b>${esc(s.accounts.join(', '))}</b><span>Remitentes</span><b>${esc(s.addresses.join(', '))}</b>
        <span>Primer correo</span><b>${mlDate(s.first)}</b><span>Publicidad</span><b>${s.promo} correos</b><span>Avisos de cuenta y compras</span><b>${s.notices} correos</b>
        <span>Baja de la publicidad</span><b class="ml-u">${u(s.unsubPromo, 'Sus boletines no traen enlace de baja estándar')}</b>
        <span>Baja de los avisos</span><b class="ml-u">${u(s.unsubNotice, 'No se pueden cortar (bien: te llegan siempre)')}</b>
        ${s.state ? `<span>Estado</span><b>${esc(s.state.detail)} · ${mlDate(s.state.date, true)}</b>` : ''}</div>
    </div>
    <div class="ml-acts">${s.unsubPromo.length || s.unsubNotice.length ? `<button class="btn sm pri" onclick="mlUnsubSites(['${d}'])">Darme de baja</button>` : ''}
      <button class="btn sm danger" onclick="mlDeleteSites(['${d}'])"><i class="ic">${ic('trash')}</i>Eliminar sus correos</button>
      <button class="btn sm" onclick="mlOpenURL('https://${d}')"><i class="ic">${ic('ext')}</i>Abrir la web</button>
      ${s.kind.startsWith('Cuenta') ? `<button class="btn sm" onclick="mlOpenURL('https://duckduckgo.com/?q=' + encodeURIComponent('cómo eliminar cuenta ${d}'))"><i class="ic">${ic('user')}</i>Cómo borrar mi cuenta</button>
      <button class="btn sm" onclick="showPage('leaks');setTimeout(()=>{const i=$('#lkMail');if(i){i.value='${esc((s.accounts[0] || ''))}';lkCheckMail();}},250)"><i class="ic">${ic('key')}</i>¿Mi correo está filtrado?</button>` : ''}
      <button class="btn sm ghost" onclick="mlHide(['${d}'], ${!s.hidden}).then(mlLoadSites)">${s.hidden ? 'Volver a mostrar' : 'Ocultar'}</button></div>
  </div>`;
}
async function mlExport(){ if (!ML.st || !ML.st.unlocked) return; const p = await mlExportCSV(); toast(p ? 'Lista exportada: ' + esc(p) : 'No se ha podido exportar.'); }

/* ---------- cuentas ---------- */
function mlRenderAcc(){
  const box = $('#mlBody-mailacc'); if (!box || !ML.st || !ML.st.unlocked) return;
  const accs = ML.st.accounts || [];
  box.innerHTML = `<div class="hw-scroll">
    <div class="card ac-note"><i class="ic">${ic('shield')}</i><div><b>Tus contraseñas no salen de este equipo</b><span>BlueShieldAA se conecta directamente a los servidores de tu correo (IMAP y SMTP con cifrado). Gmail y casi todos los proveedores piden una <b>contraseña de aplicación</b>, no tu contraseña normal. Outlook/Hotmail usa el <b>inicio de sesión oficial de Microsoft</b>: tu contraseña la escribes en su página, aquí solo se guarda el permiso. Todo queda cifrado con tu contraseña maestra.</span></div></div>
    ${accs.length ? `<div class="ac-grid">${accs.map(mlAccCard).join('')}</div>` : ''}
    ${ML.form ? mlFormHTML() : `<div class="card ac-add ml-addc"><b>${accs.length ? 'Añadir otra cuenta' : 'Añade tu primera cuenta'}</b><span>Gmail, Outlook/Hotmail o cualquier correo con IMAP (Yahoo, iCloud, GMX, el de tu dominio…).</span><div class="ml-prov">${Object.entries(ML_PROV).map(([k, p]) => `<button onclick="mlNewForm('${k}')"><span class="ac-av" style="background:${p[0]}">${p[1]}</span>${p[2]}</button>`).join('')}</div></div>`}
    ${mlMsCard()}
  </div>`;
  if (ML.form) mlFormWire();
}
function mlAccCard(a){
  const p = ML_PROV[a.provider] || ML_PROV.imap, ms = a.auth === 'oauth_ms';
  return `<div class="card ac-c"><div class="ac-h"><span class="ac-av" style="background:${p[0]}">${p[1]}</span><div><b>${esc(a.email)}</b><small>${p[2]} · ${esc(a.imapHost)}</small></div></div>
    <div class="ac-src"><span>${ms ? (a.signedIn ? 'Sesión de Microsoft iniciada' : 'Falta iniciar sesión en Microsoft') : 'Contraseña de aplicación'}</span>${a.smtpHost ? '<span>Puede enviar</span>' : ''}</div>
    <div class="ml-err" id="mlAccMsg-${esc(a.id)}"></div>
    <div class="ac-f"><button class="btn sm" onclick="mlTest('${esc(a.id)}')"><i class="ic">${ic('check')}</i>Probar conexión</button>
      ${ms ? `<button class="btn sm ${a.signedIn ? '' : 'pri'}" onclick="mlRelogin('${esc(a.id)}')"><i class="ic">${ic('user')}</i>${a.signedIn ? 'Volver a iniciar sesión' : 'Iniciar sesión'}</button>` : ''}
      <button class="btn sm ghost" onclick="mlEditForm('${esc(a.id)}')">Editar</button><span class="sp"></span>
      <button class="btn sm ghost" onclick="mlRemoveDlg('${esc(a.id)}')" title="Quitar de BlueShieldAA">Quitar</button></div></div>`;
}
const ML_HELP = {
  gmail:`Google no acepta tu contraseña normal: crea una <b>contraseña de aplicación</b> (16 letras). Necesitas tener activada la <b>verificación en dos pasos</b>. Si esa página no aparece, tu cuenta tiene «Protección avanzada» o es del trabajo o del centro de estudios.`,
  outlook:`Microsoft ya no admite contraseñas por IMAP (desde septiembre de 2024): al guardar se abrirá su página oficial para que inicies sesión y aceptes que BlueShieldAA lea y envíe correo. Necesitas haber puesto antes el <b>ID de aplicación</b> (más abajo).`,
  imap:`Escribe el correo y, para Yahoo, iCloud, GMX, AOL, Yandex y Zoho, los servidores se rellenan solos. Casi todos piden una <b>contraseña de aplicación</b>, que se crea en la configuración de seguridad de su web.`};
function mlNewForm(p){ ML.form = {provider:p, email:'', password:'', imapHost:'', imapPort:993, smtpHost:'', smtpPort:465, smtpMode:'ssl'}; mlRenderAcc(); setTimeout(() => { const i = $('#mfEmail'); if (i) i.focus(); }, 50); }
function mlEditForm(id){ const a = ML.st.accounts.find(x => x.id === id); ML.form = {...a, password:''}; mlRenderAcc(); }
function mlFormHTML(){
  const f = ML.form, p = f.provider, edit = !!f.id;
  return `<div class="card ml-form"><div class="ml-fh"><b>${edit ? 'Editar ' + esc(f.email) : 'Nueva cuenta'}</b>
      ${edit ? '' : `<div class="seg">${Object.entries(ML_PROV).map(([k, x]) => `<button class="${p === k ? 'on' : ''}" onclick="ML.form.provider='${k}';mlFormRead();mlRenderAcc()">${x[2]}</button>`).join('')}</div>`}</div>
    <div class="ml-help"><i class="ic">${ic('info')}</i><span>${ML_HELP[p]}</span></div>
    <div class="field ml-fg"><div><label>Dirección de correo</label><input id="mfEmail" placeholder="tucorreo@${p === 'gmail' ? 'gmail.com' : p === 'outlook' ? 'outlook.es' : 'ejemplo.com'}" ${edit ? 'disabled' : ''}></div>
      ${p !== 'outlook' ? `<div><label>Contraseña de aplicación${edit ? ' (vacía = no cambiar)' : ''}</label><input id="mfPw" type="password" placeholder="${p === 'gmail' ? 'xxxx xxxx xxxx xxxx' : ''}"></div>` : ''}</div>
    ${p === 'gmail' ? `<button class="btn sm ghost" onclick="mlOpenURL('https://myaccount.google.com/apppasswords')"><i class="ic">${ic('ext')}</i>Crear la contraseña de aplicación en Google</button>` : ''}
    ${p === 'imap' ? `<div class="field ml-srv"><div><label>Servidor IMAP</label><input id="mfIH" placeholder="imap.ejemplo.com"></div><div><label>Puerto</label><input id="mfIP"></div>
      <div><label>Servidor SMTP (para enviar)</label><input id="mfSH" placeholder="smtp.ejemplo.com"></div><div><label>Puerto</label><input id="mfSP"></div>
      <div><label>Cifrado SMTP</label><select class="ml-sel" id="mfSM"><option value="ssl">SSL/TLS (465)</option><option value="starttls">STARTTLS (587)</option></select></div></div>` : ''}
    <div class="ml-err" id="mfErr"></div>
    <div class="ml-acts"><button class="btn pri" id="mfSave" onclick="mlFormSave()">${p === 'outlook' && !edit ? 'Guardar e iniciar sesión' : 'Guardar y probar'}</button><button class="btn" onclick="ML.form=null;mlRenderAcc()">Cancelar</button></div></div>`;
}
function mlFormWire(){
  const f = ML.form, set = (id, v) => { const e = $(id); if (e) e.value = v ?? ''; };
  set('#mfEmail', f.email); set('#mfPw', f.password); set('#mfIH', f.imapHost); set('#mfIP', f.imapPort); set('#mfSH', f.smtpHost); set('#mfSP', f.smtpPort); set('#mfSM', f.smtpMode || 'ssl');
  const e = $('#mfEmail'); if (e && f.provider === 'imap') e.onblur = async () => { if ($('#mfIH').value) return; const k = await mlKnownServer(e.value); if (k.imapHost) { set('#mfIH', k.imapHost); set('#mfIP', k.imapPort); set('#mfSH', k.smtpHost); set('#mfSP', k.smtpPort); set('#mfSM', k.smtpMode); } };
}
function mlFormRead(){
  const f = ML.form, g = id => { const e = $(id); return e ? e.value : undefined; };
  if (g('#mfEmail') !== undefined) f.email = g('#mfEmail').trim(); if (g('#mfPw') !== undefined) f.password = g('#mfPw');
  if (g('#mfIH') !== undefined) { f.imapHost = g('#mfIH').trim(); f.imapPort = +g('#mfIP') || 993; f.smtpHost = g('#mfSH').trim(); f.smtpPort = +g('#mfSP') || 465; f.smtpMode = g('#mfSM'); }
}
async function mlFormSave(){
  mlFormRead(); const f = ML.form, err = $('#mfErr');
  if (f.provider === 'outlook' && !ML.st.msClientId) { err.textContent = 'Antes pon el ID de aplicación de Microsoft (en el cuadro de abajo).'; return; }
  $('#mfSave').disabled = true; err.innerHTML = '<span class="cl-spin"></span>';
  const r = await mlSaveAccount({id:f.id || '', provider:f.provider, email:f.email, password:f.password || '', imapHost:f.imapHost || '', imapPort:+f.imapPort || 0, smtpHost:f.smtpHost || '', smtpPort:+f.smtpPort || 0, smtpMode:f.smtpMode || 'ssl'});
  if (r.error) { $('#mfSave').disabled = false; err.textContent = r.error; return; }
  ML.st.accounts = r.accounts; ML.form = null; ML.inbox = null; mlRenderAcc();
  if (r.auth === 'oauth_ms' && !f.id) { await mlRelogin(r.id); return; }
  mlTest(r.id);
}
async function mlTest(id){
  const m = $('#mlAccMsg-' + id); if (m) { m.className = 'ml-err'; m.innerHTML = '<span class="cl-spin"></span> Conectando…'; }
  const r = await mlTestAccount(id); const el = $('#mlAccMsg-' + id); if (!el) return;
  if (r.error) { el.className = 'ml-err'; el.innerHTML = esc(r.error) + (r.relogin ? ` <button class="btn sm" onclick="mlRelogin('${id}')">Iniciar sesión</button>` : ''); }
  else { el.className = 'ml-ok'; el.textContent = `✔ Conexión correcta (${r.folders} carpetas).`; }
}
async function mlRelogin(id){
  const a = (ML.st.accounts || []).find(x => x.id === id);
  modal('Inicia sesión en Microsoft', `<p>Se ha abierto la página de Microsoft en tu navegador para <b>${esc(a ? a.email : '')}</b>.</p><p>Inicia sesión y acepta que BlueShieldAA lea y envíe tu correo. Cuando termines, vuelve aquí.</p>${mlWait('Esperando a que inicies sesión…')}`, [{t:'Cancelar'}]);
  const e = await mlMSLogin(id);
  closeModal();
  ML.st = await mlStatus();
  if (e) { modal('No se ha podido iniciar sesión', `<p>${esc(e)}</p><p class="help">Comprueba que el ID de aplicación es correcto y que en Azure añadiste la URI de redirección <code>http://localhost</code> como «Cliente público/nativo (móvil y escritorio)».</p>`, [{t:'Vale', c:'pri'}]); if (S.page === 'mailacc') mlRenderAcc(); return; }
  toast('Sesión de Microsoft iniciada.'); ML.inbox = null;
  if (S.page === 'mailacc') { mlRenderAcc(); mlTest(id); } else mlInit(S.page);
}
function mlRemoveDlg(id){
  const a = ML.st.accounts.find(x => x.id === id);
  modal('Quitar la cuenta', `<p>¿Quitar <b>${esc(a.email)}</b> de BlueShieldAA?</p><p class="help">No se borra nada de tu buzón: solo se olvidan aquí la contraseña y los resultados del escaneo.${a.auth === 'oauth_ms' ? ' Para retirar del todo el permiso, entra en account.live.com/consent/Manage.' : a.provider === 'gmail' ? ' Para retirar del todo el acceso, borra la contraseña de aplicación en tu cuenta de Google.' : ''}</p>`,
    [{t:'Cancelar'}, {t:'Quitar', c:'danger-pri', f:async () => { ML.st.accounts = await mlRemoveAccount(id); ML.inbox = null; ML.sites = null; mlRenderAcc(); }}]);
}
function mlMsCard(){
  const cid = ML.st.msClientId || '', need = (ML.st.accounts || []).some(a => a.auth === 'oauth_ms');
  return `<details class="card ml-ms" ${!cid ? 'open' : ''}><summary><span class="hw-ci" style="--c:#0078d4"><i class="ic">${ic('key')}</i></span><b>Outlook / Hotmail: ID de aplicación de Microsoft</b><span class="sp"></span>${cid ? '<span class="tsv t-g">Configurado</span>' : `<span class="tsv t-${need ? 'a' : 'n'}">Sin configurar</span>`}</summary>
    <p class="help">Microsoft exige que cada programa se registre (gratis, una sola vez) para dejarle leer el correo. Así lo haces:</p>
    <ol class="ml-steps"><li>Entra en <a onclick="mlOpenURL('https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade')">entra.microsoft.com</a> con tu cuenta de Microsoft (si te pide crear un directorio o una cuenta gratuita de Azure, hazlo: no se paga nada).</li>
      <li><b>Registros de aplicaciones → Nuevo registro</b>. Nombre: <code>BlueShieldAA Correo</code>. Tipos de cuenta: <b>«Cuentas en cualquier directorio organizativo y cuentas de Microsoft personales»</b>.</li>
      <li>URI de redirección: elige <b>«Cliente público/nativo (móvil y escritorio)»</b> y escribe <code>http://localhost</code>. Pulsa <b>Registrar</b>.</li>
      <li>Copia el <b>Id. de aplicación (cliente)</b> y pégalo aquí:</li></ol>
    <div class="listin field"><input id="mlCid" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" value="${esc(cid)}"><button class="btn pri" onclick="mlSaveCid()">Guardar</button></div>
    <div class="ml-err" id="mlCidErr"></div></details>`;
}
async function mlSaveCid(){ const v = $('#mlCid').value.trim(); const e = await mlSetClientID(v); if (e) { $('#mlCidErr').textContent = e; return; } ML.st.msClientId = v; toast('ID de aplicación guardado.'); mlRenderAcc(); }

/* ====================== Mis cuentas ====================== */""")
