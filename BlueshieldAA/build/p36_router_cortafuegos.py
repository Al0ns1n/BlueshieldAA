# 5.0.0: «Router y Wi-Fi» (auditoría del router, solo lectura) y «Cortafuegos» (programas que se
# conectan, bloquear/permitir, modo escudo y cortar Internet).

rep("{id:'netgrp', t:'Red', i:'net', sub:[['net','Exposición'],['traffic','Tráfico en vivo']]},",
    "{id:'netgrp', t:'Red', i:'net', sub:[['net','Exposición'],['traffic','Tráfico en vivo'],['router','Router y Wi-Fi'],['fw','Cortafuegos']]},")
rep("const TITLES = {mail:'Bandeja de correo',", "const TITLES = {router:'Router y Wi-Fi', fw:'Cortafuegos', mail:'Bandeja de correo',")
rep("const SUBS = {mail:", "const SUBS = {router:'Revisa tu router y tu Wi-Fi como lo haría un auditor: cifrado, puertos abiertos, UPnP, DNS, fallos conocidos de la marca y qué aparatos hay en tu red. Solo mira: no cambia nada ni prueba contraseñas.', fw:'Qué programas se conectan a Internet, con aviso cuando uno lo hace por primera vez. Bloquéalos con un clic, cierra la puerta a conexiones de fuera o corta Internet entero si algo va mal.', mail:")
rep("  if (p === 'threats') thInit(); else thStop();", "  if (p === 'threats') thInit(); else thStop();\n  if (p === 'router') rtInit();\n  if (p === 'fw') fwInit(); else fwStop();")

rep('  <div class="page fill" id="p-threats">', r'''  <div class="page fill" id="p-router">
    <div class="phead"><div class="grow"><h1>Router y Wi-Fi</h1><div class="sub">${SUBS.router}</div></div>
      <label class="lsearch" style="max-width:240px"><i class="ic">${ic('search')}</i><input id="rtq" placeholder="Aparato, IP, MAC, marca…" autocomplete="off" oninput="RT.q=this.value.toLowerCase().trim();rtDevices()"></label>
      <label class="rt-chk" title="Manda un paquete vacío a cada IP de tu red para que Windows vea todos los aparatos. No se conecta a ninguno."><input type="checkbox" id="rtAll" checked> Buscar todos los aparatos</label>
      <button class="btn pri" id="rtBtn" onclick="rtRun()"><i class="ic">${ic('shield')}</i>Auditar ahora</button></div>
    <div class="tr-scroll" id="rtBox"></div>
  </div>
  <div class="page fill" id="p-fw">
    <div class="phead"><div class="grow"><h1>Cortafuegos</h1><div class="sub">${SUBS.fw}</div></div>
      <label class="lsearch" style="max-width:300px"><i class="ic">${ic('search')}</i><input id="fwq" placeholder="Programa, web, IP, país, empresa…" autocomplete="off" oninput="FW.q=this.value.toLowerCase().trim();fwTable()"></label>
      <div class="seg" id="fwView"><button data-v="app" class="on" onclick="fwSetView('app')">Por programa</button><button data-v="dest" onclick="fwSetView('dest')">Por destino</button></div>
      <button class="btn sm" onclick="fwLoad()"><i class="ic">${ic('refresh')}</i>Actualizar</button></div>
    <div class="tr-scroll" id="fwScroll">
      <div class="tr-top">
        <div class="card tr-chart">
          <div class="tr-ch"><div><b>Programas conectados a Internet</b><small>últimos 10 minutos · mientras BlueShieldAA está abierto</small></div><div class="tr-leg" id="fwLeg"></div></div>
          <div class="tr-cv"><canvas id="fwCanvas"></canvas></div>
        </div>
        <div class="card tr-side">
          <div class="tr-kpis" id="fwKpis"></div>
          <div class="tr-dest"><small>Países (según el registro de cada IP)</small><div class="tr-stack" id="fwStack"></div><div class="tr-sleg" id="fwStackLeg"></div></div>
        </div>
      </div>
      <div id="fwStatus"></div>
      <div class="tr-filters" id="fwFilters"></div>
      <div class="card tr-table"><div id="fwList"></div></div>
      <p class="help fw-help">Se apunta mientras BlueShieldAA está abierto. Bloquear crea reglas en el cortafuegos de Windows (grupo «BlueShieldAA»); desbloquear las quita. Lo que filtra es Windows, a nivel de todo el equipo.</p>
    </div>
  </div>
  <div class="page fill" id="p-threats">''')

rep("/* ---------- analizador de remitente ---------- */", r"""/* ---------- router y Wi-Fi ---------- */
const RT = {d:null, busy:false, q:'', open:{}, sel:null};
const RT_ST = {ok:['g','check','Bien'], warn:['a','alert','Mejorable'], bad:['r','alert','Peligro'], info:['n','info','Info']};
const CCN = {ES:'España', US:'Estados Unidos', IE:'Irlanda', NL:'Países Bajos', DE:'Alemania', FR:'Francia', GB:'Reino Unido', SE:'Suecia', FI:'Finlandia', CH:'Suiza', IT:'Italia', PT:'Portugal', BE:'Bélgica', LU:'Luxemburgo', AT:'Austria', PL:'Polonia', CZ:'Chequia', RO:'Rumanía', RU:'Rusia', UA:'Ucrania', CN:'China', HK:'Hong Kong', JP:'Japón', KR:'Corea del Sur', SG:'Singapur', IN:'India', BR:'Brasil', CA:'Canadá', AU:'Australia', TR:'Turquía', IL:'Israel', AE:'Emiratos', ZA:'Sudáfrica', MX:'México', AR:'Argentina', DK:'Dinamarca', NO:'Noruega', IR:'Irán', KP:'Corea del Norte', BG:'Bulgaria', HU:'Hungría', GR:'Grecia', TW:'Taiwán'};
const ccName = c => CCN[c] || c || '¿?';
const flag = c => c && c.length === 2 ? `<span class="ccb" title="${esc(ccName(c))}">${esc(c.toUpperCase())}</span>` : '';
async function rtInit(){ if (!RT.d) { try { RT.d = await caRouterLast(); } catch (e) {} } rtDraw(); }
async function rtRun(){
  if (RT.busy) return; RT.busy = true; const b = $('#rtBtn'); if (b) { b.disabled = true; b.innerHTML = '<span class="cl-spin"></span>Auditando…'; }
  rtDraw();
  let r = null; try { r = await caRouterAudit(!!($('#rtAll') || {}).checked); } catch (e) { r = {err: String(e)}; }
  RT.busy = false; RT.d = r; if (b) { b.disabled = false; b.innerHTML = `<i class="ic">${ic('shield')}</i>Auditar ahora`; }
  rtDraw();
}
function rtDevName(d){ return d.alias || d.name || (d.kind === 'router' ? 'Router' : d.kind === 'este equipo' ? 'Este equipo' : d.vendor ? 'Aparato ' + d.vendor.split(/[ ,]/)[0] : d.random ? 'Móvil o tablet' : 'Aparato sin nombre'); }
function rtDraw(){
  const box = $('#rtBox'); if (!box) return; const a = RT.d;
  if (RT.busy) { box.innerHTML = `<div class="card rt-wait"><span class="cl-spin"></span><div><b>Revisando tu red…</b><span>Wi-Fi, puertos del router, UPnP, DNS, tu IP en Internet y los aparatos conectados. Unos 20-30 segundos. Solo se mira: no se cambia nada.</span></div></div>`; return; }
  if (!a) { box.innerHTML = `<div class="card rt-intro"><div class="rt-ii"><i class="ic">${ic('net')}</i></div><div><h3>Audita tu router y tu red en medio minuto</h3>
    <ul class="sb-points"><li><b>Wi-Fi:</b> si tu red usa WPA3, WPA2 o algo inseguro como WEP o abierta.</li><li><b>Router:</b> fabricante, puertos de administración abiertos (Telnet, FTP, web sin cifrar…) y fallos muy explotados de esa marca.</li><li><b>UPnP:</b> si los programas pueden abrir puertos en el router sin preguntarte, y cuáles han abierto.</li><li><b>Internet:</b> tu IP pública, de qué operadora es y desde qué país sales.</li><li><b>Aparatos:</b> quién está conectado a tu red, de qué marca es y quién es nuevo. Les puedes poner nombre.</li></ul>
    <p class="help">Solo lee. No cambia la configuración del router, no prueba contraseñas y no se conecta a los demás aparatos.</p>
    <button class="btn pri" onclick="rtRun()"><i class="ic">${ic('shield')}</i>Auditar ahora</button></div></div>`; return; }
  if (a.err) { box.innerHTML = `<div class="card rt-intro"><div><h3>No se ha podido auditar</h3><p>${esc(a.err)}</p></div></div>`; return; }
  const nBad = a.checks.filter(c => c.status === 'bad').length, nWarn = a.checks.filter(c => c.status === 'warn').length;
  const gc = {A:'var(--green)', B:'var(--green)', C:'var(--amber)', D:'var(--red)', F:'var(--red)'}[a.grade] || 'var(--text-4)';
  const k = (label, v, hint, col, on) => `<button class="tk" style="--c:${col}" onclick="${on}"><small>${label}</small><b>${v}</b><em>${hint}</em></button>`;
  const nNew = a.devices.filter(d => d.new).length, w = a.wifi || {};
  box.innerHTML = `<div class="tr-top">
      <div class="card tr-chart rt-mapc"><div class="tr-ch"><div><b>Tu red</b><small>pulsa en cualquier elemento para ver sus detalles</small></div><div class="tr-leg"><span class="rt-gb" style="--c:${gc}">${esc(a.grade)}</span><span class="rt-gs"><b>${a.score}/100</b><small>auditado ${mlDate(a.when, true)}</small></span></div></div>
        <div class="rt-map" id="rtMap">${rtMapSVG(a)}</div></div>
      <div class="card tr-side"><div class="tr-kpis">
        ${k('Nota', a.grade, `${a.score}/100`, gc, "rtScroll('rtChecks')")}
        ${k('A revisar', nBad + nWarn, nBad ? `${nBad} grave${nBad === 1 ? '' : 's'}` : 'nada grave', nBad ? 'var(--red)' : nWarn ? 'var(--amber)' : 'var(--green)', "rtScroll('rtChecks')")}
        ${k('Aparatos', a.devices.length, nNew ? `${nNew} nuevo${nNew === 1 ? '' : 's'}` : 'ninguno nuevo', nNew ? 'var(--amber)' : 'var(--accent)', "rtScroll('rtDevs')")}
        ${k('Puertos', a.ports.length + a.mappings.length, `${a.mappings.length} por UPnP`, a.mappings.length ? 'var(--amber)' : 'var(--vio)', "rtScroll('rtPorts')")}</div>
        <div class="rt-wifi" onclick="rtDetail('wifi')"><small>Wi-Fi</small>${w.connected ? `<b>${esc(w.ssid || '(oculta)')}</b><span class="tsv t-${w.authCode >= 6 && w.authCode !== 3 && w.authCode !== 4 ? 'g' : 'r'}">${esc(w.auth || '')}</span><em>${esc(w.band || '')}${w.channel ? ' · canal ' + w.channel : ''} · señal ${w.signal} %</em>` : '<em>Conectado por cable (o Windows no deja leer la Wi-Fi: activa la Ubicación en Windows 11).</em>'}</div></div>
    </div>
    <div class="card tr-table" id="rtChecks"><div class="rt-th"><b>Qué hay que revisar</b><small>${nBad + nWarn ? `${nBad + nWarn} punto${nBad + nWarn === 1 ? '' : 's'} a mejorar` : 'todo en orden'} · pulsa para ver qué hacer</small></div>
      ${a.checks.map((c, i) => { const x = RT_ST[c.status] || RT_ST.info, open = RT.open['c' + i]; return `<div class="trg ${c.status === 'bad' ? 'risk r' : c.status === 'warn' ? 'risk a' : ''} ${open ? 'open' : ''}">
        <div class="trg-h" onclick="RT.open['c${i}']=${!open};rtDraw()"><i class="ic chev">${ic('chev')}</i><span class="tsv t-${x[0]} rt-st"><i class="ic">${ic(x[1])}</i>${x[2]}</span><div class="trg-n"><b>${esc(c.title)}</b><small>${esc(c.detail)}</small></div></div>
        ${open ? `<div class="trg-b rt-cb">${c.fix ? `<div class="rt-fixb"><i class="ic">${ic('bolt')}</i><div><b>Qué hacer</b><span>${esc(c.fix)}</span></div></div>` : '<p class="help">Nada que hacer: es información.</p>'}${a.adminUrl && c.fix ? `<button class="btn sm" onclick="caOpenURL('${esc(a.adminUrl)}')"><i class="ic">${ic('ext')}</i>Abrir la administración del router</button>` : ''}</div>` : ''}</div>`; }).join('')}</div>
    <div class="rt-two" id="rtPorts">
      <div class="card tr-table"><div class="rt-th"><b>Puertos abiertos en el router</b><small>${a.ports.length} abiertos para tu red</small></div>${a.ports.length ? a.ports.map(p => { const x = RT_ST[p.risk] || RT_ST.info, open = RT.open['p' + p.port]; const web = [80, 443, 8080, 8443].includes(p.port); return `<div class="trg ${open ? 'open' : ''}"><div class="trg-h" onclick="RT.open['p${p.port}']=${!open};rtDraw()"><i class="ic chev">${ic('chev')}</i><span class="rt-port">${p.port}</span><div class="trg-n"><b>${esc(p.name)}</b><small>${esc(p.note)}</small></div><span class="tsv t-${x[0]}">${x[2]}</span></div>
        ${open ? `<div class="trg-b rt-cb"><p>${esc(RT_PORT_WHY[p.port] || p.note)}</p>${web ? `<button class="btn sm" onclick="caOpenURL('${p.port === 443 || p.port === 8443 ? 'https' : 'http'}://${esc(a.gateway)}${[80, 443].includes(p.port) ? '' : ':' + p.port}/')"><i class="ic">${ic('ext')}</i>Abrir en el navegador</button>` : ''}</div>` : ''}</div>`; }).join('') : '<div class="empty">El router no tiene abiertos los puertos típicos.</div>'}</div>
      <div class="card tr-table"><div class="rt-th"><b>Puertos abiertos por UPnP</b><small>${a.upnp ? 'UPnP activado' : 'UPnP desactivado'}</small></div>${a.mappings.length ? a.mappings.map(m => { const dv = a.devices.find(d => d.ip === m.internal); return `<div class="trg"><div class="trg-h" onclick="${dv ? `rtDetail('dev','${esc(dv.ip)}')` : ''}"><span class="rt-port">${m.ext}</span><div class="trg-n"><b>${esc(m.desc || 'Sin descripción')}</b><small>${esc(m.proto)} · de Internet → ${esc(dv ? rtDevName(dv) : m.internal)} (${esc(m.internal)}:${m.intPort})</small></div>${m.mine ? '<span class="tsv t-b">este equipo</span>' : ''}${m.enabled ? '' : '<span class="tsv t-n">desactivado</span>'}</div></div>`; }).join('') : `<div class="empty">${a.upnp ? 'Ningún programa ha abierto puertos ahora mismo.' : 'Con UPnP desactivado, los programas no pueden abrir puertos.'}</div>`}</div>
    </div>
    <div class="card tr-table" id="rtDevs"><div class="rt-th"><b>Aparatos en tu red</b><small>${a.devices.length} · pulsa para ver detalles o ponerle nombre</small></div><div id="rtDevList"></div></div>`;
  rtDevices();
}
const RT_PORT_WHY = {21:'FTP sirve para compartir archivos (normalmente un disco USB en el router). Todo va sin cifrar: usuario, contraseña y archivos. Si no lo usas, desactívalo en «USB» o «Almacenamiento».', 22:'SSH es la consola de administración cifrada. Es seguro si tiene una contraseña fuerte y no está abierto a Internet.', 23:'Telnet es la consola de administración SIN cifrar. Es la puerta por la que entran botnets como Mirai probando contraseñas de fábrica. Desactívalo.', 53:'El router hace de DNS para tu red: traduce nombres de webs a direcciones. Es lo normal.', 80:'La página de administración del router, sin cifrar. Si el router permite HTTPS, úsalo.', 443:'La página de administración del router, cifrada. Lo correcto.', 445:'Un disco compartido (SMB) en el router. Que tenga contraseña.', 139:'Compartir archivos antiguo (NetBIOS/SMBv1). Mejor desactivarlo.', 1900:'UPnP deja que los programas abran puertos en el router. Cómodo para juegos y consolas, pero el malware también puede usarlo.', 7547:'TR-069: tu operadora gestiona el router a distancia (actualizaciones, configuración). Normal en routers de operadora.', 8291:'Winbox, la administración de MikroTik. Que no esté abierta a Internet.', 554:'RTSP: vídeo de cámaras o grabadores.', 5000:'Un servicio web o UPnP del router.', 8080:'Otra página web del router.', 8443:'Otra página web cifrada del router.', 49152:'Servicio UPnP del router.'};
function rtScroll(id){ const e = $('#' + id); if (e) e.scrollIntoView({behavior:'smooth', block:'start'}); }
// iconos propios del mapa (trazo, 24×24)
const RT_GLYPH = {
  inet:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.8 3.9 5.8 3.9 9s-1.3 6.2-3.9 9c-2.6-2.8-3.9-5.8-3.9-9S9.4 5.8 12 3z"/>',
  router:'<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 13V9M17 13V9"/><path d="M9.5 6.5a4 4 0 0 1 5 0M7.6 4.4a7 7 0 0 1 8.8 0"/><circle cx="7" cy="16.5" r=".9" fill="currentColor"/><circle cx="10.5" cy="16.5" r=".9" fill="currentColor"/>',
  pc:'<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  laptop:'<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.5 18.5h19l-1.5-3.5h-16z"/>',
  phone:'<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  tablet:'<rect x="4.5" y="2.5" width="15" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  tv:'<rect x="2.5" y="4.5" width="19" height="12" rx="2"/><path d="M8 20.5h8M12 16.5v4"/>',
  console:'<path d="M7 8h10a4 4 0 0 1 3.9 4.8l-.9 4.2a2.4 2.4 0 0 1-4.1 1.1L14 16h-4l-1.9 2.1A2.4 2.4 0 0 1 4 17l-.9-4.2A4 4 0 0 1 7 8z"/><path d="M8 11v3M6.5 12.5h3"/><circle cx="15.5" cy="11.5" r=".8" fill="currentColor"/><circle cx="17" cy="13.5" r=".8" fill="currentColor"/>',
  printer:'<path d="M7 8V3h10v5"/><rect x="3" y="8" width="18" height="9" rx="2"/><path d="M7 14h10v7H7z"/>',
  speaker:'<rect x="6" y="2.5" width="12" height="19" rx="3"/><circle cx="12" cy="14" r="3.5"/><circle cx="12" cy="6.5" r="1"/>',
  camera:'<rect x="3" y="7" width="13" height="10" rx="2"/><path d="m16 10.5 5-3v9l-5-3z"/>',
  iot:'<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  device:'<rect x="4" y="5" width="16" height="14" rx="3"/><path d="M8 15h8"/>'
};
function rtKind(d){
  const v = ((d.vendor || '') + ' ' + (d.name || '') + ' ' + (d.alias || '')).toLowerCase();
  if (d.kind === 'router') return 'router';
  if (d.kind === 'este equipo') return /laptop|portatil|portátil|notebook|book/.test(v) ? 'laptop' : 'pc';
  if (/xbox|playstation|ps4|ps5|nintendo|switch|sony interactive/.test(v)) return 'console';
  if (/ipad|tablet|tab\b/.test(v)) return 'tablet';
  if (/iphone|galaxy|android|pixel|redmi|xiaomi|oppo|oneplus|realme|vivo|honor|motorola|huawei|móvil|movil/.test(v) || d.random) return 'phone';
  if (/\btv\b|webos|tizen|bravia|roku|chromecast|fire ?tv|hisense|tcl|vizio|philips|panasonic|sharp|lg electronics|smart ?tv/.test(v)) return 'tv';
  if (/hewlett|\bhp\b|epson|canon|brother|kyocera|lexmark|xerox|printer|impresora/.test(v)) return 'printer';
  if (/sonos|echo|alexa|amazon|google home|nest|bose|homepod/.test(v)) return 'speaker';
  if (/hikvision|dahua|ezviz|reolink|wyze|arlo|camera|cámara|camara|ring\b/.test(v)) return 'camera';
  if (/espressif|tuya|shelly|sonoff|meross|broadlink|ezviz|xiaomi.*plug|smart plug|enchufe/.test(v)) return 'iot';
  if (/apple/.test(v)) return 'phone';
  if (/intel|realtek|dell|lenovo|asus|acer|msi|micro-star|gigabyte|microsoft/.test(v)) return 'pc';
  return 'device';
}
function rtDevIcon(d){ return {router:'net', pc:'pc', laptop:'pc', phone:'bell', tablet:'bell', tv:'chart', console:'target', printer:'file', speaker:'bell', camera:'target', iot:'box', device:'box'}[rtKind(d)] || 'box'; }
function rtGlyph(k, size){ return `<svg viewBox="0 0 24 24" width="${size}" height="${size}" class="rt-gl">${RT_GLYPH[k] || RT_GLYPH.device}</svg>`; }
function rtMapSVG(a){
  // de izquierda a derecha: Internet → router → aparatos (en abanico)
  const devs = a.devices.filter(d => d.kind !== 'router');
  const n = Math.max(devs.length, 1), rowH = 70, W = 820, H = Math.max(250, n * rowH + 40), cy = H / 2;
  const ix = 86, rx = 330, dx = 580;
  const dy = i => devs.length === 1 ? cy : 20 + rowH / 2 + i * rowH + (H - 40 - n * rowH) / 2;
  const trunc = (t, m) => t.length > m ? t.slice(0, m - 1) + '…' : t;
  const node = (x, y, k, t, sub, cls, on, r = 30) => `<g class="rt-n ${cls}" transform="translate(${x} ${y})" onclick="${on}">
      <circle class="rt-halo" r="${r + 9}"/><circle class="rt-bg" r="${r}"/><g transform="translate(${-r * .48} ${-r * .48})" class="rt-ni">${rtGlyph(k, r * .96)}</g>
      ${cls.includes('nw') ? `<circle class="rt-nb" cx="${r * .72}" cy="${-r * .72}" r="7"/>` : ''}${cls.includes('me') ? `<circle class="rt-me" cx="${r * .72}" cy="${-r * .72}" r="7"/>` : ''}
    </g>`;
  const label = (x, y, t, sub, anchor) => `<g class="rt-lb" transform="translate(${x} ${y})"><text class="t" text-anchor="${anchor}">${esc(t)}</text>${sub ? `<text class="s" y="16" text-anchor="${anchor}">${esc(sub)}</text>` : ''}</g>`;
  const pub = a.publicIp ? (a.publicCc ? a.publicCc + ' · ' : '') + a.publicIp : 'Internet';
  // enlaces: curvas suaves con un punto que viaja (tráfico)
  const links = devs.map((d, i) => { const y = dy(i), p = `M${rx + 40} ${cy} C ${rx + 170} ${cy}, ${dx - 170} ${y}, ${dx - 40} ${y}`;
    return `<path class="rt-lk ${d.new ? 'nw' : ''} ${d.kind === 'este equipo' ? 'me' : ''}" d="${p}"/><circle class="rt-pk ${d.kind === 'este equipo' ? 'me' : ''}" r="3"><animateMotion dur="${2.4 + (i % 4) * .5}s" repeatCount="indefinite" path="${p}"/></circle>`; }).join('');
  const up = `M${ix + 40} ${cy} L ${rx - 40} ${cy}`;
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">
    <defs><linearGradient id="rtU" gradientUnits="userSpaceOnUse" x1="${ix}" y1="0" x2="${rx}" y2="0"><stop offset="0" stop-color="var(--accent)"/><stop offset="1" stop-color="var(--vio,#7c3aed)"/></linearGradient><linearGradient id="rtG" x1="0" x2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".9"/><stop offset="1" stop-color="var(--vio,#7c3aed)" stop-opacity=".9"/></linearGradient></defs>
    <path class="rt-up" d="${up}" stroke="url(#rtU)"/><circle class="rt-pk up" r="3.5"><animateMotion dur="1.8s" repeatCount="indefinite" path="${up}"/></circle><circle class="rt-pk up" r="3.5"><animateMotion dur="1.8s" begin=".9s" repeatCount="indefinite" path="M${rx - 40} ${cy} L ${ix + 40} ${cy}"/></circle>
    ${links}
    ${node(ix, cy, 'inet', '', '', 'inet', "rtDetail('inet')", 34)}${label(ix, cy + 58, pub, trunc(a.publicOrg || '', 28), 'middle')}
    ${node(rx, cy, 'router', '', '', 'router', "rtDetail('router')", 38)}${label(rx, cy + 64, (a.maker || 'Router').split(/[ ,]/)[0], a.gateway, 'middle')}
    ${devs.map((d, i) => node(dx, dy(i), rtKind(d), '', '', (d.kind === 'este equipo' ? 'me ' : '') + (d.new ? 'nw' : ''), `rtDetail('dev','${esc(d.ip)}')`, 25) + label(dx + 36, dy(i) - 3, trunc(rtDevName(d), 24), d.ip + (d.vendor ? ' · ' + trunc(d.vendor.split(',')[0], 18) : ''), 'start')).join('')}
  </svg>`;
}
function rtDevices(){
  const el = $('#rtDevList'); if (!el || !RT.d) return; let l = RT.d.devices;
  if (RT.q) l = l.filter(d => [rtDevName(d), d.name, d.alias, d.vendor, d.ip, d.mac].join(' ').toLowerCase().includes(RT.q));
  el.innerHTML = l.length ? l.map(d => `<div class="trg ${d.new ? 'risk a' : ''}"><div class="trg-h" onclick="rtDetail('dev','${esc(d.ip)}')">
      <span class="rt-dav k-${rtKind(d)}">${rtGlyph(rtKind(d), 18)}</span>
      <div class="trg-n"><b>${esc(rtDevName(d))}${d.alias && d.name ? ` <small class="th-mut">${esc(d.name)}</small>` : ''}</b><small>${esc(d.vendor || (d.random ? 'MAC privada: suele ser un móvil o tablet' : 'Fabricante desconocido'))}</small></div>
      <span class="rt-ip">${esc(d.ip)}</span><code class="rt-mac">${esc(d.mac || '—')}</code>
      ${d.kind !== 'dispositivo' ? `<span class="tsv t-b">${esc(d.kind)}</span>` : ''}${d.new ? '<span class="tsv t-a">Nuevo</span>' : ''}<i class="ic rt-go">${ic('chev')}</i></div></div>`).join('') : '<div class="empty">Nada coincide con la búsqueda.</div>';
}
function rtDetail(kind, ip){
  const a = RT.d; if (!a) return; let t = '', body = '', acts = [{t:'Cerrar', c:'pri'}];
  const kv = rows => `<div class="rt-kv rt-kvm">${rows.filter(r => r[1]).map(r => `<span>${r[0]}</span><b>${r[1]}</b>`).join('')}</div>`;
  if (kind === 'inet') { t = 'Tu conexión a Internet'; body = kv([['IP pública', esc(a.publicIp || a.wanIp || '—')], ['Operadora', esc(a.publicOrg || '—')], ['País del registro', a.publicCc ? flag(a.publicCc) + ' ' + esc(ccName(a.publicCc)) + ' <small class="th-mut">(donde está registrada la IP; puede ser el de la empresa, no el tuyo)</small>' : ''], ['CG-NAT', a.cgnat ? 'Sí: tu router no tiene IP pública propia (más seguro, pero no puedes abrir puertos).' : ''], ['IP del router hacia fuera', a.wanIp && a.wanIp !== a.publicIp ? esc(a.wanIp) : '']]) + '<p class="help">Es la dirección con la que te ven las webs. Si usas una VPN, saldrá la de la VPN.</p>'; }
  else if (kind === 'router') { t = 'Router'; body = kv([['Fabricante', esc(a.maker || a.gwVendor || 'No lo dice')], ['Modelo', esc(a.model || '')], ['Nombre', esc(a.friendly || '')], ['Dirección', esc(a.gateway)], ['MAC', a.gatewayMac ? `<code>${esc(a.gatewayMac)}</code>` : ''], ['Página', esc(a.adminTitle || '')], ['UPnP', a.upnp ? 'activado' : 'desactivado'], ['Puertos abiertos', a.ports.map(p => p.port).join(', ') || 'ninguno']]);
    if (a.adminUrl) acts = [{t:'Cerrar'}, {t:'Abrir su administración', c:'pri', f: () => caOpenURL(a.adminUrl)}]; }
  else if (kind === 'wifi') { const w = a.wifi || {}; t = 'Wi-Fi'; body = w.connected ? kv([['Red', esc(w.ssid || '(oculta)')], ['Seguridad', esc(w.auth || '')], ['Cifrado', esc(w.cipher || '')], ['Banda', esc(w.band || '')], ['Canal', w.channel ? String(w.channel) : ''], ['Estándar', esc(w.phy || '')], ['Señal', w.signal + ' %'], ['Tarjeta', esc(w.iface || '')]]) + '<p class="help">Lo ideal: WPA3 o WPA2 con AES y una contraseña larga (12+ caracteres) que no sea la de la pegatina si es corta.</p>' : '<p>Este equipo está conectado por cable, o Windows no deja leer la Wi-Fi (en Windows 11 hace falta tener activada la <b>Ubicación</b>).</p>'; }
  else { const d = a.devices.find(x => x.ip === ip); if (!d) return; t = rtDevName(d);
    const ports = a.mappings.filter(m => m.internal === d.ip);
    body = kv([['Nombre en la red', esc(d.name || '—')], ['Fabricante', esc(d.vendor || (d.random ? 'MAC privada (los móviles la cambian para no ser rastreados)' : 'desconocido'))], ['IP', esc(d.ip)], ['MAC', d.mac ? `<code>${esc(d.mac)}</code>` : ''], ['Visto por primera vez', d.first ? mlDate(d.first, true) : ''], ['Tipo', esc(d.kind)], ['Puertos abiertos por UPnP', ports.map(m => `${m.ext} (${esc(m.desc || m.proto)})`).join(', ')]])
      + (d.kind === 'dispositivo' || d.kind === 'router' ? `<label class="rt-al">Ponle un nombre (solo se guarda en este equipo)<input id="rtAlias" value="${esc(d.alias || '')}" maxlength="40" placeholder="Ej.: Móvil de Ana, Smart TV salón…"></label>` : '')
      + (d.new ? '<p class="help"><b>Es nuevo:</b> no estaba en la última auditoría. Si no lo reconoces, cambia la contraseña de tu Wi-Fi.</p>' : '');
    acts = [{t:'Cerrar'}];
    if (d.kind !== 'este equipo') acts.push({t:'Abrir su web', f: () => caOpenURL('http://' + d.ip + '/')});
    if (d.mac) acts.push({t:'Copiar MAC', f: () => copyText(d.mac, 'MAC copiada')});
    if (d.kind !== 'este equipo') acts.push({t:'Guardar nombre', c:'pri', f: async () => { const v = ($('#rtAlias') || {}).value || ''; await caRouterAlias(d.mac, v); d.alias = v.trim(); rtDraw(); toast('Nombre guardado.'); }}); }
  modal(t, body, acts);
}

/* ---------- cortafuegos ---------- */
const FW = {d:null, q:'', f:'all', t:0, view:'app', open:{}, hist:[]};
function fwInit(){ fwLoad(); clearInterval(FW.t); FW.t = setInterval(fwLoad, 5000); }
function fwStop(){ clearInterval(FW.t); FW.t = 0; }
function fwSetView(v){ FW.view = v; document.querySelectorAll('#fwView button').forEach(b => b.classList.toggle('on', b.dataset.v === v)); fwTable(); }
function fwOdd(p){ return /\\(temp|tmp|downloads|descargas)\\|\\users\\public\\|\\appdata\\roaming\\[^\\]+\.exe$/i.test(p || ''); }
function fwSusp(x){ return fwOdd(x.path) || (x.signed === 'Sin firmar' && !x.system && !/microsoft/i.test(x.company || '')); }
async function fwLoad(){
  try { FW.d = await caFwState(); } catch (e) { return; }
  const live = FW.d.apps.filter(x => x.live), conns = live.reduce((s, x) => s + x.live, 0);
  FW.hist.push({t: Date.now(), p: live.length, c: conns}); if (FW.hist.length > 120) FW.hist.shift();
  if (S.page === 'fw') fwDraw();
}
function fwDraw(){
  const d = FW.d; if (!d || !$('#fwKpis')) return; const now = Date.now() / 1000;
  const live = d.apps.filter(x => x.live), nNew = d.apps.filter(x => x.first && now - x.first < 86400).length, nBlk = d.apps.filter(x => x.blocked).length, nSusp = d.apps.filter(fwSusp).length;
  const conns = live.reduce((s, x) => s + x.live, 0);
  $('#fwLeg').innerHTML = `<span class="tl-i" style="--c:var(--accent)"><i></i><span><small>Programas</small><b>${live.length}</b></span></span><span class="tl-i" style="--c:var(--green)"><i></i><span><small>Conexiones</small><b>${conns}</b></span></span>`;
  const k = (label, v, hint, col, f) => `<button class="tk ${FW.f === f ? 'on' : ''}" style="--c:${col}" onclick="FW.f=FW.f==='${f}'?'all':'${f}';fwDraw()"><small>${label}</small><b>${v}</b><em>${hint}</em></button>`;
  $('#fwKpis').innerHTML = k('Conectados ahora', live.length, `${conns} conexiones`, 'var(--accent)', 'live') + k('Nuevos (24 h)', nNew, `de ${d.apps.length} vistos`, nNew ? 'var(--amber)' : 'var(--vio)', 'new')
    + k('Sospechosos', nSusp, nSusp ? 'sin firmar o en Temp' : 'todo normal', nSusp ? 'var(--red)' : 'var(--green)', 'susp') + k('Bloqueados', nBlk, d.rules ? `${d.rules} reglas propias` : 'ninguno', nBlk ? 'var(--red)' : 'var(--text-4)', 'blocked');
  // países (de las conexiones vivas)
  const cc = {}; d.apps.forEach(x => (x.dests || []).filter(z => z.live && z.cc).forEach(z => cc[z.cc] = (cc[z.cc] || 0) + 1));
  const ce = Object.entries(cc).sort((p, q) => q[1] - p[1]), tot = Math.max(1, ce.reduce((s, x) => s + x[1], 0)), pal = ['var(--accent)', 'var(--vio)', 'var(--green)', 'var(--amber)', 'var(--text-4)'];
  const top = ce.slice(0, 4); if (ce.length > 4) top.push(['otros', ce.slice(4).reduce((s, x) => s + x[1], 0)]);
  $('#fwStack').innerHTML = top.map((x, i) => `<i style="flex:${x[1]};background:${pal[i]}" title="${esc(ccName(x[0]))}"></i>`).join('') || '<i style="flex:1;background:var(--track)"></i>';
  $('#fwStackLeg').innerHTML = top.map((x, i) => `<span><i style="background:${pal[i]}"></i>${x[0] === 'otros' ? 'Otros' : flag(x[0]) + ' ' + esc(ccName(x[0]))}<b>${x[1]}</b><em>${Math.round(100 * x[1] / tot)} %</em></span>`).join('') || '<span class="th-mut">Aún sin datos de países.</span>';
  // estado
  const off = ['Domain','Private','Public'].filter(k2 => d.profiles[k2] === false);
  $('#fwStatus').innerHTML = `${d.cut ? `<div class="card fw-cut"><i class="ic">${ic('alert')}</i><div><b>Internet está cortado</b><span>Ningún programa puede conectarse. Cuando quieras, vuelve a dejarlo como estaba.</span></div><button class="btn pri" onclick="fwCut(false)">Restaurar Internet</button></div>` : ''}
    <div class="card fw-st">
      <div class="fw-sc"><span class="fw-si ${off.length ? 'r' : 'g'}"><i class="ic">${ic('shield')}</i></span><div><b>Cortafuegos de Windows ${off.length ? 'con redes sin proteger' : 'activado'}</b><small>Red actual: ${esc(d.current.join(', ') || '—')} · ${['Domain','Private','Public'].map(k2 => `${{Domain:'Dominio', Private:'Privada', Public:'Pública'}[k2]} ${d.profiles[k2] ? '✓' : '✗'}`).join(' · ')}</small></div>${off.length ? '<button class="btn sm pri" onclick="fwEnable()">Activar</button>' : ''}</div>
      <div class="fw-sc"><span class="fw-si ${d.shield ? 'g' : 'n'}"><i class="ic">${ic('lock')}</i></span><div><b>Modo escudo ${d.shield ? 'activado' : 'desactivado'}</b><small>No entra ninguna conexión desde fuera. Para Wi-Fi públicas.</small></div><label class="sw"><input type="checkbox" ${d.shield ? 'checked' : ''} onchange="fwShield(this.checked)"><i></i></label></div>
      <div class="fw-sc"><span class="fw-si ${d.cut ? 'r' : 'n'}"><i class="ic">${ic('alert')}</i></span><div><b>Cortar Internet</b><small>Si ves algo raro, deja el equipo sin conexión al momento.</small></div><button class="btn sm danger" ${d.cut ? 'disabled' : ''} onclick="fwCut(true)">Cortar</button></div>
    </div>`;
  const cats = {}; d.apps.forEach(x => cats[x.cat || 'Otros programas'] = (cats[x.cat || 'Otros programas'] || 0) + 1);
  $('#fwFilters').innerHTML = `<div class="chips">${[['all','Todos',d.apps.length],['live','Conectados ahora',live.length],['new','Nuevos',nNew],['susp','Sospechosos',nSusp],['blocked','Bloqueados',nBlk]].map(([f, n, c]) => `<button class="chip ${FW.f === f ? 'on' : ''}" onclick="FW.f='${f}';fwDraw()">${n}<span class="n">${c}</span></button>`).join('')}</div>
    <div class="tr-cats">${Object.entries(cats).sort((p, q) => q[1] - p[1]).map(([c, n]) => { const m = TCAT[c] || TCAT['Otros programas']; return `<button class="tcat ${FW.f === 'cat:' + c ? 'on' : ''}" style="--c:${m[0]}" onclick="FW.f=FW.f==='cat:${esc(c)}'?'all':'cat:${esc(c)}';fwDraw()"><i class="ic">${ic(m[1])}</i>${esc(c)}<b>${n}</b></button>`; }).join('')}</div>`;
  fwTable(); fwChart();
}
function fwRows(){
  const now = Date.now() / 1000, f = FW.f;
  return FW.d.apps.filter(x => f === 'all' || (f === 'live' && x.live) || (f === 'new' && x.first && now - x.first < 86400) || (f === 'blocked' && x.blocked) || (f === 'susp' && fwSusp(x)) || (f.startsWith('cat:') && (x.cat || 'Otros programas') === f.slice(4)))
    .filter(x => !FW.q || [x.name, x.path, x.company, x.cat, ...(x.dests || []).map(z => [z.host, z.ip, z.org, z.cc, ccName(z.cc)].join(' '))].join(' ').toLowerCase().includes(FW.q));
}
function fwDestHTML(z){
  return `<div class="fw-d ${z.live ? 'live' : ''}" onclick="fwDest(${esc(JSON.stringify(z))})"><span class="fw-dl"></span><div class="fw-dn"><b>${esc(z.host || z.ip)}</b><small>${z.host ? esc(z.ip) + ' · ' : ''}${esc(z.svc || '')} (puerto ${z.port})</small></div>
    <span class="fw-do">${z.cc ? flag(z.cc) + ' ' : ''}${esc(z.org || 'Dueño desconocido')}</span><span class="fw-dt">${z.count} ${z.count === 1 ? 'vez' : 'veces'} · ${mlDate(z.last, true)}</span></div>`;
}
function fwTable(){
  const el = $('#fwList'); if (!el || !FW.d) return; const now = Date.now() / 1000; const l = fwRows();
  if (FW.view === 'dest') {
    const g = {}; l.forEach(x => (x.dests || []).forEach(z => { const k2 = z.org || z.host || z.ip; (g[k2] = g[k2] || {k: k2, cc: z.cc, apps: new Set(), dests: [], live: 0}); g[k2].apps.add(x.name); g[k2].dests.push(z); if (z.live) g[k2].live++; }));
    const gs = Object.values(g).sort((p, q) => q.live - p.live || q.dests.length - p.dests.length);
    el.innerHTML = gs.length ? gs.map(o => { const open = FW.open['d:' + o.k]; return `<div class="trg ${open ? 'open' : ''}"><div class="trg-h" onclick="FW.open['d:${esc(o.k).replace(/'/g, "\\'")}']=${!open};fwTable()"><i class="ic chev">${ic('chev')}</i><span class="pr-av" style="background:${hashC(o.k)}">${o.cc ? flag(o.cc) : esc(o.k[0].toUpperCase())}</span>
      <div class="trg-n"><b>${esc(o.k)}</b><small>${o.cc ? esc(ccName(o.cc)) + ' · ' : ''}${o.dests.length} dirección${o.dests.length === 1 ? '' : 'es'}</small></div><span class="trg-m">usado por <b>${esc([...o.apps].slice(0, 4).join(', '))}</b>${o.apps.size > 4 ? ` y ${o.apps.size - 4} más` : ''}</span>${o.live ? `<span class="tsv t-g">${o.live} ahora</span>` : ''}</div>
      ${open ? `<div class="trg-b">${o.dests.map(fwDestHTML).join('')}</div>` : ''}</div>`; }).join('') : '<div class="empty">Sin destinos todavía.</div>';
    return;
  }
  el.innerHTML = l.length ? l.slice(0, 300).map(x => {
    const k2 = x.path, open = FW.open[k2], m = TCAT[x.cat] || TCAT['Otros programas'], ds = x.dests || [], orgs = [...new Set(ds.map(z => z.org).filter(Boolean))].slice(0, 3), ccs = [...new Set(ds.map(z => z.cc).filter(Boolean))];
    const susp = fwSusp(x), isNew = x.first && now - x.first < 86400, pj = JSON.stringify(x.path).replace(/"/g, '&quot;');
    return `<div class="trg ${x.blocked ? 'blk' : susp ? 'risk r' : ''} ${open ? 'open' : ''}">
      <div class="trg-h" onclick="FW.open[${pj}]=${!open};fwTable()"><i class="ic chev">${ic('chev')}</i><span class="pr-av" style="background:${hashC(x.name)}">${esc((x.name[0] || '?').toUpperCase())}</span>
        <div class="trg-n"><b>${esc(x.name)}</b><small>${esc(x.company || x.path)}</small></div>
        <span class="tcat sm" style="--c:${m[0]}"><i class="ic">${ic(m[1])}</i>${esc(x.cat || 'Otros programas')}</span>
        <span class="trg-m">${x.live ? `<b>${x.live}</b> conexi${x.live === 1 ? 'ón' : 'ones'} · ` : ''}<b>${ds.length}</b> destino${ds.length === 1 ? '' : 's'}${ccs.length ? ' · ' + ccs.slice(0, 5).map(flag).join(' ') : ''}${orgs.length ? ' · ' + orgs.map(esc).join(', ') : ''}</span>
        ${isNew ? '<span class="tsv t-a">Nuevo</span>' : ''}${susp ? `<span class="tsv t-r" title="${fwOdd(x.path) ? 'Se ejecuta desde Temp, Descargas o Público' : 'No tiene una firma digital válida'}">${fwOdd(x.path) ? 'Ubicación rara' : 'Sin firmar'}</span>` : ''}${x.blocked ? '<span class="tsv t-r">Bloqueado</span>' : x.live ? '<span class="fw-live"></span>' : ''}
        ${x.blocked ? `<button class="btn sm" onclick="event.stopPropagation();fwApp(${pj},'reset')">Desbloquear</button>` : `<button class="btn sm danger" onclick="event.stopPropagation();fwApp(${pj},'block')">Bloquear</button>`}</div>
      ${open ? `<div class="trg-b fw-b"><div class="fw-info"><div class="rt-kv"><span>Ruta</span><b class="fw-path">${esc(x.path)}</b><span>Empresa</span><b>${esc(x.company || '—')}</b><span>Firma digital</span><b>${esc(x.signed || '—')}${x.system ? ' · componente de Windows' : ''}</b><span>Primera conexión</span><b>${x.first ? mlDate(x.first, true) : '—'}</b><span>Última</span><b>${x.last ? mlDate(x.last, true) : '—'}</b></div>
          <div class="fw-acts"><button class="btn sm" onclick="caReveal(${pj})"><i class="ic">${ic('folder')}</i>Abrir su carpeta</button><button class="btn sm" onclick="showPage('scanfile');setTimeout(()=>faAnalyze(${pj}),200)"><i class="ic">${ic('shield')}</i>Analizar el archivo</button><button class="btn sm" onclick="showPage('traffic');setTimeout(()=>{const i=$('#tq');if(i){i.value=${JSON.stringify(x.name).replace(/"/g, '&quot;')};i.dispatchEvent(new Event('input'))}},300)"><i class="ic">${ic('net')}</i>Ver en Tráfico en vivo</button></div></div>
        <div class="fw-dests"><small>Adónde se conecta (${ds.length}) · pulsa en uno para más detalles</small>${ds.length ? ds.map(fwDestHTML).join('') : '<div class="empty">Sin destinos apuntados.</div>'}</div></div>` : ''}</div>`;
  }).join('') : `<div class="empty">${FW.d.apps.length ? 'Nada coincide con el filtro.' : 'Aún no se ha visto ningún programa conectarse (se apunta cada 5 segundos mientras BlueShieldAA está abierto).'}</div>`;
}
function fwDest(z){
  const apps = FW.d.apps.filter(x => (x.dests || []).some(y => y.ip === z.ip)).map(x => x.name);
  modal(z.host || z.ip, `<div class="rt-kv rt-kvm"><span>Servidor</span><b>${esc(z.host || 'sin nombre')}</b><span>Dirección IP</span><b><code>${esc(z.ip)}</code></b><span>Puerto</span><b>${z.port} · ${esc(z.svc || '')}</b><span>Dueño de la IP</span><b>${esc(z.org || 'desconocido')}</b><span>País</span><b>${z.cc ? flag(z.cc) + ' ' + esc(ccName(z.cc)) : '—'}</b><span>Programas</span><b>${esc(apps.join(', '))}</b><span>Primera vez</span><b>${mlDate(z.first, true)}</b><span>Última vez</span><b>${mlDate(z.last, true)}${z.live ? ' · <span class="tsv t-g">conectado ahora</span>' : ''}</b></div>
    <p class="help">El dueño y el país salen del registro público de direcciones de Internet. Para saber si una IP tiene mala fama, ábrela en AbuseIPDB o VirusTotal.</p>`,
    [{t:'AbuseIPDB', f: () => caOpenURL('https://www.abuseipdb.com/check/' + z.ip)}, {t:'VirusTotal', f: () => caOpenURL('https://www.virustotal.com/gui/ip-address/' + z.ip)}, {t:'Bloquear esta IP', c:'danger-pri', f: async () => { const e = await caFwBlockIP(z.ip); toast(e ? esc(e) : `IP ${esc(z.ip)} bloqueada.`); fwLoad(); }}, {t:'Cerrar', c:'pri'}]);
}
function fwChart(){
  const cv = $('#fwCanvas'); if (!cv) return; const r = cv.parentElement.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
  cv.width = r.width * dpr; cv.height = r.height * dpr; const g = cv.getContext('2d'); g.scale(dpr, dpr); const W = r.width, H = r.height, P = 26;
  const hs = FW.hist; const css = getComputedStyle(document.body); const col = v => css.getPropertyValue(v).trim() || '#3b82f6';
  const max = Math.max(4, ...hs.map(h => h.c)); g.strokeStyle = col('--line'); g.lineWidth = 1; g.font = '11px Inter, sans-serif'; g.fillStyle = col('--text-4');
  for (let i = 0; i <= 2; i++) { const y = P / 2 + (H - P) * i / 2; g.beginPath(); g.moveTo(30, y); g.lineTo(W, y); g.stroke(); g.fillText(Math.round(max * (1 - i / 2)), 4, y + 4); }
  if (hs.length < 2) { g.fillText('Recogiendo datos…', 40, H / 2); return; }
  const t0 = Date.now() - 10 * 60000, X = t => 30 + (W - 30) * Math.max(0, (t - t0) / (10 * 60000)), Y = v => P / 2 + (H - P) * (1 - v / max);
  [['c', '--green'], ['p', '--accent']].forEach(([k2, c]) => { g.beginPath(); hs.forEach((h, i) => i ? g.lineTo(X(h.t), Y(h[k2])) : g.moveTo(X(h.t), Y(h[k2]))); g.strokeStyle = col(c); g.lineWidth = 2; g.stroke(); });
}
async function fwApp(path, mode){
  const go = async () => { const e = await caFwSetApp(path, mode); if (e) toast(esc(e)); else toast(mode === 'block' ? 'Bloqueado: ya no puede conectarse.' : 'Desbloqueado.'); fwLoad(); };
  if (mode === 'block') modal('Bloquear programa', `<p>¿Bloquear <b>${esc(path.split('\\').pop())}</b>? No podrá conectarse a Internet ni recibir conexiones.</p><p class="help">${esc(path)}</p>`, [{t:'Cancelar'}, {t:'Bloquear', c:'danger-pri', f: go}]);
  else go();
}
async function fwShield(on){ const e = await caFwShield(on); if (e) toast(esc(e)); else toast(on ? 'Modo escudo activado.' : 'Modo escudo desactivado.'); fwLoad(); }
function fwCut(on){
  const go = async () => { const e = await caFwCut(on); if (e) toast(esc(e)); else toast(on ? '<b>Internet cortado.</b> Nada puede salir del equipo.' : '<b>Internet restaurado.</b>'); fwLoad(); };
  if (on) modal('Cortar Internet', '<p>Todos los programas se quedarán sin Internet (y sin red local) hasta que pulses «Restaurar Internet».</p><p class="help">Útil si sospechas que algo está enviando tus datos. BlueShieldAA seguirá funcionando para que puedas analizar el equipo.</p>', [{t:'Cancelar'}, {t:'Cortar Internet', c:'danger-pri', f: go}]);
  else go();
}
async function fwEnable(){ let e = ''; try { e = await caFwEnable(); } catch (x) {} toast(e ? esc(e) : 'Cortafuegos activado en todas las redes.'); fwLoad(); }
window.addEventListener('resize', () => { if (S.page === 'fw') fwChart(); });
// aviso cuando un programa se conecta a Internet por primera vez
setInterval(async () => {
  let l = []; try { l = await caFwNews(); } catch (e) { return; }
  l.forEach((x, i) => setTimeout(() => fwNote(x), i * 1500));
}, 10000);
function fwNote(x){
  let box = $('#fwNotes'); if (!box) { document.body.insertAdjacentHTML('beforeend', '<div id="fwNotes"></div>'); box = $('#fwNotes'); }
  const id = 'fwn' + Math.random().toString(36).slice(2);
  box.insertAdjacentHTML('beforeend', `<div class="fw-n" id="${id}"><span class="fw-ni">${rtGlyph('inet', 18)}</span><div class="fw-nt"><b>${esc(x.name)} se conecta a Internet por primera vez</b>${fwOdd(x.path) ? '<small class="fw-odd">Se ejecuta desde una carpeta donde no suelen estar los programas: revísalo.</small>' : ''}<small>${esc(x.lastDest || '')}</small><small class="th-mut">${esc(x.path)}</small></div>
    <div class="fw-nb"><button class="btn sm" data-a="see">Ver detalles</button><span class="sp"></span><button class="btn sm" data-a="ok">Permitir</button><button class="btn sm danger" data-a="block">Bloquear</button></div></div>`);
  const el = $('#' + id);
  el.querySelectorAll('button').forEach(b => b.onclick = async () => { const a2 = b.dataset.a; if (a2 === 'block') { const e = await caFwSetApp(x.path, 'block'); toast(e ? esc(e) : 'Bloqueado.'); } else if (a2 === 'ok') await caFwSetApp(x.path, 'allow'); else { FW.open[x.path] = true; showPage('fw'); } el.remove(); if (S.page === 'fw') fwLoad(); });
  setTimeout(() => el && el.remove(), 45000);
}

/* ---------- analizador de remitente ---------- */""")
