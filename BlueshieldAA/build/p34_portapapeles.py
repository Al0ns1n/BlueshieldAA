# 4.9.2: copiar y pegar funcionan siempre (portapapeles de Windows directo, menú del botón
# derecho en campos de texto y en texto seleccionado).

rep("""document.addEventListener('contextmenu', e => { if (!e.target.closest('input,textarea')) e.preventDefault(); });""",
"""document.addEventListener('contextmenu', e => {
  const sel = (window.getSelection && String(window.getSelection())) || '';
  if (!e.target.closest('input,textarea,pre,.ml-txt,.log,.dtext,.ma') && !sel.trim()) e.preventDefault(); });
// copiar al portapapeles: el de Windows directamente (navigator.clipboard falla a veces aquí)
async function copyText(t, msg){
  let e = 'x'; try { e = await caCopy(String(t)); } catch (x) {}
  if (e) { try { await navigator.clipboard.writeText(String(t)); e = ''; } catch (x) {} }
  toast(e ? 'No se ha podido copiar: ' + esc(e) : (msg || 'Copiado'));
}""")

rep("""navigator.clipboard.writeText('${r.sha256}');toast('Huella copiada.')""", """copyText('${r.sha256}', 'Huella copiada.')""")
rep("""const cp = $('#mActs').querySelector('button'); if (cp) cp.onclick = () => { try { navigator.clipboard.writeText(a.headers); toast('Cabeceras copiadas'); } catch (e) {} };""",
"""const cp = $('#mActs').querySelector('button'); if (cp) cp.onclick = () => copyText(a.headers, 'Cabeceras copiadas');""")
rep("""{t:'Copiar el texto', f: () => { navigator.clipboard && navigator.clipboard.writeText($('#adSubj').value + '\\n\\n' + $('#adBody').value); toast('Texto copiado'); }},""",
"""{t:'Copiar el texto', f: () => {}},""")
rep("""if (cp) cp.onclick = () => { try { navigator.clipboard.writeText($('#adSubj').value + '\\n\\n' + $('#adBody').value); toast('Texto copiado'); } catch (e) {} };""",
"""if (cp) cp.onclick = () => copyText($('#adSubj').value + '\\n\\n' + $('#adBody').value, 'Texto copiado');""")

# analizar cabeceras: botón «Pegar» y pegado automático si el portapapeles tiene cabeceras
rep("""    <textarea id="maRaw" class="ma-raw" rows="12" placeholder="Received: from …&#10;Authentication-Results: …&#10;From: …"></textarea>`,""",
"""    <div class="ma-pbar"><button class="btn sm" id="maPaste"><i class="ic">${ic('copy')}</i>Pegar del portapapeles</button><small class="th-mut" id="maPInfo"></small></div>
    <textarea id="maRaw" class="ma-raw" rows="12" placeholder="Received: from …&#10;Authentication-Results: …&#10;From: …"></textarea>`,""")
rep("""  const t = $('#maRaw'); if (t) { t.oninput = () => ML.maRaw = t.value; setTimeout(() => t.focus(), 50); }""",
"""  const t = $('#maRaw'); if (t) { t.oninput = () => ML.maRaw = t.value; setTimeout(() => t.focus(), 50); }
  const doPaste = async auto => { let v = ''; try { v = await caPaste(); } catch (e) {}
    if (!v) { if (!auto) $('#maPInfo').textContent = 'El portapapeles está vacío: copia antes las cabeceras.'; return; }
    if (auto && !/^(received|from|return-path|delivered-to|authentication-results|arc-|x-|mime-version|message-id|date|subject|to):/im.test(v)) return;
    t.value = v; ML.maRaw = v; $('#maPInfo').textContent = `Pegado: ${v.split('\\n').length} líneas.`; };
  $('#maPaste').onclick = () => doPaste(false);
  doPaste(true);""")
