# 5.5.0: anti-ransomware con cifrado masivo, trampas en subcarpetas y culpables mejor elegidos
rep("""<b>Documentos trampa ocultos</b><span>Cinco documentos ocultos de aspecto real (Word, Excel, PDF, texto y una foto) en el Escritorio, Documentos, Imágenes y Descargas de cada usuario, en Documentos públicos y en la raíz de los discos de datos. Nunca en OneDrive, SharePoint, otras nubes, la red, USB ni en el perfil .adm. Sus nombres quedan los primeros y los últimos de la carpeta, que es por donde empieza a cifrar un ransomware.</span>""",
    """<b>Documentos trampa ocultos</b><span>Cinco documentos ocultos de aspecto real en el Escritorio, Documentos, Imágenes y Descargas de cada usuario, en Documentos públicos y en la raíz de los discos de datos, y uno más en las subcarpetas donde guardas documentos. Los nombres son distintos en cada equipo, para que un virus no sepa cuáles saltarse. Nunca en OneDrive, otras nubes, la red ni USB.</span>""")
rep("""<div><span class="n">2</span><b>Órdenes que se lanzan antes de cifrar</b>""",
    """<div><span class="n">2</span><b>Cifrado masivo</b><span>Windows avisa al instante de cada cambio en esas carpetas. Si en unos segundos varios documentos dejan de poder leerse, salta aunque no se haya tocado ninguna trampa. Copiar, renombrar, comprimir o borrar archivos no cuenta.</span></div>
        <div><span class="n">3</span><b>Órdenes que se lanzan antes de cifrar</b>""")
rep("""<div><span class="n">3</span><b>Un guardián desde que arranca Windows</b><span>Una tarea programada como SYSTEM revisa los señuelos cada medio segundo y los procesos nuevos cada cuarto de segundo, aunque la ventana esté cerrada. Para averiguar el culpable mira qué programas estaban escribiendo en disco en ese instante.</span></div>""",
    """<div><span class="n">4</span><b>Un guardián desde que arranca Windows</b><span>Una tarea programada como SYSTEM vigila aunque la ventana esté cerrada. Al saltar, primero congela a los programas que más escribían y luego mira su firma: solo va a la cuarentena el archivo de un programa sin firma. A uno firmado se lo detiene, pero no se toca su archivo.</span></div>""")
rep("""<div id="rwInc"></div></div>
  </div></div>`;""", """<div id="rwInc"></div></div>
    <div class="card rw-card"><h3>Lo que no puede hacer</h3><p class="rw-sub">No recupera archivos ya cifrados, y un ataque real puede estropear unos cuantos antes de que se pare. No vigila OneDrive ni la red, y un virus con permisos de administrador podría apagarlo. Lo que de verdad te salva es una copia de seguridad en un disco que desconectes después, además de Microsoft Defender.</p></div>
  </div></div>`;""")
rep("""['ok', 'shield', sim ? 'Vigilando · modo simulacro' : 'Protegido · modo contención', `${s.decoys} documentos trampa en ${(s.folders || []).length} carpetas · guardián ${s.guardVersion || ''} activo ${rwAgo(s.beat)}`]""",
    """[sim ? 'warn' : 'ok', 'shield', sim ? 'Vigilando, pero solo avisa (simulacro)' : 'Protegido · modo contención', `${sim ? 'En simulacro no se detiene ningún ataque. Cuando veas que no da falsas alarmas, pasa a «Contener». · ' : ''}${s.decoys} documentos trampa en ${rwFolders(s)} carpetas · guardián ${s.guardVersion || ''} activo ${rwAgo(s.beat)}`]""")
rep("""function rwInit(){""", """function rwFolders(s){ return (s.folders || []).reduce((n, f) => n + 1 + (f.subs || 0), 0); }
function rwInit(){""")
rep("""<span>${esc(f.path)}</span><em>${f.n} señuelo${f.n === 1 ? '' : 's'}</em>""",
    """<span title="${esc((f.names || []).join('\\n'))}">${esc(f.path)}</span><em>${f.n} señuelo${f.n === 1 ? '' : 's'}${f.subs ? ` + ${f.subs} en subcarpetas` : ''}</em>""")
rep("""aviso: ['warn', 'Documento trampa borrado']""", """aviso: ['warn', 'Documento trampa cambiado o borrado']""")
rep("""<small>${esc(x.why)}</small></div>`).join('')}
        <details>""", """<small>${esc(x.why)}${i.simulated ? '' : x.quarantined ? '. Está en cuarentena: si es un programa tuyo, lo puedes devolver desde «Analizar archivo».' : '. Se ha detenido; su archivo no se ha tocado.'}</small></div>`).join('')}
        <details>""")
rep("""Se pondrán 5 documentos trampa ocultos en la carpeta que elijas.""", """Se pondrán documentos trampa ocultos en la carpeta que elijas y en sus subcarpetas con documentos, y se vigilará si algo empieza a cifrarla.""")
rep("""<li>Se congela y se pone en cuarentena el programa culpable.</li>""", """<li>Se detiene el programa culpable y, si no tiene firma digital, su archivo va a la cuarentena.</li>""")
rep("""<li>El señuelo se sustituye por uno nuevo.</li>""", """<li>El señuelo se vuelve a dejar como estaba.</li>""")
rep("""Congela al culpable y pone el equipo en cuarentena hasta que lo liberes desde aquí.""", """Detiene al culpable y pone el equipo en cuarentena hasta que lo liberes desde aquí.""")
rep("Documentos trampa, órdenes previas al cifrado y un modo contención que pone el equipo en cuarentena.", "Documentos trampa, detección de cifrado masivo y un modo contención que pone el equipo en cuarentena.")
rep("En la contención, además de congelar y poner en cuarentena el programa culpable:", "En la contención, además de detener al programa culpable:")
