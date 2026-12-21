# 5.1.0: optimización general de la interfaz (menos trabajo cuando no hace falta).

# el anillo de progreso «sin porcentaje» pedía un fotograma 60 veces por segundo solo para
# cambiar un número cada segundo: ahora lo actualiza el intervalo de 1 s
rep("""  if (SC.on && (HUD.ind || HUD.shown !== HUD.target)) HUD.raf = requestAnimationFrame(scRingFrame);""",
    """  if (SC.on && !HUD.ind && HUD.shown !== HUD.target) HUD.raf = requestAnimationFrame(scRingFrame);""")

# la «lluvia» del escáner: 20 fotogramas por segundo (8 si la ventana está en segundo plano)
rep("""  const draw = () => {
    x.fillStyle = 'rgba(8,12,22,.18)'; x.fillRect(0,0,SC.w,SC.h);""", """  let last = 0;
  const draw = ts => {
    SC.raf = requestAnimationFrame(draw);
    if (ts - last < (document.body.classList.contains('bs-away') ? 125 : 50)) return;
    last = ts;
    x.fillStyle = 'rgba(8,12,22,.18)'; x.fillRect(0,0,SC.w,SC.h);""")
rep("""      SC.drops[i] = py > SC.h + Math.random()*260 ? 0 : py + (8+Math.random()*8);
    }
    SC.raf = requestAnimationFrame(draw);
  };""", """      SC.drops[i] = py > SC.h + Math.random()*260 ? 0 : py + (8+Math.random()*8);
    }
  };""")

# el aviso de contención (cada 15 s) pide solo el estado de contención, no todo el guardián
rep("""async function ctPoll(){ try { if (typeof caDecoyStatus === 'function' && S.page !== 'ransom') ctBanner(await caDecoyStatus()); } catch (e) {} }""",
    """async function ctPoll(){ if (document.hidden) return; try { if (S.page !== 'ransom') ctBanner(await (typeof caContainment === 'function' ? caContainment() : caDecoyStatus())); } catch (e) {} }""")

# estado general: sin tarea en marcha y con la ventana en segundo plano, cada 4 s (antes 1,5 s)
rep("""  pollT = setTimeout(poll, document.hidden ? 4000 : S.busy ? (away ? 1500 : 500) : 1500);""",
    """  pollT = setTimeout(poll, document.hidden ? 4000 : S.busy ? (away ? 1500 : 500) : (away ? 4000 : 1500));""")

# avisos de programas nuevos: solo con la ventana visible (se guardan y salen al volver)
rep("""setInterval(async () => {
  let l = []; try { l = await caFwNews(); } catch (e) { return; }""", """setInterval(async () => {
  if (document.hidden) return;
  let l = []; try { l = await caFwNews(); } catch (e) { return; }""")
