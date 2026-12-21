# 4.9.1: mientras se actualiza, BlueShieldAA gasta lo mínimo: si estás en otra ventana, sus
# animaciones se paran y pregunta menos a menudo por el progreso.

rep("""  pollT = setTimeout(poll, S.busy ? 500 : document.hidden ? 4000 : 1500);
}""", """  const away = document.hidden || !document.hasFocus();
  pollT = setTimeout(poll, document.hidden ? 4000 : S.busy ? (away ? 1500 : 500) : 1500);
}
// ventana en segundo plano o minimizada: animaciones en pausa (no gastan CPU ni gráfica)
function bgAnimSync(){ const away = document.hidden || !document.hasFocus(); document.body.classList.toggle('bs-away', away);
  document.querySelectorAll('svg').forEach(v => { try { away ? v.pauseAnimations() : v.unpauseAnimations(); } catch (e) {} }); }
window.addEventListener('blur', bgAnimSync); window.addEventListener('focus', () => { bgAnimSync(); poll(); }); document.addEventListener('visibilitychange', bgAnimSync);""")
