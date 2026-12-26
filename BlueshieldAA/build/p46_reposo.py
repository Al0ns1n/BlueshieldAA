# 5.5.0: en reposo no se mueve nada que no se vea
# Los dibujos animados del análisis (y los del router y el correo) seguían a 60 imágenes por segundo
# aunque su pantalla estuviera cerrada. Ahora solo se mueven los que están a la vista.
rep("""  document.querySelectorAll('svg').forEach(v => { try { away ? v.pauseAnimations() : v.unpauseAnimations(); } catch (e) {} }); }""",
    """  svgIdle(); }
function svgIdle(){
  const away = document.hidden || !document.hasFocus(), seen = new Set();
  document.querySelectorAll('animate,animateMotion,animateTransform').forEach(a => {
    let v = a.ownerSVGElement; while (v && v.ownerSVGElement) v = v.ownerSVGElement;
    if (!v || seen.has(v)) return; seen.add(v);
    try { const run = !away && v.checkVisibility(); if (run === v.animationsPaused()) run ? v.unpauseAnimations() : v.pauseAnimations(); } catch (e) {}
  });
}
setTimeout(svgIdle, 300); setInterval(() => { if (!document.hidden) svgIdle(); }, 5000);""")
rep("""  if (show) { $('#scHost').textContent = (S.init && S.init.computer || '') ; if (!SC.scene) scScene('scan'); if (!SC.on2) scRingReset(); SC.on2 = true; scStart(); } else { scStop(); SC.on2 = false; }
""", """  if (show) { $('#scHost').textContent = (S.init && S.init.computer || '') ; if (!SC.scene) scScene('scan'); if (!SC.on2) scRingReset(); SC.on2 = true; scStart(); } else { scStop(); SC.on2 = false; }
  svgIdle();
""")
rep("""function closeModal(){ $('#modal').classList.remove('on'); }""", """function closeModal(){ $('#modal').classList.remove('on'); svgIdle(); }""")
rep("""function showPage(p, keepChip){
""", """function showPage(p, keepChip){
  setTimeout(svgIdle, 60); // lo que se deja de ver se para; lo que aparece se pone en marcha
""")
