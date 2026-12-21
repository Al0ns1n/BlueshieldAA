# 5.2.0: seguridad de la interfaz.
# Los textos metidos entre comillas simples dentro de onclick="…" se «escapaban» como HTML:
# el navegador deshace ese escape antes de ejecutar el código, así que un nombre con una comilla
# (un programa, una entrada de inicio, una ruta…) podía salirse de la cadena y ejecutar código
# con los permisos de BlueShieldAA. Ahora todos van con jsq(): una cadena JSON escapada.
import re

t = doc.t

def match_paren(s, i):
    # s[i] == '(' → índice del ')' que lo cierra
    d = 0
    q = None
    j = i
    while j < len(s):
        c = s[j]
        if not q and s.startswith("/'/g", j): j += 4; continue
        if q:
            if c == '\\': j += 2; continue
            if c == q: q = None
        elif c in '"\'`': q = c
        elif c == '(': d += 1
        elif c == ')':
            d -= 1
            if d == 0: return j
        j += 1
    return -1

def clean(expr):
    e = expr.strip()
    for fn in ('esc(', 'rwJs('):
        if e.startswith(fn):
            k = match_paren(e, len(fn) - 1)
            rest = e[k+1:]
            rest2 = rest.replace(".replace(/\\\\/g, '\\\\\\\\')", '').replace(""".replace(/'/g, "\\\\'")""", '')
            if k > 0 and rest2.strip() == '':
                return e[len(fn):k]
            if k > 0 and rest.strip() == rest2.strip():
                return e  # otro encadenado: se deja entero (jsq lo protege igual)
            return e[len(fn):k] if rest2.strip() == '' else e
    e = e.replace(".replace(/\\\\/g, '\\\\\\\\')", '')
    return e

out = []
i = 0
n = 0
pat = re.compile(r'\son[a-z]+="')
while True:
    m = pat.search(t, i)
    if not m:
        out.append(t[i:]); break
    out.append(t[i:m.end()])
    j = m.end()
    # recorrer el valor del atributo hasta la comilla doble de cierre (fuera de ${…})
    seg = []
    while j < len(t):
        if t.startswith("'${", j):
            # buscar el } que cierra este ${
            k = j + 3; d = 1; q = None
            while k < len(t) and d:
                c = t[k]
                if not q and t.startswith("/'/g", k): k += 4; continue
                if q:
                    if c == '\\': k += 2; continue
                    if c == q: q = None
                elif c in '\'`': q = c
                elif c == '"' : pass
                elif c == '{': d += 1
                elif c == '}': d -= 1
                k += 1
            if t[k:k+1] == "'":
                expr = t[j+3:k-1]
                seg.append('${jsq(' + clean(expr) + ')}')
                n += 1
                j = k + 1
                continue
            seg.append(t[j]); j += 1; continue
        if t.startswith('${', j):
            k = j + 2; d = 1; q = None
            while k < len(t) and d:
                c = t[k]
                if not q and t.startswith("/'/g", k): k += 4; continue
                if q:
                    if c == '\\': k += 2; continue
                    if c == q: q = None
                elif c in '\'`': q = c
                elif c == '{': d += 1
                elif c == '}': d -= 1
                k += 1
            seg.append(t[j:k]); j = k; continue
        if t[j] == '"' or t[j] == '\n':
            break
        seg.append(t[j]); j += 1
    out.append(''.join(seg))
    i = j
doc.t = ''.join(out)
print('    cadenas protegidas en manejadores:', n)

rep("""const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));""",
    """const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// jsq: texto como cadena de JavaScript dentro de onclick="…" (sale con sus comillas puestas)
const jsq = s => esc(JSON.stringify(String(s ?? '')));""")
rep("""function rwJs(p){ return esc(p).replace(/\\\\/g, '\\\\\\\\').replace(/'/g, "\\\\'"); }""",
    """function rwJs(p){ return jsq(p).slice(6, -6); }""")

# textos de fuera que se pintaban sin escapar
rep("""${esc(rip)}${rport ? ':' + rport : ''}""", """${esc(rip)}${rport ? ':' + esc(rport) : ''}""")
rep("""const years = l.map(x => x.year).filter(Boolean).sort();""", """const years = l.map(x => esc(x.year)).filter(Boolean).sort();""")

# casos que el recorrido general no alcanza (plantillas dentro de plantillas)
doc.t = doc.t.replace("""TR.open[${jsq(esc(key).replace(/\\\\/g, '\\\\\\\\').replace(/'/g, "\\\\'")}']""", """TR.open[${jsq(key)}]""")
def _fix(m):
    return re.sub(r"'\$\{(?:esc\()?([\w.\[\]]+)\)?\}'", lambda x: '${jsq(' + x.group(1) + ')}', m.group(0))
doc.t = re.sub(r'\son[a-z]+="[^"\n]*"', _fix, doc.t)
doc.t = doc.t.replace("""TR.q='${esc((c.proc||'').toLowerCase().replace(/'/g,'')))};""", """TR.q=${jsq((c.proc||'').toLowerCase())};""")
rep("""i.value='${esc((s.accounts[0] || ''))}';""", """i.value=${jsq(s.accounts[0] || '')};""")
rep("""'${esc(e.name).replace(/'/g,'')}'""", """${jsq(e.name)}""")
# JSON dentro de atributos: también hay que escapar «&» (si no, «&quot;» en el texto rompe el atributo)
doc.t = re.sub(r"""JSON\.stringify\(([a-zA-Z.]+)\)\.replace\(/"/g, '&quot;'\)""", r"esc(JSON.stringify(\1))", doc.t)

# los avisos (toast) admiten negritas e iconos, pero muchos llevan texto que viene de fuera
# (errores de servidores, nombres de archivo…): se limpian antes de pintarlos
rep("""let toastT; function toast(html){ const t = $('#toast'); t.innerHTML = html;""",
    """function safeHTML(html){
  const tp = document.createElement('template'); tp.innerHTML = String(html ?? '');
  tp.content.querySelectorAll('script,iframe,object,embed,img,image,link,meta,style,form,input,textarea,a,base,video,audio,source,foreignObject').forEach(n => n.replaceWith(document.createTextNode(n.textContent || '')));
  tp.content.querySelectorAll('*').forEach(n => { for (const a of [...n.attributes]) if (/^on|^(href|src|xlink:href|action|formaction|srcdoc)$/i.test(a.name)) n.removeAttribute(a.name); });
  return tp.innerHTML;
}
let toastT; function toast(html){ const t = $('#toast'); t.innerHTML = safeHTML(html);""")

# 5.2.1: núcleos del procesador robusto si llega {k,v} en vez de número
rep("""  setHTML('#dgCores', s.cores.map((v, i) => {
    const col""", """  setHTML('#dgCores', s.cores.map((v, i) => {
    v = typeof v === 'number' ? v : +(v && v.v) || 0;
    const col""")
# avatares: letra blanca legible sobre todos los colores
rep("""const PAL = ['#0f6cbd','#16a34a','#0ea5e9','#7c3aed','#f59e0b','#db2777','#0d9488','#334155','#ea580c','#4f46e5'];""",
    """const PAL = ['#0f6cbd','#15803d','#0369a1','#7c3aed','#b45309','#be185d','#0f766e','#334155','#c2410c','#4f46e5'];""")

# «1 conexión(es)», «3 elemento(s)»… → singular o plural de verdad, en toda la interfaz (también
# en lo que escribe el motor). Un observador corrige los textos al pintarse.
rep("""function safeHTML(html){""", """const PLRE = /(\\d+(?:[.,]\\d+)?)(\\s+)([A-Za-zÁÉÍÓÚáéíóúÑñü]+)\\((es|s)\\)/g;
function fixPlural(t){
  return t.replace(PLRE, (m, n, sp, w, suf) => {
    const one = /^1$|^1[.,]0+$/.test(n);
    if (one) return n + sp + w + '\\u0000';
    if (suf === 'es') w = w.replace(/ón$/, 'on').replace(/és$/, 'es').replace(/án$/, 'an').replace(/ín$/, 'in');
    return n + sp + w + suf;
  }).replace(/\\u0000(\\s+)(pendientes|nuevas|nuevos|abiertos|abiertas|devueltos|borrados|borradas|detectados|seleccionados)\\b/g, (m, sp, a) => sp + a.replace(/es$/, 'e').replace(/s$/, '')).replace(/\\u0000/g, '');
}
(function(){
  const skip = el => !el || el.closest('textarea,input,[contenteditable],#mlRead,.ml-txt,script,style');
  const fixNode = n => { if (n.nodeType === 3) { if (n.nodeValue.indexOf('(') >= 0 && !skip(n.parentElement)) { const v = fixPlural(n.nodeValue); if (v !== n.nodeValue) n.nodeValue = v; } return; }
    if (n.nodeType !== 1 || skip(n)) return; if (n.textContent.indexOf('(') < 0) return;
    const w = document.createTreeWalker(n, NodeFilter.SHOW_TEXT); let x; while ((x = w.nextNode())) if (x.nodeValue.indexOf('(') >= 0) { const v = fixPlural(x.nodeValue); if (v !== x.nodeValue) x.nodeValue = v; } };
  const start = () => { fixNode(document.body); new MutationObserver(ms => { for (const m of ms) { if (m.type === 'characterData') fixNode(m.target); else m.addedNodes.forEach(fixNode); } }).observe(document.body, {childList: true, subtree: true, characterData: true}); };
  if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();
function safeHTML(html){""")

# atributos con datos sin escapar (un id con comillas rompía el atributo)
doc.t = re.sub(r'data-([a-z]+)="\$\{(?!esc\()([^}]*)\}"', lambda m: 'data-%s="${esc(%s)}"' % (m.group(1), m.group(2)), doc.t)
for a in ('src="${it.icon}"', 'src="${SB.shots[n]}"', 'src="${cur}"', 'value="${o.v}"', 'title="${sc[k2]}"'):
    k = a.index('${') + 2
    doc.t = doc.t.replace(a, a[:k] + 'esc(' + a[k:-2] + ')}"')
rep("""const html = `<div class="tbl" style="${LCOLS}">""", """const html = `<div class="tbl lc" style="${LCOLS}">""")

# porcentajes que suman 100 (antes 88 % + 13 % = 101 %)
rep("""function safeHTML(html){""", """function pct100(vals){ const t = vals.reduce((a, b) => a + b, 0) || 1; const raw = vals.map(v => 100 * v / t); const fl = raw.map(Math.floor);
  let left = Math.round(raw.reduce((a, b) => a + b, 0)) - fl.reduce((a, b) => a + b, 0);
  raw.map((v, i) => [v - fl[i], i]).sort((a, b) => b[0] - a[0]).forEach(([, i]) => { if (left > 0) { fl[i]++; left--; } }); return fl; }
function safeHTML(html){""")
rep("""  $('#tStackLeg').innerHTML = scl.map(([k2, n, col]) => `<span><i style="background:${col}"></i>${n}<b>${sc[k2] || 0}</b><em>${Math.round(100 * (sc[k2] || 0) / tot)} %</em></span>`).join('');""",
    """  const tPc = pct100(scl.map(([k2]) => sc[k2] || 0));
  $('#tStackLeg').innerHTML = scl.map(([k2, n, col], i) => `<span><i style="background:${col}"></i>${n}<b>${sc[k2] || 0}</b><em>${tPc[i]} %</em></span>`).join('');""")
rep("""  $('#fwStackLeg').innerHTML = top.map((x, i) => `<span><i style="background:${pal[i]}"></i>${x[0] === 'otros' ? 'Otros' : flag(x[0]) + ' ' + esc(ccName(x[0]))}<b>${x[1]}</b><em>${Math.round(100 * x[1] / tot)} %</em></span>`).join('')""",
    """  const fPc = pct100(top.map(x => x[1]));
  $('#fwStackLeg').innerHTML = top.map((x, i) => `<span><i style="background:${pal[i]}"></i>${x[0] === 'otros' ? 'Otros' : flag(x[0]) + ' ' + esc(ccName(x[0]))}<b>${x[1]}</b><em>${fPc[i]} %</em></span>`).join('')""")
