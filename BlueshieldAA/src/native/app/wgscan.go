package main

// Búsqueda de programas con winget (parte portable, con tests). 5.4.0: primero se pregunta solo
// al catálogo «winget», que es casi todo y contesta rápido; Microsoft Store (que hay que
// consultar por Internet programa a programa) y otros orígenes van aparte y se suman después.

import "strings"

// ParseWingetUpgrade: como ParseWingetTable, pero sabiendo que es «winget upgrade» de un solo
// origen: winget quita la columna «Origen» y la cuarta es siempre la versión nueva.
func ParseWingetUpgrade(raw, source string) []WingetPkg {
	l := ParseWingetTable(raw)
	for i := range l {
		if l[i].Available == "" && l[i].Source != "" { // cuatro columnas y versión nueva poco común («v24»)
			l[i].Available = l[i].Source
			l[i].Source = ""
		}
		if l[i].Source == "" {
			l[i].Source = source
		}
	}
	return l
}

// ParseWingetSources lee «winget source list»: los orígenes que winget consulta por sí solo
// (los marcados como «explícitos» solo se usan si se piden por su nombre).
func ParseWingetSources(raw string) []string {
	var out []string
	in := false
	for _, ln := range strings.Split(cleanConsole(raw), "\n") {
		t := strings.TrimSpace(ln)
		if dashLine.MatchString(t) {
			in = true
			continue
		}
		f := strings.Fields(t)
		if !in || len(f) < 2 || strings.EqualFold(f[len(f)-1], "true") {
			continue
		}
		out = append(out, f[0])
	}
	return out
}

// MergePkgs suma lo de otros orígenes sin repetir un programa que ya salía.
func MergePkgs(main, extra []WingetPkg) []WingetPkg {
	out := append([]WingetPkg(nil), main...)
	seen := map[string]bool{}
	for _, p := range main {
		seen[strings.ToLower(p.ID)], seen["n:"+NameKey(p.Name)] = true, true
	}
	for _, p := range extra {
		id, n := strings.ToLower(p.ID), "n:"+NameKey(p.Name)
		if seen[id] || seen[n] {
			continue
		}
		seen[id], seen[n] = true, true
		out = append(out, p)
	}
	return out
}

// wingetEmpty: ¿el código significa «no hay nada que actualizar» (y no un fallo)?
func wingetEmpty(code int) bool {
	switch uint32(code) {
	case 0, 0x8A15002B, 0x8A150014: // bien · nada aplicable · ningún paquete coincide
		return true
	}
	return false
}

// ---------- programas empaquetados (MSIX: ChatGPT, Outlook nuevo, apps de la Tienda…) ----------

// MsixPkg: un paquete instalado, sacado de su nombre completo.
type MsixPkg struct {
	Name, Version, Publisher string
	Root                     string // carpeta donde está instalado
}

func alnum(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// MsixFor busca a qué paquete instalado corresponde un programa de winget: el que tiene
// exactamente la versión que winget dice que hay. Si hay varios, el que se llama igual.
func MsixFor(l []MsixPkg, wingetID, name, version string) (MsixPkg, bool) {
	if version == "" || version == "-" {
		return MsixPkg{}, false
	}
	id, nm := alnum(wingetID), alnum(name)
	var same []MsixPkg
	for _, p := range l {
		if p.Version == version {
			same = append(same, p)
		}
	}
	for _, p := range same {
		if pn := alnum(p.Name); strings.HasPrefix(pn, id) || strings.HasPrefix(id, pn) || len(nm) >= 5 && strings.Contains(pn, nm) {
			return p, true
		}
	}
	// una versión tan concreta (26.1212.4238.0) no coincide por casualidad; «1.0.0.0», sí
	if len(same) == 1 && len(version) >= 10 {
		return same[0], true
	}
	return MsixPkg{}, false
}

// MsixVersion: la versión más alta instalada de ese paquete ("" si no está).
func MsixVersion(l []MsixPkg, like MsixPkg) string {
	best := ""
	for _, p := range l {
		if p.Name == like.Name && p.Publisher == like.Publisher && (best == "" || CompareVersions(p.Version, best) > 0) {
			best = p.Version
		}
	}
	return best
}

// MarkDeferred: programas cuya versión nueva ya está descargada e instalada, pero que Windows no
// cambia hasta que se cierren (winget los sigue ofreciendo hasta entonces). Se dicen como lo que
// son, en vez de volver a pedir que se actualicen. Quita de def lo que ya se ha aplicado.
func MarkDeferred(items []*Item, def map[string]string) {
	still := map[string]bool{}
	for _, it := range items {
		if v := def[it.Arg]; it.Action != "winget" || v == "" || v != it.Available {
			continue
		}
		still[it.Arg] = true
		setDeferred(it)
	}
	for k := range def {
		if !still[k] {
			delete(def, k)
		}
	}
}

func setDeferred(it *Item) {
	it.Status = "Pendiente"
	it.Detail = "La versión " + it.Available + " ya está descargada e instalada. Windows la aplica en cuanto cierres " + it.Name + " del todo (también del icono junto al reloj) y lo vuelvas a abrir."
	it.Alt, it.AltLabel = "closeupdate", "Cerrar y aplicar"
}
