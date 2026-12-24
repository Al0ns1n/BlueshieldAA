package main

// Clasificación de los eventos de Windows (portable, con tests). 5.4.0: cada registro se recorre
// UNA vez con todos los identificadores que interesan, y aquí se reparten; antes el registro
// «Sistema» se leía entero ocho veces, una por tipo de aviso.

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Evt: lo que nos interesa de un evento.
type Evt struct {
	ID       int
	Provider string
	Time     time.Time
	Data     []EvtData // en orden
}

// Get devuelve el dato con ese nombre (o "").
func (e Evt) Get(name string) string {
	for _, d := range e.Data {
		if strings.EqualFold(d.Name, name) {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

// First: el primer dato (equivale a Properties[0] de PowerShell).
func (e Evt) First() string {
	if len(e.Data) > 0 {
		return strings.TrimSpace(e.Data[0].Value)
	}
	return ""
}

const evGroupMax = 500 // como mucho se cuentan 500 de cada tipo

// sysEvtIDs y wheaProvider: lo que se pide de una vez al registro «Sistema».
var sysEvtIDs = []int{41, 1001, 7, 11, 51, 153, 7031, 7034, 7045}

const wheaProvider = "Microsoft-Windows-WHEA-Logger"

// sysEvtKind dice a qué aviso pertenece un evento del registro «Sistema» ("" = no interesa).
func sysEvtKind(e Evt) string {
	switch p := e.Provider; {
	case strings.EqualFold(p, wheaProvider):
		return "whea"
	case e.ID == 41 && strings.EqualFold(p, "Microsoft-Windows-Kernel-Power"):
		return "power41"
	case e.ID == 1001 && strings.EqualFold(p, "Microsoft-Windows-WER-SystemErrorReporting"):
		return "bugcheck"
	case (e.ID == 7 || e.ID == 11 || e.ID == 51 || e.ID == 153) && strings.EqualFold(p, "disk"):
		return "disk"
	case e.ID == 7031 || e.ID == 7034:
		return "svcfail"
	case e.ID == 7045:
		return "newsvc"
	}
	return ""
}

func evTop(l []Evt, get func(Evt) string, n int) string {
	c := map[string]int{}
	for _, e := range l {
		if v := get(e); v != "" {
			c[v]++
		}
	}
	type kv struct {
		k string
		n int
	}
	var s []kv
	for k, v := range c {
		s = append(s, kv{k, v})
	}
	sort.Slice(s, func(i, j int) bool { return s[i].n > s[j].n || (s[i].n == s[j].n && s[i].k < s[j].k) })
	var o []string
	for i, x := range s {
		if i >= n {
			break
		}
		o = append(o, fmt.Sprintf("%s (%d)", x.k, x.n))
	}
	return strings.Join(o, ", ")
}

func evDistinct(l []Evt, n int, get func(Evt) string) string {
	seen := map[string]bool{}
	var out []string
	for _, e := range l {
		if v := get(e); v != "" && !seen[v] && len(out) < n {
			seen[v] = true
			out = append(out, v)
		}
	}
	return strings.Join(out, ", ")
}

// GroupEvents reparte los eventos ya leídos (del más nuevo al más antiguo) en los avisos.
func GroupEvents(system, application, defender, security []Evt) []EvGroup {
	by := map[string][]Evt{"appcrash": application, "defthreat": defender, "logclear": security}
	for _, e := range system {
		if k := sysEvtKind(e); k != "" && len(by[k]) < evGroupMax {
			by[k] = append(by[k], e)
		}
	}
	first := func(e Evt) string { return e.First() }
	var r []EvGroup
	for _, k := range []string{"power41", "bugcheck", "disk", "whea", "appcrash", "svcfail", "defthreat", "newsvc", "logclear"} {
		l := by[k]
		if len(l) == 0 {
			continue
		}
		g := EvGroup{Kind: k, Count: len(l), Last: l[0].Time.Format("2006-01-02 15:04")}
		switch k {
		case "appcrash":
			g.Extra = "Programas: " + evTop(l, first, 6)
		case "svcfail":
			g.Extra = "Servicios: " + evTop(l, first, 6)
		case "defthreat":
			g.Extra = "Amenazas: " + evDistinct(l, 5, func(e Evt) string { return e.Get("Threat Name") })
		case "newsvc":
			g.Extra = "Servicios: " + evDistinct(l, 8, func(e Evt) string {
				if v := e.Get("ServiceName"); v != "" {
					return v
				}
				return e.First()
			})
		}
		r = append(r, g)
	}
	return r
}
