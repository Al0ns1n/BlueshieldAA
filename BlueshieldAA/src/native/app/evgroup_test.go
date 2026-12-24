package main

import (
	"testing"
	"time"
)

func TestGroupEvents(t *testing.T) {
	at := func(min int) time.Time { return time.Date(2026, 12, 20, 10, min, 0, 0, time.Local) }
	ev := func(id int, p string, min int, data ...EvtData) Evt {
		return Evt{ID: id, Provider: p, Time: at(min), Data: data}
	}
	sys := []Evt{
		ev(41, "Microsoft-Windows-Kernel-Power", 50),
		ev(41, "Otro proveedor", 49),          // mismo número, otra cosa
		ev(11, "Disk", 48), ev(7, "disk", 47), // «Disk» o «disk»
		ev(11, "Microsoft-Windows-Kerberos-Key-Distribution", 46), // no es del disco
		ev(17, "Microsoft-Windows-WHEA-Logger", 45),
		ev(7034, "Service Control Manager", 44, EvtData{Value: "Spooler"}),
		ev(7031, "Service Control Manager", 43, EvtData{Value: "Spooler"}),
		ev(7045, "Service Control Manager", 42, EvtData{Name: "ServiceName", Value: "Claude"}),
		ev(7045, "Service Control Manager", 41, EvtData{Name: "ServiceName", Value: "Claude"}),
	}
	app := []Evt{ev(1000, "Application Error", 30, EvtData{Value: "x.exe"})}
	g := GroupEvents(sys, app, nil, []Evt{ev(1102, "Eventlog", 5)})
	want := []EvGroup{
		{Kind: "power41", Count: 1, Last: "2026-12-20 10:50"},
		{Kind: "disk", Count: 2, Last: "2026-12-20 10:48"},
		{Kind: "whea", Count: 1, Last: "2026-12-20 10:45"},
		{Kind: "appcrash", Count: 1, Last: "2026-12-20 10:30", Extra: "Programas: x.exe (1)"},
		{Kind: "svcfail", Count: 2, Last: "2026-12-20 10:44", Extra: "Servicios: Spooler (2)"},
		{Kind: "newsvc", Count: 2, Last: "2026-12-20 10:42", Extra: "Servicios: Claude"},
		{Kind: "logclear", Count: 1, Last: "2026-12-20 10:05"},
	}
	if len(g) != len(want) {
		t.Fatalf("%+v", g)
	}
	for i := range want {
		if g[i] != want[i] {
			t.Errorf("%d: %+v, se esperaba %+v", i, g[i], want[i])
		}
	}
}
