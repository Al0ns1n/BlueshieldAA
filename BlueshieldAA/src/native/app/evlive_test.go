package main

import "testing"

func TestEvLiveHelpers(t *testing.T) {
	if h := EvHelpFor("Microsoft-Windows-Kernel-Power", 41); h == nil || h.Sev != "revisar" {
		t.Errorf("41: %+v", h)
	}
	if h := EvHelpFor("Service Control Manager", 7036); h == nil {
		t.Error("7036")
	}
	if h := EvHelpFor("Microsoft-Windows-DistributedCOM", 10016); h == nil || h.Sev != "inofensivo" {
		t.Errorf("10016: %+v", h)
	}
	if h := EvHelpFor("Algo-Raro", 12345); h != nil {
		t.Error("no debería explicar lo desconocido")
	}
	if evLevel(0, 0x8020000000000000) != 6 || evLevel(0, 0x8010000000000000) != 7 || evLevel(2, 0) != 2 || evLevel(0, 0) != 4 {
		t.Error("niveles")
	}
	if evXPathAfter(55, 0) != "*[System[EventRecordID > 55]]" {
		t.Error("xpath")
	}
	if m := evFallbackMsg([]EvtData{{Name: "a", Value: "1"}, {Value: "-"}}); m != "a: 1" {
		t.Error(m)
	}
}
