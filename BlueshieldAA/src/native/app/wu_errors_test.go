package main

import (
	"strings"
	"testing"
)

func TestWuErrText(t *testing.T) {
	if s := wuErrText(0x80240016); !strings.Contains(s, "instalando otra cosa") || !strings.Contains(s, "0x80240016") {
		t.Error(s)
	}
	if s := wuErrText(0x12345678); !strings.Contains(s, "0x12345678") {
		t.Error(s)
	}
	if !wuRetryable(0x80240016) || wuRetryable(0x80070422) {
		t.Error("reintentos")
	}
	// HResult negativo (int32) → uint32
	var h int64 = -2145124330
	if uint32(h) != 0x80240016 {
		t.Errorf("%x", uint32(h))
	}
}

func TestIsDefenderSig(t *testing.T) {
	if !isDefenderSig("Actualización de inteligencia de seguridad para Microsoft Defender Antivirus - KB2267602 (versión 1.467.109.0)", "") {
		t.Error("firmas en español")
	}
	if !isDefenderSig("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", "2267602") {
		t.Error("firmas en inglés")
	}
	if isDefenderSig("Actualización de Windows Security platform: KB5007651", "5007651") || isDefenderSig("2026-12 Actualización de seguridad (KB5143579)", "5143579") {
		t.Error("no son firmas")
	}
}
