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
