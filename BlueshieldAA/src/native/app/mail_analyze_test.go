package main

import (
	"context"
	"net"
	"strings"
	"testing"
)

func maOffline(t *testing.T) func() {
	oldR, oldAge := maResolver, domainAge
	// DNS que no responde (sin red en las pruebas) y edad desconocida
	maResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: errString("sin red")}
	}}
	domainAge = func(string) int { return -1 }
	return func() { maResolver, domainAge = oldR, oldAge }
}

func hasCheck(a *MailAnalysis, status, title string) bool {
	for _, c := range a.Checks {
		if c.Status == status && strings.Contains(c.Title, title) {
			return true
		}
	}
	return false
}

func TestAnalyzePhishing(t *testing.T) {
	defer maOffline(t)()
	s := NewMailService(t.TempDir(), func(string) {}, func(string, string, ...any) {})
	raw := "Received: from mx.google.com by mx.google.com with ESMTPS id x; Fri, 04 Dec 2026 10:00:09 +0000\r\n" +
		"Received: from mail.paypa1-seguridad.com (unknown [185.220.101.4]) by mx.google.com with ESMTP id y; Fri, 04 Dec 2026 10:00:05 +0000\r\n" +
		"Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=paypa1-seguridad.com; dkim=none; dmarc=fail header.from=paypa1.com\r\n" +
		"From: \"PayPal\" <servicio@paypa1.com>\r\n" +
		"Reply-To: soporte.paypal.es@gmail.com\r\n" +
		"Return-Path: <bounce@paypa1-seguridad.com>\r\n" +
		"Subject: Tu cuenta ha sido limitada\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		`<p>Entra en <a href="http://185.220.101.4/login">https://www.paypal.com/es/signin</a></p>`
	a := s.AnalyzeRaw(raw)
	if a.Verdict != "bad" {
		t.Fatalf("debería ser peligroso: %+v", a)
	}
	for _, want := range []string{"SPF", "DMARC", "Si respondes", "Se hace pasar por PayPal", "Dominio parecido a paypal.com", "Enlaces que engañan", "Enlaces a una dirección IP"} {
		if !hasCheck(a, "bad", want) {
			t.Errorf("falta «%s»: %+v", want, a.Checks)
		}
	}
	if a.OriginIP != "185.220.101.4" || len(a.Hops) != 2 || a.Hops[1].Delay != 4 {
		t.Errorf("ruta mal: %s %+v", a.OriginIP, a.Hops)
	}
}

func TestAnalyzeLegit(t *testing.T) {
	defer maOffline(t)()
	s := NewMailService(t.TempDir(), func(string) {}, func(string, string, ...any) {})
	raw := "Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS id z; Fri, 04 Dec 2026 10:00:01 +0000\r\n" +
		"Authentication-Results: mx.google.com; dkim=pass header.i=@duolingo.com; spf=pass smtp.mailfrom=duolingo.com; dmarc=pass (p=REJECT) header.from=duolingo.com\r\n" +
		"From: Duolingo <hello@duolingo.com>\r\nSubject: Tu racha\r\n\r\nhola"
	a := s.AnalyzeRaw(raw)
	if a.Verdict == "bad" {
		t.Fatalf("es legítimo: %+v", a.Checks)
	}
	if !hasCheck(a, "ok", "SPF") || !hasCheck(a, "ok", "DKIM") || !hasCheck(a, "ok", "DMARC") {
		t.Fatalf("autenticación: %+v", a.Checks)
	}
	if hasCheck(a, "bad", "Se hace pasar") || hasCheck(a, "bad", "parecido") {
		t.Fatalf("falso positivo: %+v", a.Checks)
	}
}
