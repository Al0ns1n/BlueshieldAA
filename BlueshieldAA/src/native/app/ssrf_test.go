package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Un enlace de baja de un correo no puede hacer que la app llame a la red de casa ni al propio equipo.
func TestUnsubNoRedLocal(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	allowLocalForTests = false
	defer func() { allowLocalForTests = true }()
	if _, err := oneClickPost(srv.URL + "/baja"); err == nil || hit {
		t.Fatalf("debería rechazar 127.0.0.1 (err=%v, llegó=%v)", err, hit)
	}
	for ip, want := range map[string]bool{"192.168.1.1": false, "10.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false, "::1": false, "8.8.8.8": true, "2a00:1450::1": true} {
		if isPublicIP(net.ParseIP(ip)) != want {
			t.Errorf("%s: público=%v", ip, !want)
		}
	}
}
