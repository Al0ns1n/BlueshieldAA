package main

import (
	"testing"
	"time"
)

// Una búsqueda pedida a mano no se queda esperando (ni se pierde) por un refresco lento en marcha.
func TestRefreshNoBloquea(t *testing.T) {
	e := NewEngine(NewStore(t.TempDir()))
	slow := make(chan struct{})
	e.AddScanner(Scanner{Name: "lento", Cats: []string{"Windows"}, Run: func(e *Engine) ([]*Item, error) { <-slow; return nil, nil }})
	e.AddScanner(Scanner{Name: "rapido", Cats: []string{"Programas"}, Run: func(e *Engine) ([]*Item, error) {
		return []*Item{{ID: "w:A", Category: "Programas", Name: "A", Status: "Actualizar"}}, nil
	}})
	go e.Refresh("lento")
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { e.Refresh("rapido", "lento"); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("la búsqueda manual se quedó esperando al refresco lento")
	}
	if len(e.Items()) != 1 {
		t.Fatalf("no llegó el resultado: %d", len(e.Items()))
	}
	if !e.State(-1, 0).BgUpd {
		t.Error("debería seguir marcando búsqueda en segundo plano")
	}
	close(slow)
	time.Sleep(100 * time.Millisecond)
	if e.State(-1, 0).BgUpd {
		t.Error("al terminar todo no debería quedar nada en segundo plano")
	}
}
