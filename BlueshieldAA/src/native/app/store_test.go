package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAjustesSobrevivenAUnApagon(t *testing.T) {
	d := t.TempDir()
	st := NewStore(d)
	st.UpdateCfg(func(c *Config) { c.Excluded["steam"] = true })
	st.AddHist(HistEntry{Name: "Brave"})
	for _, bad := range []string{"", "\x00\x00\x00\x00", `{"excluded":{"ste`} {
		os.WriteFile(filepath.Join(d, "config.json"), []byte(bad), 0o644)
		os.WriteFile(filepath.Join(d, "historial.json"), []byte(bad), 0o644)
		s2 := NewStore(d)
		if !s2.Cfg.Excluded["steam"] || len(s2.Hist) != 1 {
			t.Errorf("con %q se han perdido los ajustes: %v, %d en el historial", bad, s2.Cfg.Excluded, len(s2.Hist))
		}
		s2.SaveConfig()
		s2.AddScore(80)
	}
	// si se borra a propósito, se empieza de cero
	os.Remove(filepath.Join(d, "config.json"))
	if NewStore(d).Cfg.Excluded["steam"] {
		t.Error("borrar config.json tiene que dejar los ajustes de fábrica")
	}
	l, _ := os.ReadDir(d)
	for _, e := range l {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("queda %s", e.Name())
		}
	}
}

func TestGuardarMientrasOtroLee(t *testing.T) {
	p := filepath.Join(t.TempDir(), "guardian-incidentes.json")
	if err := writeJSON(p, []int{0}); err != nil {
		t.Fatal(err)
	}
	stop := make(chan bool)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					var v []int
					if err := readJSON(p, &v); err == nil && len(v) != 1 {
						t.Errorf("leído a medias: %v", v)
					}
				}
			}
		}()
	}
	for i := 1; i <= 150; i++ {
		if err := writeJSON(p, []int{i}); err != nil {
			t.Errorf("no se ha podido guardar el %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
}
