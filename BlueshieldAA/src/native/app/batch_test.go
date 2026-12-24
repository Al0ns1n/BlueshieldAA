package main

import (
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func noRefresh(t *testing.T) {
	old := postRunRefresh
	postRunRefresh = false
	t.Cleanup(func() { postRunRefresh = old })
}

// Windows Update (en tanda) va en paralelo con los programas, y cada elemento recibe su resultado.
func TestRunBatchParallel(t *testing.T) {
	noRefresh(t)
	e := NewEngine(NewStore(t.TempDir()))
	e.AddTask("winget", 3, func(tk *Task, it *Item) TaskResult {
		time.Sleep(300 * time.Millisecond)
		return TaskResult{Status: "Actualizado"}
	})
	calls := 0
	e.AddBatch("winupdate", func(tk *Task, l []*Item) map[string]BatchResult {
		calls++
		time.Sleep(300 * time.Millisecond)
		return map[string]BatchResult{l[0].ID: {Status: "Actualizado"}, l[1].ID: {Err: errors.New("falló")}}
	})
	e.replaceCats([]string{"Programas", "Windows"}, []*Item{
		{ID: "w:A", Category: "Programas", Name: "A", Status: "Actualizar", Action: "winget", Arg: "A"},
		{ID: "wu:1", Category: "Windows", Name: "KB1", Status: "Actualizar", Action: "winupdate", Arg: "1"},
		{ID: "wu:2", Category: "Windows", Name: "KB2", Status: "Actualizar", Action: "winupdate", Arg: "2"},
	})
	t0 := time.Now()
	e.Run([]string{"w:A", "wu:1", "wu:2"})
	if d := time.Since(t0); d > 550*time.Millisecond {
		t.Errorf("no ha ido en paralelo: %v", d)
	}
	if calls != 1 {
		t.Errorf("Windows Update debería ir en una sola tanda, fueron %d", calls)
	}
	st := map[string]string{}
	for _, it := range e.Items() {
		st[it.ID] = it.Status
	}
	if st["w:A"] != "Actualizado" || st["wu:1"] != "Actualizado" || st["wu:2"] != "Falló" {
		t.Errorf("estados: %v", st)
	}
}

// Los programas van de 3 en 3; las limpiezas, antes y solas; las otras vías, al final; reiniciar, lo último.
func TestRunOrder(t *testing.T) {
	noRefresh(t)
	e := NewEngine(NewStore(t.TempDir()))
	var mu sync.Mutex
	var order []string
	add := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	var now, peak atomic.Int32
	var maxJobs atomic.Int32
	e.AddTask("winget", 3, func(tk *Task, it *Item) TaskResult {
		n := now.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		tk.SetSub("Descargando 5 MB de 10 MB", 50)
		time.Sleep(40 * time.Millisecond)
		if j := int32(len(e.State(-1, 0).Jobs)); j > maxJobs.Load() {
			maxJobs.Store(j)
		}
		now.Add(-1)
		add("winget")
		if it.ID == "w:0" {
			return TaskResult{Later: func(tk *Task) (string, error) { add("otra vía"); return "Actualizado", nil }}
		}
		if it.ID == "w:1" {
			panic("pum")
		}
		return TaskResult{Status: "Actualizado"}
	})
	e.AddAction("clean", func(e *Engine, it *Item) (string, error) { add("limpieza"); return "Limpio", nil })
	e.AddAction("reboot", func(e *Engine, it *Item) (string, error) { add("reiniciar"); return "Pendiente", nil })
	items := []*Item{{ID: "r", Category: "Windows", Name: "R", Status: "Vulnerable", Action: "reboot"}}
	ids := []string{"r"}
	for _, n := range []string{"0", "1", "2", "3", "4", "5"} {
		items = append(items, &Item{ID: "w:" + n, Category: "Programas", Name: "P" + n, Status: "Actualizar", Action: "winget", Arg: n})
		ids = append(ids, "w:"+n)
	}
	items = append(items, &Item{ID: "c", Category: "Limpieza", Name: "C", Status: "Limpiable", Action: "clean"})
	ids = append(ids, "c", "c")
	e.replaceCats(nil, items)
	last := 0
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if s := e.State(-1, 0); s.Busy {
				if s.Prog[0] < last {
					t.Errorf("el progreso retrocede: %d → %d", last, s.Prog[0])
				}
				if s.Prog[0] > 800 {
					t.Errorf("más del 100 %%: %v", s.Prog)
				}
				last = s.Prog[0]
			}
			time.Sleep(time.Millisecond)
		}
	}()
	e.Run(ids)
	close(stop)
	if peak.Load() != 3 || maxJobs.Load() != 3 {
		t.Errorf("a la vez: %d, trabajos vistos: %d", peak.Load(), maxJobs.Load())
	}
	if len(order) != 9 || order[0] != "limpieza" || order[7] != "otra vía" || order[8] != "reiniciar" {
		t.Errorf("orden: %v", order)
	}
	for _, it := range e.Items() {
		want := map[string]string{"r": "Pendiente", "c": "Limpio", "w:1": "Falló"}[it.ID]
		if want == "" {
			want = "Actualizado"
		}
		if it.Status != want {
			t.Errorf("%s: %s, se esperaba %s", it.ID, it.Status, want)
		}
	}
	if s := e.State(-1, 0); s.Busy || len(s.Jobs) != 0 || !strings.Contains(s.Result, "1 con error") {
		t.Errorf("final: %+v", s.Result)
	}
	if b, err := os.ReadFile(e.St.Path("tiempos.txt")); err != nil || !strings.Contains(string(b), "P3") {
		t.Errorf("tiempos.txt: %v %s", err, b)
	}
}

// Un analizador que termina mientras se están cambiando cosas suyas no pisa los resultados.
func TestStaleScanNoPisa(t *testing.T) {
	noRefresh(t)
	e := NewEngine(NewStore(t.TempDir()))
	gate, inRun := make(chan struct{}), make(chan struct{})
	e.AddScanner(Scanner{Name: "programas", Slow: true, Cats: []string{"Programas"}, Run: func(e *Engine) ([]*Item, error) {
		<-gate
		return []*Item{{ID: "w:A", Category: "Programas", Name: "A", Status: "Actualizar", Action: "winget"}}, nil
	}})
	e.AddTask("winget", 3, func(tk *Task, it *Item) TaskResult {
		close(inRun)
		time.Sleep(80 * time.Millisecond)
		return TaskResult{Status: "Actualizado"}
	})
	e.replaceCats(nil, []*Item{{ID: "w:A", Category: "Programas", Name: "A", Status: "Actualizar", Action: "winget"}})
	ref := make(chan struct{})
	go func() { e.Refresh("programas"); close(ref) }()
	go func() { <-inRun; close(gate) }()
	time.Sleep(20 * time.Millisecond)
	e.Run([]string{"w:A"})
	<-ref
	if s := e.Items()[0].Status; s != "Actualizado" {
		t.Errorf("el análisis viejo ha pisado el resultado: %s", s)
	}
}

// El análisis completo no se queda esperando a una comprobación lenta: termina y su resultado llega solo.
func TestScanCap(t *testing.T) {
	e := NewEngine(NewStore(t.TempDir()))
	gate := make(chan struct{})
	var runs atomic.Int32
	e.AddScanner(Scanner{Name: "rápido", Cats: []string{"Red"}, Run: func(e *Engine) ([]*Item, error) {
		return []*Item{{ID: "a", Category: "Red", Name: "a", Status: "Info"}}, nil
	}})
	e.AddScanner(Scanner{Name: "Windows Update", Slow: true, Cap: 50 * time.Millisecond, Cats: []string{"Windows"}, Run: func(e *Engine) ([]*Item, error) {
		runs.Add(1)
		<-gate
		return []*Item{{ID: "wu", Category: "Windows", Name: "wu", Status: "Actualizar"}}, nil
	}})
	t0 := time.Now()
	e.Scan(false)
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("tardó %v", d)
	}
	s := e.State(-1, 0)
	if s.Busy || !s.BgUpd || len(s.Items) != 1 || !strings.Contains(s.Result, "Windows Update sigue buscando") {
		t.Errorf("estado: busy=%v bg=%v n=%d %q", s.Busy, s.BgUpd, len(s.Items), s.Result)
	}
	e.Scan(false) // otro análisis: se engancha al que sigue, no lanza otro
	if runs.Load() != 1 {
		t.Errorf("se ha lanzado %d veces", runs.Load())
	}
	close(gate)
	for i := 0; i < 100 && e.State(-1, 0).BgUpd; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if n := len(e.Items()); n != 2 {
		t.Errorf("el resultado tardío no ha llegado: %d", n)
	}
	time.Sleep(20 * time.Millisecond)
	if sv, _ := e.St.LoadItems(); len(sv.Items) != 2 {
		t.Errorf("no se ha guardado: %d", len(sv.Items))
	}
}

func TestJobProgress(t *testing.T) {
	p := jobProgress(0, "Descargando 10 MB de 20 MB", 50)
	if p != 35 {
		t.Error(p)
	}
	if p = jobProgress(p, "Instalando", -1); p != 75 {
		t.Error(p)
	}
	if p = jobProgress(p, "Descargando", 10); p != 75 {
		t.Error("retrocede", p)
	}
}
