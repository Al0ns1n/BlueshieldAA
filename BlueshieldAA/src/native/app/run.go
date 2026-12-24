package main

// Ejecución de lo que marca el usuario. 5.4.0: todo lo que puede ir a la vez, va a la vez.
//
//	1. Ajustes y limpiezas, de uno en uno (son segundos, y una limpieza no debe pisar una descarga).
//	2. A la vez: Windows Update (una tanda), las firmas del antivirus y los programas, de 3 en 3.
//	   winget descarga en paralelo y él mismo pone en cola la parte de instalar (tiene su propio
//	   cerrojo entre procesos), así que dos instaladores nunca se pisan.
//	3. Las «otras vías» de los programas que no se han dejado, al final: así un programa rebelde
//	   no hace esperar a los demás.
//	4. Reiniciar, siempre lo último.

import (
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

// Con: por donde una acción cuenta lo que hace (el motor entero o la tarea de un elemento).
type Con interface {
	Log(level, format string, a ...any)
	Cmd(format string, a ...any)
	Out(line string)
	SetSub(text string, pct int)
}

// Job: un elemento (o una tanda) en marcha, con su propio progreso.
type Job struct {
	Name string `json:"name"`
	Sub  string `json:"sub"`
	Pct  int    `json:"pct"` // -1: sin porcentaje conocido

	items []string // los elementos que lleva (uno, o los de la tanda)
	prog  int      // 0-100 dentro del total; nunca retrocede
}

// Task: el motor visto desde un elemento que va en paralelo con otros. Su progreso es suyo y
// sus líneas de consola llevan delante su nombre para no mezclarse con las de los demás.
type Task struct {
	*Engine
	job    *Job
	prefix string
}

func (t *Task) SetSub(text string, pct int)        { t.Engine.setJob(t.job, text, pct) }
func (t *Task) Out(line string)                    { t.Engine.Log("out", "%s%s", t.prefix, line) }
func (t *Task) Cmd(format string, a ...any)        { t.Engine.Log("cmd", "> "+format, a...) }
func (t *Task) Log(level, format string, a ...any) { t.Engine.Log(level, t.pre(format), a...) }

func (t *Task) pre(format string) string {
	return strings.ReplaceAll(t.prefix, "%", "%%") + format
}

// TaskResult: cómo ha ido. Si Later no es nil, el elemento aún no está resuelto: esa función
// (más lenta, o que necesita al usuario) se ejecuta cuando los demás hayan terminado.
type TaskResult struct {
	Status string
	Err    error
	Later  func(t *Task) (string, error)
}

// TaskAction: acción que puede ir a la vez que otras.
type TaskAction func(t *Task, it *Item) TaskResult

type taskKind struct {
	limit int // cuántas a la vez
	run   TaskAction
}

func (e *Engine) AddTask(name string, limit int, a TaskAction) {
	if e.tasks == nil {
		e.tasks = map[string]taskKind{}
	}
	e.tasks[name] = taskKind{limit, a}
}

// BatchAction hace la misma acción para varios elementos de una vez (p. ej. Windows Update:
// una búsqueda, una descarga y una instalación para todas). Devuelve estado o error por id.
type BatchAction func(t *Task, items []*Item) map[string]BatchResult

type BatchResult struct {
	Status string
	Err    error
}

func (e *Engine) AddBatch(name string, b BatchAction) {
	if e.batches == nil {
		e.batches = map[string]BatchAction{}
	}
	e.batches[name] = b
}

// jobProgress: qué parte del elemento lleva hecha, según lo que dice winget. La descarga es el
// 70 %, instalar va del 75 al 95 % (los instaladores casi nunca dan porcentaje).
func jobProgress(old int, text string, pct int) int {
	p := old
	l := strings.ToLower(text)
	switch {
	case strings.HasPrefix(l, "instal"):
		p = max(p, 75)
		if pct >= 0 {
			p = max(p, 75+min(pct, 100)*20/100)
		}
	case pct >= 0:
		p = max(p, min(pct, 100)*70/100)
	}
	return p
}

func (e *Engine) setJob(j *Job, text string, pct int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	j.Sub, j.Pct = text, min(pct, 100)
	j.prog = jobProgress(j.prog, text, pct)
	e.syncJobs()
}

// syncJobs: con e.mu tomado. Pone al día el porcentaje total, lo que corre y la tarea principal.
func (e *Engine) syncJobs() {
	if !e.busy || e.steps == 0 {
		return
	}
	v := e.ndone * 100
	names, show := []string{}, []string{}
	for _, j := range e.jobs {
		v += j.prog * len(j.items)
		names = append(names, j.items...)
		show = append(show, j.Name)
	}
	if e.prog[1] != e.steps*100 || v > e.prog[0] { // nunca hacia atrás
		e.prog = [2]int{min(v, e.steps*100), e.steps * 100}
	}
	e.running = names
	if len(e.jobs) > 0 {
		j := e.jobs[0]
		e.item, e.sub, e.subPct = j.Name, j.Sub, j.Pct
		if len(e.jobs) > 1 {
			e.item = fmt.Sprintf("%s y %d más a la vez", j.Name, len(e.jobs)-1)
		}
		e.status = "Procesando " + strings.Join(show, ", ") + "..."
	}
}

func (e *Engine) startJob(name string, items []string, multi bool) *Task {
	j := &Job{Name: name, Pct: -1, items: items}
	e.mu.Lock()
	e.jobs = append(e.jobs, j)
	e.syncJobs()
	e.mu.Unlock()
	p := ""
	if multi {
		p = "[" + shortName(name) + "] "
	}
	return &Task{Engine: e, job: j, prefix: p}
}

func (e *Engine) endJob(t *Task) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, j := range e.jobs {
		if j == t.job {
			e.jobs = append(e.jobs[:i:i], e.jobs[i+1:]...)
			break
		}
	}
	e.syncJobs()
}

func shortName(s string) string {
	r := []rune(s)
	if len(r) > 28 {
		return strings.TrimSpace(string(r[:27])) + "…"
	}
	return s
}

func safeTask(name string, f func() TaskResult) (r TaskResult) {
	defer func() {
		if x := recover(); x != nil {
			panicHook(name, x, debug.Stack())
			r = TaskResult{Err: fmt.Errorf("fallo interno: %v", x)}
		}
	}()
	return f()
}

// Run ejecuta las acciones de los elementos indicados.
func (e *Engine) Run(ids []string) {
	e.mu.Lock()
	if e.busy {
		e.mu.Unlock()
		return
	}
	e.busy, e.result = true, ""
	var todo []*Item
	dup := map[string]bool{}
	for _, id := range ids {
		if it := e.find(id); it != nil && canAct(it) && !dup[id] {
			dup[id] = true
			c := *it // copia propia: un análisis que termine a mitad no nos cambia el elemento
			todo = append(todo, &c)
		}
	}
	e.phase = runPhase(todo)
	e.queue, e.jobs, e.ndone = nil, nil, 0
	e.runCats = map[string]bool{}
	for _, it := range todo {
		e.queue = append(e.queue, it.Name)
		e.runCats[it.Category] = true
	}
	e.act, e.done, e.running, e.steps, e.step, e.sub, e.subPct = actScene(""), nil, nil, len(todo), 0, "", -1
	e.prog = [2]int{0, len(todo) * 100}
	e.mu.Unlock()
	t0 := time.Now()
	e.Log("title", "━━ %s: %d elemento(s) ━━", map[string]string{"update": "Aplicando cambios", "clean": "Liberando espacio", "fix": "Aplicando ajustes de seguridad"}[e.phase], len(todo))

	ok, fail := 0, 0
	started := map[string]time.Time{}
	var smu sync.Mutex
	begin := func(it *Item) { smu.Lock(); started[it.ID] = time.Now(); smu.Unlock() }
	finish := func(it *Item, st string, err error) {
		smu.Lock()
		took := time.Since(started[it.ID])
		smu.Unlock()
		e.mu.Lock()
		if err != nil {
			fail++
			it.Status = "Falló"
			it.Detail = strings.TrimSpace(it.Detail + "\n\nÚltimo intento: " + err.Error())
		} else {
			ok++
			if st == "" {
				st = "Al día"
			}
			it.Status = st
		}
		it.Checked = false
		if cur := e.find(it.ID); cur != nil {
			*cur = *it
		}
		e.ndone++
		e.step = min(e.ndone, max(len(todo)-1, 0))
		e.done = append(e.done, it.Name)
		e.syncJobs()
		if v := e.ndone * 100; v > e.prog[0] {
			e.prog = [2]int{v, len(todo) * 100}
		}
		id := it.ID
		e.St.WithCfg(func(c *Config) { delete(c.Checked, id) })
		e.ver++
		e.mu.Unlock()
		if err != nil {
			e.Log("err", "✖ %s: %v", it.Name, err)
		} else {
			e.Log("ok", "✔ %s: %s (%s)", it.Name, strings.ToLower(st), fmtSecs(took))
		}
		e.Timing("acción", it.Name, took, ternary(err != nil, "falló", st))
	}

	// reparto
	var serial, last []*Item
	groups := map[string][]*Item{}
	pools := map[string][]*Item{}
	npar := 0
	for _, it := range todo {
		_, isBatch := e.batches[it.Action]
		_, isTask := e.tasks[it.Action]
		switch {
		case isBatch:
			groups[it.Action] = append(groups[it.Action], it)
			npar++
		case isTask:
			pools[it.Action] = append(pools[it.Action], it)
			npar++
		case it.Action == "reboot":
			last = append(last, it)
		default:
			serial = append(serial, it)
		}
	}
	one := func(it *Item) {
		begin(it)
		e.mu.Lock()
		e.status = "Procesando " + it.Name + "..."
		e.item, e.act, e.sub, e.subPct = it.Name, actScene(it.Action), "", -1
		e.running = []string{it.Name}
		e.mu.Unlock()
		e.Log("title", "▸ %s", it.Name)
		a, found := e.actions[it.Action]
		if !found {
			finish(it, "", fmt.Errorf("esta acción todavía no está disponible en la versión %s", AppVersion))
			return
		}
		st, err := runAction(a, e, it)
		finish(it, st, err)
	}
	// 1) ajustes y limpiezas
	for _, it := range serial {
		one(it)
	}
	// 2) todo lo que puede ir a la vez
	if npar > 0 {
		scene := "winupdate"
		for k := range pools {
			if scene = actScene(k); k == "winget" {
				break
			}
		}
		e.mu.Lock()
		e.act = scene
		e.mu.Unlock()
	}
	type pend struct {
		it *Item
		f  func(t *Task) (string, error)
	}
	var later []pend
	var lmu sync.Mutex
	var wg sync.WaitGroup
	for name, l := range groups {
		wg.Add(1)
		go func(name string, l []*Item) {
			defer wg.Done()
			title := map[string]string{"winupdate": "Windows Update"}[name]
			var names []string
			for _, it := range l {
				begin(it)
				names = append(names, it.Name)
			}
			if len(l) > 1 {
				title += fmt.Sprintf(" (%d)", len(l))
			}
			e.Log("title", "▸ %s, de una vez", title)
			t := e.startJob(title, names, npar > 1)
			var res map[string]BatchResult
			safeTask("tanda "+name, func() TaskResult { res = e.batches[name](t, l); return TaskResult{} })
			e.endJob(t)
			for _, it := range l {
				r, ok := res[it.ID]
				if !ok {
					r = BatchResult{Err: fmt.Errorf("no se ha podido completar")}
				}
				finish(it, r.Status, r.Err)
			}
		}(name, l)
	}
	for name, l := range pools {
		k := e.tasks[name]
		ch := make(chan *Item, len(l))
		for _, it := range l {
			ch <- it
		}
		close(ch)
		for w := 0; w < min(max(k.limit, 1), len(l)); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for it := range ch {
					begin(it)
					e.Log("title", "▸ %s", it.Name)
					t := e.startJob(it.Name, []string{it.Name}, npar > 1)
					r := safeTask("acción "+it.Action+" ("+it.Name+")", func() TaskResult { return k.run(t, it) })
					e.endJob(t)
					if r.Later != nil {
						e.Log("info", "%s se deja para el final, sin hacer esperar a los demás.", it.Name)
						lmu.Lock()
						later = append(later, pend{it, r.Later})
						lmu.Unlock()
						continue
					}
					finish(it, r.Status, r.Err)
				}
			}()
		}
	}
	wg.Wait()
	// 3) los que no se han dejado, uno a uno
	for _, p := range later {
		e.Log("title", "▸ %s", p.it.Name)
		t := e.startJob(p.it.Name, []string{p.it.Name}, false)
		r := safeTask("otras vías ("+p.it.Name+")", func() TaskResult { st, err := p.f(t); return TaskResult{Status: st, Err: err} })
		e.endJob(t)
		finish(p.it, r.Status, r.Err)
	}
	// 4) reiniciar, lo último
	for _, it := range last {
		one(it)
	}

	e.St.SaveConfig()
	items := e.Items()
	e.St.SaveItems(items)
	e.mu.Lock()
	took := fmtSecs(time.Since(t0))
	switch {
	case fail == 0:
		e.result = fmt.Sprintf("Hecho en %s: %d elemento(s) resuelto(s).", took, ok)
	case ok == 0:
		e.result = fmt.Sprintf("No se pudo resolver ninguno de los %d elemento(s). Mira el Registro.", fail)
	default:
		e.result = fmt.Sprintf("%d resuelto(s) y %d con error en %s. Mira el Registro.", ok, fail, took)
	}
	e.busy, e.status, e.prog = false, "Listo.", [2]int{0, 0}
	e.resetProgress()
	e.runCats = nil
	e.mu.Unlock()
	e.Timing("tanda", fmt.Sprintf("%d elemento(s)", len(todo)), time.Since(t0), fmt.Sprintf("%d bien, %d mal", ok, fail))
	e.St.AddScore(Score(items))
	// Se vuelve a comprobar de verdad lo que se ha tocado (versión instalada, espacio que queda,
	// ajuste aplicado), para que lo que se ve nunca se quede con datos viejos.
	cats := map[string]bool{}
	for _, it := range todo {
		cats[it.Category] = true
	}
	var cl []string
	for c := range cats {
		cl = append(cl, c)
	}
	sort.Strings(cl)
	if postRunRefresh {
		go e.RefreshCats(cl...)
	}
}

// postRunRefresh: en las pruebas se apaga (el refresco en segundo plano escribiría después del test).
var postRunRefresh = true

func fmtSecs(d time.Duration) string {
	s := int(d.Seconds() + 0.5)
	if s < 60 {
		return fmt.Sprintf("%d s", s)
	}
	return fmt.Sprintf("%d min %02d s", s/60, s%60)
}

// par ejecuta varias funciones a la vez y espera a todas. Si una falla con un «panic», sigue
// saliendo por quien llama (que lo captura y lo anota), no tira el programa.
func par(fns ...func()) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var bad any
	for _, f := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					bad = r
					mu.Unlock()
				}
			}()
			f()
		}()
	}
	wg.Wait()
	if bad != nil {
		panic(bad)
	}
}
