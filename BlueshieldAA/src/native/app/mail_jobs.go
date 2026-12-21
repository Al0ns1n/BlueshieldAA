package main

// Trabajos de correo en segundo plano (bajas y borrados de muchos sitios a la vez), con el
// resultado de cada sitio a medida que se hace: la pantalla lo enseña en tiempo real.

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

type JobItem struct {
	Domain string `json:"domain"`
	Status string `json:"status"` // ok | manual | error | skip | deleted | info
	Detail string `json:"detail"`
	Moved  int    `json:"moved,omitempty"`
	At     int64  `json:"at"`
}

type MailJob struct {
	Kind    string              `json:"kind"` // unsub | delete
	Mode    string              `json:"mode"`
	Running bool                `json:"running"`
	Total   int                 `json:"total"`
	Done    int                 `json:"done"`
	Text    string              `json:"text"`
	Items   []JobItem           `json:"items"`
	Manual  []map[string]string `json:"manual"`
	OK      int                 `json:"ok"`
	Moved   int                 `json:"moved"`
	Error   string              `json:"error"`
	Started int64               `json:"started"`
	Seq     int                 `json:"seq"` // cambia con cada novedad
}

type mailJobs struct {
	mu  sync.Mutex
	job *MailJob
}

var mlJobs mailJobs

func (j *mailJobs) update(f func(m *MailJob)) {
	j.mu.Lock()
	f(j.job)
	j.job.Seq++
	j.mu.Unlock()
}

func (j *mailJobs) start(kind, mode string, total int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.job != nil && j.job.Running {
		return errors.New("ya hay una tarea de correo en marcha; espera a que termine")
	}
	j.job = &MailJob{Kind: kind, Mode: mode, Running: true, Total: total, Items: []JobItem{}, Manual: []map[string]string{}, Started: time.Now().Unix()}
	return nil
}

// JobPoll devuelve una copia del trabajo actual (o nil si no hay ninguno).
func (s *MailService) JobPoll() *MailJob {
	mlJobs.mu.Lock()
	defer mlJobs.mu.Unlock()
	if mlJobs.job == nil {
		return nil
	}
	c := *mlJobs.job
	// nunca null en la interfaz (una lista vacía rompía el final de la ventana: sin «Cerrar»)
	c.Items = append([]JobItem{}, mlJobs.job.Items...)
	c.Manual = append([]map[string]string{}, mlJobs.job.Manual...)
	return &c
}

func (s *MailService) StartUnsubJob(domains []string, mode string) error {
	if mode != "todo" {
		mode = "publicidad"
	}
	recs := s.recsFor(domains)
	if len(recs) == 0 {
		return errors.New("no hay sitios que procesar")
	}
	if err := mlJobs.start("unsub", mode, len(recs)); err != nil {
		return err
	}
	mlJobs.update(func(m *MailJob) { m.Text = "Empezando…" })
	go func() {
		defer jobRecover()
		res := s.runUnsubP(recs, mode, func(dom, st, detail string) {
			mlJobs.update(func(m *MailJob) {
				if dom == "" {
					m.Text = detail
					return
				}
				m.Done++
				m.Text = "Dándote de baja… " + dom
				m.Items = append(m.Items, JobItem{Domain: dom, Status: st, Detail: detail, At: time.Now().Unix()})
			})
		})
		// Comprobación real: se mira en el buzón si el remitente ha confirmado la baja
		var check []string
		mlJobs.mu.Lock()
		for _, it := range mlJobs.job.Items {
			if it.Status == "ok" || it.Status == "sent" {
				check = append(check, it.Domain)
			}
		}
		mlJobs.mu.Unlock()
		if len(check) > 0 {
			mlJobs.update(func(m *MailJob) { m.Text = "Esperando la confirmación del remitente en tu buzón…" })
			time.Sleep(unsubConfirmWait)
			mlJobs.update(func(m *MailJob) { m.Text = "Comprobando en tu buzón que la baja se ha hecho…" })
			vres := s.VerifyUnsubs(check)
			var recs map[string]UnsubRec
			s.V.With(false, func(d *MailData) {
				recs = map[string]UnsubRec{}
				for _, dom := range check {
					recs[dom] = d.Unsub[dom]
				}
			})
			mlJobs.update(func(m *MailJob) {
				for i, it := range m.Items {
					if vres[it.Domain] == "confirmada" {
						m.Items[i].Status, m.Items[i].Detail = "confirmed", recs[it.Domain].ConfirmHow
					}
				}
			})
		}
		mlJobs.update(func(m *MailJob) {
			m.Running, m.OK, m.Manual, m.Text = false, res.OK, res.Manual, "Terminado"
		})
	}()
	return nil
}

func (s *MailService) StartDeleteJob(domains []string, mode string) error {
	if len(domains) == 0 {
		return errors.New("no hay sitios que procesar")
	}
	if err := mlJobs.start("delete", mode, len(domains)); err != nil {
		return err
	}
	go func() {
		defer jobRecover()
		seen := map[string]bool{}
		mlJobs.update(func(m *MailJob) { m.Text = "Empezando…" })
		n, err := s.DeleteFromDomainsP(domains, mode, func(dom string, moved int, acc string) {
			mlJobs.update(func(m *MailJob) {
				if !seen[dom] {
					seen[dom] = true
					m.Done++
				}
				m.Moved += moved
				m.Text = "Moviendo a la papelera… " + dom
				m.Items = append(m.Items, JobItem{Domain: dom, Status: "deleted", Moved: moved, Detail: acc, At: time.Now().Unix()})
			})
		}, func(t string) { mlJobs.update(func(m *MailJob) { m.Text = t }) })
		mlJobs.update(func(m *MailJob) {
			m.Running, m.Moved, m.Text = false, n, "Terminado"
			m.Done = m.Total
			if err != nil {
				m.Error = friendlyMailErr(err)
			}
		})
	}()
	return nil
}

// jobRecover: si algo falla por dentro, la tarea se da por terminada con el error (la ventana
// nunca se queda esperando).
// unsubConfirmWait: los remitentes que confirman la baja por email suelen hacerlo en segundos.
var unsubConfirmWait = 10 * time.Second

func jobRecover() {
	if e := recover(); e != nil {
		mlJobs.update(func(m *MailJob) {
			m.Running, m.Text, m.Error = false, "Terminado", fmt.Sprint("fallo interno: ", e)
		})
	}
}
