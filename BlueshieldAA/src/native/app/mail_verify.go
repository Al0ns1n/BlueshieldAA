package main

// Comprobación REAL de las bajas: después de darse de baja se mira en el buzón (directamente en
// el servidor) qué ha llegado de ese sitio desde entonces:
//   - un correo del remitente confirmando la baja («Te has dado de baja», «You've been
//     unsubscribed»…) → confirmada por el remitente;
//   - publicidad nueva más de 2 días después de la baja → no ha funcionado (siguen);
//   - nada de publicidad en una semana (3 días si la aceptó su servidor al momento) → confirmada.

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

var unsubConfirmRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`unsubscri(bed|ption (confirmed|successful|complete))`, `you('ve| have) been (removed|unsubscribed|opted out)`,
	`(will|won't|will not) (no longer )?receive`, `no longer (receive|be receiving|subscribed)`, `opt(ed)?[- ]out (confirmed|successful)`,
	`removed from (our|the|this) (mailing )?list`, `subscription (cancel+ed|removed|ended)`,
	`baja (confirmada|realizada|completada|tramitada|procesada|correcta)`, `(te|se) (has|ha) dado de baja`,
	`confirmaci[oó]n de (la )?baja`, `hemos (procesado|recibido|tramitado) tu (solicitud de )?baja`,
	`ya no (recibir[aá]s|vas a recibir)`, `(cancelaci[oó]n|anulaci[oó]n) de (la )?suscripci[oó]n`, `suscripci[oó]n cancelada`,
	`d[ée]sinscription`, `d[ée]sabonnement`, `abmeldung`, `abgemeldet`, `disiscrizione`,
}, "|"))

func isUnsubConfirmSubject(s string) bool { return unsubConfirmRe.MatchString(s) }

// unsubVerifyCap: lo máximo que se espera por cuenta al comprobar las bajas.
var unsubVerifyCap = 15 * time.Second

type verifyFound struct {
	confirm     int64
	confirmSubj string
	promoAfter  int64
}

// VerifyUnsubs mira en el buzón cómo han ido las bajas de esos sitios (o de todas las de los
// últimos 30 días si no se dice ninguno) y guarda el resultado. Devuelve dominio → comprobación.
func (s *MailService) VerifyUnsubs(domains []string) map[string]string {
	var st map[string]UnsubRec
	s.V.With(false, func(d *MailData) {
		st = map[string]UnsubRec{}
		for k, v := range d.Unsub {
			st[k] = v
		}
	})
	now := time.Now().Unix()
	want := map[string]UnsubRec{}
	if len(domains) == 0 {
		for k, v := range st {
			// sin confirmar: las recientes, y las que aún no se han mirado pasado su plazo
			if v.Confirmed == 0 && (now-v.Date < 30*86400 || v.Checked < v.Date+7*86400) {
				want[k] = v
			}
		}
	} else {
		for _, d := range domains {
			if v, ok := st[d]; ok {
				want[d] = v
			}
		}
	}
	out := map[string]string{}
	if len(want) == 0 {
		return out
	}
	since := map[string]int64{}
	for d, v := range want {
		since[d] = v.Date
	}
	found := map[string]*verifyFound{}
	s.scanSince(since, unsubVerifyCap, func(dom string, h mailHeader) {
		if found[dom] == nil {
			found[dom] = &verifyFound{}
		}
		v := found[dom]
		switch {
		case isUnsubConfirmSubject(h.Subject):
			if h.TS > v.confirm {
				v.confirm, v.confirmSubj = h.TS, h.Subject
			}
		case !isNoticeSubject(h.Subject) && (h.UnsubHTTP != "" || h.UnsubMail != "") && h.TS > want[dom].Date+2*86400:
			if h.TS > v.promoAfter {
				v.promoAfter = h.TS
			}
		}
	})
	s.V.With(true, func(d *MailData) {
		for dom, base := range want {
			r, ok := d.Unsub[dom]
			if !ok || r.Date != base.Date { // se ha vuelto a pedir la baja mientras tanto
				continue
			}
			r.Checked = now
			if v := found[dom]; v != nil {
				if v.promoAfter > r.PromoAfter {
					r.PromoAfter = v.promoAfter
				}
				if v.confirm > 0 && r.Confirmed == 0 {
					r.Confirmed, r.ConfirmHow = v.confirm, "el remitente lo ha confirmado por email: «"+trimRunes(v.confirmSubj, 70)+"»"
				}
			}
			d.Unsub[dom] = r
			out[dom] = UnsubCheck(&r, 0, now)
		}
	})
	for dom, c := range out {
		s.Log(map[bool]string{true: "ok", false: "info"}[c == "confirmada"], "Baja de %s comprobada en el buzón: %s", dom, c)
	}
	return out
}

func trimRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// scanSince lee, directamente del servidor, las cabeceras de los correos que cada sitio te ha
// mandado desde una fecha (since: dominio → desde cuándo) y llama a fn con cada una (nunca a la
// vez). Cada cuenta se mira en paralelo, con un tope de tiempo: si el servidor tarda, se
// abandona (lo leído hasta entonces vale).
func (s *MailService) scanSince(since map[string]int64, capT time.Duration, fn func(dom string, h mailHeader)) {
	if len(since) == 0 {
		return
	}
	doms := make([]string, 0, len(since))
	for d := range since {
		doms = append(doms, d)
	}
	byAcc := map[string][]string{}
	known := map[string]bool{}
	for _, r := range s.recsFor(doms) {
		known[r.Domain] = true
		for _, id := range r.Accounts {
			byAcc[id] = append(byAcc[id], r.Domain)
		}
	}
	// dominios que no salen en el escaneo (p. ej. la empresa que contesta: Slack → salesforce.com):
	// se miran en todas las cuentas
	for _, d := range doms {
		if !known[d] {
			for _, a := range s.Accounts() {
				byAcc[a.ID] = append(byAcc[a.ID], d)
			}
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for id, list := range byAcc {
		wg.Add(1)
		go func(id string, list []string) {
			defer wg.Done()
			done := make(chan struct{})
			var cur *imapClient
			abandoned := false
			go func() {
				defer close(done)
				_ = s.withIMAP(id, func(c *imapClient, acc *MailAccount) error {
					mu.Lock()
					cur = c
					stop := abandoned
					mu.Unlock()
					if stop {
						return nil
					}
					l, err := c.List()
					if err != nil {
						return err
					}
					gmail := isGmail(c, acc)
					for _, f := range pickScanFolders(l) {
						if _, err := c.Select(f.Name, true); err != nil {
							continue
						}
						for _, dom := range list {
							from := time.Unix(since[dom], 0).Add(-24 * time.Hour)
							crit := `FROM ` + imapQuoteMailbox(dom) + ` SINCE ` + from.Format("02-Jan-2006")
							if gmail {
								crit = `X-GM-RAW ` + imapQuoteMailbox("from:"+dom+" after:"+from.Format("2006/01/02"))
							}
							uids, err := c.UIDSearch(crit)
							if err != nil || len(uids) == 0 {
								continue
							}
							if len(uids) > 30 {
								uids = uids[len(uids)-30:]
							}
							fs, err := c.UIDFetch(uidSet(uids), "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE LIST-UNSUBSCRIBE)]")
							if err != nil {
								continue
							}
							mu.Lock()
							for _, m := range fs {
								h := parseHeader(m.Body)
								if domainOf(h.FromAddr) == dom && h.TS >= since[dom]-60 {
									fn(dom, h)
								}
							}
							mu.Unlock()
						}
					}
					return nil
				})
			}()
			select {
			case <-done:
			case <-time.After(capT):
				mu.Lock()
				abandoned = true
				cur.Abort()
				mu.Unlock()
			}
		}(id, list)
	}
	wg.Wait()
	// lo que siga leyendo una cuenta abandonada ya no llama a fn
	mu.Lock()
	fn = func(string, mailHeader) {}
	mu.Unlock()
}
