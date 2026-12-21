package main

// Etiquetas de los correos, en cualquier proveedor:
//   - Gmail: sus etiquetas de verdad (extensión X-GM-LABELS), sin las de sistema (Recibidos,
//     Importante, Destacados…).
//   - Resto (Outlook, Yahoo, iCloud, GMX, Thunderbird, servidores propios…): las «palabras
//     clave» IMAP que guardan los programas de correo como etiquetas ($label1 = Importante…).

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

var gmLabelsRe = regexp.MustCompile(`X-GM-LABELS \(`)

// parseGMLabels lee «X-GM-LABELS (\Inbox "Compras" Gestiones {#0})» de una respuesta.
func parseGMLabels(r imapResp) []string {
	loc := gmLabelsRe.FindStringIndex(r.Line)
	if loc == nil {
		return nil
	}
	s := r.Line[loc[1]:]
	var out []string
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ')':
			return cleanLabels(out)
		case c == ' ':
			i++
		case c == '"':
			var b strings.Builder
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
			out = append(out, b.String())
		case c == '{' && strings.HasPrefix(s[i:], "{#"):
			j := strings.IndexByte(s[i:], '}')
			if j < 0 {
				return cleanLabels(out)
			}
			if n, err := strconv.Atoi(s[i+2 : i+j]); err == nil && n < len(r.Lits) {
				out = append(out, string(r.Lits[n]))
			}
			i += j + 1
		default:
			j := strings.IndexAny(s[i:], " )")
			if j < 0 {
				j = len(s) - i
			}
			out = append(out, s[i:i+j])
			i += j
		}
	}
	return cleanLabels(out)
}

// etiquetas de sistema de Gmail y palabras clave técnicas que no son etiquetas del usuario
var sysLabels = map[string]bool{
	`\inbox`: true, `\important`: true, `\starred`: true, `\sent`: true, `\draft`: true, `\drafts`: true,
	`\trash`: true, `\spam`: true, `\junk`: true, `\all`: true, `\allmail`: true, `\flagged`: true,
	`\seen`: true, `\answered`: true, `\deleted`: true, `\recent`: true, `\*`: true,
	`$forwarded`: true, `$mdnsent`: true, `$junk`: true, `$notjunk`: true, `junk`: true, `nonjunk`: true, `notjunk`: true,
	`$phishing`: true, `$submitpending`: true, `$submitted`: true, `$hasattachment`: true, `$hasnoattachment`: true,
	`$autojunk`: true, `$autonotjunk`: true, `$mailflagbit0`: true, `$mailflagbit1`: true, `$mailflagbit2`: true,
	`$notphishing`: true, `$unknown`: true, `$isfirstinthread`: true, `$haschat`: true, `$hasmemo`: true,
	`$hasevent`: true, `$hastodo`: true, `$followed`: true, `$muted`: true, `$important`: true, `$seen`: true,
}

// etiquetas de Thunderbird (y compatibles)
var tbLabels = map[string]string{`$label1`: "Importante", `$label2`: "Trabajo", `$label3`: "Personal", `$label4`: "Pendiente", `$label5`: "Más tarde"}

func cleanLabels(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range in {
		k := strings.ToLower(l)
		if sysLabels[k] || l == "" {
			continue
		}
		if n, ok := tbLabels[k]; ok {
			l = n
		} else {
			l = decodeMUTF7(l)
			if !strings.HasPrefix(l, "$") {
				l = strings.ReplaceAll(l, "_", " ")
			}
			if strings.HasPrefix(l, "[Gmail]/") || strings.HasPrefix(l, "[Google Mail]/") || strings.EqualFold(l, "INBOX") {
				continue
			}
		}
		if !seen[strings.ToLower(l)] {
			seen[strings.ToLower(l)] = true
			out = append(out, l)
		}
	}
	return out
}

// keywordLabels: palabras clave IMAP (FLAGS sin «\») que son etiquetas del usuario.
func keywordLabels(flags []string) []string {
	var ks []string
	for _, f := range flags {
		if !strings.HasPrefix(f, `\`) {
			ks = append(ks, f)
		}
	}
	return cleanLabels(ks)
}

// pestañas de Gmail: categoría de su buscador → nombre que se ve en Gmail en español
var gmailTabs = [][2]string{{"promotions", "Promociones"}, {"social", "Social"}, {"updates", "Notificaciones"}, {"forums", "Foros"}}

// ---------- poner y quitar etiquetas ----------

// encodeMUTF7: nombre en UTF-7 modificado (RFC 3501 5.1.3), como guardan Gmail y los
// servidores IMAP los nombres con tildes.
func encodeMUTF7(s string) string {
	var b strings.Builder
	var pend []rune
	flush := func() {
		if len(pend) == 0 {
			return
		}
		var u []byte
		for _, r := range pend {
			if r > 0xFFFF {
				r -= 0x10000
				hi, lo := 0xD800+(r>>10), 0xDC00+(r&0x3FF)
				u = append(u, byte(hi>>8), byte(hi), byte(lo>>8), byte(lo))
			} else {
				u = append(u, byte(r>>8), byte(r))
			}
		}
		enc := base64.StdEncoding.EncodeToString(u)
		enc = strings.TrimRight(strings.ReplaceAll(enc, "/", ","), "=")
		b.WriteString("&" + enc + "-")
		pend = nil
	}
	for _, r := range s {
		switch {
		case r == '&':
			flush()
			b.WriteString("&-")
		case r >= 0x20 && r <= 0x7e:
			flush()
			b.WriteRune(r)
		default:
			pend = append(pend, r)
		}
	}
	flush()
	return b.String()
}

func isTab(l string) bool {
	for _, t := range gmailTabs {
		if strings.EqualFold(t[1], l) {
			return true
		}
	}
	return false
}

// keywordFor: nombre de etiqueta → palabra clave IMAP (no Gmail).
func keywordFor(name string) (string, error) {
	for k, v := range tbLabels {
		if strings.EqualFold(v, name) {
			return k, nil
		}
	}
	kw := encodeMUTF7(strings.ReplaceAll(strings.TrimSpace(name), " ", "_"))
	if kw == "" || strings.HasPrefix(kw, `\`) || strings.ContainsAny(kw, `(){%*"]\`) {
		return "", errString("ese nombre de etiqueta no vale: quita los paréntesis, comillas, asteriscos o barras")
	}
	return kw, nil
}

func validLabelName(l string) bool {
	l = strings.TrimSpace(l)
	return l != "" && len([]rune(l)) <= 60 && !strings.ContainsAny(l, "\r\n\"\\")
}

// SetLabels pone y quita etiquetas en esos correos, en el servidor. Devuelve las etiquetas
// que tiene cada correo después (leídas de nuevo del servidor).
func (s *MailService) SetLabels(keys, add, remove []string) (map[string][]string, error) {
	g, err := s.groupKeys(keys)
	if err != nil {
		return nil, err
	}
	var addL, remL []string
	for _, l := range add {
		if l = strings.TrimSpace(l); validLabelName(l) && !isTab(l) {
			addL = append(addL, l)
		} else if !isTab(l) {
			return nil, errString("el nombre de etiqueta «" + l + "» no vale")
		}
	}
	for _, l := range remove {
		if l = strings.TrimSpace(l); l != "" && !isTab(l) {
			remL = append(remL, l)
		}
	}
	out := map[string][]string{}
	for id, ms := range g {
		err := s.withIMAP(id, func(c *imapClient, acc *MailAccount) error {
			if _, err := c.Select(ms[0].Folder, false); err != nil {
				return err
			}
			set := uidSet(uidsOf(ms))
			gmail := isGmail(c, acc)
			quote := func(ls []string, gm bool) (string, error) {
				var parts []string
				for _, l := range ls {
					if gm {
						parts = append(parts, imapQuoteMailbox(encodeMUTF7(l)))
						continue
					}
					kw, err := keywordFor(l)
					if err != nil {
						return "", err
					}
					parts = append(parts, kw)
				}
				return strings.Join(parts, " "), nil
			}
			field := "FLAGS.SILENT"
			if gmail {
				field = "X-GM-LABELS.SILENT"
			}
			for _, op := range []struct {
				sign string
				ls   []string
			}{{"+", addL}, {"-", remL}} {
				if len(op.ls) == 0 {
					continue
				}
				q, err := quote(op.ls, gmail)
				if err != nil {
					return err
				}
				if err := c.UIDStore(set, op.sign+field, q); err != nil {
					if !gmail {
						return errString("tu proveedor de correo no deja poner etiquetas propias en los correos (" + friendlyMailErr(err) + ")")
					}
					return err
				}
			}
			// se leen de nuevo, para enseñar lo que de verdad ha quedado en el servidor
			item := "BODY.PEEK[HEADER.FIELDS (DATE)]"
			if gmail {
				item = "X-GM-LABELS " + item
			}
			fs, err := c.UIDFetch(set, item)
			if err != nil {
				return err
			}
			byUID := map[uint32]*inboxMsg{}
			for _, m := range ms {
				byUID[m.UID] = m
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, f := range fs {
				m := byUID[f.UID]
				if m == nil {
					continue
				}
				var tabs []string
				for _, l := range m.Labels {
					if isTab(l) {
						tabs = append(tabs, l)
					}
				}
				ls := keywordLabels(f.Flags)
				if gmail {
					ls = cleanLabels(append(append(tabs, parseGMLabels(f.Resp)...), ls...))
				}
				if ls == nil {
					ls = []string{}
				}
				m.Labels = ls
				out[m.Key] = ls
			}
			return nil
		})
		if err != nil {
			return out, err
		}
	}
	s.Log("ok", "Etiquetas cambiadas en %d correo(s)", len(out))
	return out, nil
}
