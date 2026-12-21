package main

// Servicio de correo: cuentas, bandeja unificada, lectura, envío, borrado y bajas.
// Las funciones de la interfaz (mail_ui_windows.go) son una capa fina sobre esto.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type mailProvider struct {
	Label, IMAPHost, SMTPHost, SMTPMode, Auth string
	IMAPPort, SMTPPort                        int
}

var mailProviders = map[string]mailProvider{
	"gmail":   {"Gmail", "imap.gmail.com", "smtp.gmail.com", "ssl", "password", 993, 465},
	"outlook": {"Outlook / Hotmail", "outlook.office365.com", "smtp-mail.outlook.com", "starttls", "oauth_ms", 993, 587},
	"imap":    {"Otro (IMAP)", "", "", "ssl", "password", 993, 465},
}

// Servidores conocidos para autocompletar "Otro (IMAP)": imap, puerto, smtp, puerto, modo
var knownMailServers = map[string][5]string{
	"yahoo.com": {"imap.mail.yahoo.com", "993", "smtp.mail.yahoo.com", "465", "ssl"}, "yahoo.es": {"imap.mail.yahoo.com", "993", "smtp.mail.yahoo.com", "465", "ssl"},
	"ymail.com": {"imap.mail.yahoo.com", "993", "smtp.mail.yahoo.com", "465", "ssl"}, "icloud.com": {"imap.mail.me.com", "993", "smtp.mail.me.com", "587", "starttls"},
	"me.com": {"imap.mail.me.com", "993", "smtp.mail.me.com", "587", "starttls"}, "mac.com": {"imap.mail.me.com", "993", "smtp.mail.me.com", "587", "starttls"},
	"gmx.com": {"imap.gmx.com", "993", "mail.gmx.com", "587", "starttls"}, "gmx.es": {"imap.gmx.com", "993", "mail.gmx.com", "587", "starttls"},
	"gmx.net": {"imap.gmx.net", "993", "mail.gmx.net", "587", "starttls"}, "aol.com": {"imap.aol.com", "993", "smtp.aol.com", "465", "ssl"},
	"yandex.com": {"imap.yandex.com", "993", "smtp.yandex.com", "465", "ssl"}, "zoho.com": {"imap.zoho.com", "993", "smtp.zoho.com", "465", "ssl"},
	"zohomail.eu": {"imap.zoho.eu", "993", "smtp.zoho.eu", "465", "ssl"},
}

type inboxMsg struct {
	Key      string   `json:"key"`
	AccID    string   `json:"accId"`
	Account  string   `json:"account"`
	UID      uint32   `json:"uid"`
	FromName string   `json:"fromName"`
	FromAddr string   `json:"fromAddr"`
	Subject  string   `json:"subject"`
	TS       int64    `json:"ts"`
	Seen     bool     `json:"seen"`
	Unsub    bool     `json:"unsub"`
	Notice   bool     `json:"notice"`
	Folder   string   `json:"-"`
	Labels   []string `json:"labels"`
	info     UnsubInfo
}

type MailService struct {
	V     *MailVault
	Open  func(string)                // abre una URL en el navegador del usuario
	Log   func(l, f string, a ...any) // registro técnico
	mu    sync.Mutex
	inbox map[string]*inboxMsg
	scan  scanState
}

func NewMailService(dir string, open func(string), log func(string, string, ...any)) *MailService {
	if log == nil {
		log = func(string, string, ...any) {}
	}
	return &MailService{V: NewMailVault(dir), Open: open, Log: log, inbox: map[string]*inboxMsg{}}
}

// ---------- cuentas ----------

func (s *MailService) account(id string) (*MailAccount, string, error) {
	var acc MailAccount
	var cid string
	found := false
	err := s.V.With(false, func(d *MailData) {
		cid = d.MSClientID
		for _, a := range d.Accounts {
			if a.ID == id {
				acc, found = *a, true
			}
		}
	})
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", errors.New("esa cuenta ya no existe")
	}
	return &acc, cid, nil
}

func (s *MailService) Accounts() []*MailAccount {
	var out []*MailAccount
	s.V.With(false, func(d *MailData) {
		for _, a := range d.Accounts {
			c := *a
			out = append(out, &c)
		}
	})
	return out
}

type AccountIn struct {
	ID, Provider, Email, Password, IMAPHost, SMTPHost, SMTPMode string
	IMAPPort, SMTPPort                                          int
}

func (s *MailService) SaveAccount(in AccountIn) (*MailAccount, error) {
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if !bareAddrRe.MatchString(in.Email) {
		return nil, errors.New("escribe una dirección de correo válida")
	}
	p, ok := mailProviders[in.Provider]
	if !ok {
		return nil, errors.New("proveedor desconocido")
	}
	acc := &MailAccount{ID: in.ID, Provider: in.Provider, Email: in.Email, Auth: p.Auth,
		IMAPHost: p.IMAPHost, IMAPPort: p.IMAPPort, SMTPHost: p.SMTPHost, SMTPPort: p.SMTPPort, SMTPMode: p.SMTPMode}
	if in.Provider == "imap" {
		acc.IMAPHost, acc.SMTPHost, acc.SMTPMode = strings.TrimSpace(in.IMAPHost), strings.TrimSpace(in.SMTPHost), in.SMTPMode
		acc.IMAPPort, acc.SMTPPort = in.IMAPPort, in.SMTPPort
		if acc.IMAPHost == "" {
			return nil, errors.New("falta el servidor IMAP")
		}
		if acc.IMAPPort == 0 {
			acc.IMAPPort = 993
		}
		if acc.SMTPMode != "starttls" {
			acc.SMTPMode = "ssl"
		}
	}
	if in.Provider == "gmail" {
		in.Password = strings.ReplaceAll(in.Password, " ", "")
	}
	var err error
	s.V.With(true, func(d *MailData) {
		var old *MailAccount
		for _, a := range d.Accounts {
			if a.ID == acc.ID && acc.ID != "" {
				old = a
			} else if a.Email == acc.Email {
				err = errors.New("esa cuenta ya está añadida")
				return
			}
		}
		if acc.Auth == "password" {
			acc.Password = in.Password
			if acc.Password == "" && old != nil && old.Auth == "password" {
				acc.Password = old.Password // al editar, vacío = no cambiar
			}
			if acc.Password == "" {
				err = errors.New("falta la contraseña de aplicación")
				return
			}
		} else if old != nil && old.Email == acc.Email {
			acc.Refresh = old.Refresh
		}
		if old != nil {
			*old = *acc
			return
		}
		acc.ID = randB64(6)
		d.Accounts = append(d.Accounts, acc)
	})
	if err != nil {
		return nil, err
	}
	return acc, nil
}

func (s *MailService) RemoveAccount(id string) error {
	err := s.V.With(true, func(d *MailData) {
		out := d.Accounts[:0]
		for _, a := range d.Accounts {
			if a.ID != id {
				out = append(out, a)
			}
		}
		d.Accounts = out
	})
	s.V.DeleteCache(id)
	s.mu.Lock()
	for k, m := range s.inbox {
		if m.AccID == id {
			delete(s.inbox, k)
		}
	}
	s.mu.Unlock()
	msTokMu.Lock()
	delete(msTok, id)
	msTokMu.Unlock()
	return err
}

// MSLogin abre el inicio de sesión de Microsoft para una cuenta de Outlook y guarda el token.
func (s *MailService) MSLogin(id string) error {
	acc, cid, err := s.account(id)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cid) == "" {
		return errors.New("falta el ID de aplicación (cliente) de Microsoft: añádelo en Correo → Cuentas")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ref, err := msInteractive(ctx, cid, acc.Email, acc.ID, s.Open)
	if err != nil {
		return err
	}
	return s.V.With(true, func(d *MailData) {
		for _, a := range d.Accounts {
			if a.ID == id {
				a.Refresh = ref
			}
		}
	})
}

func (s *MailService) connect(acc *MailAccount, cid string) (*imapClient, error) {
	c, err := imapDial(acc.IMAPHost, acc.IMAPPort)
	if err != nil {
		return nil, err
	}
	if acc.Auth == "oauth_ms" {
		tok, nr, err := msAccess(cid, acc)
		if err == nil && nr != "" {
			s.V.With(true, func(d *MailData) {
				for _, a := range d.Accounts {
					if a.ID == acc.ID {
						a.Refresh = nr
					}
				}
			})
		}
		if err == nil {
			err = c.XOAuth2(acc.Email, tok)
		}
		if err != nil {
			c.conn.Close()
			return nil, err
		}
		return c, nil
	}
	if err := c.Login(acc.Email, acc.Password); err != nil {
		c.conn.Close()
		return nil, err
	}
	return c, nil
}

func (s *MailService) withIMAP(id string, f func(c *imapClient, acc *MailAccount) error) error {
	acc, cid, err := s.account(id)
	if err != nil {
		return err
	}
	c, err := s.connect(acc, cid)
	if err != nil {
		return err
	}
	defer c.Close()
	return f(c, acc)
}

func (s *MailService) TestAccount(id string) (int, error) {
	n := 0
	err := s.withIMAP(id, func(c *imapClient, _ *MailAccount) error {
		l, err := c.List()
		n = len(l)
		return err
	})
	return n, err
}

// ---------- bandeja unificada ----------

type InboxOut struct {
	Messages []*inboxMsg         `json:"messages"`
	Errors   []map[string]string `json:"errors"`
}

func (s *MailService) FetchInbox(limit int) InboxOut { return s.FetchFolder("inbox", limit) }

// FetchFolder trae los últimos correos de la bandeja de entrada («inbox») o de la papelera
// («trash») de todas las cuentas.
func (s *MailService) FetchFolder(view string, limit int) InboxOut {
	if limit <= 0 {
		limit = 100
	}
	accs := s.Accounts()
	out := InboxOut{Messages: []*inboxMsg{}, Errors: []map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, a := range accs {
		wg.Add(1)
		go func(a *MailAccount) {
			defer wg.Done()
			var msgs []*inboxMsg
			err := s.withIMAP(a.ID, func(c *imapClient, acc *MailAccount) error {
				folder := "INBOX"
				if view == "trash" {
					l, err := c.List()
					if err != nil {
						return err
					}
					if folder = findTrash(l); folder == "" {
						return errString("no se encuentra su papelera")
					}
				}
				if _, err := c.Select(folder, true); err != nil {
					return err
				}
				uids, err := c.UIDSearch("ALL")
				if err != nil {
					return err
				}
				if len(uids) > limit {
					uids = uids[len(uids)-limit:]
				}
				if len(uids) == 0 {
					return nil
				}
				item := "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)]"
				gmail := isGmail(c, acc)
				if gmail {
					item = "X-GM-LABELS " + item // las etiquetas de Gmail
				}
				fs, err := c.UIDFetch(uidSet(uids), item)
				if err != nil {
					return err
				}
				// Gmail: las pestañas (Promociones, Social…) no son etiquetas IMAP; se preguntan
				// a su buscador
				tabs := map[uint32][]string{}
				if gmail {
					for _, t := range gmailTabs {
						if hits, err := c.UIDSearch(`X-GM-RAW ` + imapQuoteMailbox("category:"+t[0])); err == nil {
							for _, u := range hits {
								tabs[u] = append(tabs[u], t[1])
							}
						}
					}
				}
				for _, f := range fs {
					h := parseHeader(f.Body)
					m := &inboxMsg{Key: acc.ID + ":" + view + ":" + strconv.FormatUint(uint64(f.UID), 10), AccID: acc.ID, Account: acc.Email, UID: f.UID,
						FromName: h.FromName, FromAddr: h.FromAddr, Subject: h.Subject, TS: h.TS, Seen: f.Seen(),
						Unsub: h.UnsubMail != "" || h.UnsubHTTP != "", Notice: isNoticeSubject(h.Subject), Folder: folder,
						info: UnsubInfo{Mailto: h.UnsubMail, HTTP: h.UnsubHTTP, OneClick: h.OneClick, Date: h.TS}}
					m.Labels = keywordLabels(f.Flags)
					if gmail {
						m.Labels = append(append(tabs[f.UID], parseGMLabels(f.Resp)...), m.Labels...)
						m.Labels = cleanLabels(m.Labels)
					}
					if m.Labels == nil {
						m.Labels = []string{}
					}
					msgs = append(msgs, m)
				}
				return nil
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors = append(out.Errors, map[string]string{"account": a.Email, "id": a.ID, "error": friendlyMailErr(err),
					"relogin": fmt.Sprint(errors.Is(err, errNeedMSLogin))})
				return
			}
			out.Messages = append(out.Messages, msgs...)
		}(a)
	}
	wg.Wait()
	sort.Slice(out.Messages, func(i, j int) bool { return out.Messages[i].TS > out.Messages[j].TS })
	s.mu.Lock()
	s.inbox = map[string]*inboxMsg{}
	for _, m := range out.Messages {
		s.inbox[m.Key] = m
	}
	s.mu.Unlock()
	return out
}

func (s *MailService) msg(key string) (*inboxMsg, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.inbox[key]
	if m == nil {
		return nil, errors.New("ese correo ya no está en la lista: actualiza la bandeja")
	}
	return m, nil
}

type MessageOut struct {
	Key         string   `json:"key"`
	From        string   `json:"from"`
	To          string   `json:"to"`
	Cc          string   `json:"cc"`
	ReplyTo     string   `json:"replyTo"`
	Subject     string   `json:"subject"`
	TS          int64    `json:"ts"`
	MessageID   string   `json:"messageId"`
	Text        string   `json:"text"`
	HTML        string   `json:"html"`
	Attachments []string `json:"attachments"`
	Account     string   `json:"account"`
}

func (s *MailService) Message(key string) (*MessageOut, error) {
	m, err := s.msg(key)
	if err != nil {
		return nil, err
	}
	var out *MessageOut
	err = s.withIMAP(m.AccID, func(c *imapClient, acc *MailAccount) error {
		if _, err := c.Select(m.Folder, false); err != nil {
			return err
		}
		fs, err := c.UIDFetch(strconv.FormatUint(uint64(m.UID), 10), "BODY.PEEK[]")
		if err != nil {
			return err
		}
		if len(fs) == 0 {
			return errors.New("no se encontró el mensaje (¿se ha borrado o movido?)")
		}
		h, b := parseBody(fs[0].Body)
		out = &MessageOut{Key: key, From: decodeHeader(h.Get("From")), To: decodeHeader(h.Get("To")), Cc: decodeHeader(h.Get("Cc")),
			ReplyTo: decodeHeader(h.Get("Reply-To")), Subject: decodeHeader(h.Get("Subject")), TS: m.TS,
			MessageID: strings.TrimSpace(h.Get("Message-Id")), Text: b.Text, HTML: b.HTML, Attachments: b.Attachments, Account: acc.Email}
		if !m.Seen {
			c.UIDStore(strconv.FormatUint(uint64(m.UID), 10), "+FLAGS.SILENT", `\Seen`)
			s.mu.Lock()
			m.Seen = true
			s.mu.Unlock()
		}
		return nil
	})
	return out, err
}

func (s *MailService) groupKeys(keys []string) (map[string][]*inboxMsg, error) {
	g := map[string][]*inboxMsg{}
	for _, k := range keys {
		m, err := s.msg(k)
		if err != nil {
			return nil, err
		}
		g[m.AccID] = append(g[m.AccID], m)
	}
	return g, nil
}

func uidsOf(ms []*inboxMsg) []uint32 {
	var u []uint32
	for _, m := range ms {
		u = append(u, m.UID)
	}
	return u
}

func (s *MailService) SetSeen(keys []string, seen bool) error {
	g, err := s.groupKeys(keys)
	if err != nil {
		return err
	}
	for id, ms := range g {
		err := s.withIMAP(id, func(c *imapClient, _ *MailAccount) error {
			if _, err := c.Select(ms[0].Folder, false); err != nil {
				return err
			}
			return c.UIDStore(uidSet(uidsOf(ms)), map[bool]string{true: "+FLAGS.SILENT", false: "-FLAGS.SILENT"}[seen], `\Seen`)
		})
		if err != nil {
			return err
		}
		s.mu.Lock()
		for _, m := range ms {
			m.Seen = seen
		}
		s.mu.Unlock()
	}
	return nil
}

func (s *MailService) DeleteMessages(keys []string) error {
	g, err := s.groupKeys(keys)
	if err != nil {
		return err
	}
	for id, ms := range g {
		err := s.withIMAP(id, func(c *imapClient, _ *MailAccount) error {
			l, err := c.List()
			if err != nil {
				return err
			}
			trash := findTrash(l)
			if _, err := c.Select(ms[0].Folder, false); err != nil {
				return err
			}
			if trash != "" && ms[0].Folder == trash {
				// ya está en la papelera: se borra para siempre
				return c.ExpungeUIDs(uidSet(uidsOf(ms)))
			}
			return c.MoveToTrash(uidSet(uidsOf(ms)), trash)
		})
		if err != nil {
			return err
		}
		s.mu.Lock()
		for _, m := range ms {
			delete(s.inbox, m.Key)
		}
		s.mu.Unlock()
	}
	return nil
}

// RestoreMessages devuelve correos de la papelera a la bandeja de entrada.
func (s *MailService) RestoreMessages(keys []string) error {
	g, err := s.groupKeys(keys)
	if err != nil {
		return err
	}
	for id, ms := range g {
		err := s.withIMAP(id, func(c *imapClient, _ *MailAccount) error {
			if _, err := c.Select(ms[0].Folder, false); err != nil {
				return err
			}
			return c.MoveTo(uidSet(uidsOf(ms)), "INBOX")
		})
		if err != nil {
			return err
		}
		s.mu.Lock()
		for _, m := range ms {
			delete(s.inbox, m.Key)
		}
		s.mu.Unlock()
	}
	return nil
}

// EmptyTrash vacía la papelera de esas cuentas (todas si no se dice ninguna): se borran para
// siempre. Devuelve cuántos correos había.
func (s *MailService) EmptyTrash(accIDs []string) (int, error) {
	if len(accIDs) == 0 {
		for _, a := range s.Accounts() {
			accIDs = append(accIDs, a.ID)
		}
	}
	total := 0
	var errs []string
	for _, id := range accIDs {
		err := s.withIMAP(id, func(c *imapClient, acc *MailAccount) error {
			l, err := c.List()
			if err != nil {
				return err
			}
			trash := findTrash(l)
			if trash == "" {
				return errString("no se encuentra su papelera")
			}
			if _, err := c.Select(trash, false); err != nil {
				return err
			}
			uids, err := c.UIDSearch("ALL")
			if err != nil || len(uids) == 0 {
				return err
			}
			for k := 0; k < len(uids); k += 1000 {
				if err := c.ExpungeUIDs(uidSet(uids[k:min(k+1000, len(uids))])); err != nil {
					return err
				}
			}
			total += len(uids)
			s.Log("ok", "Papelera de %s vaciada: %d correos borrados para siempre", acc.Email, len(uids))
			return nil
		})
		if err != nil {
			acc, _, _ := s.account(id)
			name := id
			if acc != nil {
				name = acc.Email
			}
			errs = append(errs, name+": "+friendlyMailErr(err))
		}
	}
	s.mu.Lock()
	for k, m := range s.inbox {
		if strings.Contains(k, ":trash:") || m == nil {
			delete(s.inbox, k)
		}
	}
	s.mu.Unlock()
	if len(errs) > 0 {
		return total, errString(strings.Join(errs, "\n"))
	}
	return total, nil
}

// ---------- envío ----------

func buildMail(from, to, subject, body, inReplyTo string) []byte {
	var b bytes.Buffer
	dom := "localhost"
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		dom = from[i+1:]
	}
	h := [][2]string{{"From", from}, {"To", to}, {"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", time.Now().Format(time.RFC1123Z)}, {"Message-ID", "<" + randB64(12) + "@" + dom + ">"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "quoted-printable"}}
	if inReplyTo != "" {
		h = append(h, [2]string{"In-Reply-To", inReplyTo}, [2]string{"References", inReplyTo})
	}
	for _, kv := range h {
		b.WriteString(kv[0] + ": " + kv[1] + "\r\n")
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
	w.Close()
	return b.Bytes()
}

type xoauth2Auth struct{ user, token string }

func (a xoauth2Auth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}
func (a xoauth2Auth) Next(from []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil
	}
	return nil, nil
}

func (s *MailService) smtpSend(acc *MailAccount, cid string, to []string, msg []byte) error {
	if acc.SMTPHost == "" {
		return errors.New("esta cuenta no tiene servidor de envío (SMTP)")
	}
	addr := net.JoinHostPort(acc.SMTPHost, strconv.Itoa(acc.SMTPPort))
	var c *smtp.Client
	if acc.SMTPMode == "ssl" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 30 * time.Second}, "tcp", addr, mailTLS(acc.SMTPHost))
		if err != nil {
			return err
		}
		conn.SetDeadline(time.Now().Add(60 * time.Second))
		if c, err = smtp.NewClient(conn, acc.SMTPHost); err != nil {
			return err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 30*time.Second)
		if err != nil {
			return err
		}
		conn.SetDeadline(time.Now().Add(60 * time.Second))
		if c, err = smtp.NewClient(conn, acc.SMTPHost); err != nil {
			return err
		}
		if err := c.StartTLS(mailTLS(acc.SMTPHost)); err != nil {
			c.Close()
			return err
		}
	}
	defer c.Close()
	var auth smtp.Auth
	if acc.Auth == "oauth_ms" {
		tok, _, err := msAccess(cid, acc)
		if err != nil {
			return err
		}
		auth = xoauth2Auth{acc.Email, tok}
	} else {
		auth = smtp.PlainAuth("", acc.Email, acc.Password, acc.SMTPHost)
	}
	if err := c.Auth(auth); err != nil {
		return err
	}
	if err := c.Mail(acc.Email); err != nil {
		return err
	}
	for _, t := range to {
		if err := c.Rcpt(t); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (s *MailService) Send(accID, to, subject, body, inReplyTo string) error {
	acc, cid, err := s.account(accID)
	if err != nil {
		return err
	}
	var rcpt []string
	for _, p := range strings.FieldsFunc(to, func(r rune) bool { return r == ',' || r == ';' }) {
		if _, a := parseFrom(strings.TrimSpace(p)); a != "" {
			rcpt = append(rcpt, a)
		}
	}
	if len(rcpt) == 0 {
		return errors.New("falta el destinatario")
	}
	return s.smtpSend(acc, cid, rcpt, buildMail(acc.Email, strings.Join(rcpt, ", "), subject, body, inReplyTo))
}

// ---------- bajas ----------

type UnsubInfo struct {
	Mailto   string `json:"m,omitempty"`
	HTTP     string `json:"h,omitempty"`
	OneClick bool   `json:"o,omitempty"`
	Date     int64  `json:"d,omitempty"`
}

type unsubStep struct {
	Domain, AccID, Kind string // Kind: publicidad | avisos
	Info                UnsubInfo
}

func unsubPlan(r *SiteRec, includeNotices bool) []unsubStep {
	var steps []unsubStep
	seen := map[string]bool{}
	add := func(kind string, m map[string]UnsubInfo) {
		ids := make([]string, 0, len(m))
		for id := range m {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			u := m[id]
			k := id + "|" + u.HTTP + "|" + u.Mailto
			if seen[k] {
				continue
			}
			seen[k] = true
			steps = append(steps, unsubStep{r.Domain, id, kind, u})
		}
	}
	add("publicidad", r.Unsub)
	if includeNotices {
		add("avisos", r.UnsubNotice)
	}
	return steps
}

// Los enlaces de baja vienen dentro de correos de cualquiera: nunca se deja que apunten a la red
// de casa (el router, una impresora, un NAS…) ni al propio equipo. Se comprueba la IP real a la
// que se conecta, también en cada redirección.
var allowLocalForTests = false // solo las pruebas, que usan un servidor local

func publicOnlyDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if allowLocalForTests {
			return nil
		}
		h, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(h)
		if ip == nil || !isPublicIP(ip) {
			return fmt.Errorf("dirección no permitida (%s): no es de Internet", h)
		}
		return nil
	}}
	return d.DialContext(ctx, network, addr)
}

func isPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64/10 (CGNAT), 0/8, 192.0.0/24, 198.18/15 (pruebas), 240/4
		if v4[0] == 0 || v4[0] >= 240 || (v4[0] == 100 && v4[1]&0xc0 == 64) || (v4[0] == 192 && v4[1] == 0 && v4[2] == 0) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
			return false
		}
	}
	return true
}

var unsubHTTP = &http.Client{
	Timeout:   30 * time.Second,
	Transport: &http.Transport{DialContext: publicOnlyDial, Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 10, IdleConnTimeout: 30 * time.Second},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("demasiadas redirecciones")
		}
		if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
			return errors.New("redirección no permitida")
		}
		return nil
	},
}

func oneClickPost(u string) (int, error) {
	code, err := oneClickPostUA(u, "BlueShieldAA/"+AppVersion+" (List-Unsubscribe)")
	if err == nil && code >= 400 && code != 404 && code != 410 {
		// Algunos (Microsoft: HTTP 412, otros 403) tienen un cortafuegos que rechaza a quien no
		// parece un programa de correo normal: se repite como lo haría un navegador.
		if c2, err2 := oneClickPostUA(u, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"); err2 == nil {
			return c2, nil
		}
	}
	return code, err
}

func oneClickPostUA(u, ua string) (int, error) {
	req, err := http.NewRequest("POST", u, strings.NewReader("List-Unsubscribe=One-Click"))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	res, err := unsubHTTP.Do(req)
	if err != nil {
		return 0, err
	}
	res.Body.Close()
	return res.StatusCode, nil
}

func parseMailto(u string) (to, subject, body string) {
	p, err := url.Parse(u)
	if err != nil {
		return strings.TrimPrefix(u, "mailto:"), "unsubscribe", "unsubscribe"
	}
	to, _ = url.PathUnescape(p.Opaque)
	if to == "" {
		to = p.Path
	}
	q := p.Query()
	subject, body = q.Get("subject"), q.Get("body")
	if subject == "" {
		subject = "unsubscribe"
	}
	if body == "" {
		body = "unsubscribe"
	}
	return
}

// mailDomainAlive: ¿el dominio de la dirección de baja puede recibir correo? (MX o, si no
// tiene, A/AAAA, como hacen los servidores de correo). Muchos remitentes usan dominios de baja
// que ya no existen (p. ej. leave.em.riotgames.com) y el email vuelve rebotado a tu bandeja.
var mailDomainAlive = func(addr string) (bool, string) {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 || i == len(addr)-1 {
		return false, "la dirección de baja no es válida"
	}
	dom := strings.TrimSuffix(strings.ToLower(addr[i+1:]), ".")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	r := net.DefaultResolver
	if mx, err := r.LookupMX(ctx, dom); err == nil && len(mx) > 0 {
		if len(mx) == 1 && (mx[0].Host == "." || mx[0].Host == "") {
			return false, "el dominio " + dom + " no acepta correo"
		}
		return true, ""
	} else if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && !de.IsNotFound {
			return true, "" // sin conexión o DNS caído: no se descarta
		}
	}
	if ips, err := r.LookupHost(ctx, dom); err == nil && len(ips) > 0 {
		return true, ""
	}
	return false, "el dominio " + dom + " ya no existe"
}

// mailtoDoubtful: direcciones de rebote o de «no contestar» que muchos remitentes ponen como
// baja por email y que luego rechazan el mensaje.
func mailtoDoubtful(addr string) bool {
	l := strings.ToLower(addr)
	if i := strings.IndexByte(l, '@'); i > 0 {
		l = l[:i]
	}
	for _, p := range []string{"bounce", "bounces", "return", "noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon", "postmaster"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// probeUnsubPage comprueba si una página de baja sigue viva ANTES de abrirla en el navegador.
// Los enlaces de «un clic» (RFC 8058, p. ej. notifications.google.com) solo aceptan POST y, al
// abrirlos con el navegador, dan 401/405; y los enlaces viejos caducan (401/404/410).
// Devuelve false si abrirla solo serviría para ver una página de error.
var probeUnsubPage = func(u string) (bool, int) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return false, 0
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	res, err := unsubHTTP.Do(req)
	if err != nil {
		if unsubHostGone(err) {
			return false, -1 // su servidor ya no existe: abrirla solo daría un error
		}
		return true, 0 // sin respuesta: que lo intente el navegador
	}
	res.Body.Close()
	switch res.StatusCode {
	case 400, 401, 404, 405, 410:
		return false, res.StatusCode
	}
	return true, res.StatusCode
}

// unsubHostGone: el nombre del servidor no existe o rechaza la conexión (no es un simple «tarda»).
func unsubHostGone(err error) bool {
	var de *net.DNSError
	if errors.As(err, &de) {
		return de.IsNotFound
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" && !oe.Timeout() {
		return strings.Contains(strings.ToLower(oe.Err.Error()), "refused") || strings.Contains(oe.Err.Error(), "actively refused")
	}
	return false
}

// execUnsub: "ok" (hecho), "manual" (hay que abrir la URL) o "error".
func (s *MailService) execUnsub(st unsubStep) (string, string) {
	status, detail, _ := s.execUnsubM(st)
	return status, detail
}

// execUnsubM: como execUnsub, y además el método usado: auto (un clic) | email | web.
// unsubRetryWait: espera antes de reintentar una baja cuyo servidor ha fallado (5xx).
var unsubRetryWait = 3 * time.Second

// unsubStepCap: lo máximo que se espera por cada sitio; si no responde, se pasa al siguiente.
var unsubStepCap = 45 * time.Second

// execUnsubCapped: execUnsubM con tope de tiempo (nunca deja la tarea colgada).
func (s *MailService) execUnsubCapped(st unsubStep) (string, string, string) {
	type r3 struct{ a, b, c string }
	ch := make(chan r3, 1)
	go func() {
		defer func() {
			if e := recover(); e != nil {
				ch <- r3{"error", fmt.Sprint("fallo interno: ", e), ""}
			}
		}()
		a, b, c := s.execUnsubM(st)
		ch <- r3{a, b, c}
	}()
	select {
	case r := <-ch:
		return r.a, r.b, r.c
	case <-time.After(unsubStepCap):
		return "error", "su servidor no responde (se ha dejado tras 45 s)", ""
	}
}

func (s *MailService) execUnsubM(st unsubStep) (string, string, string) {
	u := st.Info
	var errs []string
	if u.HTTP != "" && isAccountRemovalLink(u.HTTP) {
		// enlaces guardados por escaneos anteriores: nunca se usan (quitan el correo de la cuenta)
		u.HTTP, u.OneClick = "", false
		errs = append(errs, "su enlace no es de baja: quita tu correo de la cuenta (no se usa)")
	}
	oneClickRejected := false // el remitente ha dicho que no (4xx), no es un fallo pasajero
	if u.OneClick && strings.HasPrefix(strings.ToLower(u.HTTP), "https://") {
		code, err := oneClickPost(u.HTTP)
		if err != nil || code >= 500 {
			// fallo pasajero de su servidor (502, 503…): se reintenta una vez
			time.Sleep(unsubRetryWait)
			code, err = oneClickPost(u.HTTP)
		}
		oneClickRejected = err == nil && (code == 404 || code == 410)
		if err == nil && code >= 200 && code < 300 {
			return "ok", fmt.Sprintf("baja en un clic (HTTP %d)", code), "auto"
		}
		if err != nil {
			errs = append(errs, "un clic falló: "+err.Error())
		} else if code == 401 || code == 403 || code == 404 || code == 410 {
			errs = append(errs, fmt.Sprintf("el enlace de baja ha caducado (HTTP %d)", code))
		} else {
			errs = append(errs, fmt.Sprintf("un clic respondió HTTP %d", code))
		}
	}
	if u.Mailto != "" {
		to0, _, _ := parseMailto(u.Mailto)
		if mailtoDoubtful(to0) && u.HTTP != "" && !u.OneClick {
			// direcciones de rebote (bounce-…@mail.epicgames.com): suelen rechazar el email de
			// baja y te devuelven un aviso de «mensaje bloqueado». Mejor su página de baja.
			errs = append(errs, "se usa su página de baja en vez del email (la dirección es de rebotes)")
		} else if ok, why := mailDomainAlive(to0); !ok {
			// sin esto el servidor te devuelve un «No se ha encontrado la dirección» por cada baja
			errs = append(errs, "no se ha enviado el email de baja: "+why)
		} else if acc, cid, err := s.account(st.AccID); err == nil {
			to, subj, body := parseMailto(u.Mailto)
			if err := s.smtpSend(acc, cid, []string{to}, buildMail(acc.Email, to, subj, body, "")); err == nil {
				return "ok", "email de baja enviado a " + to + " desde " + acc.Email, "email"
			} else {
				errs = append(errs, "email de baja falló: "+friendlyMailErr(err))
			}
		}
	}
	if u.HTTP != "" {
		// Un enlace de «un clic» que no ha funcionado por POST tampoco funcionará en el navegador.
		if u.OneClick && oneClickRejected {
			errs = append(errs, "su enlace de baja solo funciona automáticamente y el remitente no lo ha aceptado; se reintentará con el próximo correo que envíe")
			return "error", strings.Join(errs, "; "), ""
		}
		if ok, code := probeUnsubPage(u.HTTP); !ok {
			// muchos enlaces aceptan la baja automática aunque no lo anuncien (RFC 8058)
			if strings.HasPrefix(strings.ToLower(u.HTTP), "https://") && (code == 401 || code == 405) {
				if c2, err := oneClickPost(u.HTTP); err == nil && c2 >= 200 && c2 < 300 {
					return "ok", fmt.Sprintf("baja automática (HTTP %d)", c2), "auto"
				}
			}
			if code == -1 {
				errs = append(errs, "su página de baja ya no existe (el servidor no está en internet); puedes borrar sus correos o marcarlos como spam")
				return "error", strings.Join(errs, "; "), ""
			}
			errs = append(errs, fmt.Sprintf("la página de baja ya no es válida (HTTP %d); se reintentará con el próximo correo que envíe", code))
			return "error", strings.Join(errs, "; "), ""
		}
		return "manual", u.HTTP, "web"
	}
	if len(errs) == 0 {
		errs = append(errs, "no hay forma de darse de baja")
	}
	return "error", strings.Join(errs, "; "), ""
}

type UnsubResult struct {
	OK     int                 `json:"ok"`
	Manual []map[string]string `json:"manual"`
	Errors []string            `json:"errors"`
}

func (s *MailService) runUnsub(recs []*SiteRec, mode string) UnsubResult {
	return s.runUnsubP(recs, mode, nil)
}

// runUnsubP pide las bajas sitio a sitio; tras cada uno guarda el estado (la lista se actualiza
// al momento) y avisa con prog(dominio, estado, detalle).
func (s *MailService) runUnsubP(recs []*SiteRec, mode string, prog func(dom, status, detail string)) UnsubResult {
	res := UnsubResult{Manual: []map[string]string{}, Errors: []string{}}
	if prog == nil {
		prog = func(string, string, string) {}
	}
	prog("", "info", "Buscando los enlaces de baja más recientes en tu buzón…")
	s.refreshUnsubLinks(recs, func(t string) { prog("", "info", t) })
	scope := map[string]string{"publicidad": "solo publicidad", "todo": "publicidad y avisos"}[mode]
	for _, r := range recs {
		steps := unsubPlan(r, mode == "todo")
		if len(steps) == 0 {
			prog(r.Domain, "skip", "no tiene baja estándar para lo elegido")
			continue
		}
		best, bestDetail, bestMethod := "", "", ""
		for _, st := range steps {
			prog("", "info", "Pidiendo la baja a "+st.Domain+"…")
			status, detail, method := s.execUnsubCapped(st)
			s.Log(map[string]string{"ok": "ok", "manual": "info", "error": "warn"}[status], "Baja de %s (%s): %s", st.Domain, st.Kind, detail)
			switch status {
			case "ok":
				res.OK++
				if best != "ok" || (method == "auto" && bestMethod != "auto") {
					best, bestDetail, bestMethod = "ok", detail, method
				}
			case "manual":
				res.Manual = append(res.Manual, map[string]string{"domain": st.Domain, "url": detail})
				if best == "" || best == "error" {
					best, bestDetail, bestMethod = "manual", "hay que confirmar en su página", "web"
				}
			default:
				res.Errors = append(res.Errors, st.Domain+": "+detail)
				if best == "" {
					best, bestDetail = "error", detail
				}
			}
		}
		if best == "ok" {
			now := time.Now().Unix()
			s.V.With(true, func(d *MailData) {
				d.Unsub[r.Domain] = UnsubRec{Date: now, Method: bestMethod, Scope: mode, Detail: bestDetail + " (" + scope + ")"}
			})
		}
		// en la ventana, un email de baja enviado no es lo mismo que una baja hecha: lo tiene
		// que procesar el remitente (se ve igual que en la lista de sitios)
		shown := best
		if best == "ok" && bestMethod == "email" {
			shown = "sent"
		}
		prog(r.Domain, shown, bestDetail)
	}
	s.V.With(true, func(d *MailData) { d.Settings.UnsubMode = mode })
	return res
}

// OpenUnsubPages abre (como mucho 10) páginas de baja y las apunta como pedidas.
func (s *MailService) OpenUnsubPages(items []map[string]string, mode string) int {
	n := 0
	now := time.Now().Unix()
	s.V.With(true, func(d *MailData) {
		for _, it := range items {
			if n >= 10 {
				break
			}
			u := it["url"]
			if !strings.HasPrefix(strings.ToLower(u), "https://") && !strings.HasPrefix(strings.ToLower(u), "http://") {
				continue
			}
			s.Open(u)
			d.Unsub[it["domain"]] = UnsubRec{Date: now, Method: "web", Scope: mode, Detail: "Página de baja abierta en el navegador"}
			n++
		}
	})
	return n
}

// UnsubMessage: baja a partir de un correo concreto de la bandeja.
func (s *MailService) UnsubMessage(key, mode string) (UnsubResult, error) {
	m, err := s.msg(key)
	if err != nil {
		return UnsubResult{}, err
	}
	r := newSite(domainOf(m.FromAddr))
	if m.Notice {
		r.UnsubNotice[m.AccID] = m.info
	} else {
		r.Unsub[m.AccID] = m.info
	}
	return s.runUnsub([]*SiteRec{r}, mode), nil
}

func friendlyMailErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	l := strings.ToLower(s)
	var ne net.Error
	switch {
	case errors.Is(err, errNeedMSLogin):
		return "Hay que volver a iniciar sesión en Microsoft (pulsa «Iniciar sesión» en la cuenta)."
	case strings.Contains(l, "authenticationfailed"), strings.Contains(l, "invalid credentials"), strings.Contains(l, "login failed"),
		strings.Contains(l, "authenticate failed"), strings.Contains(l, "535"), strings.Contains(l, "username and password not accepted"):
		return "El servidor rechazó el inicio de sesión. Revisa el correo y que usas una CONTRASEÑA DE APLICACIÓN, no tu contraseña normal."
	case strings.Contains(l, "no such host"):
		return "No se encuentra el servidor. ¿Hay conexión a internet y está bien escrito?"
	case errors.As(err, &ne) && ne.Timeout():
		return "El servidor tardó demasiado en responder. Inténtalo de nuevo."
	case strings.Contains(l, "connection refused"):
		return "El servidor rechazó la conexión. Revisa el servidor y el puerto."
	case strings.Contains(l, "certificate"):
		return "Error de conexión segura (certificado): " + s
	}
	return s
}

// mailB64 para pruebas y utilidades
func mailB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
