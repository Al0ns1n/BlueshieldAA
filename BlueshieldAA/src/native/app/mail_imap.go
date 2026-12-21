package main

// Cliente IMAP mínimo (RFC 3501) solo con la biblioteca estándar: lo justo para leer
// cabeceras, abrir mensajes, marcar como leído y mover a la papelera.

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// mailTLS se puede sustituir en las pruebas (certificados autofirmados).
var mailTLS = func(host string) *tls.Config { return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12} }

type imapResp struct {
	Line string   // texto de la respuesta; los literales aparecen como {#n}
	Lits [][]byte // contenido de los literales
}

type imapClient struct {
	conn net.Conn
	r    *bufio.Reader
	tag  int
	caps map[string]bool
}

type imapError struct{ msg string }

func (e *imapError) Error() string { return e.msg }

func imapDial(host string, port int) (*imapClient, error) {
	d := &net.Dialer{Timeout: 30 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), mailTLS(host))
	if err != nil {
		return nil, err
	}
	c := &imapClient{conn: conn, r: bufio.NewReaderSize(conn, 64<<10), caps: map[string]bool{}}
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	greet, err := c.readResp()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !strings.HasPrefix(greet.Line, "* OK") && !strings.HasPrefix(greet.Line, "* PREAUTH") {
		conn.Close()
		return nil, &imapError{"el servidor no acepta la conexión: " + greet.Line}
	}
	return c, nil
}

func (c *imapClient) Close() {
	if c == nil || c.conn == nil {
		return
	}
	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	c.cmd("LOGOUT")
	c.conn.Close()
}

// Abort corta la conexión al momento (sin LOGOUT, que podría quedarse esperando respuesta
// mientras otra parte del programa sigue leyendo de la misma conexión).
func (c *imapClient) Abort() {
	if c != nil && c.conn != nil {
		c.conn.Close()
	}
}

// readResp lee una respuesta completa (una línea más los literales que lleve).
func (c *imapClient) readResp() (imapResp, error) {
	var sb strings.Builder
	var lits [][]byte
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return imapResp{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if m := litRe.FindStringSubmatchIndex(line); m != nil {
			n, _ := strconv.Atoi(line[m[2]:m[3]])
			if n > 200<<20 {
				return imapResp{}, &imapError{"respuesta demasiado grande"}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(c.r, buf); err != nil {
				return imapResp{}, err
			}
			sb.WriteString(line[:m[0]])
			sb.WriteString(fmt.Sprintf("{#%d}", len(lits)))
			lits = append(lits, buf)
			continue
		}
		sb.WriteString(line)
		return imapResp{Line: sb.String(), Lits: lits}, nil
	}
}

var litRe = regexp.MustCompile(`\{(\d+)\+?\}$`)

// cmd envía una orden y devuelve las respuestas sin etiqueta. Los argumentos ya van formateados.
func (c *imapClient) cmd(format string, args ...any) ([]imapResp, error) {
	c.tag++
	tag := fmt.Sprintf("A%04d", c.tag)
	c.conn.SetDeadline(time.Now().Add(120 * time.Second))
	if _, err := fmt.Fprintf(c.conn, "%s %s\r\n", tag, fmt.Sprintf(format, args...)); err != nil {
		return nil, err
	}
	var out []imapResp
	for {
		r, err := c.readResp()
		if err != nil {
			return out, err
		}
		if strings.HasPrefix(r.Line, tag+" ") {
			st := strings.TrimPrefix(r.Line, tag+" ")
			if strings.HasPrefix(st, "OK") {
				return out, nil
			}
			return out, &imapError{st}
		}
		if strings.HasPrefix(r.Line, "+") {
			// el servidor pide más datos (p. ej. un error de XOAUTH2): respuesta vacía
			fmt.Fprintf(c.conn, "\r\n")
			continue
		}
		out = append(out, r)
		if strings.HasPrefix(r.Line, "* CAPABILITY ") {
			c.setCaps(strings.TrimPrefix(r.Line, "* CAPABILITY "))
		} else if i := strings.Index(r.Line, "[CAPABILITY "); i >= 0 {
			if j := strings.Index(r.Line[i:], "]"); j > 0 {
				c.setCaps(r.Line[i+12 : i+j])
			}
		}
	}
}

func (c *imapClient) setCaps(s string) {
	c.caps = map[string]bool{}
	for _, f := range strings.Fields(s) {
		c.caps[strings.ToUpper(f)] = true
	}
}

// imapQuote: cadena entre comillas; si no es ASCII imprimible, se manda como literal sincronizado.
func (c *imapClient) astring(s string) (string, error) {
	simple := true
	for _, r := range s {
		if r < 32 || r > 126 {
			simple = false
			break
		}
	}
	if simple {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
	}
	return "", errNeedLiteral
}

var errNeedLiteral = errors.New("literal")

func (c *imapClient) Login(user, pass string) error {
	u, err1 := c.astring(user)
	p, err2 := c.astring(pass)
	if err1 == nil && err2 == nil {
		_, err := c.cmd("LOGIN %s %s", u, p)
		return err
	}
	// contraseña con tildes o ñ: AUTHENTICATE PLAIN en UTF-8
	ir := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	_, err := c.cmd("AUTHENTICATE PLAIN %s", ir)
	return err
}

func (c *imapClient) XOAuth2(user, token string) error {
	ir := base64.StdEncoding.EncodeToString([]byte("user=" + user + "\x01auth=Bearer " + token + "\x01\x01"))
	_, err := c.cmd("AUTHENTICATE XOAUTH2 %s", ir)
	return err
}

func (c *imapClient) Capability() map[string]bool {
	if _, err := c.cmd("CAPABILITY"); err != nil {
		return c.caps
	}
	return c.caps
}

type imapFolder struct {
	Name    string          `json:"name"`
	Display string          `json:"display"`
	Flags   map[string]bool `json:"-"`
}

var listRe = regexp.MustCompile(`^\* LIST \(([^)]*)\) ("(?:[^"\\]|\\.)*"|NIL) (.*)$`)

func (c *imapClient) List() ([]imapFolder, error) {
	rs, err := c.cmd(`LIST "" "*"`)
	if err != nil {
		return nil, err
	}
	var out []imapFolder
	for _, r := range rs {
		m := listRe.FindStringSubmatch(r.Line)
		if m == nil {
			continue
		}
		name := strings.TrimSpace(m[3])
		if strings.HasPrefix(name, "{#") && len(r.Lits) > 0 {
			name = string(r.Lits[0])
		} else {
			name = imapUnquote(name)
		}
		f := imapFolder{Name: name, Display: decodeMUTF7(name), Flags: map[string]bool{}}
		for _, fl := range strings.Fields(m[1]) {
			f.Flags[strings.ToLower(fl)] = true
		}
		out = append(out, f)
	}
	return out, nil
}

func imapUnquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s)
	}
	return s
}

func imapQuoteMailbox(name string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
}

// Select abre una carpeta y devuelve su UIDVALIDITY.
func (c *imapClient) Select(name string, readonly bool) (string, error) {
	verb := "SELECT"
	if readonly {
		verb = "EXAMINE"
	}
	rs, err := c.cmd("%s %s", verb, imapQuoteMailbox(name))
	if err != nil {
		return "", err
	}
	for _, r := range rs {
		if i := strings.Index(r.Line, "[UIDVALIDITY "); i >= 0 {
			rest := r.Line[i+13:]
			if j := strings.Index(rest, "]"); j > 0 {
				return rest[:j], nil
			}
		}
	}
	return "", nil
}

func (c *imapClient) UIDSearch(criteria string) ([]uint32, error) {
	rs, err := c.cmd("UID SEARCH %s", criteria)
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, r := range rs {
		if !strings.HasPrefix(r.Line, "* SEARCH") {
			continue
		}
		for _, f := range strings.Fields(strings.TrimPrefix(r.Line, "* SEARCH")) {
			if n, err := strconv.ParseUint(f, 10, 32); err == nil {
				out = append(out, uint32(n))
			}
		}
	}
	sortU32(out)
	return out, nil
}

type imapMsg struct {
	UID   uint32
	Flags []string
	Body  []byte
	Resp  imapResp // la respuesta entera (para leer X-GM-LABELS y otros datos)
}

func (m imapMsg) Seen() bool {
	for _, f := range m.Flags {
		if strings.EqualFold(f, `\Seen`) {
			return true
		}
	}
	return false
}

var (
	uidRe   = regexp.MustCompile(`\bUID (\d+)`)
	flagsRe = regexp.MustCompile(`\bFLAGS \(([^)]*)\)`)
)

// UIDFetch pide "item" (p. ej. BODY.PEEK[HEADER.FIELDS (FROM)]) para un conjunto de UIDs.
func (c *imapClient) UIDFetch(set string, item string) ([]imapMsg, error) {
	rs, err := c.cmd("UID FETCH %s (UID FLAGS %s)", set, item)
	if err != nil {
		return nil, err
	}
	var out []imapMsg
	for _, r := range rs {
		if !strings.Contains(r.Line, " FETCH ") {
			continue
		}
		m := imapMsg{}
		if x := uidRe.FindStringSubmatch(r.Line); x != nil {
			n, _ := strconv.ParseUint(x[1], 10, 32)
			m.UID = uint32(n)
		}
		if x := flagsRe.FindStringSubmatch(r.Line); x != nil {
			m.Flags = strings.Fields(x[1])
		}
		m.Body = fetchBodyValue(r)
		m.Resp = r
		if m.UID != 0 {
			out = append(out, m)
		}
	}
	return out, nil
}

// fetchBodyValue saca el valor de BODY[...]: literal, cadena entre comillas o NIL.
func fetchBodyValue(r imapResp) []byte {
	i := strings.Index(r.Line, "BODY[")
	if i < 0 {
		return nil
	}
	j := strings.Index(r.Line[i:], "]")
	if j < 0 {
		return nil
	}
	rest := strings.TrimLeft(r.Line[i+j+1:], " ")
	if strings.HasPrefix(rest, "<") { // BODY[]<0>
		if k := strings.Index(rest, ">"); k >= 0 {
			rest = strings.TrimLeft(rest[k+1:], " ")
		}
	}
	switch {
	case strings.HasPrefix(rest, "{#"):
		k := strings.Index(rest, "}")
		n, _ := strconv.Atoi(rest[2:k])
		if n < len(r.Lits) {
			return r.Lits[n]
		}
	case strings.HasPrefix(rest, `"`):
		end := 1
		for end < len(rest) && rest[end] != '"' {
			if rest[end] == '\\' {
				end++
			}
			end++
		}
		if end <= len(rest) {
			return []byte(imapUnquote(rest[:min(end+1, len(rest))]))
		}
	}
	return nil
}

func (c *imapClient) UIDStore(set, op, flags string) error {
	_, err := c.cmd("UID STORE %s %s (%s)", set, op, flags)
	return err
}

// ExpungeUIDs borra para siempre esos correos de la carpeta abierta.
func (c *imapClient) ExpungeUIDs(set string) error {
	if err := c.UIDStore(set, "+FLAGS.SILENT", `\Deleted`); err != nil {
		return err
	}
	if c.Capability()["UIDPLUS"] {
		if _, err := c.cmd("UID EXPUNGE %s", set); err == nil {
			return nil
		}
	}
	_, err := c.cmd("EXPUNGE")
	return err
}

// MoveTo mueve los UIDs a otra carpeta (MOVE si se puede; si no, copiar y borrar).
func (c *imapClient) MoveTo(set, dest string) error {
	if c.Capability()["MOVE"] {
		if _, err := c.cmd("UID MOVE %s %s", set, imapQuoteMailbox(dest)); err == nil {
			return nil
		}
	}
	if _, err := c.cmd("UID COPY %s %s", set, imapQuoteMailbox(dest)); err != nil {
		return err
	}
	return c.ExpungeUIDs(set)
}

// MoveToTrash mueve los UIDs a la papelera (MOVE si se puede; si no, copiar y borrar).
func (c *imapClient) MoveToTrash(set, trash string) error {
	if trash != "" && c.Capability()["MOVE"] {
		if _, err := c.cmd("UID MOVE %s %s", set, imapQuoteMailbox(trash)); err == nil {
			return nil
		}
	}
	if trash != "" {
		if _, err := c.cmd("UID COPY %s %s", set, imapQuoteMailbox(trash)); err != nil {
			return err
		}
	}
	if err := c.UIDStore(set, "+FLAGS.SILENT", `\Deleted`); err != nil {
		return err
	}
	if c.caps["UIDPLUS"] {
		_, err := c.cmd("UID EXPUNGE %s", set)
		return err
	}
	_, err := c.cmd("EXPUNGE")
	return err
}

func uidSet(uids []uint32) string {
	sb := strings.Builder{}
	for i, u := range uids {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.FormatUint(uint64(u), 10))
	}
	return sb.String()
}

// sortU32: ordena UIDs. Con buzones de 100.000 correos el método anterior (inserción) podía
// tardar minutos; slices.Sort tarda milisegundos.
func sortU32(l []uint32) { slices.Sort(l) }

// decodeMUTF7: nombres de carpeta en UTF-7 modificado (RFC 3501 5.1.3).
func decodeMUTF7(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '&' {
			sb.WriteByte(s[i])
			i++
			continue
		}
		j := strings.IndexByte(s[i:], '-')
		if j < 0 {
			sb.WriteString(s[i:])
			break
		}
		j += i
		if j == i+1 {
			sb.WriteByte('&')
		} else {
			mailB64 := strings.ReplaceAll(s[i+1:j], ",", "/")
			raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(mailB64, "="))
			if err != nil || len(raw)%2 != 0 {
				sb.WriteString(s[i : j+1])
			} else {
				u := make([]uint16, len(raw)/2)
				for k := range u {
					u[k] = uint16(raw[2*k])<<8 | uint16(raw[2*k+1])
				}
				sb.WriteString(string(utf16Decode(u)))
			}
		}
		i = j + 1
	}
	return sb.String()
}

func utf16Decode(u []uint16) []rune {
	var out []rune
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r < 0xDC00 && i+1 < len(u) {
			r2 := rune(u[i+1])
			if r2 >= 0xDC00 && r2 < 0xE000 {
				out = append(out, (r-0xD800)<<10+(r2-0xDC00)+0x10000)
				i++
				continue
			}
		}
		out = append(out, r)
	}
	return out
}
