package main

// Inicio de sesión de Microsoft (OAuth 2.0 con PKCE y redirección a localhost) para
// Outlook/Hotmail, que ya no admite contraseñas por IMAP. El programa no ve tu contraseña:
// la escribes en la página oficial de Microsoft y aquí solo se guarda el token (cifrado).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var msAuthority = "https://login.microsoftonline.com/common/oauth2/v2.0"

const msScopes = "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"

type msToken struct {
	access string
	exp    time.Time
}

var (
	msTokMu sync.Mutex
	msTok   = map[string]msToken{} // por id de cuenta, solo en memoria
)

type msTokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func msTokenRequest(form url.Values) (*msTokenResp, error) {
	cl := &http.Client{Timeout: 30 * time.Second}
	res, err := cl.PostForm(msAuthority+"/token", form)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var t msTokenResp
	if err := json.NewDecoder(res.Body).Decode(&t); err != nil {
		return nil, fmt.Errorf("respuesta de Microsoft no válida (HTTP %d)", res.StatusCode)
	}
	if t.AccessToken == "" {
		d := t.ErrorDesc
		if i := strings.Index(d, "\r\n"); i > 0 {
			d = d[:i]
		}
		return nil, fmt.Errorf("Microsoft rechazó el inicio de sesión: %s %s", t.Error, d)
	}
	return &t, nil
}

// msInteractive abre la página de Microsoft y espera a que el usuario inicie sesión.
// Devuelve el token de renovación (y deja el de acceso en memoria).
func msInteractive(ctx context.Context, clientID, email, accID string, open func(string)) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	redirect := fmt.Sprintf("http://localhost:%d", port)
	// también por IPv6, por si el navegador resuelve localhost a ::1
	ln6, err6 := net.Listen("tcp", fmt.Sprintf("[::1]:%d", port))
	if err6 == nil {
		defer ln6.Close()
	}
	verifier := randB64(48)
	sum := sha256.Sum256([]byte(verifier))
	state := randB64(16)
	q := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {redirect}, "response_mode": {"query"},
		"scope": {msScopes}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "prompt": {"select_account"},
	}
	if email != "" {
		q.Set("login_hint", email)
	}
	type result struct {
		code string
		err  error
	}
	ch := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		if v.Get("state") == "" && v.Get("code") == "" && v.Get("error") == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		res := result{}
		switch {
		case v.Get("state") != state:
			res.err = errors.New("respuesta de Microsoft no válida")
		case v.Get("error") != "":
			res.err = errors.New("Microsoft: " + v.Get("error_description"))
		default:
			res.code = v.Get("code")
		}
		msg := "Listo. Ya puedes cerrar esta pestaña y volver a BlueShieldAA."
		if res.err != nil {
			msg = "No se ha podido iniciar sesión: " + res.err.Error()
		}
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>BlueShieldAA</title><body style="font:16px system-ui;padding:40px;color:#1d2b3a"><h2>BlueShieldAA · Correo</h2><p>%s</p></body>`, htmlEsc(msg))
		select {
		case ch <- res:
		default:
		}
	})}
	go srv.Serve(ln)
	if err6 == nil {
		go srv.Serve(ln6)
	}
	defer srv.Close()
	open(msAuthority + "/authorize?" + q.Encode())

	var res result
	select {
	case res = <-ch:
	case <-ctx.Done():
		return "", errors.New("no se completó el inicio de sesión de Microsoft a tiempo")
	}
	if res.err != nil {
		return "", res.err
	}
	t, err := msTokenRequest(url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}, "code": {res.code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}, "scope": {msScopes}})
	if err != nil {
		return "", err
	}
	msTokMu.Lock()
	msTok[accID] = msToken{t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn-120) * time.Second)}
	msTokMu.Unlock()
	return t.RefreshToken, nil
}

// msAccess devuelve un token de acceso válido, renovándolo con el de renovación si hace falta.
// newRefresh no está vacío si Microsoft ha entregado un token de renovación nuevo.
func msAccess(clientID string, acc *MailAccount) (access, newRefresh string, err error) {
	msTokMu.Lock()
	t, ok := msTok[acc.ID]
	msTokMu.Unlock()
	if ok && time.Now().Before(t.exp) {
		return t.access, "", nil
	}
	if acc.Refresh == "" {
		return "", "", errNeedMSLogin
	}
	r, err := msTokenRequest(url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"},
		"refresh_token": {acc.Refresh}, "scope": {msScopes}})
	if err != nil {
		return "", "", fmt.Errorf("%w (%v)", errNeedMSLogin, err)
	}
	msTokMu.Lock()
	msTok[acc.ID] = msToken{r.AccessToken, time.Now().Add(time.Duration(r.ExpiresIn-120) * time.Second)}
	msTokMu.Unlock()
	return r.AccessToken, r.RefreshToken, nil
}

var errNeedMSLogin = errors.New("hay que volver a iniciar sesión en Microsoft")

func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
