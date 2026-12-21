package main

// Bóveda del correo: cuentas, contraseñas de aplicación y tokens, cifrados con AES-256-GCM
// y una clave derivada de la contraseña maestra (PBKDF2-SHA256, 600.000 iteraciones).
// Así la carpeta de datos se puede llevar en un USB: sin la contraseña no se lee nada.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

const mailKDFIter = 600_000

var errWrongMaster = errors.New("contraseña maestra incorrecta")

type MailAccount struct {
	ID       string `json:"id"`
	Provider string `json:"provider"` // gmail | outlook | imap
	Email    string `json:"email"`
	Auth     string `json:"auth"` // password | oauth_ms
	IMAPHost string `json:"imapHost"`
	IMAPPort int    `json:"imapPort"`
	SMTPHost string `json:"smtpHost"`
	SMTPPort int    `json:"smtpPort"`
	SMTPMode string `json:"smtpMode"` // ssl | starttls
	Password string `json:"password,omitempty"`
	Refresh  string `json:"refresh,omitempty"` // token de renovación de Microsoft
}

type UnsubRec struct {
	Date   int64  `json:"date"`
	Method string `json:"method"` // auto (un clic) | email | web (página abierta)
	Scope  string `json:"scope"`  // publicidad | todo
	Detail string `json:"detail"`
	// comprobación real en el buzón (después de la baja)
	Confirmed  int64  `json:"confirmed,omitempty"`  // cuándo se confirmó
	ConfirmHow string `json:"confirmHow,omitempty"` // cómo: el remitente lo confirmó por email, etc.
	PromoAfter int64  `json:"promoAfter,omitempty"` // última publicidad recibida después de la baja
	Checked    int64  `json:"checked,omitempty"`    // última vez que se miró el buzón
}

// AccDelRec: petición de borrado de tu cuenta en un sitio.
type AccDelRec struct {
	Date       int64  `json:"date"`
	Method     string `json:"method"` // web (página abierta) | email (petición enviada) | manual (lo hiciste tú)
	Detail     string `json:"detail"`
	To         string `json:"to,omitempty"`        // a quién se envió la petición
	Replied    int64  `json:"replied,omitempty"`   // te han contestado (sin confirmar el borrado)
	ReplySubj  string `json:"replySubj,omitempty"` // asunto de su respuesta
	Confirmed  int64  `json:"confirmed,omitempty"`
	ConfirmHow string `json:"confirmHow,omitempty"`
	Checked    int64  `json:"checked,omitempty"`
}

type MailSettings struct {
	UnsubMode  string `json:"unsubMode"`
	DeleteMode string `json:"deleteMode"`
	InboxLimit int    `json:"inboxLimit"`
	ScanLimit  int    `json:"scanLimit"`
}

type MailData struct {
	Accounts   []*MailAccount       `json:"accounts"`
	MSClientID string               `json:"msClientId"`
	Unsub      map[string]UnsubRec  `json:"unsubscribed"`
	AccDel     map[string]AccDelRec `json:"accountDeletion,omitempty"`
	Hidden     []string             `json:"hidden"`
	Settings   MailSettings         `json:"settings"`
}

type vaultFile struct {
	App   string `json:"app"`
	V     int    `json:"v"`
	Salt  []byte `json:"salt"`
	Iter  int    `json:"iter"`
	Nonce []byte `json:"nonce"`
	Data  []byte `json:"data"`
}

type MailVault struct {
	dir  string
	mu   sync.Mutex
	key  []byte
	salt []byte
	Data *MailData
}

func NewMailVault(dir string) *MailVault { return &MailVault{dir: dir} }

func (v *MailVault) path() string   { return filepath.Join(v.dir, "correo.json") }
func (v *MailVault) Exists() bool   { _, err := os.Stat(v.path()); return err == nil }
func (v *MailVault) Unlocked() bool { v.mu.Lock(); defer v.mu.Unlock(); return v.key != nil }
func (v *MailVault) cachePath(id string) string {
	return filepath.Join(v.dir, "correo-escaneo-"+id+".bin")
}

func deriveKey(pw string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pw, salt, iter, 32)
}

func defaultsMail(d *MailData) *MailData {
	if d == nil {
		d = &MailData{}
	}
	if d.AccDel == nil {
		d.AccDel = map[string]AccDelRec{}
	}
	if d.Unsub == nil {
		d.Unsub = map[string]UnsubRec{}
	}
	if d.Accounts == nil {
		d.Accounts = []*MailAccount{}
	}
	if d.Hidden == nil {
		d.Hidden = []string{}
	}
	if d.Settings.UnsubMode == "" {
		d.Settings.UnsubMode = "publicidad"
	}
	if d.Settings.DeleteMode == "" {
		d.Settings.DeleteMode = "publicidad"
	}
	if d.Settings.InboxLimit == 0 {
		d.Settings.InboxLimit = 100
	}
	if d.Settings.ScanLimit == 0 {
		d.Settings.ScanLimit = 20000
	}
	return d
}

func (v *MailVault) Create(pw string) error {
	if len([]rune(pw)) < 8 {
		return errors.New("la contraseña maestra debe tener al menos 8 caracteres")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := deriveKey(pw, salt, mailKDFIter)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.key, v.salt, v.Data = key, salt, defaultsMail(nil)
	v.mu.Unlock()
	return v.Save()
}

func (v *MailVault) Unlock(pw string) error {
	b, err := os.ReadFile(v.path())
	if err != nil {
		return err
	}
	var f vaultFile
	if err := json.Unmarshal(b, &f); err != nil {
		return errors.New("el archivo del correo está dañado")
	}
	key, err := deriveKey(pw, f.Salt, f.Iter)
	if err != nil {
		return err
	}
	plain, err := gcmOpen(key, f.Nonce, f.Data)
	if err != nil {
		return errWrongMaster
	}
	var d MailData
	if err := json.Unmarshal(plain, &d); err != nil {
		return errors.New("el archivo del correo está dañado")
	}
	v.mu.Lock()
	v.key, v.salt, v.Data = key, f.Salt, defaultsMail(&d)
	v.mu.Unlock()
	return nil
}

func (v *MailVault) Lock() {
	v.mu.Lock()
	v.key, v.Data = nil, nil
	v.mu.Unlock()
}

// ChangePassword vuelve a cifrar la bóveda y las cachés de escaneo con la nueva contraseña.
func (v *MailVault) ChangePassword(pw string) error {
	if len([]rune(pw)) < 8 {
		return errors.New("la contraseña maestra debe tener al menos 8 caracteres")
	}
	caches := map[string][]byte{}
	v.mu.Lock()
	ids := []string{}
	for _, a := range v.Data.Accounts {
		ids = append(ids, a.ID)
	}
	v.mu.Unlock()
	for _, id := range ids {
		if b, ok := v.loadBlobRaw(id); ok {
			caches[id] = b
		}
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := deriveKey(pw, salt, mailKDFIter)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.key, v.salt = key, salt
	v.mu.Unlock()
	for id, b := range caches {
		v.saveBlobRaw(id, b)
	}
	return v.Save()
}

func (v *MailVault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return errors.New("bóveda bloqueada")
	}
	plain, err := json.Marshal(v.Data)
	if err != nil {
		return err
	}
	nonce, data, err := gcmSeal(v.key, plain)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(vaultFile{App: "BlueShieldAA-Correo", V: 1, Salt: v.salt, Iter: mailKDFIter, Nonce: nonce, Data: data})
	return atomicWrite(v.path(), b)
}

// With ejecuta f con los datos bloqueados (para leer o modificar); si save, guarda después.
func (v *MailVault) With(save bool, f func(d *MailData)) error {
	v.mu.Lock()
	if v.Data == nil {
		v.mu.Unlock()
		return errors.New("el correo está bloqueado")
	}
	f(v.Data)
	v.mu.Unlock()
	if save {
		return v.Save()
	}
	return nil
}

func (v *MailVault) saveBlobRaw(id string, plain []byte) error {
	v.mu.Lock()
	key := v.key
	v.mu.Unlock()
	if key == nil {
		return errors.New("bóveda bloqueada")
	}
	nonce, data, err := gcmSeal(key, plain)
	if err != nil {
		return err
	}
	return atomicWrite(v.cachePath(id), append(nonce, data...))
}

func (v *MailVault) loadBlobRaw(id string) ([]byte, bool) {
	v.mu.Lock()
	key := v.key
	v.mu.Unlock()
	b, err := os.ReadFile(v.cachePath(id))
	if err != nil || key == nil || len(b) < 13 {
		return nil, false
	}
	plain, err := gcmOpen(key, b[:12], b[12:])
	return plain, err == nil
}

func (v *MailVault) SaveCache(id string, c *ScanCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return v.saveBlobRaw(id, b)
}

func (v *MailVault) LoadCache(id string) *ScanCache {
	b, ok := v.loadBlobRaw(id)
	if !ok {
		return nil
	}
	var c ScanCache
	if json.Unmarshal(b, &c) != nil {
		return nil
	}
	return &c
}

func (v *MailVault) DeleteCache(id string) { os.Remove(v.cachePath(id)) }

func gcmSeal(key, plain []byte) (nonce, data []byte, err error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	rand.Read(nonce)
	return nonce, g.Seal(nil, nonce, plain, nil), nil
}

func gcmOpen(key, nonce, data []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce, data, nil)
}

func atomicWrite(p string, b []byte) error {
	os.MkdirAll(filepath.Dir(p), 0o755)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
