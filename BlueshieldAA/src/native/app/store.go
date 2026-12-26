package main

// Datos persistentes de BlueShieldAA 4.x: ajustes, último análisis, historial y puntuaciones.
// Todo en JSON dentro de la carpeta de datos (ProgramData, o "datos" en la versión portable).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const AppVersion = "5.5.0"
const AppName = "BlueShieldAA"

// Settings: lo que el usuario puede cambiar en Ajustes.
type Settings struct {
	WU      bool `json:"wu"`      // incluir Windows Update
	Pip     bool `json:"pip"`     // revisar paquetes de Python
	Scout   bool `json:"scout"`   // revisar imágenes Docker
	Restore bool `json:"restore"` // punto de restauración antes de cambios
	Secrets bool `json:"secrets"` // buscar archivos con contraseñas
}

type ServerCfg struct {
	Enabled   bool   `json:"enabled"`
	URL       string `json:"url"`
	Realm     string `json:"realm"`
	ClientID  string `json:"clientId"`
	Webhook   string `json:"webhook"`
	HasSecret bool   `json:"hasSecret"`
}

type Config struct {
	Settings  Settings          `json:"settings"`
	Theme     string            `json:"theme"`
	Projects  []string          `json:"projects"`
	Domains   []string          `json:"domains"`
	Backups   []string          `json:"backups"`
	UpdateURL string            `json:"updateURL"`
	Server    ServerCfg         `json:"server"`
	NvdKey    string            `json:"nvdKey,omitempty"`
	Dismissed map[string]bool   `json:"dismissed"`
	Excluded  map[string]bool   `json:"excluded"` // ids de winget que no se actualizan aquí
	Checked   map[string]bool   `json:"checked"`
	Extra     map[string]string `json:"extra,omitempty"`
}

func defaultConfig() Config {
	return Config{
		Settings:  Settings{WU: true, Pip: true, Restore: true},
		Theme:     "light",
		Dismissed: map[string]bool{},
		Excluded:  map[string]bool{},
		Checked:   map[string]bool{},
	}
}

type HistEntry struct {
	When     string `json:"when"`
	Name     string `json:"name"`
	WingetID string `json:"wingetId"`
	Source   string `json:"source"`
	From     string `json:"from"`
	To       string `json:"to"`
	Result   string `json:"result"`
	Undone   bool   `json:"undone"`
}

type ScorePoint struct {
	T string `json:"t"`
	S int    `json:"s"`
}

type Saved struct {
	When  time.Time `json:"when"`
	Items []*Item   `json:"items"`
}

type Store struct {
	mu    sync.Mutex // historial y puntuaciones
	cfgMu sync.Mutex // ajustes (Cfg): SIEMPRE con este cerrojo, nunca a pelo
	timMu sync.Mutex // tiempos.txt
	Dir   string
	Cfg   Config
	Hist  []HistEntry
	Pts   []ScorePoint
}

func NewStore(dir string) *Store {
	_ = os.MkdirAll(dir, 0o755)
	s := &Store{Dir: dir, Cfg: defaultConfig()}
	_ = readJSON(filepath.Join(dir, "config.json"), &s.Cfg)
	if s.Cfg.Dismissed == nil {
		s.Cfg.Dismissed = map[string]bool{}
	}
	if s.Cfg.Excluded == nil {
		s.Cfg.Excluded = map[string]bool{}
	}
	if s.Cfg.Checked == nil {
		s.Cfg.Checked = map[string]bool{}
	}
	_ = readJSON(filepath.Join(dir, "historial.json"), &s.Hist)
	_ = readJSON(filepath.Join(dir, "puntuacion.json"), &s.Pts)
	return s
}

func (s *Store) Path(parts ...string) string {
	return filepath.Join(append([]string{s.Dir}, parts...)...)
}

func (s *Store) SaveConfig() {
	s.cfgMu.Lock()
	b, err := json.MarshalIndent(s.Cfg, "", " ")
	s.cfgMu.Unlock()
	if err == nil {
		_ = writeRaw(s.Path("config.json"), b)
	}
}

// WithCfg da acceso a los ajustes con el cerrojo puesto (sin guardar).
func (s *Store) WithCfg(f func(c *Config)) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	f(&s.Cfg)
}

// UpdateCfg cambia los ajustes y los guarda.
func (s *Store) UpdateCfg(f func(c *Config)) {
	s.WithCfg(f)
	s.SaveConfig()
}

func (s *Store) AddHist(e HistEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.When == "" {
		e.When = time.Now().Format("2006-01-02 15:04")
	}
	s.Hist = append([]HistEntry{e}, s.Hist...)
	if len(s.Hist) > 500 {
		s.Hist = s.Hist[:500]
	}
	_ = writeJSON(s.Path("historial.json"), s.Hist)
}

func (s *Store) AddScore(v int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Pts = append(s.Pts, ScorePoint{T: time.Now().Format(time.RFC3339), S: v})
	if len(s.Pts) > 200 {
		s.Pts = s.Pts[len(s.Pts)-200:]
	}
	_ = writeJSON(s.Path("puntuacion.json"), s.Pts)
}

// AddTiming añade una línea a tiempos.txt. Cuando pasa de 256 KB se queda con la mitad final.
func (s *Store) AddTiming(kind, name string, d time.Duration, note string) {
	s.timMu.Lock()
	defer s.timMu.Unlock()
	p := s.Path("tiempos.txt")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 256<<10 {
		if b, err := os.ReadFile(p); err == nil {
			b = b[len(b)/2:]
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				b = b[i+1:]
			}
			_ = os.WriteFile(p, b, 0o644)
		}
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s | %-12s | %7.1f s | %s%s\r\n", time.Now().Format("2006-01-02 15:04:05"), kind, d.Seconds(), name, ternary(note != "", " | "+note, ""))
}

// SaveItems recibe una copia (Engine.Items devuelve copias) para no leer mientras se cambian.
func (s *Store) SaveItems(items []*Item) {
	_ = writeJSON(s.Path("ultimo-analisis.json"), Saved{When: time.Now(), Items: items})
}

func (s *Store) LoadItems() (Saved, bool) {
	var sv Saved
	if err := readJSON(s.Path("ultimo-analisis.json"), &sv); err != nil || len(sv.Items) == 0 {
		return sv, false
	}
	return sv, true
}

// Archivos que no se pueden rehacer: se guarda además una copia (.bak) por si el bueno se estropea.
var keepBak = map[string]bool{"config.json": true, "historial.json": true, "indice.json": true, "contencion.json": true, "guardian.json": true}

// fileMu: mientras alguien de este programa lee un archivo, no se intenta sustituir (Windows no deja).
var fileMu sync.RWMutex

func readWhole(p string) ([]byte, error) {
	fileMu.RLock()
	defer fileMu.RUnlock()
	return readShared(p, 256<<20)
}

func readJSON(p string, v any) error {
	b, err := readWhole(p)
	if keepBak[filepath.Base(p)] && (err != nil || !json.Valid(b)) {
		bak, e2 := readWhole(p + ".bak")
		switch {
		case e2 != nil || !json.Valid(bak):
		case err == nil: // dañado (un apagón a mitad de guardar): se aparta y se usa la copia
			_ = os.Rename(p, p+".danado")
			b = bak
		case !os.IsNotExist(err): // no se puede leer ahora mismo
			b, err = bak, nil
		}
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON escribe de forma atómica (archivo temporal + renombrar).
func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeRaw(p, b)
}

var writeMu sync.Mutex // dos guardados a la vez del mismo archivo compartirían el temporal

// writeRaw guarda en un temporal, espera a que esté de verdad en el disco y lo pone en su sitio: si
// se va la luz a mitad, queda el archivo de antes y no uno vacío.
func writeRaw(p string, b []byte) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if err := replaceFile(p, b, true); err != nil {
		return err
	}
	if keepBak[filepath.Base(p)] {
		_ = replaceFile(p+".bak", b, false)
	}
	return nil
}

// writeCache: igual, pero sin esperar al disco. Para lo que se puede volver a conseguir.
func writeCache(p string, b []byte) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	return replaceFile(p, b, false)
}

func replaceFile(p string, b []byte, sync bool) error {
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid()) // la ventana y el guardián pueden guardar a la vez
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil && sync {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	// si lo está leyendo otro programa (el guardián, la ventana, el antivirus), se insiste un momento
	fileMu.Lock()
	defer fileMu.Unlock()
	for try := 0; err == nil; try++ {
		if err = os.Rename(tmp, p); err == nil {
			return nil
		} else if try < 12 {
			time.Sleep(time.Duration(5+5*try) * time.Millisecond)
			err = nil
		}
	}
	_ = os.Remove(tmp)
	return err
}
