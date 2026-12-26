//go:build windows

package main

// Ojos del guardián: aviso inmediato de Windows cuando algo cambia en las carpetas protegidas
// (sin preguntar todo el rato) y una foto barata de los procesos con lo que ha escrito cada uno.

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	readShared = func(p string, max int) ([]byte, error) {
		f, err := openShared(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, int64(max)))
	}
}

// longPath: las rutas de más de 260 letras necesitan este prefijo.
func longPath(p string) string {
	if len(p) < 240 || strings.HasPrefix(p, `\\`) || !filepath.IsAbs(p) {
		return p
	}
	return `\\?\` + filepath.Clean(p)
}

// openShared abre para leer permitiendo a los demás escribir, renombrar y borrar mientras tanto:
// mirar un archivo nunca debe impedir que un programa lo guarde.
func openShared(p string) (*os.File, error) {
	p16, err := windows.UTF16PtrFromString(longPath(p))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|0x00200000 /*OPEN_REPARSE_POINT*/, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), p), nil
}

// headOf: los primeros 4 KB. No toca los archivos que solo están en la nube (no los descarga).
func headOf(p string) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(longPath(p))
	if err != nil {
		return nil, err
	}
	if at, err := windows.GetFileAttributes(p16); err != nil {
		return nil, err
	} else if at&(windows.FILE_ATTRIBUTE_DIRECTORY|0x1000 /*OFFLINE*/ |0x400000 /*RECALL_ON_DATA_ACCESS*/ |0x40000 /*RECALL_ON_OPEN*/) != 0 {
		return []byte{}, nil
	}
	return readShared(p, 4096)
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// ---------- vigilancia de carpetas ----------

type folderWatch struct {
	root string
	h    windows.Handle
	dead atomic.Bool
}

type watchMsg struct {
	ev   []FsEvent
	lost bool // Windows ha perdido cambios (demasiados a la vez): hay que mirar todas las trampas
}

func newFolderWatch(root string, out chan<- watchMsg) (*folderWatch, error) {
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p16, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	w := &folderWatch{root: root, h: h}
	go w.loop(out)
	return w, nil
}

func (w *folderWatch) loop(out chan<- watchMsg) {
	buf := make([]byte, 64<<10)
	const mask = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME | windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_LAST_WRITE
	defer func() {
		w.dead.Store(true)
		windows.CloseHandle(w.h)
	}()
	for {
		var n uint32
		if err := windows.ReadDirectoryChanges(w.h, &buf[0], uint32(len(buf)), true, mask, &n, nil, 0); err != nil {
			if err == windows.ERROR_NOTIFY_ENUM_DIR {
				n = 0
			} else {
				return // carpeta borrada, disco quitado o vigilancia cancelada
			}
		}
		m := watchMsg{lost: n == 0}
		if n > 0 {
			m.ev = parseNotify(buf[:n], w.root)
		}
		select {
		case out <- m:
		default: // el guardián va por detrás: se le dice que ha perdido algo, sin frenar a Windows
			select {
			case out <- watchMsg{lost: true}:
			default:
			}
		}
	}
}

func (w *folderWatch) stop() {
	if !w.dead.Load() {
		_ = windows.CancelIoEx(w.h, nil)
	}
}

func parseNotify(b []byte, root string) []FsEvent {
	var out []FsEvent
	old := ""
	for off := 0; off+12 <= len(b); {
		next := *(*uint32)(unsafe.Pointer(&b[off]))
		act := *(*uint32)(unsafe.Pointer(&b[off+4]))
		nl := int(*(*uint32)(unsafe.Pointer(&b[off+8])))
		if off+12+nl > len(b) {
			break
		}
		u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+12])), nl/2)
		p := filepath.Join(root, windows.UTF16ToString(append([]uint16{}, u...)))
		switch act {
		case windows.FILE_ACTION_ADDED:
			out = append(out, FsEvent{Act: fsAdded, Path: p})
		case windows.FILE_ACTION_REMOVED:
			out = append(out, FsEvent{Act: fsRemoved, Path: p})
		case windows.FILE_ACTION_MODIFIED:
			if k := len(out) - 1; k < 0 || out[k].Act != fsModified || out[k].Path != p {
				out = append(out, FsEvent{Act: fsModified, Path: p})
			}
		case windows.FILE_ACTION_RENAMED_OLD_NAME:
			old = p
		case windows.FILE_ACTION_RENAMED_NEW_NAME:
			out = append(out, FsEvent{Act: fsRenamed, Path: p, Old: old})
			old = ""
		}
		if next == 0 {
			break
		}
		off += int(next)
	}
	return out
}

// ---------- discos ----------

// driveIsRemovable: discos USB y tarjetas, que Windows a menudo presenta como «fijos». Ahí no se
// ponen señuelos ni se vigila (dejaría de poder quitarse con seguridad).
func driveIsRemovable(letter rune) bool {
	p16, _ := windows.UTF16PtrFromString(`\\.\` + string(letter) + `:`)
	h, err := windows.CreateFile(p16, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var q [12]byte // STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
	out := make([]byte, 1024)
	var n uint32
	if windows.DeviceIoControl(h, 0x2D1400 /*IOCTL_STORAGE_QUERY_PROPERTY*/, &q[0], uint32(len(q)), &out[0], uint32(len(out)), &n, nil) != nil || n < 32 {
		return false
	}
	switch *(*uint32)(unsafe.Pointer(&out[28])) { // BusType
	case 4, 7, 12, 13: // FireWire, USB, SD, MMC
		return true
	}
	return false
}

// ---------- foto de los procesos ----------

type sysProc struct {
	PID, PPID int
	Name      string
	Start     int64 // FILETIME
	Write     uint64
}

type gTable struct{ buf []byte }

// each recorre todos los procesos y lo que ha escrito cada uno, con una sola llamada al sistema y
// sin reservar memoria: se hace diez veces por segundo.
func (t *gTable) each(f func(p *windows.SYSTEM_PROCESS_INFORMATION)) bool {
	if t.buf == nil {
		t.buf = make([]byte, 512<<10)
	}
	for try := 0; ; try++ {
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&t.buf[0]), uint32(len(t.buf)), &need)
		if err == nil {
			break
		}
		if try >= 4 || need == 0 && try > 0 {
			return false
		}
		n := len(t.buf) * 2
		if int(need) > n {
			n = int(need) + 64<<10
		}
		t.buf = make([]byte, n)
	}
	for off := 0; off < len(t.buf); {
		p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&t.buf[off]))
		f(p)
		if p.NextEntryOffset == 0 {
			break
		}
		off += int(p.NextEntryOffset)
	}
	return true
}

func procOf(p *windows.SYSTEM_PROCESS_INFORMATION) sysProc {
	x := sysProc{PID: int(p.UniqueProcessID), PPID: int(p.InheritedFromUniqueProcessID), Start: p.CreateTime, Write: uint64(p.WriteTransferCount)}
	if p.ImageName.Buffer != nil && p.ImageName.Length > 0 {
		x.Name = windows.UTF16ToString(unsafe.Slice(p.ImageName.Buffer, p.ImageName.Length/2))
	}
	return x
}

func ftTime(ft int64) time.Time {
	f := windows.Filetime{LowDateTime: uint32(ft), HighDateTime: uint32(ft >> 32)}
	return time.Unix(0, f.Nanoseconds())
}

func sysRootDir() string {
	r := strings.ToLower(os.Getenv("SystemRoot"))
	if r == "" {
		r = `c:\windows`
	}
	return r
}
