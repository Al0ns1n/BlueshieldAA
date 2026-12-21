//go:build windows

package main

// COM y WMI dentro del propio proceso (sin lanzar PowerShell). Es lo mismo que usan el
// Administrador de tareas o Seguridad de Windows para leer el estado del equipo.

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// comDo ejecuta f en un hilo con COM inicializado (multihilo).
func comDo(f func() error) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); e != nil {
		if oe, ok := e.(*ole.OleError); !ok || (oe.Code() != 1 /*S_FALSE*/) {
			if ok && oe.Code() == 0x80010106 { // RPC_E_CHANGED_MODE: ya iniciado de otra forma, se usa tal cual
				return guardCOM(f)
			}
			return e
		}
	}
	defer ole.CoUninitialize()
	return guardCOM(f)
}

func guardCOM(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("error COM: %v", r)
		}
	}()
	return f()
}

func comObject(progID string) (*ole.IDispatch, error) {
	unk, err := oleutil.CreateObject(progID)
	if err != nil {
		return nil, err
	}
	defer unk.Release()
	return unk.QueryInterface(ole.IID_IDispatch)
}

func vValue(v *ole.VARIANT) any {
	if v == nil {
		return nil
	}
	if v.VT&ole.VT_ARRAY != 0 {
		if a := v.ToArray(); a != nil {
			return a.ToValueArray()
		}
		return nil
	}
	return v.Value()
}

func getProp(d *ole.IDispatch, name string, params ...any) any {
	v, err := oleutil.GetProperty(d, name, params...)
	if err != nil {
		return nil
	}
	defer v.Clear()
	return vValue(v)
}

func getObj(d *ole.IDispatch, name string, params ...any) (*ole.IDispatch, error) {
	v, err := oleutil.GetProperty(d, name, params...)
	if err != nil {
		return nil, err
	}
	o := v.ToIDispatch()
	if o == nil {
		return nil, fmt.Errorf("%s vacío", name)
	}
	return o, nil
}

// WMIRow: una fila de una consulta WMI (nombre de propiedad → valor).
type WMIRow map[string]any

// wmiQuery: SELECT … de WMI en el espacio de nombres indicado (p. ej. root\cimv2).
func wmiQuery(ns, wql string) ([]WMIRow, error) {
	var rows []WMIRow
	err := comDo(func() error {
		loc, err := comObject("WbemScripting.SWbemLocator")
		if err != nil {
			return err
		}
		defer loc.Release()
		sv, err := oleutil.CallMethod(loc, "ConnectServer", ".", ns)
		if err != nil {
			return err
		}
		svc := sv.ToIDispatch()
		defer svc.Release()
		rv, err := oleutil.CallMethod(svc, "ExecQuery", wql)
		if err != nil {
			return err
		}
		res := rv.ToIDispatch()
		defer res.Release()
		return oleutil.ForEach(res, func(v *ole.VARIANT) error {
			item := v.ToIDispatch()
			defer v.Clear()
			props, err := getObj(item, "Properties_")
			if err != nil {
				return nil
			}
			defer props.Release()
			row := WMIRow{}
			_ = oleutil.ForEach(props, func(pv *ole.VARIANT) error {
				p := pv.ToIDispatch()
				defer pv.Clear()
				if n, ok := getProp(p, "Name").(string); ok {
					row[n] = getProp(p, "Value")
				}
				return nil
			})
			rows = append(rows, row)
			return nil
		})
	})
	return rows, err
}

// wmiCall llama a un método estático de una clase WMI (p. ej. SystemRestore.CreateRestorePoint).
func wmiCall(ns, class, method string, args ...any) (int64, error) {
	var ret int64 = -1
	err := comDo(func() error {
		loc, err := comObject("WbemScripting.SWbemLocator")
		if err != nil {
			return err
		}
		defer loc.Release()
		sv, err := oleutil.CallMethod(loc, "ConnectServer", ".", ns)
		if err != nil {
			return err
		}
		svc := sv.ToIDispatch()
		defer svc.Release()
		cv, err := oleutil.CallMethod(svc, "Get", class)
		if err != nil {
			return err
		}
		cls := cv.ToIDispatch()
		defer cls.Release()
		r, err := oleutil.CallMethod(cls, method, args...)
		if err != nil {
			return err
		}
		defer r.Clear()
		ret = toI64(vValue(r))
		return nil
	})
	return ret, err
}

// ---------- conversiones (WMI devuelve los uint64 como texto) ----------

func toI64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int32:
		return int64(x)
	case int16:
		return int64(x)
	case int8:
		return int64(x)
	case uint64:
		return int64(x)
	case uint32:
		return int64(x)
	case uint16:
		return int64(x)
	case uint8:
		return int64(x)
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case float32:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	}
	return 0
}

func toStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func toBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	}
	return toI64(v) != 0
}

// cimTime: «20261130083000.500000+060» → hora.
func cimTime(v any) time.Time {
	s := toStr(v)
	if len(s) < 14 {
		return time.Time{}
	}
	t, err := time.ParseInLocation("20060102150405", s[:14], time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

// ---------- Cortafuegos de Windows (HNetCfg.FwPolicy2) ----------

var fwProfiles = []struct {
	id   int
	name string
}{{1, "Domain"}, {2, "Private"}, {4, "Public"}}

func firewallState() (map[string]bool, error) {
	out := map[string]bool{}
	err := comDo(func() error {
		fw, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer fw.Release()
		for _, p := range fwProfiles {
			out[p.name] = toBool(getProp(fw, "FirewallEnabled", p.id))
		}
		return nil
	})
	return out, err
}

func firewallEnable(profiles string) error {
	return comDo(func() error {
		fw, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer fw.Release()
		for _, p := range fwProfiles {
			if profiles != "" && !strings.Contains(strings.ToLower(profiles), strings.ToLower(p.name)) {
				continue
			}
			if _, err := oleutil.PutProperty(fw, "FirewallEnabled", p.id, true); err != nil {
				return fmt.Errorf("no se pudo activar el cortafuegos (%s): %v", p.name, err)
			}
		}
		return nil
	})
}

// firewallBlockIP añade una regla de entrada que bloquea una IP.
func firewallBlockIP(name, ip string) error {
	return comDo(func() error {
		fw, err := comObject("HNetCfg.FwPolicy2")
		if err != nil {
			return err
		}
		defer fw.Release()
		rule, err := comObject("HNetCfg.FWRule")
		if err != nil {
			return err
		}
		defer rule.Release()
		for _, kv := range []struct {
			k string
			v any
		}{{"Name", name}, {"Description", "Creada por BlueShieldAA"}, {"Direction", 1}, {"Action", 0}, {"RemoteAddresses", ip}, {"Profiles", 0x7FFFFFFF}, {"Enabled", true}} {
			if _, err := oleutil.PutProperty(rule, kv.k, kv.v); err != nil {
				return fmt.Errorf("regla del cortafuegos (%s): %v", kv.k, err)
			}
		}
		rules, err := getObj(fw, "Rules")
		if err != nil {
			return err
		}
		defer rules.Release()
		_, err = oleutil.CallMethod(rules, "Add", rule)
		return err
	})
}

// ---------- Windows Update (Microsoft.Update.Session) ----------

type wuUpdate struct {
	ID     string
	T      string
	KB     string
	Sev    string
	Reboot bool
	Cat    string
}

func wuSearch(criteria string) ([]wuUpdate, error) {
	var out []wuUpdate
	err := comDo(func() error {
		sess, err := comObject("Microsoft.Update.Session")
		if err != nil {
			return err
		}
		defer sess.Release()
		sv, err := oleutil.CallMethod(sess, "CreateUpdateSearcher")
		if err != nil {
			return err
		}
		searcher := sv.ToIDispatch()
		defer searcher.Release()
		rv, err := oleutil.CallMethod(searcher, "Search", criteria)
		if err != nil {
			return err
		}
		res := rv.ToIDispatch()
		defer res.Release()
		ups, err := getObj(res, "Updates")
		if err != nil {
			return err
		}
		defer ups.Release()
		n := int(toI64(getProp(ups, "Count")))
		for i := 0; i < n; i++ {
			u, err := getObj(ups, "Item", i)
			if err != nil {
				continue
			}
			w := wuUpdate{T: toStr(getProp(u, "Title")), Sev: toStr(getProp(u, "MsrcSeverity")), Reboot: toBool(getProp(u, "RebootRequired"))}
			if id, err := getObj(u, "Identity"); err == nil {
				w.ID = toStr(getProp(id, "UpdateID"))
				id.Release()
			}
			if kb, err := getObj(u, "KBArticleIDs"); err == nil {
				var l []string
				for j := 0; j < int(toI64(getProp(kb, "Count"))); j++ {
					l = append(l, toStr(getProp(kb, "Item", j)))
				}
				w.KB = strings.Join(l, ",")
				kb.Release()
			}
			if cs, err := getObj(u, "Categories"); err == nil {
				var l []string
				for j := 0; j < int(toI64(getProp(cs, "Count"))); j++ {
					if c, err := getObj(cs, "Item", j); err == nil {
						l = append(l, toStr(getProp(c, "Name")))
						c.Release()
					}
				}
				w.Cat = strings.Join(l, ", ")
				cs.Release()
			}
			u.Release()
			out = append(out, w)
		}
		return nil
	})
	return out, err
}

// wuInstall descarga e instala una actualización por su UpdateID. Devuelve si pide reiniciar.
// comCode: el código de error real de una llamada COM (dentro de DISP_E_EXCEPTION viene el bueno).
func comCode(err error) uint32 {
	var oe *ole.OleError
	if errors.As(err, &oe) {
		if ex, ok := oe.SubError().(ole.EXCEPINFO); ok && ex.SCODE() != 0 {
			return ex.SCODE()
		}
		return uint32(oe.Code())
	}
	return 0
}

var errWUReboot = errors.New("Windows tiene una actualización a medias y no deja instalar más hasta que reinicies el equipo. Reinicia (puedes usar «Reiniciar para terminar las actualizaciones» de esta lista) y luego vuelve a intentarlo")

func wuErr(stage string, err error) error {
	if c := comCode(err); c != 0 {
		return fmt.Errorf("%s: %s", stage, wuErrText(c))
	}
	return fmt.Errorf("%s: %v", stage, err)
}

// wuInstall descarga e instala una actualización con el propio agente de Windows Update.
// Espera si Windows está instalando otra cosa, comprueba la descarga y explica el error real.
func wuInstall(e *Engine, updateID string) (reboot bool, err error) {
	for try := 1; try <= 3; try++ {
		var retry bool
		reboot, retry, err = wuInstallOnce(e, updateID)
		if err == nil || !retry {
			return
		}
		e.Out(fmt.Sprintf("%v. Se vuelve a intentar en 20 s (intento %d de 3)…", err, try+1))
		time.Sleep(20 * time.Second)
	}
	return
}

func wuInstallOnce(e *Engine, updateID string) (reboot, retry bool, err error) {
	err = comDo(func() error {
		sess, err := comObject("Microsoft.Update.Session")
		if err != nil {
			return wuErr("no se puede abrir Windows Update", err)
		}
		defer sess.Release()
		_, _ = oleutil.PutProperty(sess, "ClientApplicationID", AppName)
		sv, err := oleutil.CallMethod(sess, "CreateUpdateSearcher")
		if err != nil {
			return wuErr("no se puede buscar", err)
		}
		searcher := sv.ToIDispatch()
		defer searcher.Release()
		e.Out("Localizando la actualización en Windows Update…")
		rv, err := oleutil.CallMethod(searcher, "Search", "UpdateID='"+strings.ReplaceAll(updateID, "'", "")+"'")
		if err != nil {
			retry = wuRetryable(comCode(err))
			return wuErr("no se pudo localizar", err)
		}
		res := rv.ToIDispatch()
		defer res.Release()
		ups, err := getObj(res, "Updates")
		if err != nil {
			return err
		}
		defer ups.Release()
		coll, err := comObject("Microsoft.Update.UpdateColl")
		if err != nil {
			return err
		}
		defer coll.Release()
		n, need := int(toI64(getProp(ups, "Count"))), 0
		for i := 0; i < n; i++ {
			u, err := getObj(ups, "Item", i)
			if err != nil {
				continue
			}
			if toBool(getProp(u, "IsInstalled")) {
				u.Release()
				continue
			}
			if toBool(getProp(u, "IsHidden")) {
				_, _ = oleutil.PutProperty(u, "IsHidden", false) // la ocultó alguien: si la pides, se instala
			}
			if !toBool(getProp(u, "EulaAccepted")) {
				_, _ = oleutil.CallMethod(u, "AcceptEula")
			}
			_, _ = oleutil.CallMethod(coll, "Add", u)
			need++
			u.Release()
		}
		if need == 0 {
			e.Out("Ya estaba instalada (o Windows la ha sustituido por otra más nueva).")
			return nil
		}
		// ¿está Windows instalando otra cosa? se espera hasta 15 min en vez de fallar
		iv, err := oleutil.CallMethod(sess, "CreateUpdateInstaller")
		if err != nil {
			return wuErr("no se puede preparar la instalación", err)
		}
		ins := iv.ToIDispatch()
		defer ins.Release()
		if toBool(getProp(ins, "RebootRequiredBeforeInstallation")) {
			return errWUReboot
		}
		for w := 0; toBool(getProp(ins, "IsBusy")) && w < 18; w++ {
			if w == 0 {
				e.Out("Windows Update está instalando otra cosa; se espera a que termine (hasta 3 min)…")
			}
			time.Sleep(10 * time.Second)
		}
		e.Out("Descargando la actualización…")
		dv, err := oleutil.CallMethod(sess, "CreateUpdateDownloader")
		if err != nil {
			return wuErr("no se puede descargar", err)
		}
		dl := dv.ToIDispatch()
		defer dl.Release()
		_, _ = oleutil.PutProperty(dl, "Priority", 3) // alta: es lo que el usuario está esperando
		if _, err := oleutil.PutProperty(dl, "Updates", coll); err != nil {
			return err
		}
		drv, err := oleutil.CallMethod(dl, "Download")
		if err != nil {
			retry = wuRetryable(comCode(err))
			return wuErr("no se pudo descargar", err)
		}
		dres := drv.ToIDispatch()
		dcode := toI64(getProp(dres, "ResultCode"))
		if dcode != 2 && dcode != 3 {
			h := wuItemHR(dres)
			dres.Release()
			retry = wuRetryable(h)
			if h != 0 {
				return fmt.Errorf("no se pudo descargar: %s", wuErrText(h))
			}
			return fmt.Errorf("no se pudo descargar (resultado %d)", dcode)
		}
		dres.Release()
		e.Out("Instalando la actualización (puede tardar varios minutos)…")
		_, _ = oleutil.PutProperty(ins, "AllowSourcePrompts", false)
		_, _ = oleutil.PutProperty(ins, "ForceQuiet", true)
		if _, err := oleutil.PutProperty(ins, "Updates", coll); err != nil {
			return err
		}
		xv, err := oleutil.CallMethod(ins, "Install")
		if err != nil {
			c := comCode(err)
			retry = wuRetryable(c)
			if c == 0x80240044 || c == 0x80070005 {
				// algunas versiones no aceptan instalar en silencio desde fuera: sin ForceQuiet
				_, _ = oleutil.PutProperty(ins, "ForceQuiet", false)
				if xv2, err2 := oleutil.CallMethod(ins, "Install"); err2 == nil {
					xv, err = xv2, nil
				}
			}
			if err != nil {
				return wuErr("no se pudo instalar", err)
			}
		}
		x := xv.ToIDispatch()
		defer x.Release()
		code := toI64(getProp(x, "ResultCode"))
		reboot = toBool(getProp(x, "RebootRequired"))
		if code != 2 && code != 3 {
			h := wuItemHR(x)
			if h == 0x8024A105 || h == 0x80240030 {
				return errWUReboot
			}
			if h == 0x80242014 { // se termina al reiniciar: no es un fallo
				reboot = true
				return nil
			}
			retry = wuRetryable(h)
			if h != 0 {
				return fmt.Errorf("no se pudo instalar: %s", wuErrText(h))
			}
			return fmt.Errorf("no se pudo instalar (resultado %d)", code)
		}
		return nil
	})
	return
}

// wuItemHR: el código de error de la primera actualización que falló en un resultado.
func wuItemHR(res *ole.IDispatch) uint32 {
	if h := uint32(toI64(getProp(res, "HResult"))); h != 0 {
		return h
	}
	for i := 0; i < 8; i++ {
		v, err := oleutil.CallMethod(res, "GetUpdateResult", i)
		if err != nil {
			break
		}
		r := v.ToIDispatch()
		h := uint32(toI64(getProp(r, "HResult")))
		r.Release()
		if h != 0 {
			return h
		}
	}
	return 0
}
