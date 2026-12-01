//go:build windows

package main

// COM y WMI dentro del propio proceso (sin lanzar PowerShell). Es lo mismo que usan el
// Administrador de tareas o Seguridad de Windows para leer el estado del equipo.

import (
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
func wuInstall(e *Engine, updateID string) (reboot bool, err error) {
	err = comDo(func() error {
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
		rv, err := oleutil.CallMethod(searcher, "Search", "UpdateID='"+strings.ReplaceAll(updateID, "'", "")+"'")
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
		if toI64(getProp(ups, "Count")) == 0 {
			return nil // ya instalada
		}
		coll, err := comObject("Microsoft.Update.UpdateColl")
		if err != nil {
			return err
		}
		defer coll.Release()
		for i := 0; i < int(toI64(getProp(ups, "Count"))); i++ {
			u, err := getObj(ups, "Item", i)
			if err != nil {
				continue
			}
			if !toBool(getProp(u, "EulaAccepted")) {
				_, _ = oleutil.CallMethod(u, "AcceptEula")
			}
			_, _ = oleutil.CallMethod(coll, "Add", u)
			u.Release()
		}
		e.Out("Descargando la actualización…")
		dv, err := oleutil.CallMethod(sess, "CreateUpdateDownloader")
		if err != nil {
			return err
		}
		dl := dv.ToIDispatch()
		defer dl.Release()
		if _, err := oleutil.PutProperty(dl, "Updates", coll); err != nil {
			return err
		}
		if _, err := oleutil.CallMethod(dl, "Download"); err != nil {
			return fmt.Errorf("no se pudo descargar: %v", err)
		}
		e.Out("Instalando la actualización…")
		iv, err := oleutil.CallMethod(sess, "CreateUpdateInstaller")
		if err != nil {
			return err
		}
		ins := iv.ToIDispatch()
		defer ins.Release()
		if _, err := oleutil.PutProperty(ins, "Updates", coll); err != nil {
			return err
		}
		xv, err := oleutil.CallMethod(ins, "Install")
		if err != nil {
			return fmt.Errorf("no se pudo instalar: %v", err)
		}
		x := xv.ToIDispatch()
		defer x.Release()
		code := toI64(getProp(x, "ResultCode"))
		if code != 2 && code != 3 {
			return fmt.Errorf("código de resultado de Windows Update: %d", code)
		}
		reboot = toBool(getProp(x, "RebootRequired"))
		return nil
	})
	return
}
