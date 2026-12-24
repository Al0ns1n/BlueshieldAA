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
// Hay clases de WMI que en algunos equipos se quedan colgadas minutos: no se espera más de 20 s
// (la consulta abandonada termina sola por detrás y no bloquea a nadie).
func wmiQuery(ns, wql string) ([]WMIRow, error) {
	type res struct {
		rows []WMIRow
		err  error
	}
	ch := make(chan res, 1)
	go func() { r, err := wmiQueryRaw(ns, wql); ch <- res{r, err} }()
	tm := time.NewTimer(20 * time.Second)
	defer tm.Stop()
	select {
	case r := <-ch:
		return r.rows, r.err
	case <-tm.C:
		return nil, errors.New("Windows no contesta a esta consulta (más de 20 s)")
	}
}

func wmiQueryRaw(ns, wql string) ([]WMIRow, error) {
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

// wuSearch busca actualizaciones. online=false: solo en lo que Windows ya tiene apuntado de su
// última búsqueda (un par de segundos, sin Internet).
func wuSearch(criteria string, online bool) ([]wuUpdate, error) {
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
		if _, err := oleutil.PutProperty(searcher, "Online", online); err != nil && !online {
			return err // sin esto saldría a Internet: mejor que lo sepa quien llama
		}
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
func wuInstall(e Con, updateID string) (reboot bool, err error) {
	r := wuInstallMany(e, []string{updateID})
	o := r[updateID]
	return o.Reboot, o.Err
}

// WUOutcome: cómo ha ido una actualización dentro de una tanda.
type WUOutcome struct {
	Reboot bool
	Err    error
}

// wuInstallMany instala varias actualizaciones de Windows DE UNA VEZ: una sola búsqueda (primero
// en lo que Windows ya tiene apuntado, que es instantáneo), una sola descarga y una sola
// instalación. Antes se hacía todo por cada actualización.
func wuInstallMany(e Con, ids []string) map[string]WUOutcome {
	out := map[string]WUOutcome{}
	pending := append([]string(nil), ids...)
	for try := 1; try <= 3 && len(pending) > 0; try++ {
		res, retry, err := wuInstallBatchOnce(e, pending)
		var again []string
		for _, id := range pending {
			o, ok := res[id]
			if !ok {
				o = WUOutcome{Err: err}
				if o.Err == nil {
					o.Err = errors.New("Windows Update no ha devuelto resultado para esta actualización")
				}
			}
			out[id] = o
			if o.Err != nil && retry && !errors.Is(o.Err, errWUReboot) {
				again = append(again, id)
			}
		}
		if len(again) == 0 || try == 3 {
			break
		}
		e.Out(fmt.Sprintf("Windows Update: %d sin terminar; se vuelve a intentar en 20 s (intento %d de 3)…", len(again), try+1))
		time.Sleep(20 * time.Second)
		pending = again
	}
	return out
}

func wuCriteria(ids []string) string {
	var c []string
	for _, id := range ids {
		c = append(c, "UpdateID='"+strings.ReplaceAll(id, "'", "")+"'")
	}
	return strings.Join(c, " or ")
}

func wuInstallBatchOnce(e Con, ids []string) (res map[string]WUOutcome, retry bool, err error) {
	res = map[string]WUOutcome{}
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
		coll, err := comObject("Microsoft.Update.UpdateColl")
		if err != nil {
			return err
		}
		defer coll.Release()
		idOf := map[int]string{} // posición en la tanda → UpdateID
		found := map[string]bool{}
		addFrom := func(online bool, want []string) error {
			_, _ = oleutil.PutProperty(searcher, "Online", online)
			rv, err := oleutil.CallMethod(searcher, "Search", wuCriteria(want))
			if err != nil {
				return err
			}
			r := rv.ToIDispatch()
			defer r.Release()
			ups, err := getObj(r, "Updates")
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
				id := ""
				if ident, err := getObj(u, "Identity"); err == nil {
					id = fmt.Sprint(getProp(ident, "UpdateID"))
					ident.Release()
				}
				if id == "" || found[id] {
					u.Release()
					continue
				}
				found[id] = true
				if toBool(getProp(u, "IsInstalled")) {
					res[id] = WUOutcome{}
					u.Release()
					continue
				}
				if toBool(getProp(u, "IsHidden")) {
					_, _ = oleutil.PutProperty(u, "IsHidden", false)
				}
				if !toBool(getProp(u, "EulaAccepted")) {
					_, _ = oleutil.CallMethod(u, "AcceptEula")
				}
				idOf[int(toI64(getProp(coll, "Count")))] = id
				_, _ = oleutil.CallMethod(coll, "Add", u)
				u.Release()
			}
			return nil
		}
		e.SetSub(fmt.Sprintf("Localizando %d actualización(es) de Windows", len(ids)), -1)
		_ = addFrom(false, ids) // lo que Windows ya conoce: no sale a Internet, es inmediato
		var missing []string
		for _, id := range ids {
			if !found[id] {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			e.Out(fmt.Sprintf("Buscando %d actualización(es) en los servidores de Microsoft…", len(missing)))
			if err := addFrom(true, missing); err != nil {
				retry = wuRetryable(comCode(err))
				return wuErr("no se pudo localizar", err)
			}
		}
		for _, id := range ids {
			if !found[id] {
				res[id] = WUOutcome{} // ya no la ofrece: instalada o sustituida por otra
			}
		}
		total := int(toI64(getProp(coll, "Count")))
		if total == 0 {
			e.Out("No queda nada por instalar (ya estaba instalado o Windows lo ha sustituido por algo más nuevo).")
			return nil
		}
		iv, err := oleutil.CallMethod(sess, "CreateUpdateInstaller")
		if err != nil {
			return wuErr("no se puede preparar la instalación", err)
		}
		ins := iv.ToIDispatch()
		defer ins.Release()
		if toBool(getProp(ins, "RebootRequiredBeforeInstallation")) {
			for _, id := range idOf {
				res[id] = WUOutcome{Err: errWUReboot}
			}
			return nil
		}
		for w := 0; toBool(getProp(ins, "IsBusy")) && w < 18; w++ {
			if w == 0 {
				e.Out("Windows Update está instalando otra cosa; se espera a que termine (hasta 3 min)…")
			}
			time.Sleep(10 * time.Second)
		}
		e.SetSub(fmt.Sprintf("Descargando %d actualización(es) de Windows", total), -1)
		dv, err := oleutil.CallMethod(sess, "CreateUpdateDownloader")
		if err != nil {
			return wuErr("no se puede descargar", err)
		}
		dl := dv.ToIDispatch()
		defer dl.Release()
		_, _ = oleutil.PutProperty(dl, "Priority", 4) // «extra alta»: es lo que el usuario está esperando
		if _, err := oleutil.PutProperty(dl, "Updates", coll); err != nil {
			return err
		}
		drv, err := oleutil.CallMethod(dl, "Download")
		if err != nil {
			retry = wuRetryable(comCode(err))
			return wuErr("no se pudo descargar", err)
		}
		dres := drv.ToIDispatch()
		for i, id := range idOf {
			if v, err := oleutil.CallMethod(dres, "GetUpdateResult", i); err == nil {
				r := v.ToIDispatch()
				code := toI64(getProp(r, "ResultCode"))
				h := uint32(toI64(getProp(r, "HResult")))
				r.Release()
				if code != 2 && code != 3 {
					if wuRetryable(h) {
						retry = true
					}
					res[id] = WUOutcome{Err: fmt.Errorf("no se pudo descargar: %s", wuErrText(h))}
				}
			}
		}
		dres.Release()
		// solo se instala lo que se ha descargado bien
		inst, err := comObject("Microsoft.Update.UpdateColl")
		if err != nil {
			return err
		}
		defer inst.Release()
		instID := map[int]string{}
		for i := 0; i < total; i++ {
			id := idOf[i]
			if _, bad := res[id]; bad {
				continue
			}
			if u, err := getObj(coll, "Item", i); err == nil {
				instID[int(toI64(getProp(inst, "Count")))] = id
				_, _ = oleutil.CallMethod(inst, "Add", u)
				u.Release()
			}
		}
		if len(instID) == 0 {
			return nil
		}
		e.SetSub(fmt.Sprintf("Instalando %d actualización(es) de Windows (puede tardar varios minutos)", len(instID)), -1)
		_, _ = oleutil.PutProperty(ins, "AllowSourcePrompts", false)
		_, _ = oleutil.PutProperty(ins, "ForceQuiet", true)
		if _, err := oleutil.PutProperty(ins, "Updates", inst); err != nil {
			return err
		}
		xv, err := oleutil.CallMethod(ins, "Install")
		if err != nil {
			c := comCode(err)
			if c == 0x80240044 || c == 0x80070005 {
				_, _ = oleutil.PutProperty(ins, "ForceQuiet", false)
				if xv2, err2 := oleutil.CallMethod(ins, "Install"); err2 == nil {
					xv, err = xv2, nil
				}
			}
			if err != nil {
				retry = wuRetryable(c)
				return wuErr("no se pudo instalar", err)
			}
		}
		x := xv.ToIDispatch()
		defer x.Release()
		for i, id := range instID {
			v, err := oleutil.CallMethod(x, "GetUpdateResult", i)
			if err != nil {
				res[id] = WUOutcome{Err: errors.New("Windows Update no ha dicho cómo ha ido")}
				continue
			}
			r := v.ToIDispatch()
			code := toI64(getProp(r, "ResultCode"))
			h := uint32(toI64(getProp(r, "HResult")))
			rb := toBool(getProp(r, "RebootRequired"))
			r.Release()
			switch {
			case code == 2 || code == 3:
				res[id] = WUOutcome{Reboot: rb}
			case h == 0x80242014:
				res[id] = WUOutcome{Reboot: true}
			case h == 0x8024A105 || h == 0x80240030:
				res[id] = WUOutcome{Err: errWUReboot}
			default:
				if wuRetryable(h) {
					retry = true
				}
				if h != 0 {
					res[id] = WUOutcome{Err: fmt.Errorf("no se pudo instalar: %s", wuErrText(h))}
				} else {
					res[id] = WUOutcome{Err: fmt.Errorf("no se pudo instalar (resultado %d)", code)}
				}
			}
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
