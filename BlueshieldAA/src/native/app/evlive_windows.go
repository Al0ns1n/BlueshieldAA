//go:build windows

package main

import (
	"encoding/xml"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pEvtOpenPublisherMetadata = wevtapi.NewProc("EvtOpenPublisherMetadata")
	pEvtFormatMessage         = wevtapi.NewProc("EvtFormatMessage")
	evPubs                    = map[string]uintptr{}
	evPubsMu                  sync.Mutex
)

type evLiveXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		Keywords    string `xml:"Keywords"`
		RecordID    string `xml:"EventRecordID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []EvtData `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"UserData"`
}

func evPublisher(name string) uintptr {
	evPubsMu.Lock()
	defer evPubsMu.Unlock()
	if h, ok := evPubs[name]; ok {
		return h
	}
	p, _ := windows.UTF16PtrFromString(name)
	h, _, _ := pEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(p)), 0, 0, 0)
	if len(evPubs) > 400 { // por si acaso: no acumular sin fin
		for k, v := range evPubs {
			if v != 0 {
				pEvtClose.Call(v)
			}
			delete(evPubs, k)
		}
	}
	evPubs[name] = h
	return h
}

// evFormat: el texto del evento tal como lo enseña el Visor de eventos (en el idioma de Windows).
func evFormat(pub, ev uintptr) string {
	if pub == 0 {
		return ""
	}
	buf := make([]uint16, 2048)
	var used uint32
	r, _, e := pEvtFormatMessage.Call(pub, ev, 0, 0, 0, 1, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)))
	if r == 0 {
		if en, ok := e.(windows.Errno); ok && uintptr(en) == evtInsufficent && used > 0 && used < 1<<20 {
			buf = make([]uint16, used+8)
			r, _, _ = pEvtFormatMessage.Call(pub, ev, 0, 0, 0, 1, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)))
		}
		if r == 0 {
			return ""
		}
	}
	return strings.TrimSpace(strings.ReplaceAll(windows.UTF16ToString(buf), "\r\n", "\n"))
}

func evRenderLive(h uintptr, buf *[]uint16, ch string) (LiveEvt, bool) {
	var used, props uint32
	b := *buf
	r, _, e := pEvtRender.Call(0, h, evtRenderXML, uintptr(len(b)*2), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 {
		if en, ok := e.(windows.Errno); ok && uintptr(en) == evtInsufficent && used > 0 {
			*buf = make([]uint16, used/2+16)
			b = *buf
			r, _, _ = pEvtRender.Call(0, h, evtRenderXML, uintptr(len(b)*2), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		}
		if r == 0 {
			return LiveEvt{}, false
		}
	}
	var x evLiveXML
	if xml.Unmarshal([]byte(windows.UTF16ToString(b)), &x) != nil {
		return LiveEvt{}, false
	}
	ev := LiveEvt{Chan: ch, Provider: x.System.Provider.Name, Data: x.EventData.Data}
	ev.ID, _ = strconv.Atoi(strings.TrimSpace(x.System.EventID))
	ev.Rec, _ = strconv.ParseUint(strings.TrimSpace(x.System.RecordID), 10, 64)
	lv, _ := strconv.Atoi(strings.TrimSpace(x.System.Level))
	kw, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(x.System.Keywords), "0x"), 16, 64)
	ev.Level = evLevel(lv, kw)
	if t, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime); err == nil {
		ev.Time = t.UnixMilli()
	}
	if len(ev.Data) == 0 && len(x.UserData.Inner) > 0 {
		ev.Data = userDataFields(x.UserData.Inner)
	}
	if len(ev.Data) > 24 {
		ev.Data = ev.Data[:24]
	}
	for i := range ev.Data {
		if len(ev.Data[i].Value) > 600 {
			ev.Data[i].Value = ev.Data[i].Value[:600] + "…"
		}
	}
	ev.Msg = evFormat(evPublisher(ev.Provider), h)
	if ev.Msg == "" {
		ev.Msg = evFallbackMsg(ev.Data)
	}
	if len(ev.Msg) > 6000 {
		ev.Msg = ev.Msg[:6000] + "…"
	}
	ev.Help = EvHelpFor(ev.Provider, ev.ID)
	return ev, true
}

// evRead lee un canal. after > 0: solo lo posterior a ese número de registro (en orden).
func evRead(c EvChannel, after uint64, sinceMs int64, max int) ([]LiveEvt, error) {
	ch, _ := windows.UTF16PtrFromString(c.Path)
	q, _ := windows.UTF16PtrFromString(evXPathAfter(after, sinceMs))
	h, _, err := pEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryPath|evtQueryRev)
	if h == 0 {
		return nil, err
	}
	defer pEvtClose.Call(h)
	var out []LiveEvt
	buf := make([]uint16, 16384)
	for len(out) < max {
		var evs [32]uintptr
		var n uint32
		r, _, _ := pEvtNext.Call(h, uintptr(len(evs)), uintptr(unsafe.Pointer(&evs[0])), 2000, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			break
		}
		for i := 0; i < int(n); i++ {
			if len(out) < max {
				if ev, ok := evRenderLive(evs[i], &buf, c.Key); ok {
					out = append(out, ev)
				}
			}
			pEvtClose.Call(evs[i])
		}
	}
	return out, nil
}

// EvLive: si after está vacío, carga las últimas horas de cada canal; si no, lo nuevo.
func EvLive(after map[string]uint64, hours int) map[string]any {
	if hours <= 0 || hours > 168 {
		hours = 24
	}
	type res struct {
		key  string
		evs  []LiveEvt
		err  error
		last uint64
	}
	out := make(chan res, len(EvChannels))
	for _, c := range EvChannels {
		go func(c EvChannel) {
			a := after[c.Key]
			var l []LiveEvt
			var err error
			if a == 0 {
				max := 250
				if c.Key == "sec" || c.Key == "ps" {
					max = 400
				}
				l, err = evRead(c, 0, int64(hours)*3600000, max)
			} else {
				l, err = evRead(c, a, 0, 300)
			}
			last := a
			for _, e := range l {
				if e.Rec > last {
					last = e.Rec
				}
			}
			if a == 0 && last == 0 && err == nil { // sin eventos recientes: se toma el último como punto de partida
				if t, _ := evRead(c, 0, 0, 1); len(t) == 1 {
					last = t[0].Rec
				}
			}
			out <- res{c.Key, l, err, last}
		}(c)
	}
	var all []LiveEvt
	lasts := map[string]uint64{}
	errs := map[string]string{}
	for range EvChannels {
		r := <-out
		lasts[r.key] = r.last
		if r.err != nil {
			errs[r.key] = "No disponible en este equipo"
			continue
		}
		all = append(all, r.evs...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time > all[j].Time })
	chs := []map[string]string{}
	for _, c := range EvChannels {
		chs = append(chs, map[string]string{"key": c.Key, "name": c.Name})
	}
	return map[string]any{"events": all, "last": lasts, "errs": errs, "channels": chs}
}
