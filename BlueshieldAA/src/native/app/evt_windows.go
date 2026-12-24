//go:build windows

package main

// Lectura del Visor de eventos con la API de Windows (wevtapi), sin PowerShell.

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi        = windows.NewLazySystemDLL("wevtapi.dll")
	pEvtQuery      = wevtapi.NewProc("EvtQuery")
	pEvtNext       = wevtapi.NewProc("EvtNext")
	pEvtRender     = wevtapi.NewProc("EvtRender")
	pEvtClose      = wevtapi.NewProc("EvtClose")
	evtErrNoMore   = uintptr(windows.ERROR_NO_MORE_ITEMS)
	evtQueryPath   = uintptr(0x1)
	evtQueryRev    = uintptr(0x200)
	evtRenderXML   = uintptr(1)
	evtInsufficent = uintptr(windows.ERROR_INSUFFICIENT_BUFFER)
)

type evtXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []EvtData `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"UserData"`
}

// evtQuery lee eventos de un registro (Security, System, Application…) con un filtro XPath,
// del más reciente al más antiguo, hasta max.
func evtQuery(channel, xpath string, max int) ([]Evt, error) {
	ch, _ := windows.UTF16PtrFromString(channel)
	q, _ := windows.UTF16PtrFromString(xpath)
	h, _, err := pEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), evtQueryPath|evtQueryRev)
	if h == 0 {
		return nil, fmt.Errorf("no se puede leer el registro %s: %v", channel, err)
	}
	defer pEvtClose.Call(h)
	var out []Evt
	buf := make([]uint16, 16384)
	for len(out) < max {
		var evs [32]uintptr
		var n uint32
		r, _, e := pEvtNext.Call(h, uintptr(len(evs)), uintptr(unsafe.Pointer(&evs[0])), 2000, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			if en, ok := e.(windows.Errno); ok && uintptr(en) == evtErrNoMore {
				break
			}
			break
		}
		for i := 0; i < int(n); i++ {
			if len(out) < max {
				if ev, ok := evtRender(evs[i], &buf); ok {
					out = append(out, ev)
				}
			}
			pEvtClose.Call(evs[i])
		}
	}
	return out, nil
}

func evtRender(h uintptr, buf *[]uint16) (Evt, bool) {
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
			return Evt{}, false
		}
	}
	s := windows.UTF16ToString(b)
	var x evtXML
	if err := xml.Unmarshal([]byte(s), &x); err != nil {
		return Evt{}, false
	}
	ev := Evt{Provider: x.System.Provider.Name, Data: x.EventData.Data}
	fmt.Sscan(strings.TrimSpace(x.System.EventID), &ev.ID)
	if t, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime); err == nil {
		ev.Time = t.Local()
	}
	if len(ev.Data) == 0 && len(x.UserData.Inner) > 0 {
		ev.Data = userDataFields(x.UserData.Inner)
	}
	return ev, true
}

// userDataFields saca los campos de <UserData><Algo><Campo>valor</Campo>…</Algo></UserData>.
func userDataFields(inner []byte) []EvtData {
	var out []EvtData
	d := xml.NewDecoder(strings.NewReader(string(inner)))
	depth := 0
	name := ""
	for {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
			name = v.Name.Local
		case xml.CharData:
			if depth == 2 && strings.TrimSpace(string(v)) != "" {
				out = append(out, EvtData{Name: name, Value: string(v)})
			}
		case xml.EndElement:
			depth--
		}
	}
	return out
}

// xpEvents construye un filtro XPath: IDs, proveedor y antigüedad máxima.
func xpEvents(ids []int, provider string, since time.Duration) string {
	var c []string
	if len(ids) > 0 {
		var o []string
		for _, id := range ids {
			o = append(o, fmt.Sprintf("EventID=%d", id))
		}
		c = append(c, "("+strings.Join(o, " or ")+")")
	}
	if provider != "" {
		c = append(c, "Provider[@Name='"+provider+"']")
	}
	if since > 0 {
		c = append(c, fmt.Sprintf("TimeCreated[timediff(@SystemTime) <= %d]", since.Milliseconds()))
	}
	if len(c) == 0 {
		return "*"
	}
	return "*[System[" + strings.Join(c, " and ") + "]]"
}

// evtSystemWeek lee de una sola pasada todo lo que interesa del registro «Sistema». Si Windows
// no aceptase el filtro combinado, se pide por separado como antes.
func evtSystemWeek(since time.Duration) []Evt {
	var o []string
	for _, id := range sysEvtIDs {
		o = append(o, fmt.Sprintf("EventID=%d", id))
	}
	o = append(o, "Provider[@Name='"+wheaProvider+"']")
	xp := fmt.Sprintf("*[System[(%s) and TimeCreated[timediff(@SystemTime) <= %d]]]", strings.Join(o, " or "), since.Milliseconds())
	l, err := evtQuery("System", xp, 6000)
	if err == nil {
		return l
	}
	l, _ = evtQuery("System", xpEvents(sysEvtIDs, "", since), 6000)
	w, _ := evtQuery("System", xpEvents(nil, wheaProvider, since), evGroupMax)
	return append(l, w...)
}
