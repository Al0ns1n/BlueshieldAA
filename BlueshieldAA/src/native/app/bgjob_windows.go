package main

// Las actualizaciones (winget, instaladores y todo lo que lancen) van «en segundo plano» de
// verdad: dentro de un grupo de procesos de Windows (job object) con prioridad «por debajo de lo
// normal», y con prioridad baja de disco y de memoria. Si el equipo está libre van igual de
// rápido; si estás usando el PC, Windows te da preferencia a ti y no se nota la actualización.

import (
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var pSetProcessInformation = kernel32.NewProc("SetProcessInformation")

type bgJob struct {
	h     windows.Handle
	start time.Time
	stop  chan struct{}
	once  sync.Once
	seen  map[uint32]bool
	mu    sync.Mutex
}

func newBgJob() *bgJob {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil
	}
	var li windows.JOBOBJECT_BASIC_LIMIT_INFORMATION
	li.LimitFlags = windows.JOB_OBJECT_LIMIT_PRIORITY_CLASS | windows.JOB_OBJECT_LIMIT_SCHEDULING_CLASS
	li.PriorityClass = windows.BELOW_NORMAL_PRIORITY_CLASS
	li.SchedulingClass = 2 // por debajo del 5 normal: cede la CPU antes
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectBasicLimitInformation, uintptr(unsafe.Pointer(&li)), uint32(unsafe.Sizeof(li))); err != nil {
		windows.CloseHandle(h)
		return nil
	}
	j := &bgJob{h: h, start: time.Now(), stop: make(chan struct{}), seen: map[uint32]bool{}}
	go j.watch()
	return j
}

// add mete un proceso (y todo lo que lance a partir de ahora) en el grupo.
func (j *bgJob) add(pid int) {
	if j == nil {
		return
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(ph)
	_ = windows.AssignProcessToJobObject(j.h, ph)
	j.lower(uint32(pid), ph)
}

// lower: disco y memoria con prioridad baja (la CPU ya la limita el grupo).
func (j *bgJob) lower(pid uint32, ph windows.Handle) {
	j.mu.Lock()
	if j.seen[pid] {
		j.mu.Unlock()
		return
	}
	j.seen[pid] = true
	j.mu.Unlock()
	io := uint32(1) // IoPriorityLow
	_ = windows.NtSetInformationProcess(ph, windows.ProcessIoPriority, unsafe.Pointer(&io), 4)
	mem := uint32(3) // MEMORY_PRIORITY_MEDIUM (lo normal es 5)
	pSetProcessInformation.Call(uintptr(ph), 0 /* ProcessMemoryPriority */, uintptr(unsafe.Pointer(&mem)), 4)
	_ = windows.SetPriorityClass(ph, windows.BELOW_NORMAL_PRIORITY_CLASS)
}

// watch: cada 2 s, los procesos nuevos del grupo (instaladores que lanza winget) y los
// msiexec que arrancan durante la actualización (Windows Installer los lanza desde su servicio,
// fuera del grupo) bajan también de prioridad.
func (j *bgJob) watch() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-j.stop:
			return
		case <-t.C:
		}
		var buf [8 + 4*256]byte
		if windows.QueryInformationJobObject(j.h, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&buf[0])), uint32(len(buf)), nil) == nil {
			n := *(*uint32)(unsafe.Pointer(&buf[4]))
			for i := uint32(0); i < n && i < 256; i++ {
				pid := uint32(*(*uintptr)(unsafe.Pointer(&buf[8+uintptr(i)*unsafe.Sizeof(uintptr(0))])))
				j.lowerPID(pid)
			}
		}
		j.lowerMsiexec()
	}
}

func (j *bgJob) lowerPID(pid uint32) {
	j.mu.Lock()
	done := j.seen[pid]
	j.mu.Unlock()
	if done || pid == 0 {
		return
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(ph)
	j.lower(pid, ph)
}

func (j *bgJob) lowerMsiexec() {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if !strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), "msiexec.exe") {
			continue
		}
		j.mu.Lock()
		done := j.seen[pe.ProcessID]
		j.mu.Unlock()
		if done {
			continue
		}
		ph, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID)
		if err != nil {
			continue
		}
		var c, x, k, u windows.Filetime
		if windows.GetProcessTimes(ph, &c, &x, &k, &u) == nil && time.Unix(0, c.Nanoseconds()).After(j.start) {
			j.lower(pe.ProcessID, ph)
		}
		windows.CloseHandle(ph)
	}
}

func (j *bgJob) close() {
	if j == nil {
		return
	}
	j.once.Do(func() {
		close(j.stop)
		windows.CloseHandle(j.h) // sin «matar al cerrar»: lo que siga instalándose termina bien
	})
}
