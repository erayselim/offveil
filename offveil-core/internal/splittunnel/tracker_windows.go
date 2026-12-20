//go:build windows

package splittunnel

import (
	"context"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type winCachedProc struct {
	ppid    uint32
	exeName string
	path    string
}

func newPlatformScanner() ProcessScanner {
	var (
		mu    sync.Mutex
		cache = make(map[uint32]winCachedProc)
	)
	return func(ctx context.Context) ([]ProcessInfo, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(snap)

		var entry windows.ProcessEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		if err := windows.Process32First(snap, &entry); err != nil {
			return nil, err
		}

		mu.Lock()
		defer mu.Unlock()

		nextCache := make(map[uint32]winCachedProc, len(cache))
		out := make([]ProcessInfo, 0, 128)
		for {
			pid := entry.ProcessID
			ppid := entry.ParentProcessID
			if pid != 0 && pid != 4 {
				exeName := windows.UTF16ToString(entry.ExeFile[:])
				var fullPath string
				if prev, ok := cache[pid]; ok && prev.path != "" && prev.ppid == ppid && strings.EqualFold(prev.exeName, exeName) {
					fullPath = prev.path
				} else {
					fullPath = queryWindowsProcessPath(pid)
				}
				nextCache[pid] = winCachedProc{
					ppid:    ppid,
					exeName: exeName,
					path:    fullPath,
				}
				out = append(out, ProcessInfo{
					PID:  pid,
					PPID: ppid,
					Path: fullPath,
				})
			}
			entry.Size = uint32(unsafe.Sizeof(entry))
			if err := windows.Process32Next(snap, &entry); err != nil {
				break
			}
		}
		cache = nextCache
		return out, nil
	}
}

func queryWindowsProcessPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH)
	for {
		size := uint32(len(buf))
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
		if err == nil {
			return windows.UTF16ToString(buf[:size])
		}
		if err == windows.ERROR_INSUFFICIENT_BUFFER && len(buf) < 32768 {
			buf = make([]uint16, len(buf)*2)
			continue
		}
		return ""
	}
}
