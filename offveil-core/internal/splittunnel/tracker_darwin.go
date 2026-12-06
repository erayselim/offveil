//go:build darwin

package splittunnel

import (
	"context"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinProcPIDPathInfo        = 0xb
	darwinProcPIDPathInfoMaxSize = 4096
	darwinProcCallNumPIDInfo     = 0x2
)

type darwinCachedProc struct {
	ppid      uint32
	startSec  int64
	startUsec int32
	path      string
}

func newPlatformScanner() ProcessScanner {
	var (
		mu    sync.Mutex
		cache = make(map[uint32]darwinCachedProc)
	)
	return func(ctx context.Context) ([]ProcessInfo, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		kprocs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
		if err != nil {
			return nil, err
		}

		mu.Lock()
		defer mu.Unlock()

		nextCache := make(map[uint32]darwinCachedProc, len(kprocs))
		out := make([]ProcessInfo, 0, len(kprocs))
		for _, kp := range kprocs {
			if kp.Proc.P_pid <= 0 {
				continue
			}
			pid := uint32(kp.Proc.P_pid)
			var ppid uint32
			if kp.Eproc.Ppid > 0 {
				ppid = uint32(kp.Eproc.Ppid)
			}
			sec := kp.Proc.P_starttime.Sec
			usec := kp.Proc.P_starttime.Usec

			var fullPath string
			if prev, ok := cache[pid]; ok && prev.ppid == ppid && prev.startSec == sec && prev.startUsec == usec {
				fullPath = prev.path
			} else {
				fullPath = queryDarwinProcessPath(pid)
			}
			nextCache[pid] = darwinCachedProc{
				ppid:      ppid,
				startSec:  sec,
				startUsec: usec,
				path:      fullPath,
			}
			out = append(out, ProcessInfo{
				PID:  pid,
				PPID: ppid,
				Path: fullPath,
			})
		}
		cache = nextCache
		return out, nil
	}
}

func queryDarwinProcessPath(pid uint32) string {
	buf := make([]byte, darwinProcPIDPathInfoMaxSize)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PROC_INFO,
		darwinProcCallNumPIDInfo,
		uintptr(pid),
		darwinProcPIDPathInfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		darwinProcPIDPathInfoMaxSize,
	)
	if errno != 0 {
		return ""
	}
	return unix.ByteSliceToString(buf)
}
