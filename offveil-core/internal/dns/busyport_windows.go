//go:build windows

package dns

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// loopbackAlternatives are tried in order; Windows answers on all of 127/8.
var loopbackAlternatives = []string{"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"}

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

// socketTable describes where one owner table keeps its columns.
type socketTable struct {
	proc                 *windows.LazyProc
	family, class        uint32
	row, addr, port, pid int
}

var socketTables = []socketTable{
	{procGetExtendedUDPTable, windows.AF_INET, 1, 12, 0, 4, 8},    // MIB_UDPROW_OWNER_PID
	{procGetExtendedTCPTable, windows.AF_INET, 3, 24, 4, 8, 20},   // MIB_TCPROW_OWNER_PID, listeners
	{procGetExtendedUDPTable, windows.AF_INET6, 1, 28, 0, 20, 24}, // MIB_UDP6ROW_OWNER_PID
	{procGetExtendedTCPTable, windows.AF_INET6, 3, 56, 0, 20, 52}, // MIB_TCP6ROW_OWNER_PID, listeners
}

// portOwner names the program that keeps host:port from being bound: the one on
// that address. One on all addresses only does when it asked for exclusive use,
// so it is named when nobody holds the address itself.
func portOwner(host, port string) string {
	number, err := strconv.ParseUint(port, 10, 16)
	addr, addrErr := netip.ParseAddr(host)
	if err != nil || addrErr != nil {
		return ""
	}
	for _, matches := range []func(netip.Addr) bool{
		func(local netip.Addr) bool { return local.Unmap() == addr },
		netip.Addr.IsUnspecified,
	} {
		for _, table := range socketTables {
			if pid := table.owner(matches, uint16(number)); pid != 0 {
				if name := programName(pid); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func (t socketTable) owner(matches func(netip.Addr) bool, port uint16) uint32 {
	var buf []byte
	size := uint32(16 << 10)
	for range 4 { // the table can grow between two calls
		buf = make([]byte, size)
		code, _, _ := t.proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(t.family), uintptr(t.class), 0)
		if code == 0 {
			break
		}
		if windows.Errno(code) != windows.ERROR_INSUFFICIENT_BUFFER {
			return 0
		}
		buf = nil
	}
	if len(buf) < 4 {
		return 0
	}
	width := 4
	if t.family == windows.AF_INET6 {
		width = 16
	}
	rows := buf[4:]
	for range binary.LittleEndian.Uint32(buf) {
		if len(rows) < t.row {
			break
		}
		local, _ := netip.AddrFromSlice(rows[t.addr : t.addr+width])
		if binary.BigEndian.Uint16(rows[t.port:]) == port && matches(local) {
			return binary.LittleEndian.Uint32(rows[t.pid:])
		}
		rows = rows[t.row:]
	}
	return 0
}

func programName(pid uint32) string {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(process)
	path := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(process, 0, &path[0], &size); err != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(path[:size]))
}
