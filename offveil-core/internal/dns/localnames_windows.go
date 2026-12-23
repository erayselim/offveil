//go:build windows

package dns

import (
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
)

const tcpipInterfaces = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`

// readLANAdapters lists the DNS setup of the attached networks. The NRPT rule
// leaves adapter settings alone, so they still show the network's own values.
func readLANAdapters() []lanAdapter {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(15000)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || size <= uint32(len(buf)) {
			return nil
		}
	}
	var out []lanAdapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK ||
			strings.EqualFold(windows.UTF16PtrToString(aa.FriendlyName), capture.AdapterName) {
			continue
		}
		var configured []netip.Addr
		for server := aa.FirstDnsServerAddress; server != nil; server = server.Next {
			addr, ok := netip.AddrFromSlice(server.Address.IP())
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(strconv.Itoa(int(aa.Ipv6IfIndex)))
			}
			configured = append(configured, addr)
		}
		suffixes := []string{windows.UTF16PtrToString(aa.DnsSuffix)}
		for suffix := aa.FirstDnsSuffix; suffix != nil; suffix = suffix.Next {
			suffixes = append(suffixes, windows.UTF16ToString(suffix.String[:]))
		}
		offered, domain := dhcpDNS(windows.BytePtrToString(aa.AdapterName))
		if domain != "" {
			suffixes = append(suffixes, domain)
		}
		if adapter, ok := newLANAdapter(int(aa.IfIndex), int(aa.Ipv6IfIndex), suffixes, configured, offered); ok {
			out = append(out, adapter)
		}
	}
	return out
}

// dhcpDNS reads what the network offered, also when the user overrode it.
func dhcpDNS(adapter string) (servers []netip.Addr, domain string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, tcpipInterfaces+adapter, registry.QUERY_VALUE)
	if err != nil {
		return nil, ""
	}
	defer key.Close()
	// A static setup keeps the values of its last lease.
	if enabled, _, err := key.GetIntegerValue("EnableDHCP"); err != nil || enabled == 0 {
		return nil, ""
	}
	list, _, _ := key.GetStringValue("DhcpNameServer")
	domain, _, _ = key.GetStringValue("DhcpDomain")
	return parseAddrs(strings.FieldsFunc(list, func(r rune) bool { return r == ' ' || r == ',' })), domain
}
