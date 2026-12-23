//go:build windows

package dns

import (
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/erayselim/offveil/offveil-core/internal/winreg"
)

const (
	nrptKeyPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	// Rules here come from Group Policy; while they exist Windows ignores the
	// local ones, including ours.
	nrptPolicyKeyPath = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	// Stable offveil NRPT rule id (not a network GUID).
	nrptRuleName = `{0FF1E110-0D05-4000-8000-00FF1E1000D5}`
	// DNS_POLICY_CONFIG_GENERIC_DNS_SERVERS
	nrptGenericDNS = 0x8
)

type nrptGuard struct {
	applied bool
}

func newNRPTGuard(stubHost string, domains []string) (*nrptGuard, error) {
	ns := NRPTNamespaces(domains)
	if len(ns) == 0 {
		return &nrptGuard{}, nil
	}
	host, _, err := splitHostPortDefault(stubHost, "53")
	if err != nil {
		return nil, err
	}
	if host == "" {
		host = "127.0.0.1"
	}

	root, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptKeyPath, registry.CREATE_SUB_KEY|registry.SET_VALUE)
	if err != nil {
		// Parent may not exist on some SKUs.
		if err2 := createNRPTRoot(); err2 != nil {
			return nil, fmt.Errorf("nrpt root: %w", err)
		}
		root, err = registry.OpenKey(registry.LOCAL_MACHINE, nrptKeyPath, registry.CREATE_SUB_KEY|registry.SET_VALUE)
		if err != nil {
			return nil, fmt.Errorf("nrpt root: %w", err)
		}
	}
	_ = root.Close()

	if err := writeNRPTRule(registry.LOCAL_MACHINE, nrptKeyPath, ns, host); err != nil {
		return nil, err
	}

	reloadDNSClient()
	slog.Info("dns: NRPT applied", "namespaces", len(ns), "stub", host)
	return &nrptGuard{applied: true}, nil
}

// writeNRPTRule stores the rule in a volatile key: after a power loss or a
// blue screen nothing answers on the stub address, so the rule must be gone too.
func writeNRPTRule(root registry.Key, parent string, ns []string, host string) (err error) {
	path := parent + `\` + nrptRuleName
	// A key that already exists would keep its own, possibly permanent, storage.
	if err := registry.DeleteKey(root, path); err != nil && !isNotFound(err) {
		return fmt.Errorf("nrpt replace: %w", err)
	}
	key, existed, err := winreg.CreateVolatile(root, path, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("nrpt create: %w", err)
	}
	defer func() {
		_ = key.Close()
		if err != nil {
			_ = registry.DeleteKey(root, path)
		}
	}()
	if existed {
		return fmt.Errorf("nrpt create: rule reappeared while it was being replaced")
	}

	if err := key.SetDWordValue("Version", 2); err != nil {
		return err
	}
	if err := key.SetDWordValue("ConfigOptions", nrptGenericDNS); err != nil {
		return err
	}
	if err := key.SetStringsValue("Name", ns); err != nil {
		return err
	}
	return key.SetStringValue("GenericDNSServers", host)
}

func createNRPTRoot() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	return k.Close()
}

func (g *nrptGuard) Close() error {
	if g == nil || !g.applied {
		return nil
	}
	g.applied = false
	return RemoveNRPT()
}

// NRPTPresent is true when our Name Resolution Policy rule is in the registry.
func NRPTPresent() bool {
	return keyPresent(registry.LOCAL_MACHINE, nrptKeyPath+`\`+nrptRuleName)
}

func keyPresent(root registry.Key, path string) bool {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

// nrptPolicyPresent reports Group Policy NRPT rules.
func nrptPolicyPresent() bool { return keyPresent(registry.LOCAL_MACHINE, nrptPolicyKeyPath) }

// RemoveNRPT deletes the offveil NRPT rule. Missing is OK.
func RemoveNRPT() error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, nrptKeyPath+`\`+nrptRuleName)
	reloadDNSClient()
	if err != nil && !isNotFound(err) {
		return err
	}
	if err == nil {
		slog.Info("dns: NRPT removed")
	}
	return nil
}

func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if err == registry.ErrNotExist {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "cannot find")
}

const (
	// SERVICE_CONTROL_PARAMCHANGE: DnsCache reloads DnsPolicyConfig from the registry.
	serviceControlParamChange = 6
)

var (
	moddnsapi              = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushResolverCache = moddnsapi.NewProc("DnsFlushResolverCache")
)

// reloadDNSClient pushes NRPT registry changes into DnsCache memory, then flushes answers.
func reloadDNSClient() {
	notifyDNSClientReload()
	FlushResolverCache()
}

func notifyDNSClientReload() {
	name, err := windows.UTF16PtrFromString("DnsCache")
	if err != nil {
		return
	}
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		slog.Debug("dns: OpenSCManager", "err", err)
		return
	}
	defer windows.CloseServiceHandle(mgr)

	svc, err := windows.OpenService(mgr, name, windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		slog.Debug("dns: OpenService DnsCache", "err", err)
		return
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	if err := windows.ControlService(svc, serviceControlParamChange, &status); err != nil {
		slog.Debug("dns: DnsCache PARAMCHANGE", "err", err)
	}
}

// FlushResolverCache clears the Windows DNS client cache (ipconfig /flushdns).
func FlushResolverCache() {
	if procFlushResolverCache.Find() != nil {
		return
	}
	_, _, _ = procFlushResolverCache.Call()
}
