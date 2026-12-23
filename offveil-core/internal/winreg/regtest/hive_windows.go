//go:build windows

// Package regtest gives tests a real registry hive that belongs to them alone:
// no elevation, no machine or user settings touched, no app virtualization.
package regtest

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var procRegLoadAppKey = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegLoadAppKeyW")

// Hive returns the root of an empty private hive, unloaded when the test ends.
func Hive(t *testing.T) registry.Key {
	t.Helper()
	path, err := windows.UTF16PtrFromString(filepath.Join(t.TempDir(), "test.hiv"))
	if err != nil {
		t.Fatal(err)
	}
	var handle windows.Handle
	code, _, _ := procRegLoadAppKey.Call(uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&handle)), registry.ALL_ACCESS, 0, 0)
	if code != 0 {
		t.Fatalf("load private hive: %v", syscall.Errno(code))
	}
	root := registry.Key(handle)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// RequireVolatile relies on Windows refusing a permanent child below a
// volatile key.
func RequireVolatile(t *testing.T, root registry.Key, path string) {
	t.Helper()
	child, _, err := registry.CreateKey(root, path+`\child`, registry.SET_VALUE)
	if err == nil {
		_ = child.Close()
	}
	if !errors.Is(err, windows.ERROR_CHILD_MUST_BE_VOLATILE) {
		t.Fatalf("%s survives a reboot: permanent child create returned %v", path, err)
	}
}
