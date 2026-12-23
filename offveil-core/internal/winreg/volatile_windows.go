//go:build windows

// Package winreg adds the one registry call x/sys/windows/registry lacks:
// creating keys that Windows drops at the next boot.
package winreg

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	regOptionVolatile    = 1
	regOpenedExistingKey = 2
)

var procRegCreateKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// CreateVolatile creates path below root in memory only, so it never outlives
// the running Windows session. existed reports that the key was already there;
// such a key keeps the storage it was created with.
func CreateVolatile(root registry.Key, path string, access uint32) (key registry.Key, existed bool, err error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false, err
	}
	var handle windows.Handle
	var disposition uint32
	code, _, _ := procRegCreateKeyEx.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(name)),
		0,
		0,
		regOptionVolatile,
		uintptr(access),
		0,
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&disposition)),
	)
	if code != 0 {
		return 0, false, syscall.Errno(code)
	}
	return registry.Key(handle), disposition == regOpenedExistingKey, nil
}
