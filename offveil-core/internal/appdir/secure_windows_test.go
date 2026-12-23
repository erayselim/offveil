//go:build windows

package appdir

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSecretsAreClosedToStandardUsers(t *testing.T) {
	if !isElevated() {
		t.Skip("setting the owner needs an elevated process")
	}
	t.Setenv("ProgramData", t.TempDir())
	dir := filepath.Join(Root(), "data")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "secret.json")
	if err := WriteFileAtomic(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, file} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if dacl == nil || dacl.AceCount != 2 {
			t.Fatalf("%s: unexpected access list %s", path, sd)
		}
		for i := range uint32(dacl.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				t.Fatalf("%s is open to %s", path, sid)
			}
		}
	}
}
