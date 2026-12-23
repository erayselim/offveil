//go:build windows

package appdir

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// rootSDDL grants Full Control exclusively to SYSTEM and Built-in Administrators
// and blocks inheritance from C:\ProgramData (where Users have CreateFile/CreateFolder).
const rootSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// RejectReparsePoint returns an error if path (or any existing component beneath
// Root()) is a Windows reparse point (junction or symlink).
func RejectReparsePoint(path string) error {
	clean := filepath.Clean(path)
	if clean == "" || clean == "." {
		return nil
	}
	if underRoot(clean) {
		root := filepath.Clean(Root())
		if err := checkNotReparsePoint(root); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, clean)
		if err == nil && rel != "." {
			cur := root
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				if err := checkNotReparsePoint(cur); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return checkNotReparsePoint(clean)
}

func checkNotReparsePoint(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("appdir: stat %s: %w", path, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("appdir: refusing reparse point %s", path)
	}
	return nil
}

// EnsureDir creates dir (rejecting reparse points) and, when elevated and dir
// is under Root(), hardens Root() and dir with a protected SYSTEM+Admins DACL.
func EnsureDir(dir string) error {
	clean := filepath.Clean(dir)
	if err := RejectReparsePoint(clean); err != nil {
		return err
	}
	if err := os.MkdirAll(clean, 0o755); err != nil {
		return err
	}
	if err := RejectReparsePoint(clean); err != nil {
		return err
	}
	if underRoot(clean) && isElevated() {
		root := filepath.Clean(Root())
		if err := hardenPath(root); err != nil {
			return err
		}
		if !samePath(clean, root) {
			if err := hardenPath(clean); err != nil {
				return err
			}
		}
	}
	return nil
}

// EnsurePrivateDir is EnsureDir for secrets. The DACL applied under Root()
// already keeps standard users out.
func EnsurePrivateDir(dir string) error {
	return EnsureDir(dir)
}

// EnsureRoot ensures Root() exists and, when elevated, is protected against
// unprivileged local writes and reparse-point attacks.
func EnsureRoot() error {
	return EnsureDir(Root())
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func underRoot(path string) bool {
	root := strings.ToLower(filepath.Clean(Root()))
	p := strings.ToLower(filepath.Clean(path))
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+string(filepath.Separator))
}

func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func hardenPath(path string) error {
	if err := checkNotReparsePoint(path); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(rootSDDL)
	if err != nil {
		return fmt.Errorf("appdir: parse SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("appdir: extract DACL: %w", err)
	}
	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("appdir: protect DACL on %s: %w", path, err)
	}
	return ensurePrivilegedOwner(path)
}

func ensurePrivilegedOwner(path string) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("appdir: read owner on %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("appdir: extract owner on %s: %w", path, err)
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("appdir: admins SID: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
		admins,
		nil,
		nil,
		nil,
	); err != nil {
		return fmt.Errorf("appdir: untrusted owner on %s: %w", path, err)
	}
	return nil
}
