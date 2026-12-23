//go:build !windows

package resume

import (
	"path/filepath"
	"testing"
)

func TestFileStoreRoundTrip(t *testing.T) {
	checkStoreRoundTrip(t, fileStore{
		path: filepath.Join(t.TempDir(), "resume.json"),
		boot: func() (string, error) { return "boot-1", nil },
	})
}

func TestFileStoreIgnoresMarkFromEarlierBoot(t *testing.T) {
	boot := "boot-1"
	store := fileStore{
		path: filepath.Join(t.TempDir(), "resume.json"),
		boot: func() (string, error) { return boot, nil },
	}
	if err := store.Save(State{}); err != nil {
		t.Fatal(err)
	}
	boot = "boot-2"
	if _, wanted := store.Load(); wanted {
		t.Fatal("mark from an earlier boot is still valid")
	}
}
