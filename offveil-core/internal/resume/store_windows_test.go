//go:build windows

package resume

import (
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/winreg/regtest"
)

func TestKeyStoreRoundTrip(t *testing.T) {
	checkStoreRoundTrip(t, keyStore{root: regtest.Hive(t), path: "resume"})
}

func TestKeyStoreIsDroppedAtReboot(t *testing.T) {
	root := regtest.Hive(t)
	if err := (keyStore{root: root, path: "resume"}).Save(State{}); err != nil {
		t.Fatal(err)
	}
	regtest.RequireVolatile(t, root, "resume")
}
