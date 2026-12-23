package resume

import (
	"testing"
	"time"
)

func TestRecentKeepsOnlyAttemptsInsideWindow(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	state := State{Attempts: []time.Time{now.Add(-Window), now.Add(-Window + time.Second), now}}
	if got := state.Recent(now); len(got.Attempts) != 2 || !got.Attempts[1].Equal(now) {
		t.Fatalf("recent=%v", got.Attempts)
	}
}

func checkStoreRoundTrip(t *testing.T, store Store) {
	t.Helper()
	if _, wanted := store.Load(); wanted {
		t.Fatal("empty store claims protection should be on")
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("clear without a mark: %v", err)
	}
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, want := range []State{{}, {Attempts: []time.Time{at}}} {
		if err := store.Save(want); err != nil {
			t.Fatal(err)
		}
		got, wanted := store.Load()
		if !wanted || len(got.Attempts) != len(want.Attempts) {
			t.Fatalf("load=%v wanted=%v", got, wanted)
		}
	}
	if err := store.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, wanted := store.Load(); wanted {
		t.Fatal("mark survived Clear")
	}
}
