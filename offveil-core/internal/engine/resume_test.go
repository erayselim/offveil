package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/resume"
)

func attemptsAgo(ages ...time.Duration) resume.State {
	var state resume.State
	for _, age := range ages {
		state.Attempts = append(state.Attempts, time.Now().Add(-age))
	}
	return state
}

func TestResumeStopsAfterBudget(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(attemptsAgo(3*time.Minute, 2*time.Minute, time.Minute))
	eng := newTestEngine(t).WithResumeStore(store)
	if eng.Resume(context.Background()) || eng.Status().Protection {
		t.Fatal("fourth automatic start inside the window")
	}
}

func TestResumeBudgetRecoversWithTime(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(attemptsAgo(resume.Window+time.Minute, 2*time.Minute, time.Minute))
	eng := newTestEngine(t).WithResumeStore(store)
	if eng.Resume(context.Background()) || !eng.Status().Protection {
		t.Fatal("an attempt outside the window still counts")
	}
}

func TestResumeCountsFailedStarts(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(resume.State{})
	starts := 0
	eng := newTestEngine(t).WithResumeStore(store).
		WithCaptureStart(func(capture.Config) (capture.Session, error) {
			starts++
			// A crash here must already find the attempt stored.
			if state, _ := store.Load(); len(state.Attempts) != starts {
				t.Errorf("start %d ran with %d stored attempts", starts, len(state.Attempts))
			}
			return nil, errors.New("injected")
		})
	for range 10 {
		if !eng.Resume(context.Background()) {
			break
		}
	}
	if starts != resume.Budget {
		t.Fatalf("starts=%d want %d", starts, resume.Budget)
	}
}

func TestResumeNeverStartsDuringTeardown(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(resume.State{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	eng := newTestEngine(t).WithResumeStore(store)
	if eng.Resume(ctx) || eng.Status().Protection {
		t.Fatal("resumed while the service was stopping")
	}
}

// A user start between two crashes must not hand a crash loop a new budget.
func TestManualStartKeepsRecentAttempts(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(attemptsAgo(2*time.Minute, time.Minute))
	eng := newTestEngine(t).WithResumeStore(store)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	if state, wanted := store.Load(); !wanted || len(state.Attempts) != 2 {
		t.Fatalf("wanted=%v attempts=%d", wanted, len(state.Attempts))
	}
}

func TestFailedStartIsNotRemembered(t *testing.T) {
	store := &resume.Memory{}
	eng := newTestEngine(t).WithResumeStore(store).
		WithCaptureStart(func(capture.Config) (capture.Session, error) { return nil, errors.New("injected") })
	if _, err := eng.Start("auto"); err == nil {
		t.Fatal("start succeeded")
	}
	if _, wanted := store.Load(); wanted {
		t.Fatal("protection that never came up is marked as wanted")
	}
}
