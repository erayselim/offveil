package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/repair"
	"github.com/erayselim/offveil/offveil-core/internal/resume"
)

func exhaustedEngine(t *testing.T) *engine.Engine {
	t.Helper()
	store := &resume.Memory{}
	_ = store.Save(attemptsAgo(3*time.Minute, 2*time.Minute, time.Minute))
	eng := newTestEngine(t).WithResumeStore(store).WithRepair(func() repair.Result { return repair.Result{} })
	eng.Resume(context.Background())
	return eng
}

func TestExhaustedResumeIsReported(t *testing.T) {
	if !exhaustedEngine(t).Status().RecoveryFailed {
		t.Fatal("core gave up without saying so")
	}
}

func TestRecoveryFailureEndsWithUserAction(t *testing.T) {
	for name, act := range map[string]func(*engine.Engine){
		"start":  func(e *engine.Engine) { _, _ = e.Start("auto") },
		"stop":   func(e *engine.Engine) { _, _ = e.Stop() },
		"repair": func(e *engine.Engine) { _, _ = e.Repair() },
	} {
		t.Run(name, func(t *testing.T) {
			eng := exhaustedEngine(t)
			act(eng)
			if eng.Status().RecoveryFailed {
				t.Fatal("still reported")
			}
		})
	}
}

func TestResumeWithTriesLeftIsNotAFailure(t *testing.T) {
	store := &resume.Memory{}
	_ = store.Save(resume.State{})
	eng := newTestEngine(t).WithResumeStore(store).
		WithCaptureStart(func(capture.Config) (capture.Session, error) { return nil, errors.New("injected") })
	if !eng.Resume(context.Background()) || eng.Status().RecoveryFailed {
		t.Fatal("reported failure while another try was due")
	}
}

// Nothing watches the network once a rebuild has failed, so nobody retries.
func TestFailedNetworkRebuildIsReported(t *testing.T) {
	starts := 0
	store := &resume.Memory{}
	eng := newTestEngine(t).WithResumeStore(store).WithClassifier(classifier(engine.DPINone)).
		WithCaptureStart(func(capture.Config) (capture.Session, error) {
			if starts++; starts > 1 {
				return nil, errors.New("injected")
			}
			return capture.NewFakeSession(capture.Info{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.10"}}), nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	eng.SelfHeal("power_resume")
	if st := eng.Status(); starts != 2 || st.Protection || !st.RecoveryFailed {
		t.Fatalf("starts=%d status=%+v", starts, st)
	}
	if _, wanted := store.Load(); !wanted {
		t.Fatal("the UI would take the loss for an intended stop")
	}
}
