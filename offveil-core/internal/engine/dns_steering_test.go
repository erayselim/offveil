package engine_test

import (
	"testing"

	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
)

func TestDNSSteeringStatus(t *testing.T) {
	for _, tc := range []struct{ steering, reason, layer, summary string }{
		{"", "", "up", "Açık"},
		{offdns.SteeringChecking, "", "up", "Açık"},
		{offdns.SteeringOK, "", "up", "Açık"},
		{offdns.SteeringFailed, "dns_not_steered", "bypassed", "Sınırlı koruma"},
		{offdns.SteeringUnreached, "dns_not_steered", "bypassed", "Sınırlı koruma"},
		{offdns.SteeringPolicy, "dns_policy_override", "bypassed", "Sınırlı koruma"},
	} {
		t.Run("steering="+tc.steering, func(t *testing.T) {
			eng := newTestEngine(t).WithClassifier(classifier(engine.DPINone)).
				WithDNSStart(func(cfg offdns.Config) (offdns.Session, error) {
					return offdns.NewFakeSession(offdns.Info{ListenAddr: cfg.ListenAddr, Steering: tc.steering}), nil
				})
			st, err := eng.Start("auto")
			if err != nil {
				t.Fatal(err)
			}
			network := networkOf(t, st)
			if network.Reason != tc.reason || network.Layers.DNS != tc.layer || st.Summary != tc.summary {
				t.Fatalf("reason=%q layer=%q summary=%q", network.Reason, network.Layers.DNS, st.Summary)
			}
			if !st.Protection || st.State != engine.StateActive || st.LastError != nil {
				t.Fatalf("status=%+v", st)
			}
		})
	}
}
