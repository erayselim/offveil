package engine

func knownFingerprint(fp string) bool {
	return fp != "" && fp != "offline" && fp != "unknown"
}

// Compare against the identity bound at startup, not the last metadata lookup.
// That lookup may already have adopted a changed fingerprint before heal runs.
func (e *Engine) physicalNetworkChangedLocked(next string) bool {
	return knownFingerprint(e.networkFingerprint) && knownFingerprint(next) && e.networkFingerprint != next
}

// sameLineLocked reports whether the session is still bound to the uplink it
// was measured on. The fingerprint may differ even then, for example when the
// route it is read from moves to another adapter for a moment. Treating that as
// a new network would forget which groups are blocked and test them all again.
func (e *Engine) sameLineLocked(previousASN string) bool {
	if e.takeSnapshot == nil || e.captureInfo == nil || e.captureInfo.Egress == nil {
		return false
	}
	snap, err := e.takeSnapshot()
	if err != nil || snap == nil || snap.Egress == nil {
		return false
	}
	was, is := e.captureInfo.Egress, snap.Egress
	if is.IPv4 == "" || is.Gateway == "" || is.Name != was.Name || is.IPv4 != was.IPv4 || is.Gateway != was.Gateway {
		return false
	}
	// Many routers use the same addresses; another provider is another line.
	asn := e.policy.ASN()
	return previousASN == "unknown" || asn == "unknown" || asn == previousASN
}
