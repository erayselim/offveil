package engine

func knownFingerprint(fp string) bool {
	return fp != "" && fp != "offline" && fp != "unknown"
}

// Compare against the identity bound at startup, not the last metadata lookup.
// That lookup may already have adopted a changed fingerprint before heal runs.
func (e *Engine) physicalNetworkChangedLocked(next string) bool {
	return knownFingerprint(e.networkFingerprint) && knownFingerprint(next) && e.networkFingerprint != next
}
