package desync

// ScanCandidates is the limited blockcheck-style set.
// Ordered safest / most common first; scan stops at the first TLS OK.
//
// Sources (2025-2026):
//   - hufrea/byedpi dist/windows/byedpi.bat + README Windows notes
//   - ByeDPI --auto group patterns (torst / ssl_err)
//   - zapret blockcheck philosophy: try split/disorder/fake/ttl variants, stop early
//
// Not a full zapret force scan (minutes); budget is ScanDefaultTimeout.
func ScanCandidates() []Strategy {
	return []Strategy{
		DefaultSafeStrategy(),
		{
			ID:   "byedpi:split2-tlsrec",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--tlsrec", "1+s"},
			Note: "TLS record header split plus SNI record split (TLS 1.2 + TLS 1.3)",
		},
		{
			ID:   "byedpi:split2-tlsrec-mid",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--tlsrec", "0+sm"},
			Note: "TLS record header split plus middle-of-SNI record split",
		},
		{
			ID: "byedpi:tlsrec-sni",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--tlsrec", "1+s",
			},
			Note: "TLS record split in SNI only",
		},
		{
			ID:   "byedpi:tlsrec-sni-mid",
			Args: []string{"--no-domain", "--timeout", "3", "--tlsrec", "0+sm"},
			Note: "TLS record boundary inside SNI, independent of TCP segmentation",
		},
		{
			ID:   "byedpi:split-tlsrec",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "1", "--split", "1+s", "--tlsrec", "1+s"},
			Note: "Combine TCP and TLS record splits for different DPI reassembly paths",
		},
		{
			ID:   "byedpi:split-disorder-tlsrec",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "1+s", "--disorder", "3+s", "--tlsrec", "1+s"},
			Note: "Windows split/disorder plus a separate TLS record boundary",
		},
		{
			ID:   "byedpi:split2-disorder",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--disorder", "3+s", "--mod-http", "h,d"},
			Note: "TLS record header split plus SNI disorder and HTTP header mix",
		},
		{
			ID:   "byedpi:split2-sni",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--split", "1+s", "--mod-http", "h,d"},
			Note: "TLS record header split plus SNI split without TTL manipulation",
		},
		{
			ID: "byedpi:split-disorder",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--split", "1",
				"--disorder", "3+s",
				"--mod-http", "h,d",
			},
			Note: "Windows bat primary without --auto cascade",
		},
		{
			ID: "byedpi:split-sni",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--split", "1+s",
				"--disorder", "3+s",
			},
			Note: "SNI-offset split + disorder (README Windows)",
		},
		{
			ID:   "byedpi:split-sni-mid",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "1", "--split", "0+sm"},
			Note: "TCP header and middle-of-SNI splits without TTL-dependent tricks",
		},
		{
			ID: "byedpi:disorder-fake",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--disorder", "1",
				"--fake", "-1",
				"--ttl", "4",
			},
			Note: "Windows fake+disorder with short TTL (regional hop budget)",
		},
		{
			ID: "byedpi:disorder-fake-ttl5",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--disorder", "1",
				"--fake", "-1",
				"--ttl", "5",
			},
			Note: "Fake with TTL 5 (ISP-sensitive)",
		},
	}
}

// PrioritizeCandidates orders scan candidates so TTL-independent TLS record
// splits (signed ruleset first, then built-in) and the remaining signed ruleset
// candidates run before non-tlsrec built-in fallbacks.
func PrioritizeCandidates(ruleset, builtin []Strategy) []Strategy {
	rulesetIDs := make(map[string]bool, len(ruleset))
	var rulesetTLSRec, rulesetOther []Strategy
	for _, s := range ruleset {
		if s.ID == "" {
			continue
		}
		rulesetIDs[s.ID] = true
		if isTTLIndependentTLSRec(s) {
			rulesetTLSRec = append(rulesetTLSRec, s)
		} else {
			rulesetOther = append(rulesetOther, s)
		}
	}
	var builtinTLSRec, builtinOther []Strategy
	for _, s := range builtin {
		if s.ID == "" || rulesetIDs[s.ID] {
			continue
		}
		if isTTLIndependentTLSRec(s) {
			builtinTLSRec = append(builtinTLSRec, s)
		} else {
			builtinOther = append(builtinOther, s)
		}
	}
	return MergeCandidates(rulesetTLSRec, builtinTLSRec, rulesetOther, builtinOther)
}

func isTTLIndependentTLSRec(s Strategy) bool {
	return hasFlag(s.Args, "--tlsrec", "-r") &&
		!ContainsDarwinUnsupported(s.Args) &&
		!hasFlag(s.Args, "--oob", "-o")
}

// StrategyByID returns a named candidate or false.
func StrategyByID(id string) (Strategy, bool) {
	if id == "" {
		return Strategy{}, false
	}
	for _, s := range ScanCandidates() {
		if s.ID == id {
			return s, true
		}
	}
	for _, s := range ScanCandidatesDarwin() {
		if s.ID == id {
			return s, true
		}
	}
	if id == DefaultSafeStrategy().ID {
		return DefaultSafeStrategy(), true
	}
	if id == DefaultSafeStrategyDarwin().ID {
		return DefaultSafeStrategyDarwin(), true
	}
	return Strategy{}, false
}
