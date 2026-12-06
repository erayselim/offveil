package desync

// ScanCandidatesDarwin excludes explicit and implicit TTL operations.
// OOB is the extra fallback. Windows ScanCandidates() is unchanged.
//
// File is not named *_darwin.go so Windows tests can compile it.
func ScanCandidatesDarwin() []Strategy {
	return []Strategy{
		DefaultSafeStrategyDarwin(),
		{
			ID:   "byedpi:split2-tlsrec",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--tlsrec", "1+s"},
			Note: "TLS record header split plus SNI record split (no TTL manipulation)",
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
			ID:   "byedpi:split2-sni",
			Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--split", "1+s", "--mod-http", "h,d"},
			Note: "TLS record header split plus SNI split (no TTL manipulation)",
		},
		{
			ID: "byedpi:darwin-split-sni",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--split", "1+s",
				"--mod-http", "h,d",
			},
			Note: "TCP split inside SNI, without TTL manipulation",
		},
		{
			ID: "byedpi:oob",
			Args: []string{
				"--no-domain",
				"--timeout", "3",
				"--oob", "1+s",
			},
			Note: "OOB last-resort fallback (Darwin scan; no fake/ttl)",
		},
	}
}
