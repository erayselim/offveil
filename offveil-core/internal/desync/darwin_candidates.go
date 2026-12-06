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
			Args: []string{"--no-domain", "--split", "2", "--tlsrec", "1+s"},
			Note: "TLS record header split plus SNI record split (no TTL manipulation)",
		},
		{
			ID:   "byedpi:split2-tlsrec-mid",
			Args: []string{"--no-domain", "--split", "2", "--tlsrec", "0+sm"},
			Note: "TLS record header split plus middle-of-SNI record split",
		},
		{
			ID:   "byedpi:split2-sni",
			Args: []string{"--no-domain", "--split", "2", "--split", "1+s", "--mod-http", "h,d"},
			Note: "TLS record header split plus SNI split (no TTL manipulation)",
		},
		{
			ID: "byedpi:darwin-split-sni",
			Args: []string{
				"--no-domain",
				"--split", "1+s",
				"--mod-http", "h,d",
			},
			Note: "TCP split inside SNI, without TTL manipulation",
		},
		{
			ID: "byedpi:tlsrec-sni",
			Args: []string{
				"--no-domain",
				"--tlsrec", "1+s",
			},
			Note: "TLS record split in SNI only",
		},
		{
			ID: "byedpi:oob",
			Args: []string{
				"--no-domain",
				"--oob", "1+s",
			},
			Note: "OOB fallback (Darwin scan; no fake/ttl)",
		},
	}
}
