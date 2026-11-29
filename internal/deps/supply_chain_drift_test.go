package deps

import "testing"

func TestDetectGoModSumDriftAllKinds(t *testing.T) {
	mod := &GoMod{
		Requires: []RequireEntry{
			{Path: "example.com/missing", Version: "v1.0.0", Line: 5},
			{Path: "example.com/mismatch", Version: "v1.2.0", Line: 6},
		},
	}
	sum := &GoSum{
		Entries: []SumEntry{
			{Path: "example.com/mismatch", Version: "v1.1.0", Hash: "h1:abc", Line: 1},
			{Path: "example.com/orphan", Version: "v0.1.0", Hash: "", Line: 2},
		},
	}

	drifts := DetectGoModSumDrift(mod, sum)
	seen := make(map[DriftKind]bool)
	for _, d := range drifts {
		seen[d.Kind] = true
	}
	for _, want := range []DriftKind{DriftMissingLock, DriftChecksumMismatch, DriftOrphanLock} {
		if !seen[want] {
			t.Errorf("expected drift kind %s, got %+v", want, drifts)
		}
	}
}
