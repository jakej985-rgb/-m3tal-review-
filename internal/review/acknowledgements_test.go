package review

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcknowledgements_RoundTripAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	path := AcknowledgementsFilePath(dir)

	// Missing file returns empty slice without error
	got, err := ReadAcknowledgements(path)
	if err != nil {
		t.Fatalf("ReadAcknowledgements(missing) error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 acks, got %d", len(got))
	}

	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(24 * time.Hour)
	acks := []Acknowledgement{
		{
			ID:          "bbbbbbbbbbbbbbbb",
			Rule:        "sql-injection",
			File:        "b.ts",
			Line:        10,
			Status:      AckStatusFalsePositive,
			Reason:      "guarded by regex",
			Actor:       "alice",
			CreatedAt:   now,
			ExpiresAt:   &exp,
			SnippetHash: ComputeSnippetHash("db.query(`SELECT 1`)"),
		},
		{
			ID:        "aaaaaaaaaaaaaaaa",
			Rule:      "secret-material",
			File:      "a.md",
			Line:      5,
			Status:    AckStatusAcknowledged,
			Reason:    "local test url",
			Actor:     "bob",
			CreatedAt: now,
		},
	}

	if err := WriteAcknowledgements(path, acks); err != nil {
		t.Fatalf("WriteAcknowledgements error = %v", err)
	}
	loaded, err := ReadAcknowledgements(path)
	if err != nil {
		t.Fatalf("ReadAcknowledgements error = %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 acks, got %d", len(loaded))
	}
	// Sorted by File -> a.md before b.ts
	if loaded[0].File != "a.md" || loaded[1].File != "b.ts" {
		t.Fatalf("unexpected sort order: %+v", loaded)
	}

	// Symlink rejection
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := ReadAcknowledgements(link); err == nil {
		t.Fatal("expected symlink refusal error")
	}
}

func TestApplyAcknowledgements_ActiveExpiredAndCodeChanged(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	fValid := AssignFindingIDs([]Finding{{Rule: "sql-injection", File: "a.ts", Line: 10, Severity: "high", Message: "m1"}})[0]
	fExpired := AssignFindingIDs([]Finding{{Rule: "sql-injection", File: "b.ts", Line: 20, Severity: "high", Message: "m2"}})[0]
	fChanged := AssignFindingIDs([]Finding{{Rule: "sql-injection", File: "c.ts", Line: 30, Severity: "high", Message: "m3"}})[0]
	fUntouched := AssignFindingIDs([]Finding{{Rule: "xss", File: "d.ts", Line: 40, Severity: "high", Message: "m4"}})[0]

	acks := []Acknowledgement{
		{
			ID:          fValid.ID,
			Rule:        fValid.Rule,
			File:        fValid.File,
			Status:      AckStatusAcceptedRisk,
			Reason:      "verified safe",
			Actor:       "dev",
			CreatedAt:   now.Add(-24 * time.Hour),
			ExpiresAt:   &future,
			SnippetHash: ComputeSnippetHash("  db.query(`SELECT 1`);  "),
		},
		{
			ID:        fExpired.ID,
			Rule:      fExpired.Rule,
			File:      fExpired.File,
			Status:    AckStatusAcknowledged,
			Reason:    "temporary",
			Actor:     "dev",
			CreatedAt: now.Add(-48 * time.Hour),
			ExpiresAt: &past,
		},
		{
			ID:          fChanged.ID,
			Rule:        fChanged.Rule,
			File:        fChanged.File,
			Status:      AckStatusFalsePositive,
			Reason:      "old code",
			Actor:       "dev",
			CreatedAt:   now.Add(-24 * time.Hour),
			SnippetHash: ComputeSnippetHash("db.query(`SELECT ${CONST}`)"),
		},
	}

	snippetFn := func(f Finding) string {
		switch f.File {
		case "a.ts":
			// Whitespace/indentation change only -> must remain valid!
			return "\t\tdb.query(`SELECT 1`);\n"
		case "c.ts":
			return "db.query(`SELECT ${USER_INPUT}`)"
		default:
			return ""
		}
	}

	active, acked, stale := ApplyAcknowledgements([]Finding{fValid, fExpired, fChanged, fUntouched}, acks, now, snippetFn)

	if len(acked) != 1 || acked[0].Finding.ID != fValid.ID {
		t.Fatalf("expected only fValid acknowledged, got %+v", acked)
	}
	if len(active) != 3 {
		t.Fatalf("expected 3 active findings (expired, changed, untouched), got %d: %+v", len(active), active)
	}
	if len(stale) != 2 {
		t.Fatalf("expected 2 stale acknowledgements, got %+v", stale)
	}
	reasons := map[string]string{}
	for _, s := range stale {
		reasons[s.Acknowledgement.ID] = s.Reason
	}
	if reasons[fExpired.ID] != "expired" {
		t.Errorf("expected expired reason for fExpired, got %q", reasons[fExpired.ID])
	}
	if reasons[fChanged.ID] != "code-changed" {
		t.Errorf("expected code-changed reason for fChanged, got %q", reasons[fChanged.ID])
	}
}

func TestUpsertAndRevokeAcknowledgement(t *testing.T) {
	var acks []Acknowledgement
	e := Acknowledgement{ID: "id1", Rule: "r", File: "f.go", Status: AckStatusAcknowledged, Reason: "first"}
	var action SuppressionAction
	acks, action = UpsertAcknowledgement(acks, e)
	if action != ActionAdd || len(acks) != 1 {
		t.Fatalf("expected ActionAdd with len 1, got %s len=%d", action, len(acks))
	}
	e.Reason = "updated"
	acks, action = UpsertAcknowledgement(acks, e)
	if action != ActionEdit || len(acks) != 1 || acks[0].Reason != "updated" {
		t.Fatalf("expected ActionEdit with updated reason, got %s %+v", action, acks)
	}
	acks, removed, ok := RevokeAcknowledgement(acks, "id1")
	if !ok || removed == nil || removed.ID != "id1" || len(acks) != 0 {
		t.Fatalf("expected revoke success, got ok=%v removed=%+v acks=%+v", ok, removed, acks)
	}
	if _, _, ok := RevokeAcknowledgement(acks, "missing"); ok {
		t.Fatal("expected revoke missing to return ok=false")
	}
}
