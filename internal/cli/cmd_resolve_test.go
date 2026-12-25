package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func seedLatestReport(t *testing.T, repoRoot string, scope string, findings []review.Finding) review.Report {
	t.Helper()
	runID := "0123456789abcdef"
	rep := review.NewReport(runID, repoRoot, "main", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "hash", "1.1.0", []string{"app.ts"}, findings)
	rep.Scope = scope
	repPath := filepath.Join(repoRoot, ".m3tal-review", "reports", runID+".json")
	if err := review.WriteReport(repPath, rep); err != nil {
		t.Fatal(err)
	}
	histPath := filepath.Join(repoRoot, ".m3tal-review", "history.jsonl")
	if err := review.AppendHistory(histPath, review.NewHistoryEntry(rep)); err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestResolveCommand_LifecycleAndGuardrails(t *testing.T) {
	repo := t.TempDir()
	srcFile := filepath.Join(repo, "app.ts")
	if err := os.WriteFile(srcFile, []byte("db.query(`SELECT 1`)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := seedLatestReport(t, repo, "working-tree", []review.Finding{
		{Rule: "sql-injection", File: "app.ts", Line: 1, Severity: "high", Message: "SQL query"},
		{Rule: "secret-material", File: "app.ts", Line: 1, Severity: "critical", Message: "Secret"},
	})
	highID := rep.Findings[0].ID
	critID := rep.Findings[1].ID
	if rep.Findings[0].Severity == "critical" {
		highID, critID = rep.Findings[1].ID, rep.Findings[0].ID
	}

	// Missing --reason must fail
	if err := runResolveCommandInRepo(repo, []string{highID}); err == nil {
		t.Fatal("expected error when --reason is omitted")
	}

	// Critical finding without --expires-in must fail
	if err := runResolveCommandInRepo(repo, []string{critID, "--reason", "test vector"}); err == nil {
		t.Fatal("expected error when critical finding lacks --expires-in")
	}

	// Critical finding with --expires-in succeeds
	if err := runResolveCommandInRepo(repo, []string{
		critID, "--status", "false-positive", "--reason", "local test fixture", "--expires-in", "30d", "--actor", "alice",
	}); err != nil {
		t.Fatalf("resolve critical failed: %v", err)
	}

	// High finding resolves without expiry
	if err := runResolveCommandInRepo(repo, []string{
		highID, "--status", "accepted-risk", "--reason", "internal admin tool", "--actor", "bob",
	}); err != nil {
		t.Fatalf("resolve high failed: %v", err)
	}

	// List succeeds
	if err := runResolveCommandInRepo(repo, []string{"list", "--format=json"}); err != nil {
		t.Fatalf("resolve list failed: %v", err)
	}

	acks, err := review.ReadAcknowledgements(review.AcknowledgementsFilePath(repo))
	if err != nil {
		t.Fatal(err)
	}
	if len(acks) != 2 {
		t.Fatalf("expected 2 acknowledgements, got %d", len(acks))
	}

	// Verify tamper-evident audit trail
	auditPath := filepath.Join(repo, ".m3tal-review", "suppressions", "audit.jsonl")
	events, err := review.ReadSuppressionAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 audit events, got %d", len(events))
	}
	if errs := review.VerifySuppressionAuditTrail(events); len(errs) != 0 {
		t.Fatalf("audit trail verification failed: %+v", errs)
	}

	// Revoke highID
	if err := runResolveCommandInRepo(repo, []string{"revoke", highID, "--reason", "fixed in PR"}); err != nil {
		t.Fatalf("resolve revoke failed: %v", err)
	}
	acks, err = review.ReadAcknowledgements(review.AcknowledgementsFilePath(repo))
	if err != nil {
		t.Fatal(err)
	}
	if len(acks) != 1 || acks[0].ID != critID {
		t.Fatalf("expected only critID remaining after revoke, got %+v", acks)
	}

	// Prune expired entry
	expired := time.Now().UTC().Add(-time.Hour)
	acks[0].ExpiresAt = &expired
	if err := review.WriteAcknowledgements(review.AcknowledgementsFilePath(repo), acks); err != nil {
		t.Fatal(err)
	}
	if err := runResolveCommandInRepo(repo, []string{"prune"}); err != nil {
		t.Fatalf("resolve prune failed: %v", err)
	}
	acks, err = review.ReadAcknowledgements(review.AcknowledgementsFilePath(repo))
	if err != nil {
		t.Fatal(err)
	}
	if len(acks) != 0 {
		t.Fatalf("expected 0 acks after prune, got %+v", acks)
	}

	// Audit chain remains valid across add + revoke + prune
	events, err = review.ReadSuppressionAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if errs := review.VerifySuppressionAuditTrail(events); len(errs) != 0 {
		t.Fatalf("audit trail verification failed after revoke+prune: %+v", errs)
	}
	if len(events) != 4 {
		t.Fatalf("expected 4 audit events (2 add, 1 remove, 1 expire), got %d", len(events))
	}
}

func TestResolveIntegrationWithRunPipeline(t *testing.T) {
	repo := t.TempDir()
	srcFile := filepath.Join(repo, "app.ts")
	if err := os.WriteFile(srcFile, []byte("db.query(`SELECT ${x}`)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := review.Finding{
		Rule:     "sql-injection",
		File:     "app.ts",
		Line:     1,
		Severity: "high",
		Message:  "SQL query built with template interpolation",
	}
	assigned := review.AssignFindingIDs([]review.Finding{f})[0]
	if err := runResolveCommandInRepo(repo, []string{
		assigned.ID, "--file", "app.ts", "--rule", "sql-injection", "--line", "1",
		"--status", "acknowledged", "--reason", "verified local script", "--actor", "alice",
	}); err != nil {
		t.Fatal(err)
	}

	// RunPipeline should pass with 1 acknowledged finding
	if err := RunPipeline(RunnerConfig{
		Scope:           "working-tree",
		RepositoryRoot:  repo,
		Branch:          "main",
		RunID:           "abcdef0123456789",
		Profile:         "fast",
		Format:          "text",
		Version:         "1.1.0",
		ReviewedFiles:   []string{"app.ts"},
		InitialFindings: []review.Finding{f},
	}); err != nil {
		t.Fatalf("expected RunPipeline to pass when finding is acknowledged, got %v", err)
	}

	rep, err := review.ReadReport(filepath.Join(repo, ".m3tal-review", "reports", "abcdef0123456789.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Passed || len(rep.Findings) != 0 || len(rep.AcknowledgedFindings) != 1 {
		t.Fatalf("unexpected report: passed=%v findings=%d acked=%d", rep.Passed, len(rep.Findings), len(rep.AcknowledgedFindings))
	}
	if !strings.Contains(rep.Summary, "1 acknowledged") {
		t.Fatalf("expected summary to mention acknowledged count, got %q", rep.Summary)
	}

	// --ignore-acknowledged surfaces the finding as blocking again
	err = RunPipeline(RunnerConfig{
		Scope:              "working-tree",
		RepositoryRoot:     repo,
		Branch:             "main",
		RunID:              "fedcba9876543210",
		Profile:            "fast",
		Format:             "text",
		Version:            "1.1.0",
		ReviewedFiles:      []string{"app.ts"},
		InitialFindings:    []review.Finding{f},
		IgnoreAcknowledged: true,
	})
	if err == nil {
		t.Fatal("expected RunPipeline with IgnoreAcknowledged=true to fail")
	}
}
