package review

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInlineSuppression(t *testing.T) {
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,2 +1,3 @@\n package main\n+// m3tal-review: ignore code-slop\n+func f() {}\n"
	findings := []Finding{{Rule: "code-slop", Severity: "low", File: "main.go", Line: 3, Message: "x"}}
	out := ApplyFindingFilters(diff, findings, "/tmp/none", false)
	if len(out) != 0 {
		t.Fatalf("suppressed finding not filtered: %+v", out)
	}
	// Different rule on same line is not suppressed.
	findings[0].Rule = "other-rule"
	out = ApplyFindingFilters(diff, findings, "/tmp/none", false)
	if len(out) != 1 {
		t.Fatalf("wrong rule suppressed: %+v", out)
	}
}

func TestFindingFingerprintStable(t *testing.T) {
	f := Finding{Rule: "r", File: "a.go", Line: 3, Message: "m"}
	fp1 := findingFingerprint(f)
	fp2 := findingFingerprint(f)
	if fp1 != fp2 {
		t.Fatal("fingerprint not stable")
	}
	f2 := f
	f2.Line = 4
	if findingFingerprint(f) == findingFingerprint(f2) {
		t.Fatal("fingerprint ignores line")
	}
}

func TestPerPathPolicyOverride(t *testing.T) {
	dir := t.TempDir()
	policy := `{"paths": {"main.go": {"code-slop": {"severity": "info"}}, "x_test.go": {"code-slop": {"enabled": false}}}}`
	if err := os.WriteFile(filepath.Join(dir, policyFileName), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	diff := extraDiff("main.go", "package main\n\nfunc f() {}\n") + extraDiff("x_test.go", "package main\n\nfunc g() {}\n")
	findings := []Finding{
		{Rule: "code-slop", Severity: "low", File: "main.go", Line: 3, Message: "m"},
		{Rule: "code-slop", Severity: "low", File: "x_test.go", Line: 3, Message: "m"},
	}
	out := ApplyFindingFilters(diff, findings, dir, true)
	for _, f := range out {
		if f.File == "x_test.go" {
			t.Fatalf("per-path disable failed: %+v", f)
		}
		if f.File == "main.go" && f.Severity != "info" {
			t.Fatalf("per-path severity override failed: got %s", f.Severity)
		}
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 finding after filtering, got %d", len(out))
	}
}

func TestPerPathOverridesGlobalPolicyAndOverlappingGlobs(t *testing.T) {
	dir := t.TempDir()
	policy := `{
  "rules": {
    "code-slop": {"enabled": false},
    "request-taint": {"severity": "high"}
  },
  "paths": {
    "strict/**": {
      "code-slop": {"enabled": true, "severity": "medium"}
    },
    "**/*_test.go": {
      "code-slop": {"enabled": false}
    },
    "testdata/**": {
      "request-taint": {"enabled": false}
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, policyFileName), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{Rule: "code-slop", Severity: "low", File: "pkg/a.go", Line: 2, Message: "disabled globally"},
		{Rule: "code-slop", Severity: "low", File: "strict/b.go", Line: 2, Message: "re-enabled for strict/**"},
		{Rule: "request-taint", Severity: "high", File: "testdata/foo_test.go", Line: 5, Message: "disabled by second matching glob"},
	}
	out := ApplyFindingFilters("", findings, dir, true)
	if len(out) != 1 {
		t.Fatalf("expected 1 finding (strict/b.go), got %d: %+v", len(out), out)
	}
	if out[0].File != "strict/b.go" || out[0].Severity != "medium" {
		t.Fatalf("unexpected finding after policy override: %+v", out[0])
	}
}

func TestInlineSuppressionContextAuditAndHyphenated(t *testing.T) {
	dir := t.TempDir()
	src := "package main\n\n/* #42 m3tal-review: ignore code-slop */\nfunc a() {}\n// m3tal-review-ignore: other-rule\nfunc b() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Audit mode (diff == "", workingTree == true) reads suppressions from disk.
	findings := []Finding{
		{Rule: "code-slop", Severity: "low", File: "main.go", Line: 4, Message: "m1"},
		{Rule: "other-rule", Severity: "low", File: "main.go", Line: 6, Message: "m2"},
	}
	if out := ApplyFindingFilters("", findings, dir, true); len(out) != 0 {
		t.Fatalf("expected audit inline suppressions to filter both findings, got %+v", out)
	}

	// 2. Diff mode where suppression comment is on an unchanged context line right above an added line.
	diff := "diff --git a/ctx.go b/ctx.go\n--- a/ctx.go\n+++ b/ctx.go\n@@ -1,2 +1,3 @@\n package main\n // m3tal-review: ignore code-slop\n+func added() {}\n"
	ctxFindings := []Finding{{Rule: "code-slop", Severity: "low", File: "ctx.go", Line: 3, Message: "m"}}
	if out := ApplyFindingFilters(diff, ctxFindings, dir, false); len(out) != 0 {
		t.Fatalf("expected context-line suppression in diff to filter finding, got %+v", out)
	}
}

func TestFilterIgnoredPaths(t *testing.T) {
	dir := t.TempDir()
	ignoreContent := "internal/apps/testdata/rules/**\ngenerated/*.pb.go\n"
	if err := os.WriteFile(filepath.Join(dir, ignoreFileName), []byte(ignoreContent), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		"internal/apps/testdata/rules/review-ts/bug/x/positive.ts",
		"generated/api.pb.go",
		"internal/cli/run.go",
	}
	got := FilterIgnoredPaths(paths, dir, true)
	if len(got) != 1 || got[0] != "internal/cli/run.go" {
		t.Fatalf("FilterIgnoredPaths = %v, want [internal/cli/run.go]", got)
	}
}
