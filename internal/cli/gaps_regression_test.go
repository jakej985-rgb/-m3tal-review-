package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/prreview"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestDefaultWorkflowYAMLNoRunScriptInjection(t *testing.T) {
	lines := strings.Split(defaultWorkflowYAML, "\n")
	inRun := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "run:") {
			inRun = true
			continue
		}
		if inRun && (strings.HasPrefix(trimmed, "- name:") || strings.HasPrefix(trimmed, "env:") || strings.HasPrefix(trimmed, "uses:")) {
			inRun = false
		}
		if inRun && strings.Contains(line, "${{") {
			t.Fatalf("line %d interpolates GitHub expression inside run block: %s", i+1, line)
		}
	}
}

func TestLoadUserConfigAllowsGitHubPRFormat(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("HOME", tmp)

	cfgDir := filepath.Join(tmp, "m3tal-review")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"format":"github-pr"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadUserConfig()
	if err != nil {
		t.Fatalf("expected github-pr format to be valid, got: %v", err)
	}
	if cfg.Format != "github-pr" {
		t.Fatalf("Format = %q, want github-pr", cfg.Format)
	}
}

func TestApplyInlineSuggestionRejectsTraversal(t *testing.T) {
	tmp := t.TempDir()
	err := applyInlineSuggestion(tmp, prreview.InlineComment{
		Path: "../outside.go",
		Line: 1,
		Body: "```suggestion\nhello\n```",
	})
	if err == nil {
		t.Fatal("expected path traversal error, got nil")
	}
}

func TestReviewPRModeStripsFlag(t *testing.T) {
	err := runReviewCommand([]string{"--pr-mode", "--unknown-flag-check"})
	if err == nil || strings.Contains(err.Error(), "unknown pr-review option: --pr-mode") {
		t.Fatalf("expected --pr-mode to be stripped before parsePRReviewOptions, got: %v", err)
	}
}

func TestRunMultiLangCheckHeaderOnlyRepoStaysAmbiguous(t *testing.T) {
	tmp := t.TempDir()
	header := "#ifndef DEMO_H\n#define DEMO_H\nvoid copy_it(char *dst, const char *src) { strcpy(dst, src); }\n#endif\n"
	if err := os.WriteFile(filepath.Join(tmp, "demo.h"), []byte(header), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(func() error {
		return runMultiLangCheckCommand([]string{"--format", "json", tmp})
	})
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected header-only repo to remain explicitly ambiguous, got: %v\n%s", err, out)
	}
	if !strings.Contains(out, `"ambiguous_files"`) || !strings.Contains(out, `"path": "demo.h"`) ||
		!strings.Contains(out, `"family": "c-family"`) || !strings.Contains(out, `"unresolved_ambiguous_files"`) {
		t.Fatalf("check JSON must preserve the ambiguous file classification:\n%s", out)
	}
	if strings.Contains(out, `"lang-cpp"`) {
		t.Fatalf("default check must not force an ambiguous header into lang-cpp:\n%s", out)
	}
}

func TestRunPipelineIncompleteMarksSavedReportFailed(t *testing.T) {
	tmp := t.TempDir()
	err := RunPipeline(RunnerConfig{
		Scope:          "staged",
		RepositoryRoot: tmp,
		RunID:          "incomplete-test",
		Profile:        "fast",
		Format:         "json",
		Incomplete:     true,
	})
	if err == nil {
		t.Fatal("expected RunPipeline with Incomplete=true to fail")
	}
	data, readErr := os.ReadFile(filepath.Join(tmp, ".m3tal-review", "reports", "incomplete-test.json"))
	if readErr != nil {
		t.Fatalf("read saved report: %v", readErr)
	}
	if !strings.Contains(string(data), `"passed": false`) {
		t.Fatalf("expected saved report to have passed: false, got:\n%s", string(data))
	}
}

func TestDedupeAppAndLegacyFindingsOverlapPairs(t *testing.T) {
	legacy := []review.Finding{
		{Rule: "sql-injection", File: "db.go", Line: 14, Severity: "high", Message: "legacy sql"},
		{Rule: "code-slop", File: "lib.go", Line: 22, Severity: "low", Message: "fmt.Println in library"},
		{Rule: "unique-core-rule", File: "lib.go", Line: 30, Severity: "medium", Message: "keep me"},
	}
	app := []review.Finding{
		{Rule: "go/security/sql-string-concat", File: "db.go", Line: 14, Severity: "high", Message: "app sql"},
		{Rule: "go/slop/fmt-print-in-lib", File: "lib.go", Line: 22, Severity: "low", Message: "app slop"},
	}
	merged := dedupeAppAndLegacyFindings(legacy, app)
	if len(merged) != 3 {
		t.Fatalf("expected 3 deduplicated findings, got %d: %+v", len(merged), merged)
	}
	for _, f := range merged {
		if f.Rule == "sql-injection" || f.Rule == "code-slop" {
			t.Fatalf("expected app finding to supersede legacy overlap rule %s: %+v", f.Rule, merged)
		}
	}
}

func TestProfilePresetsIncludeReviewAppRules(t *testing.T) {
	secOpts, err := parseReviewOptions([]string{"--profile", "security"})
	if err != nil {
		t.Fatal(err)
	}
	if !ruleAllowed(secOpts.Only, secOpts.Skip, "go/security/sql-string-concat") {
		t.Fatal("expected --profile security to allow go/security/* app rules")
	}
	if ruleAllowed(secOpts.Only, secOpts.Skip, "go/slop/todo-without-issue") {
		t.Fatal("expected --profile security to exclude go/slop/* app rules")
	}

	slopOpts, err := parseReviewOptions([]string{"--profile", "slop"})
	if err != nil {
		t.Fatal(err)
	}
	if !ruleAllowed(slopOpts.Only, slopOpts.Skip, "ts/slop/console-log") {
		t.Fatal("expected --profile slop to allow */slop/* app rules")
	}

	ciOpts, err := parseReviewOptions([]string{"--profile", "ci"})
	if err != nil {
		t.Fatal(err)
	}
	if !ruleAllowed(ciOpts.Only, ciOpts.Skip, "shell/security/actions-unpinned-uses") ||
		!ruleAllowed(ciOpts.Only, ciOpts.Skip, "repo/bug/gha-secrets-in-if") {
		t.Fatal("expected --profile ci to allow CI/workflow review-app rules")
	}
	if ruleAllowed(ciOpts.Only, ciOpts.Skip, "py/slop/bare-print") {
		t.Fatal("expected --profile ci to skip non-CI app rules")
	}
}

func TestExtractSuggestionFromPatchSafety(t *testing.T) {
	// 1. Multi-edit separated hunk must be rejected rather than concatenating edits onto one line.
	multiEdit := `--- a/file.go
+++ b/file.go
@@ -10,5 +10,5 @@
-oldA
+newA
 unchangedMiddle
-oldB
+newB
`
	if got := extractSuggestionFromPatch(multiEdit, 10); got != "" {
		t.Fatalf("expected multi-edit hunk to return empty suggestion, got %q", got)
	}

	// 2. Non-overlapping edit far from targetLine must be rejected.
	if got := extractSuggestionFromPatch(multiEdit[:strings.Index(multiEdit, " unchangedMiddle")]+"\n unchangedMiddle\n", 25); got != "" {
		t.Fatalf("expected non-overlapping hunk to return empty suggestion, got %q", got)
	}

	// 3. Pure insertion right before targetLine must preserve targetLine in replacement.
	pureInsert := `--- a/widget.dart
+++ b/widget.dart
@@ -3,3 +3,4 @@
   await fetchData();
+  if (!mounted) return;
   setState(() {});
 }
`
	got := extractSuggestionFromPatch(pureInsert, 4)
	want := "  if (!mounted) return;\n  setState(() {});"
	if got != want {
		t.Fatalf("pure insertion suggestion = %q, want %q", got, want)
	}
}

func TestReadContainedAppFileBlocksSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	parent := t.TempDir()
	outside := filepath.Join(parent, "secret.py")
	if err := os.WriteFile(outside, []byte("eval(input())\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(parent, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "leak.py")); err != nil {
		t.Fatal(err)
	}
	if content, ok := readContainedAppFile(repo, "leak.py"); ok || content != "" {
		t.Fatalf("expected readContainedAppFile to block escaping symlink, got ok=%v content=%q", ok, content)
	}
}
