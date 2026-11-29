package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/prreview"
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

func TestRunMultiLangCheckHeaderOnlyRepo(t *testing.T) {
	tmp := t.TempDir()
	header := "#ifndef DEMO_H\n#define DEMO_H\nvoid copy_it(char *dst, const char *src) { strcpy(dst, src); }\n#endif\n"
	if err := os.WriteFile(filepath.Join(tmp, "demo.h"), []byte(header), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runMultiLangCheckCommand([]string{tmp})
	if err == nil || !strings.Contains(err.Error(), "finding(s) detected") {
		t.Fatalf("expected header-only repo to run lang-cpp and detect finding, got: %v", err)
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
