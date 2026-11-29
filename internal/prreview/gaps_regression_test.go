package prreview

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestParseUnifiedDiffSpacesAndLongLines(t *testing.T) {
	longLine := strings.Repeat("a", 80*1024)
	diff := "diff --git a/dir with spaces/file one.go b/dir with spaces/file one.go\n" +
		"--- a/dir with spaces/file one.go\n" +
		"+++ b/dir with spaces/file one.go\n" +
		"@@ -1,1 +1,2 @@\n" +
		" package main\n" +
		"+//" + longLine + "\n"

	files, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatalf("ParseUnifiedDiff failed: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("got %d files, want 1", len(files))
	}
	if files[0].NewPath != "dir with spaces/file one.go" {
		t.Fatalf("NewPath = %q, want %q", files[0].NewPath, "dir with spaces/file one.go")
	}
}

func TestGeneratePRReviewUsesFileContents(t *testing.T) {
	diff := "diff --git a/remote.go b/remote.go\n--- a/remote.go\n+++ b/remote.go\n@@ -1,1 +1,2 @@\n package main\n+func NewRemoteFunc() {}\n"
	files, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := GeneratePRReview([]review.Finding{{
		Rule:     "todo-marker",
		Severity: "info",
		File:     "remote.go",
		Line:     2,
		Message:  "TODO",
	}}, files, FormatOptions{
		RepoRoot: t.TempDir(),
		FileContents: map[string][]byte{
			"remote.go": []byte("package main\nfunc NewRemoteFunc() {}\n"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.SummaryMarkdown, "NewRemoteFunc") {
		t.Fatalf("expected SummaryMarkdown to include synthesized symbol NewRemoteFunc, got:\n%s", rep.SummaryMarkdown)
	}
}

func TestLookupRuleExpanded(t *testing.T) {
	for _, rule := range []string{"command-injection", "ssrf", "unpinned-action", "todo-marker"} {
		if LookupRule(rule) == nil {
			t.Errorf("expected LookupRule(%q) to return documentation", rule)
		}
	}
}

func TestGeneratePRReviewEmptyFileContentsDoesNotReadLocal(t *testing.T) {
	tmp := t.TempDir()
	localCode := "package main\nfunc LocalOnlySecretSymbol() {}\n"
	if err := os.WriteFile(filepath.Join(tmp, "remote.go"), []byte(localCode), 0o644); err != nil {
		t.Fatal(err)
	}
	diff := "diff --git a/remote.go b/remote.go\n--- a/remote.go\n+++ b/remote.go\n@@ -1,1 +1,2 @@\n package main\n+func LocalOnlySecretSymbol() {}\n"
	files, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := GeneratePRReview(nil, files, FormatOptions{
		RepoRoot:     tmp,
		FileContents: map[string][]byte{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rep.SummaryMarkdown, "LocalOnlySecretSymbol") {
		t.Fatalf("expected empty non-nil FileContents not to fall back to local checkout, got:\n%s", rep.SummaryMarkdown)
	}
}
