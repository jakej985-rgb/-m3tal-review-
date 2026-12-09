package cli

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestStripRoutedFilesFromDiff(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/main.go b/main.go",
		"index 111..222 100644",
		"--- a/main.go",
		"+++ b/main.go",
		"@@ -1 +1 @@",
		"+func f() {}",
		"diff --git a/README.md b/README.md",
		"index 333..444 100644",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -1 +1 @@",
		"+hello",
		"",
	}, "\n")

	stripped := stripRoutedFilesFromDiff(diff, map[string]bool{"main.go": true})
	if strings.Contains(stripped, "main.go") {
		t.Fatalf("expected main.go to be stripped from diff:\n%s", stripped)
	}
	if !strings.Contains(stripped, "README.md") {
		t.Fatalf("expected README.md to remain in diff:\n%s", stripped)
	}
}

func TestDedupeAppIgnoredErrorSuppressesLegacySlop(t *testing.T) {
	legacy := []review.Finding{
		{Rule: "code-slop", Severity: "low", File: "main.go", Line: 10, Message: "Call result discarded with blank identifier"},
		{Rule: "code-slop", Severity: "low", File: "main.go", Line: 15, Message: "Call result discarded with blank identifier"},
	}
	app := []review.Finding{
		{Rule: "go/bug/ignored-error", Severity: "medium", File: "main.go", Line: 10, Message: "Error return discarded for json.Unmarshal via blank identifier"},
	}
	got := dedupeAppAndLegacyFindings(legacy, app)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings after dedupe (1 kept slop + 1 app bug), got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Line == 10 && f.Rule == "code-slop" {
			t.Fatalf("expected line 10 code-slop to be suppressed by go/bug/ignored-error: %+v", got)
		}
	}
}
