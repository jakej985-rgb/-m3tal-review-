package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/flutter"
)

func runAllHeuristicRules(diff string) []Finding {
	var out []Finding
	for _, r := range AllRules("/tmp/nonexistent-root") {
		out = append(out, r.Check(diff)...)
	}
	return out
}

func TestMaskingRegressions(t *testing.T) {
	t.Run("GoRawBacktickTrailingBackslash", func(t *testing.T) {
		src := "package p\nvar re = `\\`\nvar x = 1\n"
		mask := rulekit.SourceCodeMask("main.go", src)
		idx := strings.Index(src, "var x")
		if idx < 0 || !mask[idx] {
			t.Fatalf("raw backtick trailing backslash inverted SourceCodeMask at %d", idx)
		}
	})

	t.Run("RustQuoteCharLiteral", func(t *testing.T) {
		src := "fn f(c: char) -> bool {\n    let q = '\"';\n    c == q\n}\n"
		mask := rulekit.SourceCodeMask("lib.rs", src)
		idx := strings.Index(src, "c == q")
		if idx < 0 || !mask[idx] {
			t.Fatalf("Rust '\"' char literal inverted SourceCodeMask at %d", idx)
		}
	})

	t.Run("HTMLProseApostropheDoesNotMaskMarkup", func(t *testing.T) {
		src := "<p>User's profile</p>\n<div v-html=\"rawHtml\"></div>\n"
		mask := rulekit.SourceCodeMask("page.html", src)
		idx := strings.Index(src, "v-html")
		if idx < 0 || !mask[idx] {
			t.Fatalf("HTML prose apostrophe masked subsequent markup at %d", idx)
		}
	})

	t.Run("RawPatternRulesIgnoreCommentsButKeepGoDirectives", func(t *testing.T) {
		diff := extraDiff("auth.go", "package auth\n// Example bad token header: \"alg\": \"none\"\n// Access-Control-Allow-Origin: *\nfunc Verify() {}\n") +
			extraDiff("net.tf", "# cidr_blocks = [\"0.0.0.0/0\"]\n") +
			extraDiff("link.go", "package link\nimport _ \"unsafe\"\n//go:linkname hidden runtime.nanotime\nfunc hidden() int64\n")
		findings := runAllHeuristicRules(diff)
		sawUnsafeLinkname := false
		for _, f := range findings {
			if f.File == "auth.go" && (strings.Contains(strings.ToLower(f.Rule), "jwt") || strings.Contains(strings.ToLower(f.Rule), "cors")) {
				t.Fatalf("comment triggered Raw pattern rule on auth.go: %+v", f)
			}
			if f.File == "net.tf" && strings.Contains(strings.ToLower(f.Rule), "cidr") {
				t.Fatalf("HCL comment triggered Raw pattern rule on net.tf: %+v", f)
			}
			if f.File == "link.go" && f.Rule == "unsafe-code" {
				sawUnsafeLinkname = true
			}
		}
		if !sawUnsafeLinkname {
			t.Fatal("expected //go:linkname directive to still trigger unsafe-code")
		}
	})
}

func TestIsTestFileWordBoundaries(t *testing.T) {
	falseCases := []string{
		"src/latest.ts",
		"pkg/attest.js",
		"src/main/java/Contest.java",
		"engine/backtest.kt",
		"lib/protest.py",
	}
	for _, p := range falseCases {
		if rulekit.IsTestFile(p) {
			t.Errorf("IsTestFile(%q) = true, want false", p)
		}
	}
	trueCases := []string{
		"src/auth.test.ts",
		"src/auth_test.go",
		"tests/test_auth.py",
		"src/test/java/AuthTest.java",
		"lib/widget_test.dart",
		"provider_test.ts",
		"sigv4_test.ts",
	}
	for _, p := range trueCases {
		if !rulekit.IsTestFile(p) {
			t.Errorf("IsTestFile(%q) = false, want true", p)
		}
	}
	if !rulekit.IsTestOrFixtureFile("provider_test.ts") || !rulekit.IsTestOrFixtureFile("sigv4_test.ts") {
		t.Error("expected IsTestOrFixtureFile to recognize Deno *_test.ts files")
	}
	if rulekit.IsTestOrFixtureFile("latest.ts") || rulekit.IsTestOrFixtureFile("attest.js") {
		t.Error("expected IsTestOrFixtureFile not to match non-test *test.{ts,js} words")
	}
}

func TestSecurityAndSlopFalsePositiveRegressions(t *testing.T) {
	t.Run("StaticRequireAndImportAllowedDynamicFlagged", func(t *testing.T) {
		cleanDiff := extraDiff("loader.js", "const fs = require('fs');\nasync function load() { return await import('./plugin.js'); }\n")
		for _, r := range rulesByName(t, "dynamic-code-loading") {
			if findings := r.Check(cleanDiff); len(findings) != 0 {
				t.Fatalf("static require/import triggered dynamic-code-loading: %+v", findings)
			}
		}
		vulnDiff := extraDiff("loader.js", "function loadUser(modName) { return require(modName); }\n")
		for _, r := range rulesByName(t, "dynamic-code-loading") {
			if !hasFinding(r.Check(vulnDiff), "dynamic-code-loading") {
				t.Fatal("expected dynamic require(modName) to trigger dynamic-code-loading")
			}
		}
	})

	t.Run("TimingUnsafeCompareSkipsTokenMetadataAndCounts", func(t *testing.T) {
		cleanDiff := extraDiff("lexer.go", "package lex\ntype tok struct{ line int }\nfunc same(next tok, tokens []tok, i, tokenCount int) bool {\n\treturn next.line == tokens[i].line && tokenCount == 1\n}\n")
		for _, r := range rulesByName(t, "timing-unsafe-compare") {
			if findings := r.Check(cleanDiff); len(findings) != 0 {
				t.Fatalf("lexer token line metadata triggered timing-unsafe-compare: %+v", findings)
			}
		}
	})

	t.Run("PolyglotTaintFunctionScopeAndParameterizedSQL", func(t *testing.T) {
		cleanDiff := extraDiff("api.ts", `export function readFilter(req: any) {
  const q = req.query.search;
  return q ? q.trim() : "";
}

export async function getUserById(db: any, id: number) {
  return db.query("SELECT * FROM users WHERE id = $1", [id]);
}
`)
		for _, f := range runAllHeuristicRules(cleanDiff) {
			if f.Rule == "request-taint" {
				t.Fatalf("function-isolated or parameterized SQL triggered request-taint: %+v", f)
			}
		}
	})

	t.Run("GoServerConfigUIDirAndStaticServeFileCleanWhileTaintedDirFires", func(t *testing.T) {
		cleanDiff := extraDiff("api/server.go", `package api

import (
	"net/http"
	"os"
	"path/filepath"
)

type Deps struct {
	UIDir string
}

func NewServer(deps Deps, mux *http.ServeMux) {
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		_ = r.URL.Query().Get("name")
	})
	if deps.UIDir != "" {
		if info, err := os.Stat(filepath.Join(deps.UIDir, "index.html")); err == nil && !info.IsDir() {
			mux.Handle("/", newStaticUIHandler(deps.UIDir))
		}
	}
}

func newStaticUIHandler(uiDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(uiDir, "index.html"))
	})
}
`)
		for _, f := range runAllHeuristicRules(cleanDiff) {
			if f.Rule == "request-taint" {
				t.Fatalf("config deps.UIDir / static index.html triggered request-taint: %+v", f)
			}
		}

		vulnDiff := extraDiff("api/vuln.go", `package api

import (
	"net/http"
	"path/filepath"
)

func handleUI(w http.ResponseWriter, r *http.Request) {
	uiDir := r.URL.Query().Get("dir")
	http.ServeFile(w, r, filepath.Join(uiDir, "index.html"))
}
`)
		found := false
		for _, f := range runAllHeuristicRules(vulnDiff) {
			if f.Rule == "request-taint" {
				found = true
			}
		}
		if !found {
			t.Fatal("expected request-derived uiDir in http.ServeFile to still trigger request-taint")
		}
	})

	t.Run("GoSlopIntegerPlusEqualsAndReturnedFileClean", func(t *testing.T) {
		cleanDiff := extraDiff("iohelper.go", `package iohelper

import "os"

func sum(nums []int) int {
	total := 0
	for _, n := range nums {
		total += n
	}
	return total
}

func openLog(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return f, nil
}
`)
		for _, f := range runAllHeuristicRules(cleanDiff) {
			if f.Rule == "code-slop" && (strings.Contains(f.Message, "String concatenation") || strings.Contains(f.Message, "never closed")) {
				t.Fatalf("unexpected code-slop false positive: %+v", f)
			}
		}
	})
}

func TestWorkingTreeDiffDoesNotLeakUnchangedLines(t *testing.T) {
	dir := t.TempDir()
	dartFile := filepath.Join(dir, "lib", "feed.dart")
	if err := os.MkdirAll(filepath.Dir(dartFile), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `class FeedWidget {
  final int version = 2;
  void start(Stream<int> stream) {
    stream.listen((event) {});
  }
}
`
	if err := os.WriteFile(dartFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// Diff only touches line 2 (version = 2); line 4's uncanceled stream.listen is unchanged.
	diff := "diff --git a/lib/feed.dart b/lib/feed.dart\n" +
		"--- a/lib/feed.dart\n" +
		"+++ b/lib/feed.dart\n" +
		"@@ -1,6 +1,6 @@\n" +
		" class FeedWidget {\n" +
		"-  final int version = 1;\n" +
		"+  final int version = 2;\n" +
		"   void start(Stream<int> stream) {\n" +
		"     stream.listen((event) {});\n" +
		"   }\n"

	wtRule := flutter.UncanceledStreamRule{Runtime: rulekit.Runtime{RepositoryRoot: dir, WorkingTree: true}}
	if findings := wtRule.Check(diff); len(findings) != 0 {
		t.Fatalf("unchanged line leaked in working-tree diff review: %+v", findings)
	}
}
