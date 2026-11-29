package rust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestAnalyzeWithClippyConsentAndEnvIsolation(t *testing.T) {
	t.Setenv("M3TAL_REVIEW_ALLOW_CLIPPY", "")
	t.Setenv("M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS", "")
	if clippyAllowed(nil) {
		t.Fatal("expected clippyAllowed to be false without explicit consent")
	}

	t.Setenv("GITHUB_TOKEN", "secret-token")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-aws")
	env := isolatedToolEnv("CARGO_HOME")
	for _, entry := range env {
		if strings.HasPrefix(entry, "GITHUB_TOKEN=") || strings.HasPrefix(entry, "AWS_SECRET_ACCESS_KEY=") {
			t.Fatalf("expected credentials to be stripped from isolatedToolEnv, found %s", entry)
		}
	}
}

func TestFilesMatchWorkingTree(t *testing.T) {
	dir := t.TempDir()
	mainRS := filepath.Join(dir, "src", "main.rs")
	if err := os.MkdirAll(filepath.Dir(mainRS), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainRS, []byte("fn main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if !filesMatchWorkingTree(dir, []protocol.File{{Path: "src/main.rs", Status: "modified", Content: "fn main() {}\n"}}) {
		t.Fatal("expected matching working tree content to return true")
	}
	if filesMatchWorkingTree(dir, []protocol.File{{Path: "src/main.rs", Status: "modified", Content: "fn main() { let x = 1; }\n"}}) {
		t.Fatal("expected mismatched working tree content to return false")
	}
}
