package ts

import (
	"strings"
	"testing"
)

func TestAnalyzeWithESLintConsentAndEnvIsolation(t *testing.T) {
	t.Setenv("M3TAL_REVIEW_ALLOW_ESLINT", "")
	t.Setenv("M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS", "")
	if eslintAllowed(nil) {
		t.Fatal("expected eslintAllowed to be false without explicit consent")
	}
	if !eslintAllowed(map[string]any{"allow_eslint": true}) {
		t.Fatal("expected eslintAllowed to be true when config enables allow_eslint")
	}

	t.Setenv("GITHUB_TOKEN", "secret-token")
	t.Setenv("NPM_TOKEN", "secret-npm")
	env := isolatedESLintEnv()
	for _, entry := range env {
		if strings.HasPrefix(entry, "GITHUB_TOKEN=") || strings.HasPrefix(entry, "NPM_TOKEN=") {
			t.Fatalf("expected credentials to be stripped from isolatedESLintEnv, found %s", entry)
		}
	}
}
