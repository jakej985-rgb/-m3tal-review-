package apps

import (
	"strings"
	"testing"
)

func TestSanitizedEnvForwardsToolConsentOnly(t *testing.T) {
	t.Setenv("M3TAL_REVIEW_ALLOW_CLIPPY", "1")
	t.Setenv("M3TAL_REVIEW_ALLOW_ESLINT", "1")
	t.Setenv("M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS", "1")
	t.Setenv("UNRELATED_SECRET_TOKEN", "should-not-leak")

	env := sanitizedEnv()
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"M3TAL_REVIEW_ALLOW_CLIPPY=1",
		"M3TAL_REVIEW_ALLOW_ESLINT=1",
		"M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS=1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected sanitizedEnv to contain %q", want)
		}
	}
	if strings.Contains(joined, "UNRELATED_SECRET_TOKEN") {
		t.Errorf("sanitizedEnv leaked unrelated env var")
	}
}
