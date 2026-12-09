package apps_test

import (
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// legacyOverlap is the allowlist of built-in rules that overlap an app rule.
// A built-in rule may stay active only while it has a row here with an owner
// and a retirement state.
type legacyOverlap struct {
	Builtin    string
	Owners     []string // app rule IDs; path.Match wildcards are allowed
	Retirement string
}

var legacyOverlaps = []legacyOverlap{
	{
		Builtin:    "cpp-unbounded-buffer",
		Owners:     []string{"cpp/security/unbounded-buffer"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "jvm-coroutine-leak",
		Owners:     []string{"jvm/bug/coroutine-global-scope"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "jvm-insecure-deserialization",
		Owners:     []string{"jvm/security/insecure-deserialization"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "rust-unsafe-safety-rationale",
		Owners:     []string{"rust/security/unsafe-without-safety"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "code-slop",
		Owners:     []string{"*/slop/*"},
		Retirement: "keep: family rule spans languages the apps do not cover",
	},
	{
		Builtin:    "insecure-tls-verification",
		Owners:     []string{"go/security/tls-insecure-skip-verify", "rust/security/insecure-tls"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "sql-injection",
		Owners:     []string{"go/security/sql-string-concat", "py/security/sql-fstring"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "dangerous-eval",
		Owners:     []string{"ts/security/eval-call", "py/security/eval-exec", "shell/security/eval-var"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "unsafe-deserialization",
		Owners:     []string{"py/security/unsafe-deserialization", "jvm/security/insecure-deserialization"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "cross-site-scripting",
		Owners:     []string{"ts/security/dom-xss"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "hardcoded-credential",
		Owners:     []string{"repo/security/hardcoded-secret"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "exposed-secret",
		Owners:     []string{"repo/security/hardcoded-secret", "repo/security/env-secret-committed"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "high-entropy-secret",
		Owners:     []string{"repo/security/hardcoded-secret", "repo/security/env-secret-committed"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "actions-script-injection",
		Owners:     []string{"repo/security/gha-script-injection"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "debug-leftover",
		Owners:     []string{"jvm/slop/debug-leftover", "dart/slop/print-in-prod"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "command-injection",
		Owners:     []string{"jvm/security/command-injection"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "pipe-to-shell",
		Owners:     []string{"shell/security/pipe-to-shell"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "ssrf",
		Owners:     []string{"go/security/ssrf-unvalidated-url"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "iac-exposure",
		Owners:     []string{"repo/security/iac-public-cidr"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "actions-write-all-permissions",
		Owners:     []string{"shell/security/actions-write-all"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "dockerfile-user",
		Owners:     []string{"repo/security/docker-root-user"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "dockerfile-remote-add",
		Owners:     []string{"repo/security/docker-remote-add"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
	{
		Builtin:    "unpinned-action",
		Owners:     []string{"shell/security/actions-unpinned-uses"},
		Retirement: "blocked: needs differential fixtures in 8.4 before 8.5 retirement",
	},
}

// TestOwnershipLegacyOverlapAllowlist checks that each allowlist row names a
// real built-in rule, a real app rule and a retirement state, and that every
// built-in rule whose name equals an app rule slug has a row.
//
// Name-equal overlaps are enforced here. Semantic overlaps whose names differ
// (for example sql-injection and go/security/sql-string-concat) are hand-written
// rows: no test can infer them. The Phase 8.4 fixtures are the evidence that
// proves them before Phase 8.5 retires the built-in rules.
func TestOwnershipLegacyOverlapAllowlist(t *testing.T) {
	manifests, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}
	appRules := make([]string, 0, 80)
	for _, m := range manifests {
		appRules = append(appRules, m.Rules...)
	}
	slugs := make(map[string]string, len(appRules))
	for _, r := range appRules {
		parts := strings.Split(r, "/")
		slugs[parts[len(parts)-1]] = r
	}

	builtins := make(map[string]bool)
	for _, r := range review.DefaultRules(t.TempDir()) {
		builtins[r.Name()] = true
	}
	if len(builtins) == 0 {
		t.Fatal("review.DefaultRules returned no rules")
	}

	allowed := make(map[string]bool, len(legacyOverlaps))
	for _, row := range legacyOverlaps {
		if !builtins[row.Builtin] {
			t.Errorf("%s: allowlist row names an unknown built-in rule", row.Builtin)
		}
		if allowed[row.Builtin] {
			t.Errorf("%s: duplicate allowlist row", row.Builtin)
		}
		allowed[row.Builtin] = true
		if strings.TrimSpace(row.Retirement) == "" {
			t.Errorf("%s: allowlist row has no retirement state", row.Builtin)
		}
		for _, owner := range row.Owners {
			if !matchesAnyAppRule(owner, appRules) {
				t.Errorf("%s: owner %q matches no app rule", row.Builtin, owner)
			}
		}
	}

	var unlisted []string
	for slug := range slugs {
		if builtins[slug] && !allowed[slug] {
			unlisted = append(unlisted, slug)
		}
	}
	sort.Strings(unlisted)
	if len(unlisted) > 0 {
		t.Errorf("built-in rules overlap an app rule but are not in the allowlist: %v", unlisted)
	}
}

func matchesAnyAppRule(pattern string, appRules []string) bool {
	for _, rule := range appRules {
		if ok, _ := path.Match(pattern, rule); ok {
			return true
		}
	}
	return false
}
