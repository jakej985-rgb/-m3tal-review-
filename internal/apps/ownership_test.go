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
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
	},
	{
		Builtin:    "jvm-coroutine-leak",
		Owners:     []string{"jvm/bug/coroutine-global-scope"},
		Retirement: "core-only: the app only matches GlobalScope launches; the built-in also matches Executor thread pools",
	},
	{
		Builtin:    "jvm-insecure-deserialization",
		Owners:     []string{"jvm/security/insecure-deserialization"},
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
	},
	{
		Builtin:    "rust-unsafe-safety-rationale",
		Owners:     []string{"rust/security/unsafe-without-safety"},
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
	},
	{
		Builtin:    "code-slop",
		Owners:     []string{"*/slop/*"},
		Retirement: "core-only: family rule spans languages and file-level findings the app slop rules do not use",
	},
	{
		Builtin:    "insecure-tls-verification",
		Owners:     []string{"go/security/tls-insecure-skip-verify", "rust/security/insecure-tls"},
		Retirement: "core-only: the built-in also covers Python, JavaScript and TypeScript, which have no app owner",
	},
	{
		Builtin:    "sql-injection",
		Owners:     []string{"go/security/sql-string-concat", "py/security/sql-fstring"},
		Retirement: "core-only: the built-in also covers PHP, Java, C# and JavaScript SQL sinks, which have no app owner",
	},
	{
		Builtin:    "dangerous-eval",
		Owners:     []string{"ts/security/eval-call", "py/security/eval-exec", "shell/security/eval-var"},
		Retirement: "core-only: the built-in also covers PHP, Java and C# eval sinks, which have no app owner",
	},
	{
		Builtin:    "unsafe-deserialization",
		Owners:     []string{"py/security/unsafe-deserialization", "jvm/security/insecure-deserialization"},
		Retirement: "core-only: the built-in also covers JavaScript, C#, PHP and Go loaders, which have no app owner",
	},
	{
		Builtin:    "cross-site-scripting",
		Owners:     []string{"ts/security/dom-xss"},
		Retirement: "core-only: the built-in also covers JavaScript and template files, which the TS app does not claim",
	},
	{
		Builtin:    "hardcoded-credential",
		Owners:     []string{"repo/security/hardcoded-secret"},
		Retirement: "core-only: generic secret rule scans every language; the repo app only claims repository files",
	},
	{
		Builtin:    "exposed-secret",
		Owners:     []string{"repo/security/hardcoded-secret", "repo/security/env-secret-committed"},
		Retirement: "core-only: generic secret rule scans every language; the repo app only claims repository files",
	},
	{
		Builtin:    "high-entropy-secret",
		Owners:     []string{"repo/security/hardcoded-secret", "repo/security/env-secret-committed"},
		Retirement: "core-only: generic entropy rule scans every language; the repo app only claims repository files",
	},
	{
		Builtin:    "actions-script-injection",
		Owners:     []string{"repo/security/gha-script-injection"},
		Retirement: "core-only: the app scans run blocks; the built-in also scans actions/github-script script blocks",
	},
	{
		Builtin:    "debug-leftover",
		Owners:     []string{"jvm/slop/debug-leftover", "dart/slop/print-in-prod"},
		Retirement: "core-only: the built-in also covers Go, JavaScript and TypeScript debug output, which have no app owner",
	},
	{
		Builtin:    "command-injection",
		Owners:     []string{"jvm/security/command-injection"},
		Retirement: "core-only: the built-in also covers Go, Python, JavaScript, C# and PHP command execution, which have no app owner",
	},
	{
		Builtin:    "pipe-to-shell",
		Owners:     []string{"shell/security/pipe-to-shell"},
		Retirement: "core-only: the app skips workflow files and does not check the curl -k variant the built-in covers",
	},
	{
		Builtin:    "ssrf",
		Owners:     []string{"go/security/ssrf-unvalidated-url"},
		Retirement: "core-only: the built-in also covers Python, JavaScript and TypeScript URL fetches, which have no app owner",
	},
	{
		Builtin:    "iac-exposure",
		Owners:     []string{"repo/security/iac-public-cidr"},
		Retirement: "core-only: generic IaC pattern scans any file; the repo app only claims Terraform and YAML",
	},
	{
		Builtin:    "actions-write-all-permissions",
		Owners:     []string{"shell/security/actions-write-all"},
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
	},
	{
		Builtin:    "dockerfile-user",
		Owners:     []string{"repo/security/docker-root-user"},
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
	},
	{
		Builtin:    "dockerfile-remote-add",
		Owners:     []string{"repo/security/docker-remote-add"},
		Retirement: "core-only: the app only matches ADD with a URL; the built-in also matches RUN git clone",
	},
	{
		Builtin:    "unpinned-action",
		Owners:     []string{"shell/security/actions-unpinned-uses"},
		Retirement: "retired: differential parity in TestDifferentialParity; the app owner claims the same files",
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
	for _, r := range review.AllRules(t.TempDir()) {
		builtins[r.Name()] = true
	}
	if len(builtins) == 0 {
		t.Fatal("review.AllRules returned no rules")
	}
	registered := make(map[string]bool)
	for _, r := range review.DefaultRules(t.TempDir()) {
		registered[r.Name()] = true
	}
	retired := review.RetiredBuiltinRules()

	allowed := make(map[string]bool, len(legacyOverlaps))
	for _, row := range legacyOverlaps {
		if !builtins[row.Builtin] {
			t.Errorf("%s: allowlist row names an unknown built-in rule", row.Builtin)
		}
		if allowed[row.Builtin] {
			t.Errorf("%s: duplicate allowlist row", row.Builtin)
		}
		allowed[row.Builtin] = true
		state, reason, _ := strings.Cut(row.Retirement, ":")
		switch state {
		case "retired":
			if !retired[row.Builtin] {
				t.Errorf("%s: row is retired but review.retiredBuiltinRules does not list it", row.Builtin)
			}
			if registered[row.Builtin] {
				t.Errorf("%s: row is retired but DefaultRules still registers it", row.Builtin)
			}
		case "core-only":
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s: core-only row has no reason", row.Builtin)
			}
			if retired[row.Builtin] {
				t.Errorf("%s: core-only row is in retiredBuiltinRules", row.Builtin)
			}
			if !registered[row.Builtin] {
				t.Errorf("%s: core-only row is not registered in DefaultRules", row.Builtin)
			}
		default:
			t.Errorf("%s: unknown retirement state %q; Phase 8.5 allows retired or core-only", row.Builtin, state)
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
