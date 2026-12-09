package ci

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func actionsWriteAllPermissionsRule(t *testing.T) rulekit.Rule {
	t.Helper()
	for _, rule := range ExtendedRules("") {
		if rule.Name() == "actions-write-all-permissions" {
			return rule
		}
	}
	t.Fatal("actions-write-all-permissions rule is not registered")
	return nil
}

func TestActionsWriteAllPermissionsRule(t *testing.T) {
	rule := actionsWriteAllPermissionsRule(t)

	t.Run("flags workflow write-all", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/ci.yml", `name: CI
on: push
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
`)
		findings := rule.Check(diff)
		if len(findings) != 1 {
			t.Fatalf("findings = %+v; want exactly one for workflow-level write-all", findings)
		}
		got := findings[0]
		if got.Rule != "actions-write-all-permissions" {
			t.Errorf("Rule = %q, want actions-write-all-permissions", got.Rule)
		}
		if got.Severity != "high" {
			t.Errorf("Severity = %q, want high", got.Severity)
		}
		if got.File != ".github/workflows/ci.yml" {
			t.Errorf("File = %q, want .github/workflows/ci.yml", got.File)
		}
		if got.Line != 3 {
			t.Errorf("Line = %d, want 3", got.Line)
		}
		if got.Message != "Workflow requests blanket 'write-all' permissions token" {
			t.Errorf("Message = %q", got.Message)
		}
		if got.Remediation == "" {
			t.Error("Remediation is empty")
		}
	})

	t.Run("flags indented case-insensitive write-all", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/release.yaml", `name: Release
on: push
jobs:
  publish:
    Permissions: WRITE-ALL
`)
		findings := rule.Check(diff)
		if len(findings) != 1 {
			t.Fatalf("findings = %+v; want exactly one for job-level write-all", findings)
		}
		if findings[0].Line != 5 {
			t.Errorf("Line = %d, want 5", findings[0].Line)
		}
	})

	t.Run("reports the permissions line after a blank line", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/ci.yml", `name: CI
on: push

permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
`)
		findings := rule.Check(diff)
		if len(findings) != 1 {
			t.Fatalf("findings = %+v; want exactly one for workflow-level write-all", findings)
		}
		if findings[0].Line != 4 {
			t.Errorf("Line = %d, want 4", findings[0].Line)
		}
	})

	t.Run("ignores permissions split across lines", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/ci.yml", `name: CI
on: push
permissions:
  write-all
`)
		if findings := rule.Check(diff); len(findings) != 0 {
			t.Fatalf("findings = %+v; want none for a split permissions value", findings)
		}
	})

	t.Run("ignores write-all-prefixed values", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/ci.yml", `name: CI
on: push
permissions: write-all-extra
`)
		if findings := rule.Check(diff); len(findings) != 0 {
			t.Fatalf("findings = %+v; want none for a non-write-all value", findings)
		}
	})

	t.Run("ignores least-privilege permissions", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/workflows/ci.yml", `name: CI
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
`)
		if findings := rule.Check(diff); len(findings) != 0 {
			t.Fatalf("findings = %+v; want none for least-privilege permissions", findings)
		}
	})

	t.Run("ignores non-workflow yaml", func(t *testing.T) {
		diff := rulekit.UnifiedDiff(".github/actions/cache/action.yml", `name: Cache
permissions: write-all
`)
		if findings := rule.Check(diff); len(findings) != 0 {
			t.Fatalf("findings = %+v; want none outside .github/workflows", findings)
		}
	})
}
