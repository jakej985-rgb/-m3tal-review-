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

func containerPrivilegeRule(t *testing.T) rulekit.Rule {
	t.Helper()
	for _, rule := range ExtendedRules("") {
		if rule.Name() == "container-privilege" {
			return rule
		}
	}
	t.Fatal("container-privilege rule is not registered")
	return nil
}

func TestContainerPrivilegeRule(t *testing.T) {
	rule := containerPrivilegeRule(t)

	docCases := []struct {
		name    string
		file    string
		content string
	}{
		{
			name:    "THREAT_MODEL.md protected asset",
			file:    "THREAT_MODEL.md",
			content: "- `/var/run/docker.sock`: protected asset (equivalent to root on the host if exposed directly).\n",
		},
		{
			name:    "TECH_DECISIONS.md sandbox denial test",
			file:    "TECH_DECISIONS.md",
			content: "bwrap sandbox tests verify host `/var/run/docker.sock` denial.\n",
		},
		{
			name:    "README.md never expose",
			file:    "README.md",
			content: "Security: never exposing `/var/run/docker.sock` inside user shells.\n",
		},
		{
			name:    "agent.md prohibition",
			file:    "agent.md",
			content: "Never mount or expose `/var/run/docker.sock` inside any terminal session.\n",
		},
		{
			name:    "uppercase docs markdown",
			file:    "docs/SECURITY.MD",
			content: "Do not set `privileged: true` or `hostPID: true` or mount `/var/run/docker.sock`.\n",
		},
		{
			name:    "plain text documentation",
			file:    "notes.txt",
			content: "Avoid privileged: true and /var/run/docker.sock.\n",
		},
		{
			name:    "rst documentation",
			file:    "design.rst",
			content: "Never expose /var/run/docker.sock or hostPID: true.\n",
		},
		{
			name:    "adoc documentation",
			file:    "guide.adoc",
			content: "Never use privileged: true or /var/run/docker.sock.\n",
		},
	}

	for _, tc := range docCases {
		t.Run("ignores/"+tc.name, func(t *testing.T) {
			diff := rulekit.UnifiedDiff(tc.file, tc.content)
			if findings := rule.Check(diff); len(findings) != 0 {
				t.Fatalf("findings = %+v; want none for %s", findings, tc.file)
			}
		})
	}

	flagCases := []struct {
		name    string
		file    string
		content string
	}{
		{
			name: "docker-compose docker.sock mount",
			file: "docker-compose.yml",
			content: `services:
  app:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`,
		},
		{
			name: "yaml under docs directory still scanned",
			file: "docs/docker-compose.yml",
			content: `services:
  app:
    privileged: true
`,
		},
		{
			name: "kubernetes hostNetwork and runAsUser",
			file: "k8s/pod.yaml",
			content: `apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  securityContext:
    runAsUser: 0
`,
		},
		{
			name: "workflow docker run privileged",
			file: ".github/workflows/ci.yml",
			content: `name: CI
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: docker run --privileged alpine
`,
		},
		{
			name: "shell script docker.sock mount",
			file: "scripts/dev.sh",
			content: `#!/bin/sh
docker run -v /var/run/docker.sock:/var/run/docker.sock alpine
`,
		},
	}

	for _, tc := range flagCases {
		t.Run("flags/"+tc.name, func(t *testing.T) {
			diff := rulekit.UnifiedDiff(tc.file, tc.content)
			findings := rule.Check(diff)
			if len(findings) == 0 {
				t.Fatalf("expected container-privilege finding for %s, got none", tc.file)
			}
			for _, f := range findings {
				if f.Rule != "container-privilege" {
					t.Errorf("Rule = %q, want container-privilege", f.Rule)
				}
				if f.Severity != "high" {
					t.Errorf("Severity = %q, want high", f.Severity)
				}
			}
		})
	}
}
