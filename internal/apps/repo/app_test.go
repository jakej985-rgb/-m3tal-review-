package repo

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestGitHubActionsRules(t *testing.T) {
	workflow := `name: Vulnerable CI
on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    if: ${{ secrets.DEPLOY_TOKEN != '' }}
    steps:
      - run: |
          echo "${{ github.event.pull_request.title }}"
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    ".github/workflows/ci.yml",
			Status:  "modified",
			Content: workflow,
		}},
	})

	want := map[string]bool{
		"repo/bug/gha-secrets-in-if":            false,
		"repo/security/gha-script-injection":    false,
		"repo/security/gha-missing-permissions": false,
	}
	for _, f := range out.Findings {
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, seen := range want {
		if !seen {
			t.Errorf("expected finding for rule %s, got findings: %+v", rule, out.Findings)
		}
	}
}

func TestGitHubActionsCleanWorkflow(t *testing.T) {
	workflow := `name: Clean CI
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          gh pr view "${{ github.event.pull_request.number }}"
        env:
          TITLE: ${{ github.event.pull_request.title }}
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    ".github/workflows/clean.yml",
			Status:  "modified",
			Content: workflow,
		}},
	})
	if len(out.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean workflow, got %+v", out.Findings)
	}
}

func TestRunFixGHAMissingPermissions(t *testing.T) {
	workflow := "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	files := []protocol.File{{Path: ".github/workflows/ci.yml", Status: "modified", Content: workflow}}
	analysis := (App{}).Run(protocol.Input{Protocol: protocol.Version, Files: files})

	fix := (App{}).Fix(protocol.FixInput{
		Protocol: protocol.Version,
		Files:    files,
		Findings: analysis.Findings,
	})
	if len(fix.Patches) != 1 {
		t.Fatalf("expected 1 fix patch, got %d: %+v", len(fix.Patches), fix.Patches)
	}
	patch := fix.Patches[0]
	if patch.Rule != "repo/security/gha-missing-permissions" {
		t.Errorf("patch rule = %q, want repo/security/gha-missing-permissions", patch.Rule)
	}
	if patch.File != ".github/workflows/ci.yml" || patch.StartLine != 3 {
		t.Errorf("patch location = %s:%d, want .github/workflows/ci.yml:3", patch.File, patch.StartLine)
	}
	if !strings.Contains(patch.Replacement, "permissions:\n  contents: read") {
		t.Errorf("patch replacement does not add least-privilege permissions: %q", patch.Replacement)
	}
	if err := protocol.ValidateFixOutput(fix, "review-repo", map[string]struct{}{patch.File: {}}); err != nil {
		t.Fatalf("ValidateFixOutput: %v", err)
	}
}

func TestRunFixRefusesUnsupportedRule(t *testing.T) {
	files := []protocol.File{{Path: "Dockerfile", Status: "modified", Content: "FROM alpine:3.19\nUSER root\n"}}
	analysis := (App{}).Run(protocol.Input{Protocol: protocol.Version, Files: files})
	found := false
	for _, f := range analysis.Findings {
		if f.Rule == "repo/security/docker-root-user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("refusal case needs a repo/security/docker-root-user finding, got %+v", analysis.Findings)
	}

	fix := (App{}).Fix(protocol.FixInput{
		Protocol: protocol.Version,
		Files:    files,
		Findings: analysis.Findings,
	})
	if len(fix.Patches) != 0 {
		t.Fatalf("expected no patches for an unsupported rule, got %+v", fix.Patches)
	}
}

func TestDockerAndK8sRules(t *testing.T) {
	dockerfile := "FROM alpine:latest\nADD https://example.com/app.tar.gz /tmp/\nUSER root\n"
	k8s := "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n"
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{
			{Path: "Dockerfile", Status: "modified", Content: dockerfile},
			{Path: "k8s/pod.yaml", Status: "modified", Content: k8s},
		},
	})
	want := map[string]bool{
		"repo/security/docker-latest-tag": false,
		"repo/security/docker-remote-add": false,
		"repo/security/docker-root-user":  false,
		"repo/security/k8s-privileged":    false,
	}
	for _, f := range out.Findings {
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, seen := range want {
		if !seen {
			t.Errorf("expected finding for %s, got %+v", rule, out.Findings)
		}
	}
}
