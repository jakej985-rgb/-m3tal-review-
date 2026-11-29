package repo

import (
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
