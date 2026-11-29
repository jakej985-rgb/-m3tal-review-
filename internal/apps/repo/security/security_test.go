package security

import (
	"testing"
)

func TestDockerMultiStageAliasNotFlaggedAsUnpinned(t *testing.T) {
	lines := []string{
		"FROM alpine:3.20 AS base",
		"FROM base AS final",
		"FROM ubuntu AS bad",
	}
	findings := Analyze("Dockerfile", lines, func(int) bool { return true })
	var unpinned []int
	for _, f := range findings {
		if f.Rule == "repo/security/docker-latest-tag" {
			unpinned = append(unpinned, f.Line)
		}
	}
	if len(unpinned) != 1 || unpinned[0] != 3 {
		t.Fatalf("expected only line 3 (ubuntu) flagged as unpinned, got %v", unpinned)
	}
}

func TestGHANumericFieldsNotFlaggedAsScriptInjection(t *testing.T) {
	lines := []string{
		"permissions:",
		"  contents: read",
		"jobs:",
		"  test:",
		"    runs-on: ubuntu-latest",
		"    steps:",
		"      - run: echo ${{ github.event.pull_request.number }} ${{ github.event.issue.number }}",
	}
	findings := Analyze(".github/workflows/ci.yml", lines, func(int) bool { return true })
	for _, f := range findings {
		if f.Rule == "repo/security/gha-script-injection" {
			t.Fatalf("unexpected gha-script-injection finding on numeric fields: %+v", f)
		}
	}
}
