package cli

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestBuildPRCommentBody(t *testing.T) {
	body := buildPRCommentBody(nil)
	if !strings.Contains(body, "No findings") {
		t.Fatal("empty findings body missing message")
	}
	findings := []review.Finding{
		{Rule: "ssrf", Severity: "high", File: "a.go", Line: 10, Message: "possible SSRF"},
		{Rule: "todo-marker", Severity: "info", File: "b.py", Line: 2, Message: "TODO left"},
	}
	body = buildPRCommentBody(findings)
	if !strings.Contains(body, "2 finding(s)") || !strings.Contains(body, "1 high") || !strings.Contains(body, "`a.go:10`") {
		t.Fatalf("body missing expected content:\n%s", body)
	}
}

func TestRuleAllowed(t *testing.T) {
	if !ruleAllowed(nil, nil, "x") {
		t.Fatal("nil filters should allow")
	}
	if !ruleAllowed([]string{"x", "y"}, nil, "x") {
		t.Fatal("only-list should allow listed rule")
	}
	if ruleAllowed([]string{"x"}, nil, "z") {
		t.Fatal("only-list should block unlisted rule")
	}
	if ruleAllowed(nil, []string{"x"}, "x") {
		t.Fatal("skip-list should block")
	}
}
