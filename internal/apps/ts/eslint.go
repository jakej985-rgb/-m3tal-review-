package ts

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

type eslintFileResult struct {
	Messages []struct {
		RuleID   string `json:"ruleId"`
		Severity int    `json:"severity"`
		Message  string `json:"message"`
		Line     int    `json:"line"`
	} `json:"messages"`
}

func eslintRules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "ts/bug/eslint-diagnostic", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Optional eslint static analysis diagnostic"},
	}
}

// analyzeWithESLint runs eslint over stdin when eslint is available on PATH.
// Missing eslint or execution failures degrade gracefully to nil.
func analyzeWithESLint(filePath, content string, allowed func(int) bool) []protocol.Finding {
	if _, err := exec.LookPath("eslint"); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "eslint", "--stdin", "--stdin-filename", filePath, "--format", "json")
	cmd.Stdin = strings.NewReader(content)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	if stdout.Len() == 0 {
		return nil
	}
	var results []eslintFileResult
	if err := json.Unmarshal(stdout.Bytes(), &results); err != nil {
		return nil
	}
	var out []protocol.Finding
	for _, res := range results {
		for _, m := range res.Messages {
			if m.Line <= 0 || !allowed(m.Line) {
				continue
			}
			sev := protocol.SeverityMedium
			if m.Severity >= 2 {
				sev = protocol.SeverityHigh
			}
			ruleTag := m.RuleID
			if ruleTag == "" {
				ruleTag = "syntax"
			}
			out = append(out, protocol.Finding{
				Rule:        "ts/bug/eslint-diagnostic",
				Category:    protocol.CategoryBug,
				Severity:    sev,
				Confidence:  protocol.ConfidenceHigh,
				File:        filePath,
				Line:        m.Line,
				Message:     "eslint[" + ruleTag + "]: " + m.Message,
				Remediation: "Resolve the eslint diagnostic.",
			})
		}
	}
	return out
}
