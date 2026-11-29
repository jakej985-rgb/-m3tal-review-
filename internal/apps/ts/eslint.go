package ts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

func eslintAllowed(cfg map[string]any) bool {
	if cfg != nil {
		if v, ok := cfg["allow_eslint"].(bool); ok && v {
			return true
		}
	}
	return os.Getenv("M3TAL_REVIEW_ALLOW_ESLINT") == "1" ||
		os.Getenv("M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS") == "1"
}

func isolatedESLintEnv() []string {
	allow := map[string]bool{
		"PATH":        true,
		"HOME":        true,
		"NODE_PATH":   true,
		"TMPDIR":      true,
		"TEMP":        true,
		"TMP":         true,
		"USER":        true,
		"LANG":        true,
		"LC_ALL":      true,
		"TERM":        true,
		"SYSTEMROOT":  true,
		"USERPROFILE": true,
	}
	var env []string
	for _, entry := range os.Environ() {
		if k, _, ok := strings.Cut(entry, "="); ok && allow[k] {
			env = append(env, entry)
		}
	}
	return env
}

// analyzeWithESLint runs eslint over stdin only when explicitly consented and eslint is on PATH.
// Execution or decode failures are surfaced as error diagnostics.
func analyzeWithESLint(cfg map[string]any, filePath, content string, allowed func(int) bool) ([]protocol.Finding, *protocol.Diagnostic) {
	if !eslintAllowed(cfg) {
		return nil, nil
	}
	if _, err := exec.LookPath("eslint"); err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "eslint", "--stdin", "--stdin-filename", filePath, "--format", "json")
	cmd.Env = isolatedESLintEnv()
	cmd.Stdin = strings.NewReader(content)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	runErr := cmd.Run()

	if ctx.Err() != nil {
		return nil, &protocol.Diagnostic{
			Level:   "error",
			Message: fmt.Sprintf("eslint timed out on %s: %v", filePath, ctx.Err()),
		}
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() >= 2 || stdout.Len() == 0 {
			return nil, &protocol.Diagnostic{
				Level:   "error",
				Message: fmt.Sprintf("eslint failed on %s: %v", filePath, runErr),
			}
		}
	}
	if stdout.Len() == 0 {
		return nil, nil
	}
	var results []eslintFileResult
	if err := json.Unmarshal(stdout.Bytes(), &results); err != nil {
		return nil, &protocol.Diagnostic{
			Level:   "error",
			Message: fmt.Sprintf("eslint invalid JSON output for %s: %v", filePath, err),
		}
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
	return out, nil
}
