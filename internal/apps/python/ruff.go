package python

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var reBanditCode = regexp.MustCompile(`^S[0-9]+$`)

type ruffDiagnostic struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Location struct {
		Row    int `json:"row"`
		Column int `json:"column"`
	} `json:"location"`
}

func ruffRules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "py/bug/ruff-diagnostic", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Optional ruff static analysis diagnostic"},
		{ID: "py/security/ruff-security", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Optional ruff bandit-family security diagnostic"},
	}
}

// analyzeWithRuff runs ruff over stdin content when ruff is available on PATH.
// Execution or decode failures are surfaced as error diagnostics.
func analyzeWithRuff(filePath, content string, allowed func(int) bool) ([]protocol.Finding, *protocol.Diagnostic) {
	if _, err := exec.LookPath("ruff"); err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ruff", "check", "--stdin-filename", filePath, "--output-format", "json", "-")
	cmd.Stdin = strings.NewReader(content)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	runErr := cmd.Run() // ruff exits non-zero when diagnostics are found

	if ctx.Err() != nil {
		return nil, &protocol.Diagnostic{
			Level:   "error",
			Message: fmt.Sprintf("ruff timed out on %s: %v", filePath, ctx.Err()),
		}
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() >= 2 || stdout.Len() == 0 {
			return nil, &protocol.Diagnostic{
				Level:   "error",
				Message: fmt.Sprintf("ruff failed on %s: %v", filePath, runErr),
			}
		}
	}
	if stdout.Len() == 0 {
		return nil, nil
	}
	var diags []ruffDiagnostic
	if err := json.Unmarshal(stdout.Bytes(), &diags); err != nil {
		return nil, &protocol.Diagnostic{
			Level:   "error",
			Message: fmt.Sprintf("ruff invalid JSON output for %s: %v", filePath, err),
		}
	}
	var out []protocol.Finding
	for _, d := range diags {
		line := d.Location.Row
		if line <= 0 || !allowed(line) {
			continue
		}
		ruleID := "py/bug/ruff-diagnostic"
		cat := protocol.CategoryBug
		sev := protocol.SeverityMedium
		if reBanditCode.MatchString(d.Code) {
			ruleID = "py/security/ruff-security"
			cat = protocol.CategorySecurity
			sev = protocol.SeverityHigh
		}
		out = append(out, protocol.Finding{
			Rule:        ruleID,
			Category:    cat,
			Severity:    sev,
			Confidence:  protocol.ConfidenceHigh,
			File:        filePath,
			Line:        line,
			Message:     "ruff[" + d.Code + "]: " + d.Message,
			Remediation: "Resolve the ruff diagnostic or add an explicit justification if intentional.",
		})
	}
	return out, nil
}
