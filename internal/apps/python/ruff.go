package python

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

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
// Missing ruff or execution failures degrade gracefully to nil.
func analyzeWithRuff(filePath, content string, allowed func(int) bool) []protocol.Finding {
	ruffBin, err := exec.LookPath("ruff")
	if err != nil || ruffBin == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, ruffBin, "check", "--stdin-filename", filePath, "--output-format", "json", "-")
	cmd.Stdin = strings.NewReader(content)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run() // ruff exits non-zero when diagnostics are found

	if stdout.Len() == 0 {
		return nil
	}
	var diags []ruffDiagnostic
	if err := json.Unmarshal(stdout.Bytes(), &diags); err != nil {
		return nil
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
		if strings.HasPrefix(d.Code, "S") {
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
	return out
}
