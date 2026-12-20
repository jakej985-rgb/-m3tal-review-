package slop

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var reShellSetFlags = regexp.MustCompile(`(?:^|[;\s])\bset\s+(-[A-Za-z]+(?:\s+-[A-Za-z]+)*(?:\s+-o\s+[A-Za-z]+)*)`)

func hasStrictSetFlags(lines []string) bool {
	hasE, hasU := false, false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, m := range reShellSetFlags.FindAllStringSubmatch(raw, -1) {
			for _, tok := range strings.Fields(m[1]) {
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && tok != "-o" {
					if strings.ContainsRune(tok[1:], 'e') {
						hasE = true
					}
					if strings.ContainsRune(tok[1:], 'u') {
						hasU = true
					}
				}
			}
		}
		if strings.Contains(trimmed, "set -o errexit") {
			hasE = true
		}
		if strings.Contains(trimmed, "set -o nounset") {
			hasU = true
		}
		if hasE && hasU {
			return true
		}
	}
	return false
}

// Rules returns all Shell slop detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "shell/slop/missing-strict-mode", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Summary: "Executable shell script lacks strict mode (set -euo pipefail or set -eu)"},
	}
}

// Analyze runs Shell slop detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isShell bool) []protocol.Finding {
	if !isShell || len(lines) == 0 {
		return nil
	}
	if strings.HasPrefix(lines[0], "#!") && strings.Contains(lines[0], "sh") {
		limit := len(lines)
		if limit > 20 {
			limit = 20
		}
		hasStrict := hasStrictSetFlags(lines[:limit])
		if !hasStrict && allowed(1) {
			remediation := "Add 'set -euo pipefail' near the top of the script."
			if strings.Contains(lines[0], "/sh") && !strings.Contains(lines[0], "bash") && !strings.Contains(lines[0], "zsh") {
				remediation = "Add 'set -eu' near the top of the POSIX sh script."
			}
			return []protocol.Finding{{
				Rule: "shell/slop/missing-strict-mode", Category: protocol.CategorySlop, Severity: protocol.SeverityLow, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: 1, Message: "Shell script lacks set -euo pipefail / set -eu strict mode",
				Evidence: strings.TrimSpace(lines[0]), Remediation: remediation,
			}}
		}
	}
	return nil
}
