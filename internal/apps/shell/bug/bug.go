package bug

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reCD          = regexp.MustCompile(`^\s*cd\s+\S+`)
	reUnquotedArg = regexp.MustCompile(`(?:^|\s)(?:\[\s+-[a-z]\s+|\b(?:cp|mv|cat|source|\.)\s+)\$[A-Za-z_][A-Za-z0-9_]*\b`)
)

// Rules returns all Shell bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "shell/bug/cd-without-exit", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "cd without error handling can execute subsequent commands in wrong directory"},
		{ID: "shell/bug/unquoted-var-expansion", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Unquoted variable expansion in conditional or file command"},
	}
}

// Analyze runs Shell bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isWorkflow bool) []protocol.Finding {
	if isWorkflow {
		return nil
	}
	var out []protocol.Finding
	heredocEnd := ""
	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if heredocEnd != "" {
			if trimmed == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		masked := maskShellLine(raw)
		if delim := detectHeredoc(masked); delim != "" {
			heredocEnd = delim
		}
		if !allowed(lineNum) {
			continue
		}
		if reCD.MatchString(masked) && !strings.Contains(masked, "||") && !strings.Contains(masked, "&&") {
			out = append(out, protocol.Finding{
				Rule: "shell/bug/cd-without-exit", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "cd without '|| exit' or '&&' can run later commands in the wrong directory",
				Evidence: trimmed, Remediation: "Use 'cd <dir> || exit 1' or a subshell.",
			})
		}
		if reUnquotedArg.MatchString(masked) {
			out = append(out, protocol.Finding{
				Rule: "shell/bug/unquoted-var-expansion", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "Unquoted variable expansion can break on spaces or glob characters",
				Evidence: trimmed, Remediation: "Double-quote variable expansions (e.g., \"$VAR\").",
			})
		}
	}
	return out
}

var reHeredoc = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

func detectHeredoc(masked string) string {
	if m := reHeredoc.FindStringSubmatch(masked); len(m) == 2 {
		return m[1]
	}
	return ""
}

// maskShellLine blanks single/double-quoted string contents and trailing # comments
// while preserving heredoc operators outside quotes.
func maskShellLine(s string) string {
	b := []byte(s)
	inSingle := false
	inDouble := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				b[i] = ' '
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(b) {
				b[i] = ' '
				b[i+1] = ' '
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			} else {
				b[i] = ' '
			}
			continue
		}
		if c == '\\' && i+1 < len(b) {
			i++
			continue
		}
		if c == '\'' {
			if i >= 2 && b[i-1] == '<' && b[i-2] == '<' {
				continue
			}
			inSingle = true
			continue
		}
		if c == '"' {
			if i >= 2 && b[i-1] == '<' && b[i-2] == '<' {
				continue
			}
			inDouble = true
			continue
		}
		if c == '#' && (i == 0 || b[i-1] == ' ' || b[i-1] == '\t' || b[i-1] == ';') {
			for j := i; j < len(b); j++ {
				b[j] = ' '
			}
			break
		}
	}
	return string(b)
}
