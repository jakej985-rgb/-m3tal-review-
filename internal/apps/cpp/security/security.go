package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reUnbounded = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.>])(strcpy|strcat|sprintf|vsprintf|gets)\s*\(`)
	reCmdExec   = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.>])(system|popen)\s*\(`)
)

// Rules returns all C/C++ security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "cpp/security/unbounded-buffer", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Unbounded C buffer function (strcpy/strcat/sprintf/vsprintf/gets)"},
		{ID: "cpp/security/command-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Shell command execution via system()/popen()"},
	}
}

// Analyze runs C/C++ security detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	inBlock := false
	for i, raw := range lines {
		lineNum := i + 1
		code, nextBlock := maskCLikeLine(raw, inBlock)
		inBlock = nextBlock
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}
		if reUnbounded.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "cpp/security/unbounded-buffer", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Unbounded C buffer function risks stack/heap buffer overflow",
				Evidence: trimmed, Remediation: "Use bounded alternatives (snprintf, strnlen/memcpy, std::string).",
			})
		}
		if reCmdExec.MatchString(code) {
			out = append(out, protocol.Finding{
				Rule: "cpp/security/command-exec", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "system()/popen() invokes a shell and risks command injection",
				Evidence: trimmed, Remediation: "Use execve/posix_spawn with an explicit argument vector.",
			})
		}
	}
	return out
}

func maskCLikeLine(raw string, inBlock bool) (string, bool) {
	b := []byte(raw)
	var quote byte
	for i := 0; i < len(b); i++ {
		if inBlock {
			if i+1 < len(b) && b[i] == '*' && b[i+1] == '/' {
				b[i], b[i+1] = ' ', ' '
				i++
				inBlock = false
			} else {
				b[i] = ' '
			}
			continue
		}
		if quote != 0 {
			if b[i] == '\\' && i+1 < len(b) {
				b[i], b[i+1] = ' ', ' '
				i++
				continue
			}
			if b[i] == quote {
				quote = 0
			} else {
				b[i] = ' '
			}
			continue
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '/' {
			for j := i; j < len(b); j++ {
				b[j] = ' '
			}
			break
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i++
			inBlock = true
			continue
		}
		if b[i] == '"' || b[i] == '\'' {
			quote = b[i]
		}
	}
	return string(b), inBlock
}
