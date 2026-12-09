package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reDeser    = regexp.MustCompile(`\b(ObjectInputStream|XMLDecoder)\s*\(`)
	readObject = regexp.MustCompile(`\.\s*readObject\s*\(`)
	reExec     = regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(`)
)

// Rules returns all JVM security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "jvm/security/insecure-deserialization", Category: protocol.CategorySecurity, Severity: protocol.SeverityCritical, Summary: "ObjectInputStream/XMLDecoder deserialization without ObjectInputFilter"},
		{ID: "jvm/security/command-injection", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Runtime.getRuntime().exec() risks command injection"},
	}
}

// Analyze runs JVM security detectors.
func Analyze(filePath, content string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	hasFilter := strings.Contains(content, "ObjectInputFilter")
	deserLine, deserEvidence := 0, ""
	readLine, readEvidence := 0, ""
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if reDeser.MatchString(raw) && !hasFilter && deserLine == 0 {
			deserLine, deserEvidence = lineNum, trimmed
		}
		if readObject.MatchString(raw) && readLine == 0 {
			readLine, readEvidence = lineNum, trimmed
		}
		if reExec.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "jvm/security/command-injection", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "Runtime.getRuntime().exec() risks OS command injection",
				Evidence: trimmed, Remediation: "Use ProcessBuilder with a fixed argument list.",
			})
		}
	}
	// Point at the readObject sink when there is one; otherwise at the stream
	// constructor. The built-in rule reports the sink, so this keeps the line
	// stable when the built-in is retired. Without a stream there is no
	// finding: a filter or a bare readObject alone must stay silent.
	if deserLine == 0 {
		return out
	}
	line, evidence := deserLine, deserEvidence
	if readLine != 0 {
		line, evidence = readLine, readEvidence
	}
	if line != 0 {
		out = append(out, protocol.Finding{
			Rule: "jvm/security/insecure-deserialization", Category: protocol.CategorySecurity, Severity: protocol.SeverityCritical, Confidence: protocol.ConfidenceHigh,
			File: filePath, Line: line, Message: "Unsafe Java deserialization without ObjectInputFilter",
			Evidence: evidence, Remediation: "Use JSON/Protobuf or configure a strict ObjectInputFilter.",
		})
	}
	return out
}
