package security

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	sensitiveLogWordRe    = regexp.MustCompile(`(?i)(?:token|secret|password|api_?key|credential|private_?key)`)
	sensitiveLogKVRe      = regexp.MustCompile(`(?i)(?:token|secret|password|api_?key|credential|private_?key)\s*(?:=|:)`)
	sensitiveLogConsoleRe = regexp.MustCompile(`\bconsole\.\w+\s*\(`)
)

// isBenignSensitiveLogMatch skips JS/TS console.*(...) calls where sensitive words
// appear solely in static prose or endpoint-name literals (for example,
// `console.error("Google token refresh failed status=${res.status}")` or
// `console.error("update-recovery-password update failed:", err.code)`), while
// continuing to flag any sensitive identifier, property, interpolation, or
// key=value/key: secret label in the logged call.
func isBenignSensitiveLogMatch(file, line, _ string) bool {
	ext := strings.ToLower(filepath.Ext(file))
	switch ext {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
	default:
		return false
	}
	loc := sensitiveLogConsoleRe.FindStringIndex(line)
	if loc == nil {
		return false
	}
	openIdx := loc[1] - 1
	closeIdx := findMatchingParenJS(maskJSNonCode(line), openIdx)
	if closeIdx <= openIdx {
		return false
	}
	args := line[openIdx+1 : closeIdx]
	// Fail closed: if any sensitive word appears in non-literal code (identifiers,
	// properties, object keys, or template ${...} interpolations), keep the finding.
	codeOnly := maskJSNonCode(args)
	if sensitiveLogWordRe.MatchString(codeOnly) {
		return false
	}
	// Fail closed: if any static literal contains a key= / key: label for a secret
	// (e.g. "token=", "password:", `token=${...}`), keep the finding.
	if sensitiveLogKVRe.MatchString(args) {
		return false
	}
	return true
}
