package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reInsecureHTTP    = regexp.MustCompile(`["']http://(?:[A-Za-z0-9.-]+)`)
	reLocalhostHTTP   = regexp.MustCompile(`["']http://(?:localhost|127\.0\.0\.1|10\.0\.2\.2)`)
	reWebViewJSUnrest = regexp.MustCompile(`JavaScriptMode\.unrestricted`)
)

// Rules returns all Dart/Flutter security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "dart/security/insecure-http", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Summary: "Cleartext http:// URL used outside localhost"},
		{ID: "dart/security/webview-js-unrestricted", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Flutter WebView enables unrestricted JavaScript execution"},
	}
}

// Analyze runs Dart/Flutter security detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool, isTest bool) []protocol.Finding {
	if isTest {
		return nil
	}
	var out []protocol.Finding
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if reInsecureHTTP.MatchString(raw) && !reLocalhostHTTP.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "dart/security/insecure-http", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Cleartext HTTP endpoint used in Dart/Flutter code",
				Evidence: trimmed, Remediation: "Use https:// endpoints to protect transport confidentiality.",
			})
		}
		if reWebViewJSUnrest.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "dart/security/webview-js-unrestricted", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "WebView configured with JavaScriptMode.unrestricted",
				Evidence: trimmed, Remediation: "Restrict JavaScript or validate navigation origins before enabling JS.",
			})
		}
	}
	return out
}
