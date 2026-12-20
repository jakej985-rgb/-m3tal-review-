package security

import (
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reInsecureHTTP    = regexp.MustCompile(`["']http://(?:[A-Za-z0-9.\[\]:-]+)`)
	reExemptHTTP      = regexp.MustCompile(`["']http://(?:localhost|127\.0\.0\.1|10\.0\.2\.2|\[::1\]|www\.w3\.org(?:/|$)|schemas\.)`)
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
	inBlockComment := false
	for i, raw := range lines {
		lineNum := i + 1
		noComments, nextBlock := stripDartComments(raw, inBlockComment)
		inBlockComment = nextBlock
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.TrimSpace(noComments) == "" {
			continue
		}
		if reInsecureHTTP.MatchString(noComments) && !reExemptHTTP.MatchString(noComments) {
			out = append(out, protocol.Finding{
				Rule: "dart/security/insecure-http", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Cleartext HTTP endpoint used in Dart/Flutter code",
				Evidence: trimmed, Remediation: "Use https:// endpoints to protect transport confidentiality.",
			})
		}
		if reWebViewJSUnrest.MatchString(noComments) {
			out = append(out, protocol.Finding{
				Rule: "dart/security/webview-js-unrestricted", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "WebView configured with JavaScriptMode.unrestricted",
				Evidence: trimmed, Remediation: "Restrict JavaScript or validate navigation origins before enabling JS.",
			})
		}
	}
	return out
}

func stripDartComments(raw string, inBlock bool) (string, bool) {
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
				i++
				continue
			}
			if b[i] == quote {
				quote = 0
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
