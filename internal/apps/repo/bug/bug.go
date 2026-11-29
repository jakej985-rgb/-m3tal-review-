package bug

import (
	"path"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reUnpinnedPkgJSON = regexp.MustCompile(`"([^"]+)"\s*:\s*"(\*|latest)"`)
	reGHASecretsInIf  = regexp.MustCompile(`^\s*if:\s*.*\bsecrets\.[A-Za-z0-9_]+`)
)

// Rules returns all Repo bug detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "repo/bug/unpinned-dependency", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Dependency version is unpinned (* or latest)"},
		{ID: "repo/bug/gha-secrets-in-if", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Summary: "GitHub Actions if: condition references secrets directly"},
	}
}

func isWorkflowFile(filePath string) bool {
	norm := strings.ReplaceAll(filePath, "\\", "/")
	return strings.Contains(norm, ".github/workflows/") &&
		(strings.HasSuffix(norm, ".yml") || strings.HasSuffix(norm, ".yaml"))
}

// Analyze runs Repo bug detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	base := path.Base(filePath)
	isPkgJSON := base == "package.json"
	isReqTxt := base == "requirements.txt"
	isGHA := isWorkflowFile(filePath)
	if !isPkgJSON && !isReqTxt && !isGHA {
		return nil
	}
	var out []protocol.Finding
	for i, raw := range lines {
		lineNum := i + 1
		if !allowed(lineNum) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isPkgJSON && reUnpinnedPkgJSON.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "repo/bug/unpinned-dependency", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Dependency uses wildcard (*) or latest version",
				Evidence: trimmed, Remediation: "Pin the dependency to a specific semver range.",
			})
		}
		if isReqTxt && !strings.Contains(trimmed, "==") && !strings.HasPrefix(trimmed, "-") {
			out = append(out, protocol.Finding{
				Rule: "repo/bug/unpinned-dependency", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "Python requirement is not pinned with ==",
				Evidence: trimmed, Remediation: "Pin exact versions (e.g., package==1.2.3) for reproducible builds.",
			})
		}
		if isGHA && reGHASecretsInIf.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "repo/bug/gha-secrets-in-if", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "GitHub Actions does not allow secrets.* inside step/job if: expressions",
				Evidence: trimmed, Remediation: "Map the secret into env: in a preceding step and check an output variable instead.",
			})
		}
	}
	return out
}
