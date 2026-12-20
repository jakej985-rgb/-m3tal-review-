package bug

import (
	"path"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	rePkgJSONSection  = regexp.MustCompile(`^\s*"([^"]+)"\s*:\s*\{`)
	reUnpinnedPkgJSON = regexp.MustCompile(`"([^"]+)"\s*:\s*"(\*|latest)"`)
	reReqCommitPin    = regexp.MustCompile(`@\s*\S*[0-9a-fA-F]{40}\b|--hash=`)
	reGHASecretsInIf  = regexp.MustCompile(`^\s*(?:-\s*)?if:\s*.*\bsecrets\.[A-Za-z0-9_]+`)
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
	braceDepth := 0
	depSectionDepth := 0
	inDepSection := false
	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if isPkgJSON {
			if m := rePkgJSONSection.FindStringSubmatch(raw); len(m) == 2 && braceDepth == 1 {
				switch m[1] {
				case "dependencies", "devDependencies", "optionalDependencies":
					inDepSection = true
					depSectionDepth = braceDepth + 1
				default:
					inDepSection = false
				}
			}
		}
		allowedLine := allowed(lineNum)
		if isPkgJSON {
			if allowedLine && inDepSection && reUnpinnedPkgJSON.MatchString(raw) {
				out = append(out, protocol.Finding{
					Rule: "repo/bug/unpinned-dependency", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
					File: filePath, Line: lineNum, Message: "Dependency uses wildcard (*) or latest version",
					Evidence: trimmed, Remediation: "Pin the dependency to a specific semver range.",
				})
			}
			braceDepth += countJSONBraces(raw)
			if inDepSection && braceDepth < depSectionDepth {
				inDepSection = false
			}
			continue
		}
		if !allowedLine || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isReqTxt {
			reqCode := stripInlineComment(trimmed)
			if reqCode != "" && !strings.HasPrefix(reqCode, "-") && !strings.HasPrefix(reqCode, "\\") &&
				!strings.Contains(reqCode, "==") && !reReqCommitPin.MatchString(reqCode) {
				out = append(out, protocol.Finding{
					Rule: "repo/bug/unpinned-dependency", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceMedium,
					File: filePath, Line: lineNum, Message: "Python requirement is not pinned with ==",
					Evidence: trimmed, Remediation: "Pin exact versions (e.g., package==1.2.3) for reproducible builds.",
				})
			}
		}
		if isGHA && reGHASecretsInIf.MatchString(stripInlineComment(raw)) {
			out = append(out, protocol.Finding{
				Rule: "repo/bug/gha-secrets-in-if", Category: protocol.CategoryBug, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "GitHub Actions does not allow secrets.* inside step/job if: expressions",
				Evidence: trimmed, Remediation: "Map the secret into env: in a preceding step and check an output variable instead.",
			})
		}
	}
	return out
}

func countJSONBraces(raw string) int {
	inStr := false
	delta := 0
	for i := 0; i < len(raw); i++ {
		if inStr {
			if raw[i] == '\\' && i+1 < len(raw) {
				i++
				continue
			}
			if raw[i] == '"' {
				inStr = false
			}
			continue
		}
		switch raw[i] {
		case '"':
			inStr = true
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func stripInlineComment(raw string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(raw) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
		} else if c == '"' {
			inDouble = true
		} else if c == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return raw
}
