package security

import (
	"path"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

var (
	reSecret        = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)`)
	reEnvSecret     = regexp.MustCompile(`^\s*([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*(.+?)\s*$`)
	rePlaceholder   = regexp.MustCompile(`^(?i:changeme|example|placeholder|your[_-].*|xxx+|\*+|<[^>]+>|\$\{[^}]+\}|""|'')$`)
	rePublicCIDR    = regexp.MustCompile(`["']0\.0\.0\.0/0["']`)
	reGHAScriptInj  = regexp.MustCompile(`\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|head_commit\.(?:message|author\.(?:name|email))|commits\[[0-9]+\]\.(?:message|author\.(?:name|email))|discussion\.(?:title|body)|workflow_run\.head_branch)|github\.head_ref|inputs\.[A-Za-z0-9_]+)\s*\}\}`)
	reDockerFrom    = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s#]+))?`)
	reDockerRoot    = regexp.MustCompile(`(?i)^\s*USER\s+(?:root|0)(?:\s*#.*)?\s*$`)
	reDockerAddURL  = regexp.MustCompile(`(?i)^\s*ADD\s+https?://`)
	reK8sPrivileged = regexp.MustCompile(`^\s*(?:privileged|hostNetwork)\s*:\s*true\b`)
)

// Rules returns all Repo security detector metadata.
func Rules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "repo/security/hardcoded-secret", Category: protocol.CategorySecurity, Severity: protocol.SeverityCritical, Summary: "High-confidence credential or private key literal detected"},
		{ID: "repo/security/env-secret-committed", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Sensitive secret value committed in .env file"},
		{ID: "repo/security/iac-public-cidr", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Terraform resource allows unrestricted 0.0.0.0/0 CIDR"},
		{ID: "repo/security/gha-script-injection", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Untrusted GitHub event or input expression interpolated directly inside run script"},
		{ID: "repo/security/gha-missing-permissions", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Summary: "GitHub Actions workflow does not declare least-privilege top-level permissions"},
		{ID: "repo/security/docker-latest-tag", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Summary: "Dockerfile FROM uses :latest or unpinned image tag"},
		{ID: "repo/security/docker-root-user", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Summary: "Dockerfile runs container as root user"},
		{ID: "repo/security/docker-remote-add", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Dockerfile uses ADD with remote HTTP/HTTPS URL"},
		{ID: "repo/security/k8s-privileged", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Summary: "Kubernetes manifest enables privileged container or hostNetwork"},
	}
}

func isWorkflowFile(filePath string) bool {
	norm := strings.ReplaceAll(filePath, "\\", "/")
	return strings.Contains(norm, ".github/workflows/") &&
		(strings.HasSuffix(norm, ".yml") || strings.HasSuffix(norm, ".yaml"))
}

func analyzeWorkflowLine(filePath, raw, trimmed string, lineNum int, allowed func(int) bool, hasPermissions *bool, inRunBlock *bool, runIndent *int) []protocol.Finding {
	indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
	if indent == 0 && strings.HasPrefix(trimmed, "permissions:") {
		*hasPermissions = true
	}
	if *inRunBlock && trimmed != "" && indent <= *runIndent && !strings.HasPrefix(trimmed, "#") {
		*inRunBlock = false
	}
	var out []protocol.Finding
	if strings.HasPrefix(trimmed, "run:") || strings.HasPrefix(trimmed, "- run:") {
		keyIndent := indent
		if strings.HasPrefix(trimmed, "- ") {
			keyIndent += 2
		}
		val := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trimmed, "- "), "run:"))
		if val == "|" || val == "|-" || val == ">" || val == ">-" {
			*inRunBlock = true
			*runIndent = keyIndent
			return nil
		}
		if allowed(lineNum) && reGHAScriptInj.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "repo/security/gha-script-injection", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Untrusted GitHub expression interpolated directly in workflow run command",
				Evidence: trimmed, Remediation: "Pass the expression via an environment variable in env: and reference \"$ENV_VAR\" in run:.",
			})
		}
		return out
	}
	if *inRunBlock && allowed(lineNum) && reGHAScriptInj.MatchString(raw) {
		out = append(out, protocol.Finding{
			Rule: "repo/security/gha-script-injection", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
			File: filePath, Line: lineNum, Message: "Untrusted GitHub expression interpolated directly in workflow run script",
			Evidence: trimmed, Remediation: "Pass the expression via an environment variable in env: and reference \"$ENV_VAR\" in run:.",
		})
	}
	return out
}

func isK8sManifest(filePath string, lines []string) bool {
	if !strings.HasSuffix(filePath, ".yml") && !strings.HasSuffix(filePath, ".yaml") {
		return false
	}
	hasAPI, hasKind := false, false
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "apiVersion:") {
			hasAPI = true
		} else if strings.HasPrefix(t, "kind:") {
			hasKind = true
		}
		if hasAPI && hasKind {
			return true
		}
	}
	return false
}

func analyzeDockerLine(filePath, raw, trimmed string, lineNum int, stages map[string]bool) []protocol.Finding {
	var out []protocol.Finding
	if m := reDockerFrom.FindStringSubmatch(raw); len(m) >= 2 {
		img := m[1]
		if !strings.HasPrefix(img, "$") && !strings.EqualFold(img, "scratch") && !stages[strings.ToLower(img)] && !strings.Contains(img, "@sha256:") {
			if strings.HasSuffix(strings.ToLower(img), ":latest") || !strings.Contains(img, ":") {
				out = append(out, protocol.Finding{
					Rule: "repo/security/docker-latest-tag", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
					File: filePath, Line: lineNum, Message: "Dockerfile base image " + img + " is not pinned to a version tag or digest",
					Evidence: trimmed, Remediation: "Pin base images to an explicit version tag or @sha256 digest.",
				})
			}
		}
	}
	if reDockerRoot.MatchString(raw) {
		out = append(out, protocol.Finding{
			Rule: "repo/security/docker-root-user", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
			File: filePath, Line: lineNum, Message: "Dockerfile explicitly runs as root user",
			Evidence: trimmed, Remediation: "Create and switch to a non-root USER before ENTRYPOINT/CMD.",
		})
	}
	if reDockerAddURL.MatchString(raw) {
		out = append(out, protocol.Finding{
			Rule: "repo/security/docker-remote-add", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
			File: filePath, Line: lineNum, Message: "Dockerfile ADD fetches unverified remote URL",
			Evidence: trimmed, Remediation: "Use curl/wget with SHA-256 verification instead of ADD with a URL.",
		})
	}
	return out
}

// Analyze runs Repo security detectors.
func Analyze(filePath string, lines []string, allowed func(int) bool) []protocol.Finding {
	var out []protocol.Finding
	base := path.Base(filePath)
	isEnv := strings.HasPrefix(base, ".env") &&
		!strings.HasSuffix(base, ".example") &&
		!strings.HasSuffix(base, ".sample") &&
		!strings.HasSuffix(base, ".template") &&
		!strings.HasSuffix(base, ".dist") &&
		!strings.HasSuffix(base, ".defaults")
	isTF := strings.HasSuffix(filePath, ".tf") || strings.HasSuffix(filePath, ".tfvars")
	isGHA := isWorkflowFile(filePath)
	isDocker := base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.")
	isK8s := isK8sManifest(filePath, lines)

	hasPermissions := false
	inRunBlock := false
	runIndent := 0
	firstContentLine := 0
	dockerStages := make(map[string]bool)
	inTFBlockComment := false

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		tfCode := raw
		if isTF {
			tfCode, inTFBlockComment = stripHCLComments(raw, inTFBlockComment)
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && firstContentLine == 0 {
			firstContentLine = lineNum
		}

		if isGHA {
			out = append(out, analyzeWorkflowLine(filePath, raw, trimmed, lineNum, allowed, &hasPermissions, &inRunBlock, &runIndent)...)
		}

		var dockerFindings []protocol.Finding
		if isDocker && allowed(lineNum) && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			dockerFindings = analyzeDockerLine(filePath, raw, trimmed, lineNum, dockerStages)
		}
		if isDocker {
			if m := reDockerFrom.FindStringSubmatch(raw); len(m) >= 3 && m[2] != "" {
				dockerStages[strings.ToLower(m[2])] = true
			}
		}

		if !allowed(lineNum) || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isDocker {
			out = append(out, dockerFindings...)
		}
		if isK8s && reK8sPrivileged.MatchString(raw) {
			out = append(out, protocol.Finding{
				Rule: "repo/security/k8s-privileged", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Kubernetes manifest enables privileged execution or hostNetwork",
				Evidence: trimmed, Remediation: "Set privileged: false and drop unnecessary capabilities.",
			})
		}
		if reSecret.MatchString(raw) {
			ev := trimmed
			if len(ev) > 80 {
				ev = ev[:80]
			}
			out = append(out, protocol.Finding{
				Rule: "repo/security/hardcoded-secret", Category: protocol.CategorySecurity, Severity: protocol.SeverityCritical, Confidence: protocol.ConfidenceHigh,
				File: filePath, Line: lineNum, Message: "Hardcoded credential or private key detected",
				Evidence: ev, Remediation: "Revoke the credential and move it to a secret manager or environment variable.",
			})
		}
		if isEnv {
			if m := reEnvSecret.FindStringSubmatch(raw); len(m) == 3 {
				val := strings.Trim(strings.TrimSpace(m[2]), `"'`)
				if val != "" && !rePlaceholder.MatchString(val) {
					out = append(out, protocol.Finding{
						Rule: "repo/security/env-secret-committed", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceHigh,
						File: filePath, Line: lineNum, Message: "Sensitive key " + m[1] + " has a non-placeholder value in " + base,
						Evidence: m[1] + "=***", Remediation: "Remove .env from git and use .env.example with placeholders.",
					})
				}
			}
		}
		if isTF && rePublicCIDR.MatchString(tfCode) {
			out = append(out, protocol.Finding{
				Rule: "repo/security/iac-public-cidr", Category: protocol.CategorySecurity, Severity: protocol.SeverityHigh, Confidence: protocol.ConfidenceMedium,
				File: filePath, Line: lineNum, Message: "Unrestricted 0.0.0.0/0 CIDR block in Terraform configuration",
				Evidence: trimmed, Remediation: "Restrict cidr_blocks to specific trusted IP ranges.",
			})
		}
	}

	if isGHA && !hasPermissions && firstContentLine > 0 && allowed(firstContentLine) {
		out = append(out, protocol.Finding{
			Rule: "repo/security/gha-missing-permissions", Category: protocol.CategorySecurity, Severity: protocol.SeverityMedium, Confidence: protocol.ConfidenceHigh,
			File: filePath, Line: firstContentLine, Message: "GitHub Actions workflow omits explicit top-level permissions",
			Evidence: "missing permissions:", Remediation: "Declare explicit least-privilege permissions (e.g., permissions: { contents: read }).",
		})
	}
	return out
}

func stripHCLComments(raw string, inBlock bool) (string, bool) {
	b := []byte(raw)
	inStr := false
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
		if inStr {
			if b[i] == '\\' && i+1 < len(b) {
				i++
				continue
			}
			if b[i] == '"' {
				inStr = false
			}
			continue
		}
		if b[i] == '"' {
			inStr = true
			continue
		}
		if b[i] == '#' || (i+1 < len(b) && b[i] == '/' && b[i+1] == '/') {
			for j := i; j < len(b); j++ {
				b[j] = ' '
			}
			break
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i++
			inBlock = true
		}
	}
	return string(b), inBlock
}
