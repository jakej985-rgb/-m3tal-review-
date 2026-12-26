package ci

import (
	"regexp"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func patternRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	return []rulekit.Rule{
		&rulekit.PatternRule{
			Runtime:            rt,
			RuleName:           "unpinned-action",
			Severity:           "medium",
			Remediation:        "Pin GitHub Actions to a full commit SHA.",
			SignatureFromMatch: true,
			FilePattern:        regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			SkipLine:           regexp.MustCompile(`@[0-9a-f]{40}\b`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*\S+@\S+\s*$`), Message: "GitHub Action reference is not a full commit SHA"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "pull-request-target",
			Severity:    "high",
			Remediation: "pull_request_target runs with repo secrets; never checkout or execute untrusted PR code.",
			FilePattern: regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`pull_request_target`), Message: "pull_request_target trigger grants secrets to PR-controlled code paths"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "actions-write-all-permissions",
			Severity:    "high",
			Remediation: "Specify explicit, least-privilege permissions (e.g. contents: read) instead of blanket write-all.",
			FilePattern: regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?im)^[ \t]*permissions:[ \t]*write-all(?:\s|$)`), Message: "Workflow requests blanket 'write-all' permissions token"},
			},
		},
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "pipe-to-shell",
			Severity:       "high",
			Raw:            true,
			AnyLanguage:    true,
			ExcludePattern: regexp.MustCompile(`(?i)\.(?:md|markdown|mdx|rst|txt|go|java|rs|cpp|c)$|(?:^|/)(?:docs?|examples?)/`),
			SkipLine:       regexp.MustCompile(`^\s*(?:#|//|<!--)|(?i)(?:BlockedTokens|BlockedCommands|DeniedCommands|DenyList|BlockList|AllowList|\[\]string)\b`),
			Remediation:    "Download scripts to a file, verify a checksum/signature, then execute.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?:curl|wget)[^\n|]{0,120}?\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`), Message: "Remote script piped directly to a shell"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`curl\b[^\n|]{0,140}?(?:\s-k\b|--insecure\b|--proto[=\s]+"?-?all)`), Message: "Insecure curl flags may disable TLS verification"},
			},
		},
		&rulekit.PatternRule{
			Runtime:            rt,
			RuleName:           "unpinned-image",
			Severity:           "medium",
			Remediation:        "Pin container images by digest or immutable tag.",
			SignatureFromMatch: true,
			FilePattern:        regexp.MustCompile(`(?:Dockerfile.*|.*\.dockerfile|(?:^|/)(?:docker-)?compose[^/]*\.ya?ml$|(?:^|/)\.github/workflows/.*\.ya?ml$)`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*(?:FROM|image:)\s*[^\s#]+:(?:latest|\$\{[^}]*\})\s*$|(?m)^\s*FROM\s+[^\s@:\n]+\s*$`), Message: "Container image not pinned to an immutable reference"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "ci-secret-exposure",
			Severity:    "high",
			Remediation: "Do not echo or interpolate secrets into logs or untrusted contexts.",
			FilePattern: regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*(?:run|echo|printf)[^\n]*(?:\$\{\{\s*secrets\.|\bprintenv\b|env\s*\|)`), Message: "Potential secret exposure in CI logs"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`secrets\s*:\s*inherit`), Message: "Reusable workflow inherits all secrets"},
			},
		},
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "container-privilege",
			Severity:       "high",
			AnyLanguage:    true,
			ExcludePattern: regexp.MustCompile(`(?i)\.(?:md|markdown|mdx|rst|txt|adoc|asciidoc)$`),
			Remediation:    "Avoid privileged containers and host namespace/socket access.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`privileged:\s*true|--privileged\b|docker\.sock|hostPID:\s*true|hostNetwork:\s*true|cap_add:[^\n]*ALL|allowPrivilegeEscalation:\s*true|runAsUser:\s*0\b|readOnlyRootFilesystem:\s*false|hostPath:|serviceAccountName:\s*default\b`), Message: "Privileged container or host access configuration"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "dockerfile-remote-add",
			Severity:    "medium",
			Raw:         true,
			Remediation: "Use COPY with a pinned, checksummed artifact instead of remote ADD or git clone.",
			FilePattern: regexp.MustCompile(`(?:^|/)Dockerfile[^/]*$|.*\.dockerfile$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*ADD\s+https?://`), Message: "Remote URL in ADD is non-reproducible"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*RUN\s+git\s+clone`), Message: "git clone in RUN is non-reproducible"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "dockerfile-user",
			Severity:    "medium",
			Remediation: "Run containers as a non-root user; avoid USER root or USER 0.",
			FilePattern: regexp.MustCompile(`(?:^|/)Dockerfile[^/]*$|.*\.dockerfile$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*USER\s+(?:root|0)(?:\s|$)`), Message: "Container runs as root"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "env-passthrough",
			Severity:    "low",
			Remediation: "Review environment passthrough to subprocesses; it can leak secrets to child processes.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`\.Env\s*[:=]\s*(?:os\.Environ|append\(os\.Environ)`), Message: "Full environment passed to subprocess"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "iac-exposure",
			Severity:    "low",
			Raw:         true,
			Remediation: "Verify public exposure is intentional; restrict CIDRs, disable public ACLs, scope IAM resources.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`0\.0\.0\.0/0|::/0`), Message: "World-open CIDR in infrastructure config"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`publicly_accessible\s*=\s*true|acl\s*=\s*["']public-read|resources\s*=\s*["']\*|actions\s*=\s*\[\s*["']\*["']|Action\s*=\s*["']\*["']|encrypted\s*=\s*false`), Message: "Public exposure, wildcard IAM, or unencrypted storage"},
			},
		},
		&rulekit.FilenameRule{
			Runtime:     rt,
			RuleName:    "script-file",
			Severity:    "low",
			Message:     "Executable script file committed; verify it is intentional",
			Remediation: "Review script files for unsafe operations; prefer reviewed, pinned scripts.",
			Pattern:     regexp.MustCompile(`(?i)\.(?:bat|cmd|ps1|vbs|vbe|wsf|wsh|hta)$`),
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "actions-credential-url",
			Severity:    "high",
			Raw:         true,
			AnyLanguage: true,
			Remediation: "Do not embed workflow secrets or credentials in git remote URLs; configure an authenticated extraheader or use the actions/checkout token configuration.",
			FilePattern: regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `]*(?:\$\{\{\s*secrets\.[^}]+\}\}|\$[A-Z0-9_]*TOKEN[A-Z0-9_]*)[^\s"'` + "`" + `]*@(?:github|gitlab|bitbucket)`), Message: "GitHub Actions secret interpolated into Git remote URL"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?i)git\s+remote\s+(?:add|set-url)[^\n]*(?:\$\{\{\s*secrets\.[^}]+\}\}|https://[^\s@]+@)`), Message: "GitHub Actions secret interpolated into git remote configuration"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "workflow-force-push",
			Severity:    "medium",
			AnyLanguage: true,
			Remediation: "Avoid unconditional git push --force in workflows to prevent accidental branch overwrites and history destruction.",
			FilePattern: regexp.MustCompile(`(?:^|/)\.github/workflows/.*\.ya?ml$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?i)git\s+push\s+[^\n]*--(?:force|delete)\b|git\s+push\s+[^\n]*-f\b`), Message: "Destructive unconditional git push force in CI workflow"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "privileged-service-execution",
			Severity:    "medium",
			AnyLanguage: true,
			Remediation: "Run systemd services under a dedicated unprivileged User and Group; constrain capabilities (CapabilityBoundingSet) and enable filesystem protections (ProtectSystem=strict, ProtectHome=true).",
			FilePattern: regexp.MustCompile(`(?:^|/)[^/]+\.(?:service|service\.in)$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*User\s*=\s*(?:root|0)\s*$`), Message: "Service configured to run as root"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*(?:CapabilityBoundingSet|AmbientCapabilities)\s*=.*CAP_SYS_ADMIN`), Message: "Service granted broad CAP_SYS_ADMIN capability"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`(?m)^\s*(?:ProtectSystem|ProtectHome)\s*=\s*(?:false|no|0)\s*$`), Message: "Service explicitly disables filesystem isolation protections"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "shell-script-safety",
			Severity:    "high",
			AnyLanguage: true,
			Remediation: "Quote variables in destructive commands (e.g. \"$DIR\"), use mktemp for temporary files, and avoid dynamic eval on unvalidated variables.",
			FilePattern: regexp.MustCompile(`\.(?:sh|bash|zsh)$`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\$(?:[A-Za-z0-9_]+|\{[A-Za-z0-9_]+\})(?:\s|/|$)`), Message: "Unquoted variable in rm -rf can lead to root directory destruction if empty"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`>\s*/tmp/[a-zA-Z0-9_\-\.]+\b|/tmp/\$\$`), Message: "Predictable /tmp file path vulnerable to symlink attacks; use mktemp instead"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`\beval\s+["']?\$(?:[A-Za-z0-9_]+|\{[A-Za-z0-9_]+\})`), Message: "Dynamic eval on unquoted variable risks arbitrary shell command injection"},
			},
		},
	}
}
