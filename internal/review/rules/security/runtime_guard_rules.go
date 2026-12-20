package security

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func (ScopeDefaultRule) Name() string { return "wildcard-default-scope" }

var (
	scopeFuncRe = regexp.MustCompile(`(?m)^func\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{]*\{`)
	scopeNameRe = regexp.MustCompile(`(?i)permission|scope|normalize|allow|grant|acl|policy`)
	scopeWildRe = regexp.MustCompile(`(?i)return\s+(?:\[\]string\s*\{\s*["']?\*|ScopeFull|FullAccess|\[\]string\{[^}]*ScopeFull)`)
	scopeCtxRe  = regexp.MustCompile(`(?i)len\([^)]*\)\s*==\s*0|default:|invalid|unknown`)
	scopeNextFn = regexp.MustCompile(`(?m)^func\s`)
)

func (r ScopeDefaultRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ScopeDefaultRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || rulekit.IsTestOrFixtureFile(block.File) {
			continue
		}
		findings = append(findings, scopeFindingsForBlock(block)...)
	}
	return findings
}

func scopeFindingsForBlock(block rulekit.SourceBlock) []rulekit.Finding {
	// Use raw text: func signatures and "*" literals must remain visible.
	code := block.Text
	var findings []rulekit.Finding
	for _, m := range scopeFuncRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if !scopeNameRe.MatchString(name) {
			continue
		}
		// Function body: from match end to the next top-level "func " or EOF.
		bodyStart := m[1]
		bodyEnd := len(code)
		if next := scopeNextFn.FindStringIndex(code[bodyStart:]); next != nil {
			bodyEnd = bodyStart + next[0]
		}
		body := code[bodyStart:bodyEnd]
		if len(body) > 8000 {
			body = body[:8000]
		}
		// scopeWildRe needs the "*" literal, which rulekit.MaskNonCode blanks; match the
		// raw block text at the same offsets (masks preserve length).
		rawBody := block.Text[bodyStart:bodyEnd]
		if len(rawBody) > 8000 {
			rawBody = rawBody[:8000]
		}
		if !scopeWildRe.MatchString(rawBody) || !scopeCtxRe.MatchString(rawBody) {
			continue
		}
		line := rulekit.LineAtOffset(block.FirstLine, code, m[0])
		if !block.AddedLines[line] {
			continue
		}
		findings = append(findings, rulekit.Finding{
			Category:    "security",
			Rule:        "wildcard-default-scope",
			Severity:    "high",
			File:        block.File,
			Line:        line,
			Message:     fmt.Sprintf("Permission/scope function %s falls back to wildcard or full access on empty/invalid input", name),
			Remediation: "Reject invalid or empty permission scopes instead of defaulting to \"*\"/full access; normalize to the least-privilege set.",
		})
	}
	return findings
}

// PluginTrustRule flags code that auto-executes plugins discovered relative to
// the working directory or from repository-controlled manifests, and env
// blocks that inject credential variables into plugin subprocesses.
type PluginTrustRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (PluginTrustRule) Name() string { return "plugin-trust" }

var (
	pluginCwdPathRe   = regexp.MustCompile(`["']\.{1,2}/(?:plugins?|\.)["']|["']plugins["']`)
	pluginAutoStartRe = regexp.MustCompile(`(?i)auto.?start|DiscoverAnd\w*Start|LoadAndStart`)
	pluginExecRe      = regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(`)
	pluginEnvCredRe   = regexp.MustCompile(`os\.Environ\(\)[^;]{0,400}["'][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*=?["']\s*\+`)
	// pluginEnvCredAssignRe catches credential env vars appended to a
	// subprocess Env field without requiring os.Environ() passthrough, e.g.
	// `cmd.Env = append(baseEnv(), "M3TAL_API_KEY="+key)`.
	pluginEnvCredAssignRe = regexp.MustCompile(`(?s)\b\w+\.Env\s*[:=][^;]{0,800}?["'][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*=?["']`)
)

func (r PluginTrustRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r PluginTrustRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || rulekit.IsTestOrFixtureFile(block.File) {
			continue
		}
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		isPluginFile := strings.Contains(strings.ToLower(block.File), "plugin")
		hasAutoStart := pluginAutoStartRe.MatchString(code)
		// Literal-bearing patterns run on raw text (rulekit.MaskNonCode blanks strings).
		hasEnvCred := pluginEnvCredRe.MatchString(block.Text) || pluginEnvCredAssignRe.MatchString(block.Text)
		if !hasAutoStart && !hasEnvCred && !(isPluginFile && pluginCwdPathRe.MatchString(block.Text)) {
			continue
		}
		findings = append(findings, pluginFindingsForBlock(block, code, isPluginFile)...)
	}
	return findings
}

func pluginFindingsForBlock(block rulekit.SourceBlock, code string, isPluginFile bool) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[int]bool)
	emit := func(offset int, severity, confidence, message, remediation string) {
		line := rulekit.LineAtOffset(block.FirstLine, code, offset)
		if seen[line] || !block.AddedLines[line] {
			return
		}
		seen[line] = true
		findings = append(findings, rulekit.Finding{
			Category:    "security",
			Rule:        "plugin-trust",
			Severity:    severity,
			Confidence:  confidence,
			File:        block.File,
			Line:        line,
			Message:     message,
			Remediation: remediation,
		})
	}
	// Auto-start files: flag executable launches of discovered plugin commands.
	if pluginAutoStartRe.MatchString(code) {
		for _, m := range pluginExecRe.FindAllStringIndex(code, -1) {
			emit(m[0], "high", "medium", "Plugin/subprocess auto-start executes a command discovered at runtime", "Require explicit user consent or an allowlist before executing discovered plugin commands; do not auto-start code found on disk.")
		}
	}
	// Credential variables injected into subprocess environments (raw text:
	// the env var names are string literals that masking would blank, so check
	// that the start of the match is real unmasked Go code rather than a comment
	// or regex/doc string literal).
	for _, re := range []*regexp.Regexp{pluginEnvCredRe, pluginEnvCredAssignRe} {
		for _, m := range re.FindAllStringIndex(block.Text, -1) {
			if m[0] < len(code) && strings.TrimSpace(code[m[0]:min(m[1], min(m[0]+8, len(code)))]) == "" {
				continue
			}
			emit(m[0], "medium", "medium", "Credential-bearing environment variables passed to plugin subprocess", "Pass only the minimum required credentials to plugins; prefer scoped, revocable tokens over primary API keys.")
		}
	}
	// CWD-relative plugin search paths in plugin host code. A bare "plugins"
	// literal is only suspicious outside path-join calls: filepath.Join(home,
	// ".config", "m3tal", "plugins") is anchored, not working-directory-relative.
	if isPluginFile {
		for _, m := range pluginCwdPathRe.FindAllStringIndex(block.Text, -1) {
			lit := block.Text[m[0]:m[1]]
			if lit == `"plugins"` || lit == `'plugins'` {
				prefix := block.Text[:m[0]]
				if j := strings.LastIndex(prefix, "Join("); j >= 0 && j > strings.LastIndex(prefix, ")") {
					continue
				}
			}
			emit(m[0], "medium", "high", "Plugin discovery searches a working-directory-relative path", "Resolve plugin directories against the user config/home directory or an explicit trusted path, not the process CWD.")
		}
	}
	return findings
}

// PrivilegedExecRule flags execution of system package managers / privilege
// wrappers (sudo, dpkg, apt, systemctl, ...) inside HTTP-serving Go code,
// where request-influenced arguments can become root-level operations.
type PrivilegedExecRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (PrivilegedExecRule) Name() string { return "privileged-pkg-exec" }

var (
	privilegedBinRe = regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(\s*"(sudo|doas|dpkg|dpkg-deb|apt-get|apt|apk|yum|dnf|zypper|snap|flatpak|brew|systemctl|service|rpm)"`)
	httpHandlerFile = regexp.MustCompile(`net/http|http\.ResponseWriter|http\.Request|chi\.|gin\.|echo\.|fiber\.`)
	quotedStringRe  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
)

func (r PrivilegedExecRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r PrivilegedExecRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || strings.HasSuffix(block.File, "_test.go") {
			continue
		}
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		if !httpHandlerFile.MatchString(code) {
			continue
		}
		for _, m := range privilegedBinRe.FindAllStringIndex(block.Text, -1) {
			if rulekit.OffsetInComment(block.File, block.Text, m[0]) {
				continue
			}
			line := rulekit.LineAtOffset(block.FirstLine, code, m[0])
			if !block.AddedLines[line] {
				continue
			}
			// Strip string literals from the call arguments; any remaining
			// identifier means non-literal (potentially request-derived) input.
			// The match starts at "exec", so the first '(' after it opens the
			// argument list.
			args := sinkArgSpan(code, m[0])
			rest := quotedStringRe.ReplaceAllString(args, "")
			severity := "medium"
			msg := "Privileged package/system command executed from HTTP handler code"
			if goTaintIdentRe.MatchString(rest) {
				severity = "high"
				msg = "Privileged command arguments include non-literal values reachable from request handlers"
			}
			findings = append(findings, rulekit.Finding{
				Category:    "security",
				Rule:        "privileged-pkg-exec",
				Severity:    severity,
				File:        block.File,
				Line:        line,
				Message:     msg,
				Remediation: "Avoid executing package managers or privilege wrappers from request handlers; constrain inputs with strict allowlists and prefer fixed argument vectors.",
			})
		}
	}
	return findings
}

// ProcessKillRule flags process termination APIs whose target PID may be
// request-controlled, which can kill critical system processes.
type ProcessKillRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (ProcessKillRule) Name() string { return "process-kill-abuse" }

var (
	killCallRe   = regexp.MustCompile(`\.Kill\s*\(|syscall\.Kill\s*\(|\.Signal\s*\(|Terminate\s*\(`)
	killPidVarRe = regexp.MustCompile(`(?m)([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*:=\s*[^\n]{0,160}?(?:chi\.URLParam|\.URL\.Query\(\)|PostFormValue|FormValue)`)
)

func (r ProcessKillRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ProcessKillRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || strings.HasSuffix(block.File, "_test.go") {
			continue
		}
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		// Identifiers assigned from request input that look PID/process-ish.
		pidVars := make(map[string]bool)
		for _, m := range killPidVarRe.FindAllStringSubmatch(code, -1) {
			for _, id := range goTaintIdentRe.FindAllString(m[1], -1) {
				lower := strings.ToLower(id)
				if strings.Contains(lower, "pid") || strings.Contains(lower, "process") {
					pidVars[id] = true
				}
			}
		}
		seen := make(map[int]bool)
		for _, m := range killCallRe.FindAllStringIndex(code, -1) {
			args := sinkArgSpan(code, m[1]-1)
			requestDerived := false
			for v := range pidVars {
				if regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\b`).MatchString(args) {
					requestDerived = true
					break
				}
			}
			// Method-style kills (proc.Kill()) take no args; when the file
			// derives a request-controlled PID, flag the call site anyway.
			if !requestDerived && len(pidVars) > 0 && strings.TrimSpace(args) == "" {
				requestDerived = true
			}
			if !requestDerived {
				continue
			}
			line := rulekit.LineAtOffset(block.FirstLine, code, m[0])
			if seen[line] || !block.AddedLines[line] {
				continue
			}
			seen[line] = true
			findings = append(findings, rulekit.Finding{
				Category:    "security",
				Rule:        "process-kill-abuse",
				Severity:    "medium",
				File:        block.File,
				Line:        line,
				Message:     "Process termination may target a request-controlled PID; arbitrary processes (including system services) can be killed",
				Remediation: "Allowlist killable processes/PIDs, refuse PID 1 and protected system processes, and require explicit authorization scope.",
			})
		}
	}
	return findings
}

// CredentialQueryRule flags server-side extraction of credentials from URL
// query parameters, which leak via logs, history, and referrers.
type CredentialQueryRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (CredentialQueryRule) Name() string { return "credential-in-query" }

var credentialQueryRe = regexp.MustCompile(`(?i)(?:URL\.Query\(\)\.Get|PostFormValue|FormValue)\s*\(\s*["'][^"']*(?:token|api_?key|secret|password|passwd|access_?key|auth)[^"']*["']|req\.query\.(?:token|api_?key|apiKey|secret|password|passwd|access_?key|auth\w*)|request\.args\.get\s*\(\s*["'][^"']*(?:token|secret|password|key)[^"']*["']`)

func (r CredentialQueryRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r CredentialQueryRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if rulekit.IsTestOrFixtureFile(block.File) {
			continue
		}
		for _, m := range credentialQueryRe.FindAllStringIndex(block.Text, -1) {
			if rulekit.OffsetInComment(block.File, block.Text, m[0]) {
				continue
			}
			line := rulekit.LineAtOffset(block.FirstLine, block.Text, m[0])
			if !block.AddedLines[line] {
				continue
			}
			findings = append(findings, rulekit.Finding{
				Category:    "security",
				Rule:        "credential-in-query",
				Severity:    "low",
				File:        block.File,
				Line:        line,
				Message:     "Credential read from URL query parameter; query strings leak via logs, browser history, and referrers",
				Remediation: "Accept credentials via Authorization headers or request bodies instead of query parameters.",
			})
		}
	}
	return findings
}

// ResolvedPathRule flags files that resolve symlinks (filepath.EvalSymlinks,
// os.Readlink) and also write files. Resolution changes the effective target:
// a containment check applied to the lexical path does not protect the
// resolved destination, so writes through resolved paths need re-validation.
type ResolvedPathRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (ResolvedPathRule) Name() string { return "resolved-path-write" }

var (
	resolvedPathRe     = regexp.MustCompile(`filepath\.EvalSymlinks|os\.Readlink`)
	pathWriteRe        = regexp.MustCompile(`os\.(?:Rename|WriteFile|Create|OpenFile|MkdirAll)\s*\(|ioutil\.WriteFile\s*\(`)
	resolvedRevalidate = regexp.MustCompile(`\bfilepath\.(?:Rel|IsLocal)\s*\(|\bstrings\.HasPrefix\s*\(|(?i)\bsymlinkEscapes\w*\s*\(|(?i)\b(?:validate|ensure)[A-Za-z_]\w*(?:Path|Safe)\w*\s*\(`)
	goFuncDeclLineRe   = regexp.MustCompile(`^\s*func\b`)
)

func (r ResolvedPathRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ResolvedPathRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !strings.HasSuffix(block.File, ".go") || strings.HasSuffix(block.File, "_test.go") {
			continue
		}
		code := string(rulekit.MaskNonCode(block.File, block.Text))
		for _, span := range splitGoFuncSpans(code) {
			body := code[span[0]:span[1]]
			resolve := resolvedPathRe.FindStringIndex(body)
			if resolve == nil {
				continue
			}
			afterResolve := body[resolve[0]:]
			if !pathWriteRe.MatchString(afterResolve) {
				continue
			}
			// If containment is validated via symlink-escape guards or re-validated
			// after symlink resolution inside the same function, writes are guarded.
			if resolvedRevalidate.MatchString(body) {
				continue
			}
			line := rulekit.LineAtOffset(block.FirstLine, code, span[0]+resolve[0])
			if !block.AddedLines[line] {
				continue
			}
			findings = append(findings, rulekit.Finding{
				Category:    "security",
				Rule:        "resolved-path-write",
				Severity:    "medium",
				Confidence:  "medium",
				File:        block.File,
				Line:        line,
				Message:     "File resolves symlinks and performs file writes; containment checked before resolution may not cover the resolved target",
				Remediation: "Re-validate containment (e.g. filepath.Rel against the allowed root) on the resolved path before writing, or refuse to follow symlinks for managed files.",
			})
		}
	}
	return findings
}

func splitGoFuncSpans(code string) [][2]int {
	lines := strings.Split(code, "\n")
	var spans [][2]int
	offset := 0
	curStart := -1
	braceDepth := 0
	for _, line := range lines {
		lineLen := len(line) + 1
		if curStart == -1 && goFuncDeclLineRe.MatchString(line) && strings.Contains(line, "{") {
			curStart = offset
			braceDepth = 0
		}
		if curStart != -1 {
			braceDepth += strings.Count(line, "{") - strings.Count(line, "}")
			if braceDepth <= 0 {
				end := offset + len(line)
				spans = append(spans, [2]int{curStart, end})
				curStart = -1
			}
		}
		offset += lineLen
	}
	if curStart != -1 {
		spans = append(spans, [2]int{curStart, len(code)})
	}
	if len(spans) == 0 {
		return [][2]int{{0, len(code)}}
	}
	return spans
}
