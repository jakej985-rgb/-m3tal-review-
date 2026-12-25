package security

import (
	"context"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

type SecurityRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (SecurityRule) Name() string {
	return "hardcoded-credential"
}

// credentialPattern matches `name = "value"` style assignments. It accepts:
//   - an optionally quoted name (JSON/YAML keys such as "api_token": "...")
//   - an optional type between name and operator (var dbPassword string = "...")
//   - "=", ":" or ":=" operators
//   - double-quoted, single-quoted or backtick-quoted values of 8+ characters
var credentialPattern = regexp.MustCompile(
	`(?i)["']?\b([A-Za-z_][A-Za-z0-9_.-]*)["']?` +
		`(?:[ \t]+[A-Za-z_][A-Za-z0-9_.\[\]*]*)?` +
		`[ \t]*(?::=|[:=])[ \t]*` +
		"(?:\"([^\"]{8,})\"|'([^']{8,})'|`([^`]{8,})`)")

// unquotedCredentialPattern matches `NAME=value` / `name: value` lines in
// config-style files, where values are normally not quoted. Values are limited
// to characters that appear in real secrets, so code such as `os.Getenv(` or
// `${VAR}` does not match.
var unquotedCredentialPattern = regexp.MustCompile(
	`(?i)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*([A-Za-z0-9+/=_.~@%^&*!-]{8,})\s*(?:#.*)?$`)

// placeholderSubstrings are words that only appear in obvious placeholders.
var placeholderSubstrings = []string{
	"your_",
	"your-",
	"changeme",
	"change_me",
	"replace_me",
	"placeholder",
}

// placeholderPrefixes only count at the start of the value, so a real secret
// that merely contains "example" is still reported.
var placeholderPrefixes = []string{
	"example",
	"<",
	"${",
	"{{",
	"$(",
}

func isPlaceholderValue(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "tokenizer", "bpe", "wordpiece", "unigram", "checkpoint", "model_card", "manifest", "archive",
		"wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
		"wjalrxutnfemi/k7mdeng+bpxrficyexamplekey",
		"akiaiosfodnn7example":
		return true
	}
	for _, p := range placeholderSubstrings {
		if strings.Contains(value, p) {
			return true
		}
	}
	for _, p := range placeholderPrefixes {
		if strings.HasPrefix(value, p) {
			return true
		}
	}
	// Masked values such as "xxxxxxxx", "********" or UI masks like "••••".
	return strings.Trim(value, "x*•·.-_") == ""
}

func isConfigStyleFile(file string) bool {
	base := strings.ToLower(path.Base(file))
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	switch path.Ext(base) {
	case ".json", ".jsonc", ".yml", ".yaml", ".properties", ".ini", ".conf", ".cfg", ".toml":
		return true
	}
	return false
}

// isGeneratedDependencyFile reports whether the path is a generated lockfile
// or checksum manifest. These contain package names, version ranges, and
// integrity hashes that look like credentials but are not.
func isMarkdownFile(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".md", ".markdown", ".mdx":
		return true
	}
	return false
}

// markdownFencedCodeMask marks bytes inside fenced code blocks (``` or ~~~) as true
// and prose outside fences as false.
func markdownFencedCodeMask(text string) []bool {
	mask := make([]bool, len(text))
	inFence := false
	var fenceChar byte
	fenceLen := 0
	offset := 0
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		isFenceLine := false
		if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
			ch := trimmed[0]
			n := 0
			for n < len(trimmed) && trimmed[n] == ch {
				n++
			}
			if n >= 3 {
				if !inFence {
					inFence = true
					fenceChar = ch
					fenceLen = n
					isFenceLine = true
				} else if ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
					inFence = false
					fenceChar = 0
					fenceLen = 0
					isFenceLine = true
				}
			}
		}
		if inFence && !isFenceLine {
			for i := 0; i < len(line); i++ {
				mask[offset+i] = true
			}
		}
		offset += len(line)
	}
	return mask
}

func isGeneratedDependencyFile(file string) bool {
	base := strings.ToLower(path.Base(file))
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
		"go.sum", "cargo.lock", "gemfile.lock", "composer.lock", "poetry.lock",
		"pubspec.lock", "packages.lock.json", "flake.lock":
		return true
	}
	return strings.HasSuffix(base, ".sum")
}

func isTestSourceFile(file string) bool {
	return rulekit.IsTestOrFixtureFile(file)
}

func (r SecurityRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r SecurityRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)
	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if len(fileDiff.AddedLines) == 0 || isGeneratedDependencyFile(fileDiff.Path) || isTestSourceFile(fileDiff.Path) {
			continue
		}
		// Performance optimization: Generate diff source blocks directly from fileDiff
		// instead of re-parsing the entire diff and scanning for fileDiff.Path.
		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
		if source, err := rulekit.ReadRuleSource(r.RepositoryRoot, fileDiff.Path, r.WorkingTree); err == nil {
			blocks = []rulekit.SourceBlock{rulekit.FullSourceBlock(fileDiff.Path, source, fileDiff.AddedLines)}
		}
		for _, block := range blocks {
			code := rulekit.SourceCodeMask(block.File, block.Text)
			var fenceMask []bool
			if isMarkdownFile(block.File) {
				fenceMask = markdownFencedCodeMask(block.Text)
			}
			for _, match := range credentialPattern.FindAllStringSubmatchIndex(block.Text, -1) {
				nameStart, nameEnd := match[2], match[3]
				name := block.Text[nameStart:nameEnd]
				if !isCredentialName(name) || rulekit.OffsetInComment(block.File, block.Text, nameStart) {
					continue
				}
				if fenceMask != nil && (nameStart >= len(fenceMask) || !fenceMask[nameStart]) {
					continue
				}
				// Member access (obj.token, key.secret) reads a field rather than
				// assigning a literal; skip it to avoid JSX/template FPs.
				if nameStart > 0 && (block.Text[nameStart-1] == '.' || block.Text[nameStart-1] == ']') {
					continue
				}
				if !isConfigStyleFile(block.File) && (nameStart >= len(code) || !code[nameStart]) {
					continue
				}
				if !rulekit.MatchTouchesAdded(block, block.Text, match[0], match[1]) {
					continue
				}
				value := credentialValueFromMatch(block.Text, match)
				if value == "" || isPlaceholderValue(value) {
					continue
				}
				// Constants named *TOKEN*/*SECRET* that hold URLs (endpoint,
				// callback, verification URLs) are not credentials.
				if strings.Contains(value, "://") {
					continue
				}
				line := rulekit.LineAtOffset(block.FirstLine, block.Text, nameStart)
				key := block.File + ":" + strconv.Itoa(line)
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, rulekit.Finding{Rule: "hardcoded-credential", Severity: "high", File: block.File, Line: line, Message: "Possible hardcoded credential assigned to " + name, Remediation: "Remove hardcoded credentials. Use environment variables or a secret management system."})
			}
		}
	}
	for _, added := range rulekit.AddedDiffLines(diff) {
		if !isConfigStyleFile(added.File) || isGeneratedDependencyFile(added.File) || isTestSourceFile(added.File) || rulekit.IsCommentOnlyLine(added.File, added.Text) {
			continue
		}
		name, value := findConfigCredential(added.Text)
		if name == "" || isPlaceholderValue(value) {
			continue
		}
		key := added.File + ":" + strconv.Itoa(added.Line)
		if !seen[key] {
			seen[key] = true
			findings = append(findings, rulekit.Finding{Rule: "hardcoded-credential", Severity: "high", File: added.File, Line: added.Line, Message: "Possible hardcoded credential assigned to " + name, Remediation: "Remove hardcoded credentials. Use environment variables or a secret management system."})
		}
	}
	return findings
}

func diffSourceBlocksForFile(diff, file string) []rulekit.SourceBlock {
	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if fileDiff.Path == file {
			return rulekit.FileDiffSourceBlocks(fileDiff)
		}
	}
	return nil
}

func credentialValueFromMatch(text string, match []int) string {
	for group := 2; group < len(match)/2; group++ {
		start, end := match[group*2], match[group*2+1]
		if start >= 0 && end >= start {
			return text[start:end]
		}
	}
	return ""
}

func findConfigCredential(text string) (string, string) {
	if match := unquotedCredentialPattern.FindStringSubmatch(text); match != nil && isCredentialName(match[1]) {
		return match[1], match[2]
	}
	return "", ""
}

func isCredentialName(name string) bool {
	lowerRaw := strings.ToLower(name)
	// Check for NLP/lexer/compiler tokens that are not auth credentials
	if strings.Contains(lowerRaw, "tokens") ||
		strings.Contains(lowerRaw, "tokenizer") ||
		strings.Contains(lowerRaw, "tokenize") ||
		strings.Contains(lowerRaw, "tokenization") {
		return false
	}
	for _, nonCredPrefix := range []string{"max", "min", "num", "total", "count", "input", "output", "prompt", "completion"} {
		if strings.HasPrefix(lowerRaw, nonCredPrefix+"_") || strings.HasPrefix(lowerRaw, nonCredPrefix) {
			if strings.Contains(lowerRaw, "token") {
				return false
			}
		}
	}
	// Check for suffixes indicating metadata, types, counts, or strategies rather than credential secrets
	for _, nonCredSuffix := range []string{
		"type", "kind", "id", "ids", "count", "strategy", "role",
		"stream", "limit", "max", "len", "length", "pos", "index",
		"offset", "size", "rate", "cost", "budget", "sec",
	} {
		if strings.HasSuffix(lowerRaw, nonCredSuffix) || strings.HasSuffix(lowerRaw, "_"+nonCredSuffix) {
			return false
		}
	}
	// Lexer token constants (e.g. TokenEOF, TokenWhitespace, TokenNewline)
	if strings.HasPrefix(lowerRaw, "token") {
		switch lowerRaw {
		case "tokeneof", "tokenwhitespace", "tokennewline", "tokenerror",
			"tokenident", "tokenkeyword", "tokenoperator", "tokenliteral",
			"tokenstring", "tokenint", "tokenfloat", "tokencomment":
			return false
		}
	}

	norm := strings.NewReplacer("_", "", "-", "", ".", "").Replace(lowerRaw)
	for _, marker := range []string{"password", "passwd", "apikey", "accesskey", "privatekey", "token", "secret"} {
		if strings.Contains(norm, marker) {
			return true
		}
	}
	return false
}
