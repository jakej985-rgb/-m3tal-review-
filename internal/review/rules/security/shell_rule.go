package security

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"sort"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
)

type ShellRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (ShellRule) Name() string {
	return "risky-shell-execution"
}

var riskyShellPatterns = []struct {
	language language.CodeLanguage
	pattern  *regexp.Regexp
	message  string
}{
	{
		language: language.LanguageGo,
		pattern:  regexp.MustCompile(`\bexec\.Command\s*\(\s*"(?:sh|bash|zsh|dash)"\s*,\s*"-c"`),
		message:  "Shell command executed through -c; review for untrusted input",
	},
	{
		language: language.LanguageGo,
		pattern:  regexp.MustCompile(`\bexec\.CommandContext\s*\([^,]+,\s*"(?:sh|bash|zsh|dash)"\s*,\s*"-c"`),
		message:  "Shell command executed through -c; review for untrusted input",
	},
	{
		language: language.LanguageGo,
		pattern:  regexp.MustCompile(`\bexec\.Command\s*\(\s*"(?:sh|bash|zsh|dash)"\s*,\s*"-[a-zA-Z]*c[a-zA-Z]*"`),
		message:  "Shell command executed through a command-string flag; review for untrusted input",
	},
	{
		language: language.LanguageGo,
		pattern:  regexp.MustCompile(`\bexec\.CommandContext\s*\([^,]+,\s*"(?:sh|bash|zsh|dash)"\s*,\s*"-[a-zA-Z]*c[a-zA-Z]*"`),
		message:  "Shell command executed through a command-string flag; review for untrusted input",
	},
	{language: language.LanguagePython, pattern: regexp.MustCompile(`(?s)\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\((?:[^()]|\([^()]*\))*?\bshell\s*=\s*True\b`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguagePython, pattern: regexp.MustCompile(`\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguagePython, pattern: regexp.MustCompile(`\bos\.(?:system|popen)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguageJavaScript, pattern: regexp.MustCompile(`\bchild_process\.(?:exec|execSync)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguageC, pattern: regexp.MustCompile(`\b(?:system|popen)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguageCpp, pattern: regexp.MustCompile(`\b(?:system|popen)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
	{language: language.LanguagePHP, pattern: regexp.MustCompile(`\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(`), message: "Shell command execution enabled; review for untrusted input"},
}

func (r ShellRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ShellRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if rulekit.IsTestOrFixtureFile(fileDiff.Path) {
			continue
		}
		// Performance optimization: Generate diff source blocks directly from fileDiff
		// instead of re-parsing the entire diff and scanning for fileDiff.Path.
		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
		if source, err := rulekit.ReadRuleSource(r.RepositoryRoot, fileDiff.Path, r.WorkingTree); err == nil {
			blocks = []rulekit.SourceBlock{rulekit.FullSourceBlock(fileDiff.Path, source, fileDiff.AddedLines)}
		}
		for _, block := range blocks {
			fileLanguage := (language.CodeChecker{}).Language(block.File)
			maskedCode := rulekit.MaskNonCode(block.File, block.Text)
			codeMask := rulekit.SourceCodeMask(block.File, block.Text)
			seenMatches := make(map[int]bool)
			for _, shellPattern := range riskyShellPatterns {
				if shellPattern.language != fileLanguage {
					continue
				}
				search := string(maskedCode)
				if fileLanguage == language.LanguageGo {
					search = block.Text // Go's shell and flag arguments are string literals.
				}
				for _, match := range shellPattern.pattern.FindAllStringIndex(search, -1) {
					if seenMatches[match[0]] {
						continue
					}
					if !rulekit.MatchTouchesAdded(block, search, match[0], match[1]) {
						continue
					}
					if fileLanguage == language.LanguageGo && (match[0] >= len(codeMask) || !codeMask[match[0]]) {
						continue
					}
					seenMatches[match[0]] = true
					findings = append(findings, rulekit.Finding{
						Rule:        "risky-shell-execution",
						Severity:    "high",
						File:        block.File,
						Line:        rulekit.LineAtOffset(block.FirstLine, search, match[0]),
						Message:     shellPattern.message,
						Remediation: "Avoid executing shells with untrusted input. Use direct binary execution with safely separated arguments.",
					})
					break
				}
			}
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})

	return findings
}
