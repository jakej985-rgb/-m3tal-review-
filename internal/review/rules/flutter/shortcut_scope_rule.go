package flutter

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strings"
)

// ShortcutScopeRule detects CallbackShortcuts mounted inside shell scaffolds
// rather than at the application root (e.g. MaterialApp.router builder).
// When CallbackShortcuts is hosted inside a shell scaffold, detail screens
// rendered via parentNavigatorKey (root navigator) bypass the shortcut focus
// chain, dropping keyboard shortcuts (such as zoom, reset, F1) on detail views.
type ShortcutScopeRule struct {
	rulekit.Runtime
}

func (ShortcutScopeRule) Name() string {
	return "flutter-shell-shortcuts-ancestor"
}

var (
	callbackShortcutsRe = regexp.MustCompile(`\bCallbackShortcuts\s*\(`)
	shellScaffoldPathRe = regexp.MustCompile(`(?i)(?:scaffold/|shell|main_scaffold)`)
	rootMaterialAppRe   = regexp.MustCompile(`\bMaterialApp(?:\.router)?\s*\(`)
)

func stripDartComments(src string) (out string) {
	b := strings.Builder{}
	b.Grow(len(src))
	var (
		inString   bool
		stringChar byte
	)
	for i, n := 0, len(src); i < n; i++ {
		if nextI, ok := rulekit.ScanStringLiteral(src, i, &inString, &stringChar); ok {
			rulekit.MaskStringSpan(src, i, nextI, &b)
			i = nextI
			continue
		}
		if src[i] == '/' {
			if nextI, ok := rulekit.MaskDartSlashComment(src, i, &b); ok {
				i = nextI
				continue
			}
		}
		b.WriteByte(src[i])
	}
	out = b.String()
	return
}

func (r ShortcutScopeRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func checkShortcutBlock(b rulekit.SourceBlock, text string, start int, seen map[string]bool) []rulekit.Finding {
	var shortcutFindings []rulekit.Finding
	cleanText := stripDartComments(text)
	if rootMaterialAppRe.MatchString(cleanText) || !callbackShortcutsRe.MatchString(cleanText) {
		return nil
	}

	lines := strings.Split(cleanText, "\n")
	for i, line := range lines {
		if callbackShortcutsRe.MatchString(line) && rulekit.ShouldReportFinding(b, start+i, false, seen) {
			shortcutFindings = append(shortcutFindings, rulekit.Finding{
				Rule:     "flutter-shell-shortcuts-ancestor",
				Severity: "medium",
				File:     b.File,
				Line:     start + i,
				Message:  "CallbackShortcuts mounted inside shell scaffold excludes full-screen detail routes",
				Remediation: "Hoist CallbackShortcuts to wrap MaterialApp.router's builder at " +
					"the application root so shortcuts cover detail routes outside the shell navigator.",
			})
		}
	}
	return shortcutFindings
}

func (r ShortcutScopeRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	return rulekit.ExecuteBlockRule(ctx, diff, r.RepositoryRoot, r.WorkingTree, func(f string) bool {
		return rulekit.DartSourceFileRe.MatchString(f) && !rulekit.IsTestFile(f) && shellScaffoldPathRe.MatchString(f)
	}, checkShortcutBlock)
}
