package ci

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strings"
)

// TestAssertionBypassRule detects conditional statements in unit/widget test files
// that wrap assertions or actions on the system-under-test. Conditional guards like
// `if (!isPlaceholderGated) { await progressRepo.completeLesson(...); }` create
// false-clean test results because when the condition evaluates to false, the test
// silently skips the critical code path instead of validating it or failing.
type TestAssertionBypassRule struct {
	rulekit.Runtime
}

func (TestAssertionBypassRule) Name() string {
	return "test-assertion-bypass"
}

var (
	testFileRe = regexp.MustCompile(`(?i)(?:^|/)(?:test/|tests/|.*_test\.[a-z]+|test_.*\.py)$`)

	// conditionalGuardRe matches `if (!condition)` or `if (condition)` in tests
	conditionalGuardRe = regexp.MustCompile(`^\s*if\s*\(([^)]+)\)\s*\{?$`)

	// testActionOrAssertRe matches actions under test or assertion calls
	testActionOrAssertRe = regexp.MustCompile(
		`\b(?:expect\s*\(|assert\b|verify\s*\(|\.completeLesson\s*\(|\.addXp\s*\(|\.record\w*\s*\(|` +
			`tester\.tap\s*\(|tester\.pump\w*\s*\()`,
	)

	// allowedConditionalRe allows legitimate conditionals in tests (e.g. platform checks or teardown guards)
	allowedConditionalRe = regexp.MustCompile(`(?i)\b(?:kIsWeb|Platform\.is|isClosed|mounted|isNotEmpty|isEmpty)\b`)

	// testCaseDeclRe identifies the start of a test case so deletions can be
	// correlated with the test that contains the guard, not the whole file.
	testCaseDeclRe = regexp.MustCompile(`^\s*(?:(?:testWidgets|test|it|describe|group)\s*\(|(?:async\s+)?def\s+test\w*\s*\(|func\s+Test\w*\s*\()`)

	simpleBoolCondRe    = regexp.MustCompile(`^!?([A-Za-z_][A-Za-z0-9_]*)(?:\s*(?:==|!=)\s*(?:true|false))?$`)
	controlFlowHeaderRe = regexp.MustCompile(`^(?:if|else\s+if|else|for|while|do|switch|try|catch|finally|on)\b`)
	pythonDefRe         = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pumpCallRe          = regexp.MustCompile(`\btester\.pump\w*\s*\(`)
	nonPumpTestActionRe = regexp.MustCompile(`\b(?:expect\s*\(|assert\b|verify\s*\(|\.completeLesson\s*\(|\.addXp\s*\(|\.record\w*\s*\(|tester\.tap\s*\()`)
)

func (r TestAssertionBypassRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func hasTestAssertion(lines []string, start int) bool {
	hasAssert := false
	for j := 1; j <= 5 && start+j < len(lines); j++ {
		aheadLine := strings.TrimSpace(lines[start+j])
		if testActionOrAssertRe.MatchString(aheadLine) {
			hasAssert = true
			break
		}
	}
	return hasAssert
}

func isDeletedTestAssertion(line string) bool {
	trimmed := strings.TrimSpace(line)
	return !strings.HasPrefix(trimmed, "//") &&
		!strings.HasPrefix(trimmed, "#") &&
		testActionOrAssertRe.MatchString(trimmed)
}

// testCaseBounds returns the half-open line range of the test containing guard.
// A guard whose declaration is outside the available hunk has no established
// test identity, so callers must not attribute deletions to it.
func testCaseBounds(lines []string, guardIdx int) (start, end int, ok bool) {
	start = -1
	for k := guardIdx; k >= 0; k-- {
		if testCaseDeclRe.MatchString(lines[k]) {
			start = k
			break
		}
	}
	if start < 0 || start >= guardIdx {
		return 0, 0, false
	}
	end = len(lines)
	for k := start + 1; k < len(lines); k++ {
		if testCaseDeclRe.MatchString(lines[k]) {
			end = k
			break
		}
	}
	return start, end, true
}

func hasRelevantDeletedAssertion(b rulekit.SourceBlock, lines []string, guardIdx int) bool {
	start, end, ok := testCaseBounds(lines, guardIdx)
	if !ok {
		return false
	}
	for _, deleted := range b.DeletedLines {
		if !isDeletedTestAssertion(deleted.Content) {
			continue
		}
		idx := deleted.NewLine - b.FirstLine
		if b.FullSource {
			idx = deleted.NewLine - 1
		}
		if idx >= start && idx < end {
			return true
		}
	}
	return false
}

func stripOuterParens(expr string) string {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") {
		depth := 0
		encloses := true
		for i := 0; i < len(expr)-1; i++ {
			if expr[i] == '(' {
				depth++
			} else if expr[i] == ')' {
				depth--
				if depth == 0 {
					encloses = false
					break
				}
			}
		}
		if !encloses {
			break
		}
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	return expr
}

func extractSimpleBoolParam(condExpr string) string {
	m := simpleBoolCondRe.FindStringSubmatch(stripOuterParens(condExpr))
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// findEnclosingHelperHeader finds the nearest enclosing function declaration
// (header text and start line index) around guardIdx. Returns ok=false if the
// enclosing declaration is a test case block or cannot be identified.
func findEnclosingHelperHeader(file string, lines []string, guardIdx int) (header string, paramText string, ok bool) {
	if strings.HasSuffix(strings.ToLower(file), ".py") {
		guardIndent := len(lines[guardIdx]) - len(strings.TrimLeft(lines[guardIdx], " \t"))
		for k := guardIdx - 1; k >= 0; k-- {
			trimmed := strings.TrimSpace(lines[k])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			m := pythonDefRe.FindStringSubmatch(lines[k])
			if len(m) < 3 {
				continue
			}
			if len(m[1]) < guardIndent {
				if testCaseDeclRe.MatchString(lines[k]) {
					return "", "", false
				}
				sig := joinLinesFrom(lines, k, guardIdx)
				p := extractBalancedParenGroup(sig)
				return lines[k], p, p != ""
			}
		}
		return "", "", false
	}

	// Brace languages: walk backwards from guardIdx tracking brace balance.
	balance := 0
	for k := guardIdx; k >= 0; k-- {
		line := lines[k]
		limit := len(line) - 1
		if k == guardIdx {
			limit = len(line) - 1
		}
		for c := limit; c >= 0; c-- {
			switch line[c] {
			case '}':
				balance++
			case '{':
				if balance > 0 {
					balance--
					continue
				}
				// We crossed an opening brace enclosing guardIdx.
				// Reconstruct the header immediately preceding this '{'.
				hdr, sigStart := collectHeaderBeforeBrace(lines, k, c)
				trimmedHdr := strings.TrimSpace(hdr)
				if trimmedHdr == "" {
					continue
				}
				// Skip Dart named parameter list braces `{required Foo x, bool settle = true}`
				// or control-flow blocks.
				firstLine := firstNonEmptyLine(hdr)
				if controlFlowHeaderRe.MatchString(firstLine) {
					continue
				}
				if strings.HasPrefix(trimmedHdr, "class ") || strings.HasPrefix(trimmedHdr, "enum ") ||
					strings.HasPrefix(trimmedHdr, "mixin ") || strings.HasPrefix(trimmedHdr, "extension ") {
					return "", "", false
				}
				// Ignore callback/testCase headers
				if testCaseDeclRe.MatchString(firstLine) {
					return "", "", false
				}
				// Require a parameter list '(' ... ')' in the header (handles multi-line signatures).
				fullSig := joinLinesFrom(lines, sigStart, k+1)
				if openBrace := findHeaderBodyBrace(fullSig); openBrace >= 0 {
					fullSig = fullSig[:openBrace]
				}
				p := extractBalancedParenGroup(fullSig)
				if p == "" {
					continue
				}
				return firstLine, p, true
			}
		}
	}
	return "", "", false
}

func firstNonEmptyLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t != "" {
			return t
		}
	}
	return ""
}

func joinLinesFrom(lines []string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(lines) {
		end = len(lines)
	}
	if start >= end {
		return ""
	}
	return strings.Join(lines[start:end], "\n")
}

func collectHeaderBeforeBrace(lines []string, braceLine, braceCol int) (string, int) {
	prefix := strings.TrimSpace(lines[braceLine][:braceCol])
	if prefix != "" && strings.Contains(prefix, "(") && !strings.HasPrefix(prefix, "}") {
		// Might still be continuation of multi-line parameter list; scan up until parens balance.
		parenBal := 0
		for i := len(prefix) - 1; i >= 0; i-- {
			if prefix[i] == ')' {
				parenBal++
			} else if prefix[i] == '(' {
				parenBal--
			}
		}
		if parenBal == 0 {
			return prefix, braceLine
		}
	}

	// Scan backwards up to 15 lines to find the start of the signature.
	minK := braceLine - 15
	if minK < 0 {
		minK = 0
	}
	var collected []string
	collected = append(collected, lines[braceLine][:braceCol])
	parenBal := strings.Count(lines[braceLine][:braceCol], ")") - strings.Count(lines[braceLine][:braceCol], "(")
	startLine := braceLine
	for k := braceLine - 1; k >= minK; k-- {
		t := strings.TrimSpace(lines[k])
		if t == "" {
			if parenBal <= 0 && len(collected) > 1 {
				break
			}
			continue
		}
		// Stop at previous statement terminator if parens are already balanced
		if parenBal <= 0 && (strings.HasSuffix(t, ";") || strings.HasSuffix(t, "}")) {
			break
		}
		collected = append([]string{lines[k]}, collected...)
		startLine = k
		parenBal += strings.Count(lines[k], ")") - strings.Count(lines[k], "(")
		if parenBal <= 0 && strings.Contains(t, "(") {
			break
		}
	}
	return strings.Join(collected, "\n"), startLine
}

func findHeaderBodyBrace(sig string) int {
	parenDepth := 0
	for i := 0; i < len(sig); i++ {
		switch sig[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			if parenDepth == 0 {
				return i
			}
		}
	}
	return -1
}

func extractBalancedParenGroup(sig string) string {
	start := strings.IndexByte(sig, '(')
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start; i < len(sig); i++ {
		switch sig[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return sig[start+1 : i]
			}
		}
	}
	return ""
}

func isDefaultedBoolParam(paramText, paramName string) bool {
	q := regexp.QuoteMeta(paramName)
	re := regexp.MustCompile(
		`(?:\b(?:bool\??|boolean)\s+` + q + `\s*=\s*(?:true|false)\b|` +
			`\b` + q + `\s*\??\s*:\s*(?:bool|boolean)\s*=\s*(?:true|false|True|False)\b|` +
			`(?:^|[,{\s])` + q + `\s*=\s*(?:true|false|True|False)\b)`,
	)
	return re.MatchString(paramText)
}

func isBoolParam(paramText, paramName string) bool {
	q := regexp.QuoteMeta(paramName)
	re := regexp.MustCompile(
		`(?:\b(?:required\s+)?(?:bool\??|boolean)\s+` + q + `\b|` +
			`\b` + q + `\s*\??\s*:\s*(?:bool|boolean)\b|` +
			`\b` + q + `\s+bool\b)`,
	)
	return re.MatchString(paramText)
}

func guardedIfBodyIsPumpOnly(lines []string, guardIdx int) bool {
	startLine := lines[guardIdx]
	hasOpenBrace := strings.Contains(startLine, "{")
	var bodyLines []string
	if hasOpenBrace {
		braceIdx := strings.IndexByte(startLine, '{')
		after := startLine[braceIdx+1:]
		if closeIdx := strings.IndexByte(after, '}'); closeIdx >= 0 {
			bodyLines = append(bodyLines, after[:closeIdx])
		} else {
			bodyLines = append(bodyLines, after)
			depth := 1
			for k := guardIdx + 1; k < len(lines) && k <= guardIdx+20; k++ {
				line := lines[k]
				for i := 0; i < len(line); i++ {
					if line[i] == '{' {
						depth++
					} else if line[i] == '}' {
						depth--
						if depth == 0 {
							bodyLines = append(bodyLines, line[:i])
							goto done
						}
					}
				}
				bodyLines = append(bodyLines, line)
			}
		}
	} else {
		// Single-line or next-line braceless if body
		if parenEnd := strings.LastIndexByte(startLine, ')'); parenEnd >= 0 {
			if rest := strings.TrimSpace(startLine[parenEnd+1:]); rest != "" {
				bodyLines = append(bodyLines, rest)
			}
		}
		if len(bodyLines) == 0 && guardIdx+1 < len(lines) {
			bodyLines = append(bodyLines, lines[guardIdx+1])
		}
	}
done:
	body := strings.TrimSpace(strings.Join(bodyLines, "\n"))
	if body == "" {
		return false
	}
	if nonPumpTestActionRe.MatchString(body) {
		return false
	}
	return pumpCallRe.MatchString(body)
}

func isTestHelperBoolOptionGuard(file string, lines []string, guardIdx int, condExpr string) bool {
	paramName := extractSimpleBoolParam(condExpr)
	if paramName == "" {
		return false
	}
	_, paramText, ok := findEnclosingHelperHeader(file, lines, guardIdx)
	if !ok {
		return false
	}
	if isDefaultedBoolParam(paramText, paramName) {
		return true
	}
	if isBoolParam(paramText, paramName) && guardedIfBodyIsPumpOnly(lines, guardIdx) {
		return true
	}
	return false
}

func checkTestBypassBlock(b rulekit.SourceBlock, text string, start int, wt bool, seen map[string]bool) []rulekit.Finding {
	var bypassFindings []rulekit.Finding
	// rulekit.Rule fixtures and other data live inside string literals (notably Go raw
	// strings in this package's tests); only executable test code can bypass
	// assertions. Masking preserves line numbers so findings still map to the diff.
	lines := strings.Split(string(rulekit.MaskNonCode(b.File, text)), "\n")
	for i, line := range lines {
		lineNum := start + i
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		matches := conditionalGuardRe.FindStringSubmatch(trimmed)
		if len(matches) < 2 || allowedConditionalRe.MatchString(matches[1]) {
			continue
		}
		if isTestHelperBoolOptionGuard(b.File, lines, i, matches[1]) {
			continue
		}
		if !hasTestAssertion(lines, i) {
			continue
		}
		deletedAssert := hasRelevantDeletedAssertion(b, lines, i)
		if !rulekit.ShouldReportAddedFinding(b, lineNum, wt || deletedAssert, seen) {
			continue
		}
		bypassFindings = append(bypassFindings, rulekit.Finding{
			Rule:     "test-assertion-bypass",
			Severity: "high",
			File:     b.File,
			Line:     lineNum,
			Message: "Test conditionally wraps actions or assertions under test, " +
				"allowing false-clean passes if the condition is false",
			Remediation: "Remove conditional guard and assert test behavior directly " +
				"or use explicit test preconditions / skip directives.",
		})
	}
	return bypassFindings
}

func (r TestAssertionBypassRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	return rulekit.ExecuteBlockRule(ctx, diff, r.RepositoryRoot, r.WorkingTree, func(f string) bool {
		return testFileRe.MatchString(f)
	}, func(b rulekit.SourceBlock, text string, start int, seen map[string]bool) []rulekit.Finding {
		return checkTestBypassBlock(b, text, start, r.WorkingTree, seen)
	})
}
