package flutter

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/model"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// AsyncGapRule is a deterministic lifecycle static analyzer that detects
// BuildContext, setState(), or controller calls across async gaps (await) without
// verifying widget mountedness, preventing 'setState() called after dispose()'
// and deactivated ancestor lookup exceptions.
type AsyncGapRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (AsyncGapRule) Name() string {
	return "unmounted-async-gap"
}

func (r *AsyncGapRule) EnableWorkingTree() {
	r.WorkingTree = true
}

func (r AsyncGapRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

var (
	// await statement
	awaitExprRe = regexp.MustCompile(`\bawait\s+`)

	// Single-line early exit guard (e.g. 'if (!mounted) return;', 'if (x || !context.mounted) return;', 'throw')
	mountedEarlyExitRe = regexp.MustCompile(
		`\bif\s*\([^)]*!(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted[^)]*\)\s*(?:return\b|throw\b|rethrow\b)`,
	)

	// Opening of multi-line !mounted guard (e.g. 'if (!mounted) {')
	mountedIfNegativeBlockRe = regexp.MustCompile(
		`\bif\s*\([^)]*!(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted[^)]*\)\s*\{`,
	)

	// Unconditional exit statement: return; return x; throw x; rethrow;
	unconditionalExitRe = regexp.MustCompile(`^\s*(?:return\b|throw\b|rethrow\b)`)

	// Guard reference and false comparison patterns
	mountedRefRe   = regexp.MustCompile(`\b(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted\b`)
	mountedFalseRe = regexp.MustCompile(`\b(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted\s*==\s*false\b|\b(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted\s*!=\s*true\b`)

	// Ternary guard on mounted: mounted ? ... : ...
	mountedTernaryRe = regexp.MustCompile(`\b(?:(?:this|context|[a-zA-Z0-9_]+)\.)?mounted\s*\?`)

	// Calls requiring mounted context
	setStateRe   = regexp.MustCompile(`\bsetState\s*\(`)
	contextUseRe = regexp.MustCompile(
		`\b(?:Navigator\.(?:of|pop|push|maybePop|pushNamed|pushReplacement|popUntil|pushAndRemoveUntil|replace|removeRoute)|ScaffoldMessenger\.of|Scaffold\.of|Theme\.of|MediaQuery\.(?:of|sizeOf|orientationOf|paddingOf|viewInsetsOf|platformBrightnessOf|textScalerOf)|FocusScope\.of|DefaultTabController\.of|BlocProvider\.of(?:\s*<[^;\n()]+>)?|context\.(?:go|push|pop|read|watch|select)|ref\.(?:read|watch)|showDialog|showModalBottomSheet|showBottomSheet|showMenu|showDatePicker|showTimePicker|showSearch)\b`,
	)
	controllerRe = regexp.MustCompile(
		`(?i:\b\w*(?:controller|node|animation)\w*)\s*\.\s*(?:forward|reverse|reset|animateTo|jumpTo|jumpToPage|requestFocus)\s*\(`,
	)

	// Method declaration in Dart (handles nested generics like Future<List<T>>)
	methodDeclRe = regexp.MustCompile(
		`(?:^|\s)(?:@override\s+)?(?:void|Widget|Future(?:<[^;\n()]+>)?|[A-Z]\w*(?:<[^;\n()]+>)?|bool|int|String|double)\s+([a-zA-Z0-9_]+)\s*\(`,
	)

	// Event callback opening in Flutter UI (onPressed: () { ..., onTap: () => ...)
	eventCallbackRe = regexp.MustCompile(
		`\bon[A-Z]\w*\s*:\s*(?:\([^)]*\)|[a-zA-Z0-9_]+)?\s*(?:=>|\{)`,
	)

	deactivatedContextRe = regexp.MustCompile(
		`\b(?:Theme\.of|MediaQuery\.(?:of|sizeOf|orientationOf|paddingOf)|Navigator\.of|ScaffoldMessenger\.of|Provider\.of(?:\s*<[^;\n()]+>)?|context\.(?:read|watch|select)(?:\s*<[^;\n()]+>)?|context\.(?:go|push|pop))\s*\(`,
	)
	watchOutsideBuildRe = regexp.MustCompile(
		`\b(?:context|ref)\.watch\s*(?:<[^;\n()]+>)?\s*\(`,
	)
	topLevelDeclRe = regexp.MustCompile(
		`^(?:final|const|var|class|enum)\s+[a-zA-Z0-9_<>]+\s*=?`,
	)
)

func (r AsyncGapRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}

		filePath := fileDiff.Path
		// Only check Dart source files (.dart) and ignore tests
		if !strings.HasSuffix(strings.ToLower(filePath), ".dart") || rulekit.IsTestFile(filePath) {
			continue
		}

		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
		// If repository snapshot is available, load full file source so partial diff hunks have full enclosing method context
		if r.RepositoryRoot != "" {
			if source, err := rulekit.ReadRuleSource(r.RepositoryRoot, fileDiff.Path, r.WorkingTree); err == nil {
				blocks = []rulekit.SourceBlock{rulekit.FullSourceBlock(fileDiff.Path, source, fileDiff.AddedLines)}
			}
		}

		for _, block := range blocks {
			findings = append(findings, r.checkBlock(block, seen)...)
		}
	}

	return findings
}

type guardScope struct {
	braceDepth int
	receivers  map[string]bool
}

func getActiveReceivers(cumulativeProvenReceivers map[string]bool, guardStack []guardScope) map[string]bool {
	activeReceivers := make(map[string]bool, len(cumulativeProvenReceivers))
	for k, v := range cumulativeProvenReceivers {
		if v {
			activeReceivers[k] = true
		}
	}
	for _, scope := range guardStack {
		for k, v := range scope.receivers {
			if v {
				activeReceivers[k] = true
			}
		}
	}
	return activeReceivers
}

func (r AsyncGapRule) checkConditionSinks(currLine string, currLineNum, awaitLineNum int, activeReceivers map[string]bool, block rulekit.SourceBlock, seen map[string]bool) *rulekit.Finding {
	openIdx := strings.Index(currLine, "if")
	if openIdx < 0 {
		return nil
	}
	parenStart := strings.Index(currLine[openIdx:], "(")
	if parenStart < 0 {
		return nil
	}
	parenStart += openIdx
	parenDepth := 0
	parenEnd := -1
	for idx := parenStart; idx < len(currLine); idx++ {
		if currLine[idx] == '(' {
			parenDepth++
		} else if currLine[idx] == ')' {
			parenDepth--
			if parenDepth == 0 {
				parenEnd = idx
				break
			}
		}
	}
	if parenEnd == -1 {
		return nil
	}
	cond := currLine[parenStart+1 : parenEnd]

	condReceivers := make(map[string]bool, len(activeReceivers))
	for k, v := range activeReceivers {
		condReceivers[k] = v
	}

	return r.checkExprSinks(cond, currLine, currLineNum, awaitLineNum, block, condReceivers, seen)
}

func (r AsyncGapRule) checkExprSinks(
	expr string,
	currLine string,
	currLineNum int,
	awaitLineNum int,
	block rulekit.SourceBlock,
	condReceivers map[string]bool,
	seen map[string]bool,
) *rulekit.Finding {
	expr = stripEnclosingParens(expr)
	if expr == "" {
		return nil
	}

	// In Dart, logical OR (||) has lower precedence than &&.
	// In a || b, if a evaluates to false, b runs without assuming a's facts.
	orTerms := splitTopLevelOp(expr, "||")
	if len(orTerms) > 1 {
		for _, orTerm := range orTerms {
			branchReceivers := make(map[string]bool, len(condReceivers))
			for k, v := range condReceivers {
				branchReceivers[k] = v
			}
			if f := r.checkExprSinks(orTerm, currLine, currLineNum, awaitLineNum, block, branchReceivers, seen); f != nil {
				return f
			}
		}
		return nil
	}

	// In Dart, logical AND (&&) has left-to-right short-circuit evaluation.
	// Facts established by earlier operands flow into subsequent operands.
	andTerms := splitTopLevelOp(expr, "&&")
	if len(andTerms) > 1 {
		for _, term := range andTerms {
			if f := r.checkExprSinks(term, currLine, currLineNum, awaitLineNum, block, condReceivers, seen); f != nil {
				return f
			}
			if safe, recs := impliesMounted(term); safe {
				for k, v := range recs {
					if v {
						condReceivers[k] = true
					}
				}
			}
		}
		return nil
	}

	// Leaf term: check for unguarded sink invocation
	term := expr
	matchedOp := ""
	if setStateRe.MatchString(term) {
		matchedOp = "setState()"
	} else if m := contextUseRe.FindString(term); m != "" {
		matchedOp = m
	} else if m := controllerRe.FindString(term); m != "" {
		matchedOp = strings.TrimSuffix(m, "(")
	}

	if matchedOp != "" && !isCallProtectedByReceivers(term, condReceivers) {
		if block.AddedLines[currLineNum] || block.AddedLines[awaitLineNum] {
			key := fmt.Sprintf("%s:%d:%s", block.File, currLineNum, matchedOp)
			if !seen[key] {
				seen[key] = true
				msg := fmt.Sprintf(
					"%s called across async gap (after await on line %d) without checking if (!mounted) or if (!context.mounted); throws if widget unmounts during async operation",
					matchedOp, awaitLineNum,
				)
				remediation := "Add 'if (!mounted) return;' (or 'if (!context.mounted) return;') immediately after the await statement."
				return &rulekit.Finding{
					Rule:        "unmounted-async-gap",
					Severity:    "high",
					Category:    "quality",
					File:        block.File,
					Line:        currLineNum,
					Message:     msg,
					Remediation: remediation,
					Confidence:  "High",
					Snippet:     strings.TrimSpace(currLine),
					Explanation: &model.FindingExplanation{
						RuleRationale:   "Calling setState, BuildContext, or controllers after an asynchronous operation when the widget has been unmounted causes runtime exceptions.",
						EvidenceSummary: fmt.Sprintf("%s invoked across async boundary without mounted guard.", matchedOp),
						EvidenceKind:    "async-lifecycle",
					},
				}
			}
		}
	}

	if safe, recs := impliesMounted(term); safe {
		for k, v := range recs {
			if v {
				condReceivers[k] = true
			}
		}
	}
	return nil
}

var (
	controlFlowBlockRe = regexp.MustCompile(`\b(if|else|for|while|do|switch|try|catch|finally)\s*(?:\([^)]*\))?\s*$`)
	typeDeclBlockRe    = regexp.MustCompile(`\b(class|enum|mixin|extension)\b`)
	funcOrClosureRe    = regexp.MustCompile(`(?:\b(?:async|sync)\*?|\bfunction\b|\)\s*(?:async)?)\s*$`)
)

func isFuncOrClosureHeader(header string) bool {
	h := strings.TrimSpace(header)
	if controlFlowBlockRe.MatchString(h) || typeDeclBlockRe.MatchString(h) {
		return false
	}
	if methodDeclRe.MatchString(h) || eventCallbackRe.MatchString(h) || funcOrClosureRe.MatchString(h) {
		return true
	}
	if strings.Contains(h, "async") {
		return true
	}
	if strings.HasSuffix(h, ")") {
		return true
	}
	return false
}

type braceScopeEntry struct {
	depth  int
	isFunc bool
}

func (r AsyncGapRule) checkBlock(block rulekit.SourceBlock, seen map[string]bool) []rulekit.Finding {
	var findings []rulekit.Finding
	lines := strings.Split(block.Text, "\n")

	currentMethod := ""
	methodBaseDepth := 0
	currentBraceDepth := 0
	var fileBraceStack []braceScopeEntry

	for i, line := range lines {
		lineNum := block.FirstLine + i

		// Track method declarations and depth
		if m := methodDeclRe.FindStringSubmatch(line); len(m) > 1 {
			currentMethod = m[1]
			methodBaseDepth = currentBraceDepth
		}

		awaitPos := -1
		if loc := awaitExprRe.FindStringIndex(line); loc != nil {
			awaitPos = loc[0]
		}

		processBraces := func(startChar, endChar int) {
			for cIdx := startChar; cIdx < endChar; cIdx++ {
				ch := line[cIdx]
				if ch == '{' {
					currentBraceDepth++
					header := ""
					before := strings.TrimSpace(line[:cIdx])
					if before != "" {
						header = before
					} else {
						for prev := i - 1; prev >= 0; prev-- {
							p := strings.TrimSpace(lines[prev])
							if p != "" {
								header = p
								break
							}
						}
					}
					isFunc := isFuncOrClosureHeader(header)
					fileBraceStack = append(fileBraceStack, braceScopeEntry{depth: currentBraceDepth, isFunc: isFunc})
				} else if ch == '}' {
					currentBraceDepth--
					if len(fileBraceStack) > 0 {
						fileBraceStack = fileBraceStack[:len(fileBraceStack)-1]
					}
					if currentMethod != "" && currentBraceDepth <= methodBaseDepth {
						currentMethod = ""
					}
				}
			}
		}

		if awaitPos >= 0 {
			processBraces(0, awaitPos)
		} else {
			processBraces(0, len(line))
			continue
		}

		// Enclosing function or closure depth
		enclosingFuncDepth := 0
		for idx := len(fileBraceStack) - 1; idx >= 0; idx-- {
			if fileBraceStack[idx].isFunc {
				enclosingFuncDepth = fileBraceStack[idx].depth
				break
			}
		}
		if enclosingFuncDepth == 0 {
			if currentMethod != "" {
				enclosingFuncDepth = methodBaseDepth + 1
			} else if currentBraceDepth > 0 {
				enclosingFuncDepth = 1
			}
		}

		// Find the end line of the await statement (balanced parentheses and semicolon)
		stmtEnd := i
		parenDepth := 0
		for k := i; k < len(lines); k++ {
			stmtEnd = k
			for _, ch := range lines[k] {
				if ch == '(' {
					parenDepth++
				} else if ch == ')' {
					parenDepth--
				}
			}
			if parenDepth <= 0 && strings.Contains(lines[k], ";") {
				break
			}
		}

		// Inspect subsequent lines (up to 50 lines) after the await statement completes
		end := stmtEnd + 50
		if end > len(lines) {
			end = len(lines)
		}

		var guardStack []guardScope
		cumulativeProvenReceivers := make(map[string]bool)
		scopeBraceDepth := 0

		runningBraceDepth := currentBraceDepth
		for cIdx := awaitPos; cIdx < len(line); cIdx++ {
			if line[cIdx] == '{' {
				runningBraceDepth++
			} else if line[cIdx] == '}' {
				runningBraceDepth--
			}
		}
		for k := i + 1; k <= stmtEnd && k < len(lines); k++ {
			for _, ch := range lines[k] {
				if ch == '{' {
					runningBraceDepth++
				} else if ch == '}' {
					runningBraceDepth--
				}
			}
		}

		for j := stmtEnd + 1; j < end; j++ {
			currLine := lines[j]
			currLineNum := block.FirstLine + j

			// If a new method or top-level declaration begins, break
			if methodDeclRe.MatchString(currLine) || topLevelDeclRe.MatchString(currLine) {
				break
			}

			// Check for unconditional early exit of unmounted path
			if isExit, proven := getUnconditionalEarlyExitReceivers(lines, j); isExit {
				for k, v := range proven {
					if v {
						cumulativeProvenReceivers[k] = true
					}
				}
				if cumulativeProvenReceivers["this"] {
					break
				}
			}

			// Check for entering positive guard branch: if (mounted && ...) {
			var pendingGuardRecs map[string]bool
			isGuardLine := false
			if safe, recs := isSafePositiveMountedGuard(currLine); safe && strings.Contains(currLine, "{") {
				isGuardLine = true
				currentActive := getActiveReceivers(cumulativeProvenReceivers, guardStack)
				if f := r.checkConditionSinks(currLine, currLineNum, lineNum, currentActive, block, seen); f != nil {
					findings = append(findings, *f)
				}
				pendingGuardRecs = recs
			}

			for _, ch := range currLine {
				if ch == '{' {
					runningBraceDepth++
					scopeBraceDepth++
					if pendingGuardRecs != nil {
						guardStack = append(guardStack, guardScope{braceDepth: scopeBraceDepth, receivers: pendingGuardRecs})
						pendingGuardRecs = nil
					}
				} else if ch == '}' {
					runningBraceDepth--
					scopeBraceDepth--
					for len(guardStack) > 0 && scopeBraceDepth < guardStack[len(guardStack)-1].braceDepth {
						guardStack = guardStack[:len(guardStack)-1]
					}
				}
			}

			if isGuardLine {
				continue
			}

			// Stop only when the enclosing function or callback boundary exits
			if runningBraceDepth < enclosingFuncDepth {
				break
			}

			// Active receivers is union of proven receivers and active guard scopes
			activeReceivers := getActiveReceivers(cumulativeProvenReceivers, guardStack)

			if isCallProtectedByReceivers(currLine, activeReceivers) {
				continue
			}

			// Single-line ternary guard: mounted ? ... : ...
			if mountedTernaryRe.MatchString(currLine) {
				continue
			}

			// Unprotected call check
			if block.AddedLines[currLineNum] || block.AddedLines[lineNum] {
				matchedOp := ""
				if setStateRe.MatchString(currLine) {
					matchedOp = "setState()"
				} else if m := contextUseRe.FindString(currLine); m != "" {
					matchedOp = m
				} else if m := controllerRe.FindString(currLine); m != "" {
					matchedOp = strings.TrimSuffix(m, "(")
				}

				if matchedOp != "" {
					key := fmt.Sprintf("%s:%d:%s", block.File, currLineNum, matchedOp)
					if seen[key] {
						continue
					}
					seen[key] = true

					msg := fmt.Sprintf(
						"%s called across async gap (after await on line %d) without checking if (!mounted) or if (!context.mounted); throws if widget unmounts during async operation",
						matchedOp, lineNum,
					)
					remediation := "Add 'if (!mounted) return;' (or 'if (!context.mounted) return;') immediately after the await statement."

					finding := rulekit.Finding{
						Rule:        "unmounted-async-gap",
						Severity:    "high",
						Category:    "quality",
						File:        block.File,
						Line:        currLineNum,
						Message:     msg,
						Remediation: remediation,
						Confidence:  "High",
						Snippet:     strings.TrimSpace(currLine),
						Explanation: &model.FindingExplanation{
							RuleRationale:   "Calling setState, BuildContext, or controllers after an asynchronous operation when the widget has been unmounted causes runtime exceptions.",
							EvidenceSummary: fmt.Sprintf("%s invoked across async boundary without mounted guard.", matchedOp),
							EvidenceKind:    "async-boundary",
							EvidenceSteps: []model.ExplainedStep{
								{
									StepNumber: 1,
									Kind:       "source",
									Location:   fmt.Sprintf("%s:%d", block.File, lineNum),
									Statement:  "Asynchronous await operation suspends execution",
								},
								{
									StepNumber: 2,
									Kind:       "sink",
									Location:   fmt.Sprintf("%s:%d", block.File, currLineNum),
									Statement:  fmt.Sprintf("%s called without verifying widget is still mounted", matchedOp),
								},
							},
						},
					}
					findings = append(findings, finding)
					break
				}
			}
		}
		processBraces(awaitPos, len(line))
	}

	return findings
}
