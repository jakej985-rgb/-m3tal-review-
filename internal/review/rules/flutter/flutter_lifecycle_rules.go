package flutter

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/model"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// DeactivatedContextRule detects inherited widget lookups and BuildContext operations
// inside State.dispose(), preventing runtime assertion exceptions against deactivated element ancestors.
type DeactivatedContextRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (DeactivatedContextRule) Name() string {
	return "deactivated-context-lifecycle"
}

func (r *DeactivatedContextRule) EnableWorkingTree() {
	r.WorkingTree = true
}

func (r DeactivatedContextRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r DeactivatedContextRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}

		filePath := fileDiff.Path
		if !strings.HasSuffix(strings.ToLower(filePath), ".dart") || rulekit.IsTestFile(filePath) {
			continue
		}

		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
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

func (r DeactivatedContextRule) checkBlock(block rulekit.SourceBlock, seen map[string]bool) []rulekit.Finding {
	var findings []rulekit.Finding
	lines := strings.Split(block.Text, "\n")

	currentMethod := ""
	methodBaseDepth := 0
	currentBraceDepth := 0

	for i, line := range lines {
		lineNum := block.FirstLine + i

		if m := methodDeclRe.FindStringSubmatch(line); len(m) > 1 {
			currentMethod = m[1]
			methodBaseDepth = currentBraceDepth
		}

		for _, ch := range line {
			if ch == '{' {
				currentBraceDepth++
			} else if ch == '}' {
				currentBraceDepth--
				if currentMethod != "" && currentBraceDepth <= methodBaseDepth {
					currentMethod = ""
				}
			}
		}

		if currentMethod == "dispose" && deactivatedContextRe.MatchString(line) && block.AddedLines[lineNum] {
			m := deactivatedContextRe.FindString(line)
			op := strings.TrimSuffix(m, "(")
			key := fmt.Sprintf("%s:%d:dispose-deactivated-%s", block.File, lineNum, op)
			if !seen[key] {
				seen[key] = true
				findings = append(findings, rulekit.Finding{
					Rule:        "deactivated-context-lifecycle",
					Severity:    "high",
					Category:    "quality",
					File:        block.File,
					Line:        lineNum,
					Message:     fmt.Sprintf("Calling %s() inside dispose() attempts to query deactivated widget element ancestors and throws runtime assertions", op),
					Remediation: "Remove context-dependent lookups from dispose(); perform cleanup on listeners, subscriptions, and controllers directly.",
					Confidence:  "High",
					Explanation: &model.FindingExplanation{
						RuleRationale:   "In Flutter, State.dispose() is called after the widget element is permanently removed from the tree; lookups to inherited ancestors or BuildContext will fail with runtime assertions.",
						EvidenceSummary: fmt.Sprintf("%s invoked during dispose() lifecycle.", op),
						EvidenceKind:    "lifecycle-violation",
					},
				})
			}
		}
	}

	return findings
}

var (
	// Matches @riverpod or @Riverpod(...) annotations from riverpod_annotation (including multi-line openings).
	riverpodAnnotationRe = regexp.MustCompile(`^\s*@riverpod\b|^\s*@Riverpod\s*(?:\(|(?:\s|$))`)
	// Matches any Dart metadata annotation line.
	dartAnnotationRe = regexp.MustCompile(`^\s*@[A-Za-z_]\w*`)
	// Matches Dart type declarations that consume a preceding @riverpod annotation.
	dartTypeDeclRe = regexp.MustCompile(`^\s*(?:(?:abstract|base|final|interface|sealed|mixin)\s+)*class\s+[A-Za-z_]\w*\b|^\s*(?:mixin|enum|extension|typedef)\s+`)
	// Matches Dart class declarations at top level.
	dartClassDeclRe = regexp.MustCompile(`^\s*(?:(?:abstract|base|final|interface|sealed|mixin)\s+)*class\s+[A-Za-z_]\w*\b`)
	// Matches Riverpod 3.x generated functional provider classes (including family providers).
	riverpodGeneratedProviderHeaderRe = regexp.MustCompile(`\bextends\s+\$FunctionalProvider(?:\s*<|\s|$)`)
	// Matches a Riverpod Ref parameter (v3 `Ref ref` or v2 `<Name>Ref ref`, optionally qualified).
	riverpodRefParamRe = regexp.MustCompile(`\b(?:[A-Za-z_]\w*\.)?(?:[A-Za-z_]\w*)?Ref\s+[A-Za-z_]\w*\b`)
)

// extractDartMethodParams extracts the balanced parameter list starting at the '('
// of a method declaration on lines[startLine], along with whether the method body
// opens with '{' or is an expression-bodied '=>' arrow.
func extractDartMethodParams(lines []string, startLine, openParenCol int) (params string, hasBodyBrace bool, isArrow bool) {
	if startLine < 0 || startLine >= len(lines) || openParenCol < 0 || openParenCol >= len(lines[startLine]) {
		return "", false, false
	}
	var b strings.Builder
	depth := 0
	foundOpen := false
	afterParams := false
	for li := startLine; li < len(lines); li++ {
		line := lines[li]
		col := 0
		if li == startLine {
			col = openParenCol
		}
		for ; col < len(line); col++ {
			ch := line[col]
			if !afterParams {
				if ch == '(' {
					depth++
					if !foundOpen {
						foundOpen = true
						continue
					}
				} else if ch == ')' {
					depth--
					if foundOpen && depth == 0 {
						afterParams = true
						continue
					}
				}
				if foundOpen {
					b.WriteByte(ch)
				}
				continue
			}
			// After closing ')': skip whitespace and optional `async`/`async*`/`sync*` modifiers.
			if ch == ' ' || ch == '\t' || ch == '\r' {
				continue
			}
			if ch == '/' && col+1 < len(line) && line[col+1] == '/' {
				break
			}
			if ch == '{' {
				return b.String(), true, false
			}
			if ch == '=' && col+1 < len(line) && line[col+1] == '>' {
				return b.String(), false, true
			}
			if ch == ';' {
				return b.String(), false, false
			}
			if strings.HasPrefix(line[col:], "async*") || strings.HasPrefix(line[col:], "sync*") {
				col += 5
				continue
			}
			if strings.HasPrefix(line[col:], "async") {
				col += 4
				continue
			}
		}
		if foundOpen && !afterParams {
			b.WriteByte('\n')
		}
	}
	return b.String(), false, false
}

// WatchOutsideBuildRule detects context.watch() or ref.watch() called outside of
// Widget build() methods, Riverpod provider factory bodies, or inside user event
// callbacks, preventing runtime exceptions and leaked reactive subscriptions.
type WatchOutsideBuildRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (WatchOutsideBuildRule) Name() string {
	return "watch-outside-build"
}

func (r *WatchOutsideBuildRule) EnableWorkingTree() {
	r.WorkingTree = true
}

func (r WatchOutsideBuildRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r WatchOutsideBuildRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}

		filePath := fileDiff.Path
		if !strings.HasSuffix(strings.ToLower(filePath), ".dart") || rulekit.IsTestFile(filePath) {
			continue
		}

		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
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

func (r WatchOutsideBuildRule) checkBlock(block rulekit.SourceBlock, seen map[string]bool) []rulekit.Finding {
	var findings []rulekit.Finding
	lines := strings.Split(block.Text, "\n")

	currentMethod := ""
	currentMethodIsRiverpodFactory := false
	currentMethodIsArrow := false
	methodBaseDepth := 0
	var callbackDepthStack []int
	currentBraceDepth := 0

	// Riverpod @riverpod / @Riverpod(...) annotation tracking (top-level only).
	pendingRiverpodAnnotation := false
	pendingAnnotationParenDepth := 0
	inBlockComment := false

	// Riverpod 3.x generated provider class tracking (`extends $FunctionalProvider<...>`).
	accumulatingClassHeader := false
	var pendingClassHeader strings.Builder
	inRiverpodGeneratedProviderClass := false
	classBaseDepth := -1

	for i, line := range lines {
		lineNum := block.FirstLine + i
		trimmed := strings.TrimSpace(line)

		if inBlockComment {
			if strings.Contains(trimmed, "*/") {
				inBlockComment = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "/*") && !strings.Contains(trimmed, "*/") {
			inBlockComment = true
			continue
		}

		// Track multi-line @Riverpod(...) annotation arguments.
		if pendingAnnotationParenDepth > 0 {
			for k := 0; k < len(trimmed); k++ {
				if trimmed[k] == '(' {
					pendingAnnotationParenDepth++
				} else if trimmed[k] == ')' && pendingAnnotationParenDepth > 0 {
					pendingAnnotationParenDepth--
				}
			}
		} else if currentBraceDepth == 0 && !accumulatingClassHeader {
			if trimmed == "" || strings.HasPrefix(trimmed, "//") {
				// Preserve pendingRiverpodAnnotation across blank lines and comments.
			} else if riverpodAnnotationRe.MatchString(line) {
				pendingRiverpodAnnotation = true
				for k := 0; k < len(trimmed); k++ {
					if trimmed[k] == '(' {
						pendingAnnotationParenDepth++
					} else if trimmed[k] == ')' && pendingAnnotationParenDepth > 0 {
						pendingAnnotationParenDepth--
					}
				}
			} else if dartAnnotationRe.MatchString(line) {
				// Preserve pendingRiverpodAnnotation across stacked annotations.
			} else if dartTypeDeclRe.MatchString(line) {
				// @riverpod on a class/mixin/enum/extension/typedef must NOT exempt its methods.
				pendingRiverpodAnnotation = false
				if dartClassDeclRe.MatchString(line) {
					accumulatingClassHeader = true
					pendingClassHeader.Reset()
				}
			}
		}

		// Skip single-line comments (including `///` doc comments) so prose like
		// `/// Fails closed (returns empty list)` is never parsed as a method header
		// or `ref.watch` call.
		if strings.HasPrefix(trimmed, "//") {
			continue
		}

		// Detect method / top-level function declarations.
		matchedMethodOnLine := false
		if m := methodDeclRe.FindStringSubmatchIndex(line); len(m) >= 4 {
			matchedMethodOnLine = true
			currentMethod = line[m[2]:m[3]]
			methodBaseDepth = currentBraceDepth
			currentMethodIsRiverpodFactory = false
			currentMethodIsArrow = false

			openParenIdx := m[1] - 1
			if pendingRiverpodAnnotation && methodBaseDepth == 0 && !accumulatingClassHeader {
				pendingRiverpodAnnotation = false
				params, hasBodyBrace, isArrow := extractDartMethodParams(lines, i, openParenIdx)
				if (hasBodyBrace || isArrow) && riverpodRefParamRe.MatchString(params) {
					currentMethodIsRiverpodFactory = true
					currentMethodIsArrow = isArrow && !hasBodyBrace
				}
			} else if inRiverpodGeneratedProviderClass && methodBaseDepth == classBaseDepth+1 && currentMethod == "create" {
				params, hasBodyBrace, isArrow := extractDartMethodParams(lines, i, openParenIdx)
				if (hasBodyBrace || isArrow) && riverpodRefParamRe.MatchString(params) {
					currentMethodIsRiverpodFactory = true
					currentMethodIsArrow = isArrow && !hasBodyBrace
				}
			}
		} else if currentBraceDepth == 0 && pendingAnnotationParenDepth == 0 && !accumulatingClassHeader &&
			trimmed != "" && !strings.HasPrefix(trimmed, "//") && !dartAnnotationRe.MatchString(line) &&
			strings.Contains(trimmed, ";") {
			// Clear stale @riverpod annotation if a non-function statement ended before any declaration.
			pendingRiverpodAnnotation = false
		}
		if matchedMethodOnLine && methodBaseDepth == 0 {
			pendingRiverpodAnnotation = false
		}

		cbSpans := eventCallbackRe.FindAllStringIndex(line, -1)
		cbIdx := 0
		watchMatches := watchOutsideBuildRe.FindAllStringIndex(line, -1)
		watchIdx := 0
		inArrowCallback := false

		for j := 0; j < len(line); {
			// Check if a watch expression begins at j
			if watchIdx < len(watchMatches) && j == watchMatches[watchIdx][0] {
				if block.AddedLines[lineNum] {
					inCallback := len(callbackDepthStack) > 0 || inArrowCallback
					isRefWatch := strings.HasPrefix(line[j:watchMatches[watchIdx][1]], "ref.")
					allowedInProviderFactory := isRefWatch && currentMethodIsRiverpodFactory
					isWatchViolation := false
					violationMsg := ""

					if inCallback {
						isWatchViolation = true
						violationMsg = "Calling context.watch() inside an event callback runs on user interaction rather than during build, causing runtime exceptions; use context.read() instead"
					} else if currentMethod != "" && currentMethod != "build" && !allowedInProviderFactory {
						isWatchViolation = true
						violationMsg = "Calling context.watch() or ref.watch() outside of Widget build() causes runtime exceptions and leaks subscriptions; use context.read() or ref.read() instead"
					}

					if isWatchViolation {
						key := fmt.Sprintf("%s:%d:watch-outside-build", block.File, lineNum)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, rulekit.Finding{
								Rule:        "watch-outside-build",
								Severity:    "high",
								Category:    "quality",
								File:        block.File,
								Line:        lineNum,
								Message:     violationMsg,
								Remediation: "Use context.read() or ref.read() in callbacks and async methods.",
								Confidence:  "High",
								Explanation: &model.FindingExplanation{
									RuleRationale:   "Reactive subscriptions (watch) must only be registered during Widget build() or inside a Riverpod provider factory body (ref.watch).",
									EvidenceSummary: "watch() invoked outside build() or provider factory.",
									EvidenceKind:    "lifecycle-violation",
								},
							})
						}
					}
				}
				watchIdx++
			}

			// Check if a callback begins at j
			if cbIdx < len(cbSpans) && j == cbSpans[cbIdx][0] {
				cbEnd := cbSpans[cbIdx][1]
				cbStr := line[j:cbEnd]
				if strings.Contains(cbStr, "=>") {
					inArrowCallback = true
				} else if strings.Contains(cbStr, "{") {
					currentBraceDepth++
					callbackDepthStack = append(callbackDepthStack, currentBraceDepth)
				}
				cbIdx++
				j = cbEnd
				continue
			}

			ch := line[j]
			if accumulatingClassHeader {
				if ch == '{' {
					header := pendingClassHeader.String()
					inRiverpodGeneratedProviderClass = riverpodGeneratedProviderHeaderRe.MatchString(header)
					classBaseDepth = currentBraceDepth
					accumulatingClassHeader = false
					pendingClassHeader.Reset()
				} else if ch == ';' {
					accumulatingClassHeader = false
					pendingClassHeader.Reset()
				} else if ch == '/' && j+1 < len(line) && line[j+1] == '/' {
					// Stop accumulating at end-of-line comment.
					pendingClassHeader.WriteByte(' ')
					break
				} else {
					pendingClassHeader.WriteByte(ch)
				}
			}
			if ch == '{' {
				currentBraceDepth++
			} else if ch == '}' {
				if len(callbackDepthStack) > 0 && currentBraceDepth <= callbackDepthStack[len(callbackDepthStack)-1] {
					callbackDepthStack = callbackDepthStack[:len(callbackDepthStack)-1]
				}
				currentBraceDepth--
				if inRiverpodGeneratedProviderClass && currentBraceDepth <= classBaseDepth {
					inRiverpodGeneratedProviderClass = false
					classBaseDepth = -1
				}
				if currentMethod != "" && currentBraceDepth <= methodBaseDepth {
					currentMethod = ""
					currentMethodIsRiverpodFactory = false
					currentMethodIsArrow = false
				}
			} else if ch == ';' {
				inArrowCallback = false
				if currentMethodIsArrow && currentBraceDepth == methodBaseDepth {
					currentMethod = ""
					currentMethodIsRiverpodFactory = false
					currentMethodIsArrow = false
				}
			} else if ch == ',' {
				inArrowCallback = false
			}
			j++
		}
		if accumulatingClassHeader {
			pendingClassHeader.WriteByte('\n')
		}
	}

	return findings
}

// LifecycleSetStateRule detects setState() calls inside initState() or dispose(),
// where widget re-rendering cannot occur and runtime exceptions are thrown.
type LifecycleSetStateRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (LifecycleSetStateRule) Name() string {
	return "invalid-lifecycle-setstate"
}

func (r *LifecycleSetStateRule) EnableWorkingTree() {
	r.WorkingTree = true
}

func (r LifecycleSetStateRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r LifecycleSetStateRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}

		filePath := fileDiff.Path
		if !strings.HasSuffix(strings.ToLower(filePath), ".dart") || rulekit.IsTestFile(filePath) {
			continue
		}

		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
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

func (r LifecycleSetStateRule) checkBlock(block rulekit.SourceBlock, seen map[string]bool) []rulekit.Finding {
	var findings []rulekit.Finding
	lines := strings.Split(block.Text, "\n")

	currentMethod := ""
	methodBaseDepth := 0
	currentBraceDepth := 0

	for i, line := range lines {
		lineNum := block.FirstLine + i

		if m := methodDeclRe.FindStringSubmatch(line); len(m) > 1 {
			currentMethod = m[1]
			methodBaseDepth = currentBraceDepth
		}

		for _, ch := range line {
			if ch == '{' {
				currentBraceDepth++
			} else if ch == '}' {
				currentBraceDepth--
				if currentMethod != "" && currentBraceDepth <= methodBaseDepth {
					currentMethod = ""
				}
			}
		}

		if (currentMethod == "initState" || currentMethod == "dispose") && setStateRe.MatchString(line) && block.AddedLines[lineNum] {
			key := fmt.Sprintf("%s:%d:lifecycle-%s-setstate", block.File, lineNum, currentMethod)
			if !seen[key] {
				seen[key] = true
				findings = append(findings, rulekit.Finding{
					Rule:        "invalid-lifecycle-setstate",
					Severity:    "high",
					Category:    "quality",
					File:        block.File,
					Line:        lineNum,
					Message:     fmt.Sprintf("Calling setState() inside %s() throws or is redundant; the framework cannot re-render unmounted/building widgets", currentMethod),
					Remediation: fmt.Sprintf("In %s(), assign state variables directly without calling setState().", currentMethod),
					Confidence:  "High",
					Explanation: &model.FindingExplanation{
						RuleRationale:   "Calling setState inside initState or dispose is invalid because the widget element cannot be scheduled for re-rendering.",
						EvidenceSummary: fmt.Sprintf("setState() invoked inside %s().", currentMethod),
						EvidenceKind:    "lifecycle-violation",
					},
				})
			}
		}
	}

	return findings
}
