package flutter

import (
	"context"
	"fmt"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review/model"
)

// ResourceLeakRule is a deterministic lifecycle static analyzer that verifies
// disposable and cancelable resources (controllers, timers, streams, focus nodes)
// in StatefulWidget states are properly closed in dispose() to prevent memory
// leaks and dangling background timers.
type ResourceLeakRule struct {
	RepositoryRoot string
	WorkingTree    bool
}

func (ResourceLeakRule) Name() string {
	return "resource-leak-disposable"
}

func (r ResourceLeakRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

var (
	// State class definition: class _MyWidgetState extends State<MyWidget>
	stateClassRe = regexp.MustCompile(
		`\bclass\s+(_[A-Z]\w*State)\s+extends\s+(?:Consumer)?State<`,
	)

	// Disposable field declarations in Flutter/Dart
	disposableFieldRe = regexp.MustCompile(
		`\b(?:final\s+|late\s+final\s+|late\s+)?(TextEditingController|AnimationController|ScrollController|TabController|PageController|FocusNode|Timer|StreamSubscription[<>\w]*|StreamController[<>\w]*|ValueNotifier[<>\w]*|ChangeNotifier)\??\s+(_[a-zA-Z0-9_]+)\s*(?:=|;)`,
	)

	// dispose() method declaration
	disposeMethodRe = regexp.MustCompile(
		`\bvoid\s+dispose\s*\(\s*\)\s*\{`,
	)
)

func (r ResourceLeakRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, fileDiff := range rulekit.ParseDiff(diff) {
		if err := ctx.Err(); err != nil {
			return findings
		}

		filePath := fileDiff.Path
		if !isUIFile(filePath) || rulekit.IsTestFile(filePath) {
			continue
		}

		fileText := ""
		if r.RepositoryRoot != "" {
			if data, err := os.ReadFile(filepath.Join(r.RepositoryRoot, filePath)); err == nil {
				fileText = string(data)
			}
		}
		if fileText == "" {
			if data, err := os.ReadFile(filePath); err == nil {
				fileText = string(data)
			}
		}

		blocks := rulekit.FileDiffSourceBlocks(fileDiff)
		for _, block := range blocks {
			findings = append(findings, r.checkBlock(block, fileText, seen)...)
		}
	}

	return findings
}

type disposableFieldInfo struct {
	typeName  string
	fieldName string
	lineNum   int
}

func (r ResourceLeakRule) checkBlock(block rulekit.SourceBlock, fileText string, seen map[string]bool) []rulekit.Finding {
	var findings []rulekit.Finding

	scanText := block.Text
	if fileText != "" {
		scanText = fileText
	}

	// 1. Check if class is a State class
	if !stateClassRe.MatchString(scanText) {
		return nil
	}

	// 2. Extract dispose() method body if present
	disposeBody := ""
	hasDispose := false
	if dm := disposeMethodRe.FindStringIndex(scanText); len(dm) > 0 {
		hasDispose = true
		disposeStart := dm[0]
		idxOpen := strings.Index(scanText[disposeStart:], "{")
		if idxOpen != -1 {
			openPos := disposeStart + idxOpen
			depth := 0
			closePos := -1
			for pos := openPos; pos < len(scanText); pos++ {
				if scanText[pos] == '{' {
					depth++
				} else if scanText[pos] == '}' {
					depth--
					if depth == 0 {
						closePos = pos
						break
					}
				}
			}
			if closePos != -1 {
				disposeBody = scanText[disposeStart : closePos+1]
			} else {
				disposeEnd := disposeStart + 2000
				if disposeEnd > len(scanText) {
					disposeEnd = len(scanText)
				}
				disposeBody = scanText[disposeStart:disposeEnd]
			}
		} else {
			disposeEnd := disposeStart + 2000
			if disposeEnd > len(scanText) {
				disposeEnd = len(scanText)
			}
			disposeBody = scanText[disposeStart:disposeEnd]
		}
	}

	// 3. Scan block for newly added or declared disposable fields
	lines := strings.Split(block.Text, "\n")
	for i, line := range lines {
		lineNum := block.FirstLine + i
		if !block.AddedLines[lineNum] && len(block.AddedLines) > 0 {
			continue
		}

		if m := disposableFieldRe.FindStringSubmatch(line); len(m) > 2 {
			typeName := m[1]
			fieldName := m[2]

			// Check if field is cleaned up in dispose()
			cleanedUp := false
			if hasDispose {
				cleanupPattern := regexp.MustCompile(
					fmt.Sprintf(`\b%s\??\.(?:dispose|cancel|close)\s*\(`, regexp.QuoteMeta(fieldName)),
				)
				if cleanupPattern.MatchString(disposeBody) {
					cleanedUp = true
				}
			}

			if !cleanedUp {
				key := fmt.Sprintf("%s:%d:%s", block.File, lineNum, fieldName)
				if seen[key] {
					continue
				}
				seen[key] = true

				methodToCall := "dispose"
				if strings.Contains(typeName, "Timer") || strings.Contains(typeName, "StreamSubscription") {
					methodToCall = "cancel"
				}

				msg := fmt.Sprintf(
					"Disposable resource '%s' (%s) allocated in State but not cleaned up in dispose(); causes memory leaks and dangling listeners",
					fieldName, typeName,
				)
				remediation := fmt.Sprintf(
					"Add '%s?.%s();' to the State class's dispose() method.",
					fieldName, methodToCall,
				)

				finding := rulekit.Finding{
					Rule:        "resource-leak-disposable",
					Severity:    "high",
					Category:    "quality",
					File:        block.File,
					Line:        lineNum,
					Message:     msg,
					Remediation: remediation,
					Confidence:  "High",
					Explanation: &model.FindingExplanation{
						RuleRationale:   "StatefulWidget controllers and subscriptions must be released in dispose() to free native resources and prevent leaks.",
						EvidenceSummary: fmt.Sprintf("%s field %s is never released in dispose().", typeName, fieldName),
						EvidenceKind:    "lifecycle-cleanup",
						EvidenceSteps: []model.ExplainedStep{
							{
								StepNumber: 1,
								Kind:       "source",
								Location:   fmt.Sprintf("%s:%d", block.File, lineNum),
								Statement:  fmt.Sprintf("Allocated %s field %s", typeName, fieldName),
							},
							{
								StepNumber: 2,
								Kind:       "sink",
								Statement:  fmt.Sprintf("dispose() method fails to invoke %s.%s()", fieldName, methodToCall),
							},
						},
					},
				}
				findings = append(findings, finding)
			}
		}
	}

	return findings
}
