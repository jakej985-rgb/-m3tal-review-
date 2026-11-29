package ci

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// ActionsScriptInjectionRule flags ${{ github.event.* }} interpolations that
// land in executable workflow contexts — `run:` and `script:` (github-script)
// steps, including block-scalar bodies. Interpolations in structural YAML
// keys (ref:, with: inputs, if:, env:, names) are data, not shell, and are
// not flagged.
type ActionsScriptInjectionRule struct {
	rulekit.Runtime
}

func (ActionsScriptInjectionRule) Name() string { return "actions-script-injection" }

var (
	workflowFileRe = regexp.MustCompile(`(?:^|/)(?:\.github/workflows/.*\.ya?ml|action\.ya?ml|\.github/actions/.*/action\.ya?ml)$`)
	eventInterpRe  = regexp.MustCompile(`\$\{\{\s*(?:github\.(?:event\.[^}]+|head_ref)|inputs\.[^}]+)\s*\}\}`)
	// execKeyRe matches `run:` or `script:` step keys at any indent, with an
	// optional leading `- ` list marker.
	execKeyRe = regexp.MustCompile(`^(\s*)(?:-\s*)?(run|script)\s*:`)
	// blockScalarRe matches YAML block scalar indicators (| or > with
	// optional chomping/indent modifiers) after the key.
	blockScalarRe = regexp.MustCompile(`^\s*[|>][+-]?\d*\s*$|^\s*[|>][+-]?[1-9]?\s`)
	// attackerContextRe marks event data an attacker can author (issue/PR/
	// comment bodies, head refs, commit messages): those stay high severity.
	// Dispatch inputs, event names, and SHAs require write access: medium.
	attackerContextRe = regexp.MustCompile(`github\.event\.(?:issue|comment|review|discussion|pull_request|head_commit|commits|pages)|github\.head_ref`)
)

func (r ActionsScriptInjectionRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r ActionsScriptInjectionRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)
	const message = "Event data interpolated into workflow; risk of script injection"
	const remediation = "Pass event data through environment variables instead of interpolating ${{ }} into run scripts."

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !workflowFileRe.MatchString(block.File) {
			continue
		}
		lines := strings.Split(block.Text, "\n")
		// execIndent tracks the indent of the currently open run:/script:
		// block-scalar key; -1 means no executable block is open.
		execIndent := -1
		for i, line := range lines {
			lineNum := block.FirstLine + i
			trimmed := strings.TrimSpace(line)
			indent := len(line) - len(strings.TrimLeft(line, " \t"))

			if execKeyRe.MatchString(line) {
				// A run:/script: key opens an executable context: the rest of
				// this line (inline value) plus any block-scalar body.
				keyIndent := indent
				if m := execKeyRe.FindStringSubmatchIndex(line); m != nil {
					// Column of the run/script key itself, after any `- `
					// list marker: sibling step keys (env:, with:) sit at
					// this column and must close the block.
					keyIndent = m[4]
				}
				afterColon := line[strings.Index(line, ":")+1:]
				isBlock := blockScalarRe.MatchString(strings.TrimSpace(afterColon)) ||
					strings.TrimSpace(afterColon) == ""
				if isBlock {
					execIndent = keyIndent
				} else {
					execIndent = -1
				}
				// Inline values on the key line are executable too.
				if eventInterpRe.MatchString(line) && block.AddedLines[lineNum] {
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, r.finding(block.File, lineNum, line, message, remediation))
					}
				}
				continue
			}

			// Inside a block scalar: deeper-indented lines are script body.
			// Dedent to the key's level (or shallower) closes the block;
			// blank lines don't affect indentation state.
			if execIndent >= 0 {
				if trimmed == "" {
					// Blank line inside block: still potentially script.
					continue
				}
				if indent <= execIndent {
					execIndent = -1
				} else if eventInterpRe.MatchString(line) && block.AddedLines[lineNum] {
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, r.finding(block.File, lineNum, line, message, remediation))
					}
					continue
				}
			}
		}
	}
	return findings
}

func (r ActionsScriptInjectionRule) finding(file string, line int, text, message, remediation string) rulekit.Finding {
	severity := "medium"
	if attackerContextRe.MatchString(text) {
		severity = "high"
	}
	return rulekit.Finding{
		Rule:        "actions-script-injection",
		Severity:    severity,
		File:        file,
		Line:        line,
		Message:     message,
		Remediation: remediation,
	}
}
