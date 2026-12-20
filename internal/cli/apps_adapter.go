package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/git"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func shouldRunApps(repoRoot string, options reviewOptions) bool {
	return shouldRunAppsConfig(repoRoot, options.NoApps, options.Apps, options.AppPaths)
}

func shouldRunAppsAudit(repoRoot string, options auditOptions) bool {
	return shouldRunAppsConfig(repoRoot, options.NoApps, options.Apps, options.AppPaths)
}

func shouldRunAppsConfig(repoRoot string, noApps, forceApps bool, appPaths []string) bool {
	if noApps {
		return false
	}
	if forceApps || len(appPaths) > 0 {
		return true
	}
	discovered, _, err := apps.Discover(context.Background(), apps.RunConfig{Root: repoRoot})
	return err == nil && len(discovered) > 0
}

func normalizeGitFileStatus(status string) string {
	s := strings.TrimSpace(status)
	switch {
	case s == "" || s == "M" || s == "modified":
		return "modified"
	case s == "A" || s == "added":
		return "added"
	case s == "D" || s == "deleted":
		return "deleted"
	case strings.HasPrefix(s, "R") || s == "renamed":
		return "renamed"
	default:
		return "modified"
	}
}

// readContainedAppFile safely reads a regular UTF-8/non-NUL file inside repoRoot
// within protocol.MaxFileBytes, rejecting symlink escapes and oversized blobs.
func readContainedAppFile(repoRoot, rel string) (string, bool) {
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		resolvedRoot = repoRoot
	}
	fullPath := filepath.Join(repoRoot, filepath.FromSlash(rel))
	target, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		return "", false
	}
	relResolved, err := filepath.Rel(resolvedRoot, target)
	if err != nil || !filepath.IsLocal(relResolved) {
		return "", false
	}
	info, err := os.Stat(target)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > protocol.MaxFileBytes {
		return "", false
	}
	data, err := os.ReadFile(target)
	if err != nil || int64(len(data)) > protocol.MaxFileBytes || strings.IndexByte(string(data), 0) >= 0 {
		return "", false
	}
	return string(data), true
}

func runAppsForReview(repoRoot string, options reviewOptions, diff string, stagedFiles []string, statuses map[string]string) ([]review.Finding, []string, []review.CheckResult, []review.AppRun, map[string]bool, bool, error) {
	addedByFile := make(map[string][]int)
	for _, fd := range review.ParseDiff(diff) {
		addedByFile[fd.Path] = fd.AddedLines
	}

	files := make([]protocol.File, 0, len(stagedFiles))
	var preUnanalyzed []string
	useWorktree := options.Base != "" || options.Unstaged
	missingRemoteContent := false
	for _, rel := range stagedFiles {
		status := normalizeGitFileStatus(statuses[rel])
		if status == "deleted" {
			continue
		}
		added := addedByFile[rel]
		if len(added) == 0 {
			continue
		}
		var content string
		if options.FileContents != nil {
			data, ok := options.FileContents[rel]
			if !ok {
				missingRemoteContent = true
				continue
			}
			if int64(len(data)) > protocol.MaxFileBytes || strings.IndexByte(string(data), 0) >= 0 {
				preUnanalyzed = append(preUnanalyzed, rel)
				continue
			}
			content = string(data)
		} else if useWorktree {
			c, ok := readContainedAppFile(repoRoot, rel)
			if !ok {
				preUnanalyzed = append(preUnanalyzed, rel)
				continue
			}
			content = c
		} else {
			c, err := git.StagedFileContent(repoRoot, rel)
			if err != nil || int64(len(c)) > protocol.MaxFileBytes || strings.IndexByte(string(c), 0) >= 0 {
				preUnanalyzed = append(preUnanalyzed, rel)
				continue
			}
			content = string(c)
		}
		files = append(files, protocol.File{
			Path:       rel,
			Status:     status,
			AddedLines: added,
			Content:    content,
		})
	}

	rep, err := apps.Run(context.Background(), apps.RunConfig{
		Root:     repoRoot,
		Scope:    "staged",
		Mode:     "review",
		AppPaths: options.AppPaths,
		Timeout:  options.AppTimeout,
	}, files)
	if err != nil {
		return nil, nil, nil, nil, nil, true, err
	}

	outFindings, checks, appRuns, unanalyzed, incomplete := collectAppOutputs(rep, options.Only, options.Skip, addedByFile)
	unanalyzed = append(preUnanalyzed, unanalyzed...)
	return outFindings, unanalyzed, checks, appRuns, rep.RoutedFiles, incomplete || missingRemoteContent, nil
}

func collectAppOutputs(rep apps.RunReport, only, skip []string, addedByFile map[string][]int) ([]review.Finding, []review.CheckResult, []review.AppRun, []string, bool) {
	var addedSets map[string]map[int]bool
	if len(addedByFile) > 0 {
		addedSets = make(map[string]map[int]bool, len(addedByFile))
		for p, lines := range addedByFile {
			s := make(map[int]bool, len(lines))
			for _, l := range lines {
				s[l] = true
			}
			addedSets[p] = s
		}
	}
	var outFindings []review.Finding
	if len(rep.Apps) > 0 {
		for _, ar := range rep.Apps {
			if ar.Status != "ok" {
				continue
			}
			for _, f := range ar.Output.Findings {
				if !ruleAllowed(only, skip, f.Rule) {
					continue
				}
				if addedSets != nil && f.Line > 0 {
					if s, ok := addedSets[f.File]; ok && len(s) > 0 && !s[f.Line] {
						continue
					}
				}
				rf := protocolToReviewFinding(f)
				if ar.App.Name != "" {
					rf.Analyzers = []string{ar.App.Name}
				}
				outFindings = append(outFindings, rf)
			}
		}
	} else {
		for _, f := range rep.Findings {
			if !ruleAllowed(only, skip, f.Rule) {
				continue
			}
			if addedSets != nil && f.Line > 0 {
				if s, ok := addedSets[f.File]; ok && len(s) > 0 && !s[f.Line] {
					continue
				}
			}
			outFindings = append(outFindings, protocolToReviewFinding(f))
		}
	}

	unanalyzed := append([]string(nil), rep.UnanalyzedFiles...)
	incomplete := rep.ExitCode >= protocol.ExitError || len(rep.MissingClaims) > 0

	var checks []review.CheckResult
	for _, mc := range rep.MissingClaims {
		checks = append(checks, review.CheckResult{
			Name:    "app:" + mc.App,
			Status:  "failed",
			Message: mc.String(),
		})
	}
	var appRuns []review.AppRun
	for _, ar := range rep.Apps {
		status := "passed"
		msg := fmt.Sprintf("%s %s (%d findings)", ar.App.Name, ar.App.Version, len(ar.Output.Findings))
		errText := ""
		if ar.Status != "ok" {
			status = "failed"
			incomplete = true
			if ar.Err != nil {
				errText = ar.Err.Error()
			}
			if tail := strings.TrimSpace(ar.StderrTail); tail != "" {
				if errText != "" {
					errText += ": " + tail
				} else {
					errText = tail
				}
			}
			msg = fmt.Sprintf("%s failed: %s", ar.App.Name, errText)
			fmt.Fprintln(os.Stderr, msg)
		} else {
			for _, d := range ar.Output.Diagnostics {
				if strings.EqualFold(d.Level, "error") {
					status = "failed"
					incomplete = true
					if errText == "" {
						errText = d.Message
					}
					msg = fmt.Sprintf("%s incomplete: %s", ar.App.Name, d.Message)
					fmt.Fprintln(os.Stderr, msg)
					break
				}
			}
		}
		checks = append(checks, review.CheckResult{
			Name:    "app:" + ar.App.Name,
			Status:  status,
			Message: msg,
		})
		appRuns = append(appRuns, review.AppRun{
			Name:       ar.App.Name,
			Version:    ar.App.Version,
			Status:     ar.Status,
			ExitCode:   ar.ExitCode,
			DurationMs: ar.Duration.Milliseconds(),
			Files:      ar.Output.Stats.Files,
			Rules:      ar.Output.Stats.Rules,
			Findings:   len(ar.Output.Findings),
			Error:      errText,
		})
	}
	return outFindings, checks, appRuns, unanalyzed, incomplete
}

func stripRoutedFilesFromDiff(diff string, routed map[string]bool) string {
	if len(routed) == 0 || diff == "" {
		return diff
	}
	const marker = "diff --git "
	var out strings.Builder
	rest := diff
	for {
		idx := strings.Index(rest, marker)
		if idx < 0 {
			out.WriteString(rest)
			break
		}
		out.WriteString(rest[:idx])
		rest = rest[idx:]
		next := strings.Index(rest[len(marker):], marker)
		var chunk string
		if next < 0 {
			chunk = rest
			rest = ""
		} else {
			end := len(marker) + next
			chunk = rest[:end]
			rest = rest[end:]
		}
		if !routed[diffChunkPath(chunk)] {
			out.WriteString(chunk)
		}
		if rest == "" {
			break
		}
	}
	return out.String()
}

func diffChunkPath(chunk string) string {
	firstLine, _, _ := strings.Cut(chunk, "\n")
	if idx := strings.LastIndex(firstLine, " b/"); idx >= 0 {
		return strings.TrimSpace(firstLine[idx+3:])
	}
	return ""
}

func protocolToReviewFinding(f protocol.Finding) review.Finding {
	var analyzers []string
	if prefix, _, ok := strings.Cut(f.Rule, "/"); ok && prefix != "" {
		switch prefix {
		case "py":
			analyzers = []string{"review-python"}
		default:
			analyzers = []string{"review-" + prefix}
		}
	}
	return review.Finding{
		Rule:        f.Rule,
		Category:    f.Category,
		Severity:    f.Severity,
		Confidence:  f.Confidence,
		File:        f.File,
		Line:        f.Line,
		Message:     f.Message,
		Remediation: f.Remediation,
		Signature:   f.Fingerprint,
		Snippet:     f.Evidence,
		Analyzers:   analyzers,
	}
}

func runAppsForAudit(repoRoot string, options auditOptions, reviewedFiles []string) ([]review.Finding, []string, []review.CheckResult, []review.AppRun, bool, error) {
	files := make([]protocol.File, 0, len(reviewedFiles))
	for _, rel := range reviewedFiles {
		content, ok := readContainedAppFile(repoRoot, rel)
		if !ok {
			continue
		}
		files = append(files, protocol.File{
			Path:    rel,
			Status:  "modified",
			Content: content,
		})
	}

	rep, err := apps.Run(context.Background(), apps.RunConfig{
		Root:     repoRoot,
		Scope:    "working-tree",
		Mode:     "audit",
		AppPaths: options.AppPaths,
		Timeout:  options.AppTimeout,
	}, files)
	if err != nil {
		return nil, nil, nil, nil, true, err
	}

	outFindings, checks, appRuns, unanalyzed, incomplete := collectAppOutputs(rep, options.Only, options.Skip, nil)
	return outFindings, unanalyzed, checks, appRuns, incomplete, nil
}

func normalizeRuleForDedupe(rule string) string {
	r := strings.ToLower(strings.TrimSpace(rule))
	if idx := strings.LastIndex(r, "/"); idx >= 0 {
		r = r[idx+1:]
	}
	switch r {
	case "eval-injection", "dangerous-eval", "eval-exec", "eval-var":
		return "eval-call"
	case "tls-verification", "insecure-tls-verification", "insecure-tls":
		return "tls-insecure-skip-verify"
	case "hardcoded-credentials", "hardcoded-secret", "exposed-secret", "high-entropy-secret", "secret-material", "env-secret-committed":
		return "hardcoded-credential"
	case "sql-injection", "sql-string-concat", "sql-fstring":
		return "sql-injection"
	case "command-injection", "risky-shell-execution", "exec-command-var", "subprocess-shell-true", "child-process-exec", "command-exec":
		return "command-injection"
	case "unsafe-deserialization", "insecure-deserialization", "jvm-insecure-deserialization":
		return "unsafe-deserialization"
	case "cross-site-scripting", "dom-xss", "xss-extra-sinks":
		return "cross-site-scripting"
	case "ssrf", "ssrf-unvalidated-url":
		return "ssrf"
	case "iac-exposure", "iac-public-cidr":
		return "iac-exposure"
	case "dockerfile-remote-add", "docker-remote-add":
		return "dockerfile-remote-add"
	case "dockerfile-user", "docker-root-user":
		return "dockerfile-user"
	case "unpinned-image", "docker-latest-tag":
		return "unpinned-image"
	case "actions-script-injection", "gha-script-injection":
		return "actions-script-injection"
	case "actions-write-all-permissions", "actions-write-all":
		return "actions-write-all"
	case "unpinned-action", "actions-unpinned-uses":
		return "unpinned-action"
	case "jvm-coroutine-leak", "coroutine-global-scope":
		return "jvm-coroutine-leak"
	case "debug-leftover", "print-in-prod":
		return "debug-leftover"
	case "unmounted-async-gap", "async-build-context":
		return "async-build-context"
	}
	return r
}

func codeSlopOverlapSlug(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "discarded with blank identifier"):
		return "ignored-error"
	case strings.Contains(lower, "unchecked type assertion"):
		return "unchecked-type-assert"
	case strings.Contains(lower, "defer inside a loop"):
		return "defer-in-loop"
	case strings.Contains(lower, "else branch after a terminating statement"):
		return "else-after-return"
	case strings.Contains(lower, "returns boolean literals"):
		return "bool-if-return"
	case strings.Contains(lower, "redundant boolean comparison"):
		return "redundant-bool-compare"
	case strings.Contains(lower, "nesting depth"):
		return "deep-nesting"
	case strings.Contains(lower, "empty catch") || strings.Contains(lower, "swallowed exception"):
		return "empty-catch"
	case strings.Contains(lower, "empty branch") || strings.Contains(lower, "empty if"):
		return "empty-branch"
	case strings.Contains(lower, "debug leftover"):
		return "debug-leftover"
	case strings.Contains(lower, "fmt.print"):
		return "fmt-print-in-lib"
	case strings.Contains(lower, "console.log"):
		return "console-log"
	case strings.Contains(lower, "todo") || strings.Contains(lower, "fixme"):
		return "todo-without-issue"
	}
	return ""
}

func dedupeAppAndLegacyFindings(legacyFindings, appFindings []review.Finding) []review.Finding {
	if len(appFindings) == 0 {
		return legacyFindings
	}
	type overlapKey struct {
		file string
		line int
		rule string
	}
	seen := make(map[overlapKey]bool, len(appFindings)*2)
	for _, f := range appFindings {
		norm := normalizeRuleForDedupe(f.Rule)
		seen[overlapKey{
			file: f.File,
			line: f.Line,
			rule: norm,
		}] = true
		if norm == "redundant-boolean" {
			seen[overlapKey{file: f.File, line: f.Line, rule: "redundant-bool-compare"}] = true
		}
	}
	out := make([]review.Finding, 0, len(legacyFindings)+len(appFindings))
	for _, f := range legacyFindings {
		if f.Rule == "code-slop" {
			if slug := codeSlopOverlapSlug(f.Message); slug != "" {
				if seen[overlapKey{file: f.File, line: f.Line, rule: slug}] {
					continue
				}
			}
		}
		k := overlapKey{
			file: f.File,
			line: f.Line,
			rule: normalizeRuleForDedupe(f.Rule),
		}
		if seen[k] {
			continue
		}
		out = append(out, f)
	}
	return append(out, appFindings...)
}

func appCacheSalt(repoRoot string, appPaths []string) string {
	discovered, _, err := apps.Discover(context.Background(), apps.RunConfig{
		Root:     repoRoot,
		AppPaths: appPaths,
	})
	if err != nil || len(discovered) == 0 {
		return ""
	}
	var b strings.Builder
	for _, a := range discovered {
		b.WriteString(a.Name)
		b.WriteByte('@')
		b.WriteString(a.Version)
		b.WriteByte(':')
		for _, r := range a.Rules {
			b.WriteString(r.ID)
			b.WriteByte(',')
		}
		b.WriteByte(';')
	}
	return b.String()
}
