package review

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/git"
)

const ignoreFileName = ".m3tal-review-ignore"

// ApplyFindingFilters assigns stable fingerprints, drops findings suppressed
// by inline "m3tal-review: ignore" comments or the .m3tal-review-ignore file,
// and applies policy-file per-rule enable/severity overrides. It is safe to
// call per-file (audit) or once with a combined diff (review).
func ApplyFindingFilters(diff string, findings []Finding, repositoryRoot string, workingTree bool) []Finding {
	findings = AssignFindingIDs(findings)

	var policy *reviewPolicy
	if repositoryRoot != "" {
		if p, err := readReviewPolicy(repositoryRoot, workingTree); err == nil {
			policy = &p
		}
	}

	suppressed := inlineSuppressions(diff)
	if repositoryRoot != "" {
		mergeSourceSuppressions(suppressed, findings, repositoryRoot, workingTree)
	}
	var ignorePatterns []ignorePattern
	if repositoryRoot != "" {
		ignorePatterns = readIgnoreFile(repositoryRoot, workingTree)
	}

	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if policy != nil {
			override, ok := policy.Rules[f.Rule]
			if len(policy.Paths) > 0 {
				// Per-path overrides take precedence over global rule defaults.
				// Globs are evaluated in sorted order; keep scanning matching
				// globs until one configures f.Rule so a broad glob like
				// "**/*_test.go" without a rule entry does not shadow "testdata/**".
				globs := make([]string, 0, len(policy.Paths))
				for glob := range policy.Paths {
					globs = append(globs, glob)
				}
				sort.Strings(globs)
				for _, glob := range globs {
					if matchesRepoPath(glob, f.File) {
						if pathOverride, hasRule := policy.Paths[glob][f.Rule]; hasRule {
							override = pathOverride
							ok = true
							break
						}
					}
				}
			}
			if ok {
				if override.Enabled != nil && !*override.Enabled {
					continue
				}
				if validSeverity(override.Severity) && override.Severity != f.Severity {
					// Record the pre-override severity so reports can
					// show the policy adjustment instead of silently
					// diverging from the analyzer/group-computed value
					// and the per-analyzer evidence entries.
					if f.Metadata == nil {
						f.Metadata = make(map[string]string)
					}
					f.Metadata["severity_before_policy"] = f.Severity
					f.Severity = override.Severity
				}
			}
		}
		if isFindingSuppressed(f, suppressed, ignorePatterns) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func findingFingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(f.Rule + "\x1f" + f.File + "\x1f" + strconv.Itoa(f.Line) + "\x1f" + f.Message))
	return hex.EncodeToString(sum[:])[:16]
}

func validSeverity(s string) bool {
	switch s {
	case "info", "low", "medium", "high", "critical":
		return true
	}
	return false
}

// --- inline suppressions -------------------------------------------------

type suppressionRules map[string]bool

type fileSuppressions struct {
	all   bool
	lines map[int]suppressionRules
}

// inlineSuppressions scans added and context diff lines for "m3tal-review: ignore"
// comments. A trailing comment suppresses findings on its own line; a
// comment-only line suppresses findings on the following line. "ignore-file"
// suppresses the whole file.
func inlineSuppressions(diff string) map[string]*fileSuppressions {
	result := make(map[string]*fileSuppressions)
	for _, fd := range ParseDiff(diff) {
		fs := result[fd.Path]
		if fs == nil {
			fs = &fileSuppressions{lines: make(map[int]suppressionRules)}
			result[fd.Path] = fs
		}
		if len(fd.Lines) > 0 {
			for _, dl := range fd.Lines {
				if (dl.Type == "+" || dl.Type == " ") && dl.NewLineNumber > 0 {
					recordInlineSuppressionLine(fs, dl.NewLineNumber, dl.Content)
				}
			}
			continue
		}
		lines := make([]int, 0, len(fd.AddedLines))
		lines = append(lines, fd.AddedLines...)
		sort.Ints(lines)
		for _, line := range lines {
			recordInlineSuppressionLine(fs, line, fd.AddedText[line])
		}
	}
	return result
}

func mergeSourceSuppressions(result map[string]*fileSuppressions, findings []Finding, repositoryRoot string, workingTree bool) {
	seenFiles := make(map[string]bool)
	for _, f := range findings {
		if f.File == "" || seenFiles[f.File] {
			continue
		}
		seenFiles[f.File] = true
		data, err := readRuleSource(repositoryRoot, f.File, workingTree)
		if err != nil || len(data) == 0 {
			continue
		}
		fs := result[f.File]
		if fs == nil {
			fs = &fileSuppressions{lines: make(map[int]suppressionRules)}
			result[f.File] = fs
		}
		for idx, text := range strings.Split(string(data), "\n") {
			recordInlineSuppressionLine(fs, idx+1, strings.TrimRight(text, "\r"))
		}
	}
}

func recordInlineSuppressionLine(fs *fileSuppressions, line int, text string) {
	markerAt, rest, ok := findSuppressionMarker(text)
	if !ok {
		return
	}
	tail := strings.TrimPrefix(rest, "ignore")
	tail = strings.TrimLeft(tail, " \t:")
	if strings.HasPrefix(tail, "-file") {
		fs.all = true
		return
	}
	rules := parseSuppressionRules(tail)
	// Determine whether code precedes the comment on this line.
	target := line
	if commentOnlyLine(text, markerAt) {
		target = line + 1
	}
	entry := fs.lines[target]
	if entry == nil {
		entry = make(suppressionRules)
		fs.lines[target] = entry
	}
	for name := range rules {
		entry[name] = true
	}
	if len(rules) == 0 {
		entry[""] = true // empty key = suppress all rules on this line
	}
}

func findSuppressionMarker(text string) (int, string, bool) {
	if idx := strings.Index(text, "m3tal-review:"); idx >= 0 {
		rest := strings.TrimLeft(text[idx+len("m3tal-review:"):], " \t")
		if strings.HasPrefix(rest, "ignore") {
			return idx, rest, true
		}
	}
	if idx := strings.Index(text, "m3tal-review-ignore"); idx >= 0 {
		rest := text[idx+len("m3tal-review-"):]
		return idx, rest, true
	}
	return -1, "", false
}

// commentOnlyLine reports whether the text before the marker position is
// entirely comment syntax (i.e., the marker sits on its own comment line).
func commentOnlyLine(text string, markerAt int) bool {
	trimmed := strings.TrimSpace(text[:markerAt])
	if trimmed == "" {
		return true
	}
	for _, opener := range []string{"{//", "{/*", "<!--", "//", "/*", "*", "#", "--", ";", "%"} {
		if strings.HasPrefix(trimmed, opener) {
			return true
		}
	}
	return false
}

func parseSuppressionRules(tail string) suppressionRules {
	rules := make(suppressionRules)
	// Stop at a "--" justification or end of comment markers.
	if idx := strings.Index(tail, "--"); idx >= 0 {
		tail = tail[:idx]
	}
	for _, field := range strings.FieldsFunc(tail, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		field = strings.Trim(field, "*/")
		if field == "" {
			continue
		}
		rules[field] = true
	}
	return rules
}

func isFindingSuppressed(f Finding, suppressed map[string]*fileSuppressions, patterns []ignorePattern) bool {
	if fs, ok := suppressed[f.File]; ok {
		if fs.all {
			return true
		}
		if rules, ok := fs.lines[f.Line]; ok {
			if rules[""] || rules[f.Rule] {
				return true
			}
		}
	}
	for _, pattern := range patterns {
		if !matchesRepoPath(pattern.glob, f.File) {
			continue
		}
		if len(pattern.rules) == 0 || pattern.rules[f.Rule] {
			return true
		}
	}
	return false
}

// --- .m3tal-review-ignore -----------------------------------------------

type ignorePattern struct {
	glob  string
	rules map[string]bool
}

func readIgnoreFile(repositoryRoot string, workingTree bool) []ignorePattern {
	file := filepath.Join(repositoryRoot, ignoreFileName)
	if info, err := os.Lstat(file); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	var data []byte
	var err error
	if workingTree {
		data, err = os.ReadFile(file)
	} else {
		data, err = git.StagedFileContent(repositoryRoot, ignoreFileName)
		if err != nil {
			data, err = os.ReadFile(file)
		}
	}
	if err != nil {
		return nil
	}
	var patterns []ignorePattern
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		entry := ignorePattern{glob: fields[0], rules: make(map[string]bool)}
		for _, name := range fields[1:] {
			for _, part := range strings.Split(name, ",") {
				if part != "" {
					entry.rules[part] = true
				}
			}
		}
		patterns = append(patterns, entry)
	}
	return patterns
}

// FilterIgnoredPaths drops paths matched by whole-file entries (lines with no
// rule restriction) in .m3tal-review-ignore so intentionally ignored trees do
// not inflate unanalyzed_files or mark an audit/review incomplete.
func FilterIgnoredPaths(paths []string, repositoryRoot string, workingTree bool) []string {
	if len(paths) == 0 || repositoryRoot == "" {
		return paths
	}
	patterns := readIgnoreFile(repositoryRoot, workingTree)
	if len(patterns) == 0 {
		return paths
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		ignored := false
		for _, pattern := range patterns {
			if len(pattern.rules) == 0 && matchesRepoPath(pattern.glob, p) {
				ignored = true
				break
			}
		}
		if !ignored {
			out = append(out, p)
		}
	}
	return out
}
