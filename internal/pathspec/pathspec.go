// Package pathspec provides the repository-relative pattern rules shared by
// language overrides, scanner excludes, and analyzer file scopes. Patterns are
// slash-normalized, may not be absolute, drive-qualified, UNC, or contain a
// parent traversal, and support the usual path.Match wildcards plus ** for zero
// or more complete path segments.
package pathspec

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// Normalize returns a repository-relative, slash-separated pattern. It does
// not validate the pattern; callers that accept user input must use Validate
// first.
func Normalize(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	pattern = strings.ReplaceAll(pattern, `\`, "/")
	pattern = strings.TrimPrefix(pattern, "./")
	if pattern == "" {
		return ""
	}
	return path.Clean(pattern)
}

// NormalizePatterns normalizes, deduplicates, and sorts patterns.
func NormalizePatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		pattern := Normalize(raw)
		if pattern == "" || seen[pattern] {
			continue
		}
		seen[pattern] = true
		out = append(out, pattern)
	}
	sort.Strings(out)
	return out
}

// Validate rejects patterns that cannot be resolved safely relative to a
// repository root.
func Validate(pattern string) error {
	raw := strings.TrimSpace(pattern)
	if raw == "" {
		return fmt.Errorf("pattern is empty")
	}
	slash := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(slash, "//") {
		return fmt.Errorf("pattern %q must not be a UNC path", pattern)
	}
	if strings.HasPrefix(slash, "/") || path.IsAbs(slash) {
		return fmt.Errorf("pattern %q must be repository-relative", pattern)
	}
	if hasDrivePrefix(slash) {
		return fmt.Errorf("pattern %q must not contain a drive letter", pattern)
	}
	for _, segment := range strings.Split(slash, "/") {
		if segment == ".." {
			return fmt.Errorf("pattern %q must not contain parent traversal", pattern)
		}
	}
	normalized := Normalize(slash)
	if normalized == "." {
		return fmt.Errorf("pattern %q does not name a file scope", pattern)
	}
	// path.Match reports malformed character classes and escapes. It accepts
	// ** as an ordinary wildcard; Match handles the recursive form.
	if _, err := path.Match(normalized, "file"); err != nil {
		return fmt.Errorf("pattern %q is malformed: %w", pattern, err)
	}
	return nil
}

// ValidatePatterns validates every pattern and returns one sorted, actionable
// error naming every bad pattern.
func ValidatePatterns(patterns []string, label string) error {
	var problems []string
	for _, pattern := range patterns {
		if err := Validate(pattern); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("invalid %s:\n  - %s", label, strings.Join(problems, "\n  - "))
}

// Match reports whether a repository-relative path matches a pattern. A
// pattern without a slash also matches a file's base name, preserving the
// existing override and scanner convention. Unsafe patterns never match.
func Match(pattern, filePath string) bool {
	if Validate(pattern) != nil {
		return false
	}
	pattern = Normalize(pattern)
	filePath = normalizeFilePath(filePath)
	if pattern == "" || filePath == "" {
		return false
	}
	if pattern == filePath {
		return true
	}
	if ok, _ := path.Match(pattern, filePath); ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(filePath)); ok {
			return true
		}
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(filePath, "/"))
}

// MatchAny reports whether any pattern matches filePath.
func MatchAny(patterns []string, filePath string) bool {
	for _, pattern := range patterns {
		if Match(pattern, filePath) {
			return true
		}
	}
	return false
}

func normalizeFilePath(filePath string) string {
	filePath = strings.TrimSpace(filePath)
	filePath = strings.ReplaceAll(filePath, `\`, "/")
	filePath = strings.TrimPrefix(filePath, "./")
	if filePath == "" {
		return ""
	}
	return path.Clean(filePath)
}

func matchSegments(pattern, filePath []string) bool {
	if len(pattern) == 0 {
		return len(filePath) == 0
	}
	if pattern[0] == "**" {
		// ** consumes zero or more complete path segments.
		if matchSegments(pattern[1:], filePath) {
			return true
		}
		return len(filePath) > 0 && matchSegments(pattern, filePath[1:])
	}
	if len(filePath) == 0 {
		return false
	}
	if ok, _ := path.Match(pattern[0], filePath[0]); !ok {
		return false
	}
	return matchSegments(pattern[1:], filePath[1:])
}

func hasDrivePrefix(value string) bool {
	return len(value) >= 2 && value[0] != '/' && value[1] == ':'
}
