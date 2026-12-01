package planning

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// NormalizeFilePatterns returns repository-relative, slash-separated patterns
// with duplicates and empty entries removed. The original slice is not
// modified.
func NormalizeFilePatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		pattern := normalizeFilePattern(raw)
		if pattern == "" || seen[pattern] {
			continue
		}
		seen[pattern] = true
		out = append(out, pattern)
	}
	return sortedFilePatterns(out)
}

// sortedFilePatterns sorts normalized patterns in place.
func sortedFilePatterns(patterns []string) []string {
	sort.Strings(patterns)
	return patterns
}

// ValidateFilePatterns rejects patterns that cannot be resolved relative to a
// repository root. Analyzer file scopes are metadata, not user path input, but
// the same relativitity rule applies: an absolute path, drive-letter path, or
// parent traversal would make routing depend on the host filesystem.
func ValidateFilePatterns(patterns []string) error {
	var problems []string
	for _, raw := range patterns {
		if err := ValidateFilePattern(raw); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("invalid analyzer file patterns:\n  - %s", strings.Join(problems, "\n  - "))
}

// ValidateFilePattern validates one repository-relative file pattern.
func ValidateFilePattern(pattern string) error {
	raw := strings.TrimSpace(filepath.ToSlash(pattern))
	if raw == "" {
		return fmt.Errorf("file pattern is empty")
	}
	if strings.HasPrefix(raw, "/") || path.IsAbs(raw) {
		return fmt.Errorf("file pattern %q must be repository-relative", pattern)
	}
	if hasDrivePrefix(raw) {
		return fmt.Errorf("file pattern %q must not contain a drive letter", pattern)
	}
	for _, segment := range strings.Split(raw, "/") {
		if segment == ".." {
			return fmt.Errorf("file pattern %q must not contain parent traversal", pattern)
		}
	}
	if normalizeFilePattern(raw) == "." {
		return fmt.Errorf("file pattern %q does not name a file scope", pattern)
	}
	// path.Match reports malformed character classes and escapes. It accepts
	// the ** segment used by MatchFilePattern as an ordinary wildcard.
	if _, err := path.Match(raw, "file"); err != nil {
		return fmt.Errorf("file pattern %q is malformed: %w", pattern, err)
	}
	return nil
}

// MatchFilePattern reports whether a repository-relative path matches a
// declared file pattern. Patterns are slash-separated and support the usual
// path.Match wildcards plus ** for zero or more path segments:
//
//	Dockerfile            matches Dockerfile and nested Dockerfile names
//	**/*.tf               matches main.tf and infra/main.tf
//	.github/workflows/**  matches workflows at any depth
//
// A pattern without a slash also matches a file's base name, matching the
// existing plugin/app routing convention.
func MatchFilePattern(pattern, filePath string) bool {
	pattern = normalizeFilePattern(pattern)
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
	return matchFileSegments(strings.Split(pattern, "/"), strings.Split(filePath, "/"))
}

// MatchAnyFilePattern reports whether any pattern matches filePath.
func MatchAnyFilePattern(patterns []string, filePath string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		return MatchFilePattern(pattern, filePath)
	})
}

// PathWithinRoots reports whether filePath is at or below any root. The
// repository root ("." or "") contains every path.
func PathWithinRoots(filePath string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		return root == "." || root == "" ||
			filePath == root || strings.HasPrefix(filePath, root+"/")
	})
}

func matchFileSegments(pattern, filePath []string) bool {
	if len(pattern) == 0 {
		return len(filePath) == 0
	}
	if pattern[0] == "**" {
		// ** consumes zero or more complete path segments.
		if matchFileSegments(pattern[1:], filePath) {
			return true
		}
		return len(filePath) > 0 && matchFileSegments(pattern, filePath[1:])
	}
	if len(filePath) == 0 {
		return false
	}
	if ok, _ := path.Match(pattern[0], filePath[0]); !ok {
		return false
	}
	return matchFileSegments(pattern[1:], filePath[1:])
}

func normalizeFilePattern(pattern string) string {
	pattern = strings.TrimSpace(filepath.ToSlash(pattern))
	pattern = strings.TrimPrefix(pattern, "./")
	if pattern == "" {
		return ""
	}
	return path.Clean(pattern)
}

func normalizeFilePath(filePath string) string {
	filePath = strings.TrimSpace(filepath.ToSlash(filePath))
	filePath = strings.TrimPrefix(filePath, "./")
	if filePath == "" {
		return ""
	}
	return path.Clean(filePath)
}

func hasDrivePrefix(value string) bool {
	return len(value) >= 2 && value[0] != '/' && value[1] == ':'
}
