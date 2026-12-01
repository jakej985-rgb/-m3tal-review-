package planning

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/pathspec"
)

// NormalizeFilePatterns returns repository-relative, slash-separated patterns
// with duplicates and empty entries removed. The original slice is not
// modified.
func NormalizeFilePatterns(patterns []string) []string {
	return pathspec.NormalizePatterns(patterns)
}

// ValidateFilePatterns rejects patterns that cannot be resolved relative to a
// repository root. Analyzer file scopes are metadata, not user path input, but
// the same relativitity rule applies: an absolute path, drive-letter path,
// UNC path, or parent traversal would make routing depend on the host
// filesystem.
func ValidateFilePatterns(patterns []string) error {
	var problems []string
	for _, raw := range patterns {
		if err := pathspec.Validate(raw); err != nil {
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
	return pathspec.Validate(pattern)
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
	return pathspec.Match(pattern, filePath)
}

// MatchAnyFilePattern reports whether any pattern matches filePath.
func MatchAnyFilePattern(patterns []string, filePath string) bool {
	return pathspec.MatchAny(patterns, filePath)
}

// PathWithinRoots reports whether filePath is at or below any root. The
// repository root ("." or "") contains every path.
func PathWithinRoots(filePath string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		return root == "." || root == "" ||
			filePath == root || strings.HasPrefix(filePath, root+"/")
	})
}
