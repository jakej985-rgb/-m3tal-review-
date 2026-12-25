package rulekit

import (
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// DartSourceFileRe matches Dart, TypeScript, and JavaScript source extensions.
var DartSourceFileRe = regexp.MustCompile(`\.(?:dart|ts|js)$`)

func ExtIs(ext string, values ...string) bool {
	for _, value := range values {
		if ext == value {
			return true
		}
	}
	return false
}

func LineAtOffset(firstLine int, source string, offset int) int {
	if offset < 0 {
		offset = 0
	}
	if offset > len(source) {
		offset = len(source)
	}
	return firstLine + strings.Count(source[:offset], "\n")
}

func MatchTouchesAdded(block SourceBlock, source string, start, end int) bool {
	first := LineAtOffset(block.FirstLine, source, start)
	last := LineAtOffset(block.FirstLine, source, end)
	for line := first; line <= last; line++ {
		if block.AddedLines[line] {
			return true
		}
	}
	return false
}

func DecrementDepth(depth *int) bool {
	if *depth <= 0 {
		return false
	}
	*depth = *depth - 1
	return true
}

// IsTestOrFixtureFile reports whether the path is a test file, test suite,
// test data, or fixture.
func IsTestOrFixtureFile(file string) bool {
	base := strings.ToLower(path.Base(file))
	slashPath := "/" + strings.TrimPrefix(filepath.ToSlash(file), "/")
	lower := strings.ToLower(slashPath)
	for _, seg := range []string{"/testdata/", "/tests/", "/test/", "/fixtures/", "/fixture/", "/specs/", "/spec/", "/__tests__/"} {
		if strings.Contains(lower, seg) {
			return true
		}
	}
	if strings.HasPrefix(base, "test_") && (strings.HasSuffix(base, ".py") || strings.HasSuffix(base, ".pyc")) {
		return true
	}
	for _, suffix := range []string{
		"_test.go", "_test.py", "_test.rb", "_test.java", "_test.kt",
		"_test.rs", "_test.c", "_test.cpp", "_test.cc", "_test.dart",
		"_test.js", "_test.ts", "_test.jsx", "_test.tsx", "_test.mjs", "_test.cjs",
		".test.js", ".test.ts", ".test.jsx", ".test.tsx", ".test.mjs", ".test.cjs",
		".spec.js", ".spec.ts", ".spec.jsx", ".spec.tsx", ".spec.mjs", ".spec.cjs",
		"_tests.java", "_tests.kt", "_tests.cs",
	} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// IsTestFile reports whether path looks like a unit/integration test file across supported languages.
func IsTestFile(filePath string) bool {
	if IsTestOrFixtureFile(filePath) {
		return true
	}
	slashPath := filepath.ToSlash(filePath)
	base := path.Base(slashPath)
	lowerBase := strings.ToLower(base)
	for _, suffix := range []string{
		"_test.dart", ".test.mjs", ".test.cjs", ".spec.mjs", ".spec.cjs",
		"_tests.java", "_tests.kt", "_tests.cs",
	} {
		if strings.HasSuffix(lowerBase, suffix) {
			return true
		}
	}
	// JVM / C# CamelCase convention (*Test.java, *Tests.java, *Test.kt, *Tests.kt):
	// require capital 'T' (or exact "test.java"/"test.kt") so lowercase words like
	// "contest.java" or "backtest.kt" are never misclassified as test files.
	for _, ext := range []string{".java", ".kt"} {
		if lowerBase == "test"+ext || lowerBase == "tests"+ext ||
			strings.HasSuffix(base, "Test"+ext) || strings.HasSuffix(base, "Tests"+ext) {
			return true
		}
	}
	for _, ext := range []string{".js", ".ts", ".jsx", ".tsx"} {
		if lowerBase == "test"+ext || lowerBase == "tests"+ext || strings.HasSuffix(lowerBase, "_test"+ext) {
			return true
		}
	}
	return false
}

// FindMatchingBrace returns the byte index of the '}' matching the '{' at openIdx, or -1.
func FindMatchingBrace(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	depth := 0
	inString := false
	var quoteChar rune

	for i, r := range s[openIdx:] {
		actualIdx := openIdx + i
		if inString {
			if r == quoteChar && (i == 0 || s[actualIdx-1] != '\\') {
				inString = false
			}
			continue
		}
		if r == '"' || r == '\'' {
			inString = true
			quoteChar = r
			continue
		}
		if r == '{' {
			depth++
		} else if r == '}' {
			depth--
			if depth == 0 {
				return actualIdx
			}
		}
	}
	return -1
}

// UnifiedDiff constructs a minimal unified diff adding all lines of source for file.
func UnifiedDiff(file, source string) string {
	var b strings.Builder
	b.WriteString("diff --git a/" + file + " b/" + file + "\n--- a/" + file + "\n+++ b/" + file + "\n")
	b.WriteString("@@ -0,0 +1," + strconv.Itoa(strings.Count(source, "\n")+1) + " @@\n")
	for _, line := range strings.Split(strings.TrimSuffix(source, "\n"), "\n") {
		b.WriteString("+" + line + "\n")
	}
	return b.String()
}

// FindIfBlockEnd scans forward from ifLine to find the closing brace of the block.
func FindIfBlockEnd(lines []string, ifLine int) int {
	depth := 0
	foundOpen := false
	for k := ifLine; k < len(lines); k++ {
		for _, ch := range lines[k] {
			if ch == '{' {
				depth++
				foundOpen = true
			} else if ch == '}' {
				depth--
				if foundOpen && depth <= 0 {
					return k
				}
			}
		}
	}
	return ifLine
}

// IsIdentOrDot reports whether ch is an identifier character or dot.
func IsIdentOrDot(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '.'
}

// UpdateBraceDepth updates reverse-scan brace depth across clean.
func UpdateBraceDepth(clean string, depth *int) {
	for c := len(clean) - 1; c >= 0; c-- {
		if clean[c] == '}' {
			*depth++
		} else if clean[c] == '{' {
			*depth--
		}
	}
}

// StripStringsAndComments strips string literals and comments from line while preserving template interpolations.
func StripStringsAndComments(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inString := false
	var stringChar byte

	for i := 0; i < len(line); i++ {
		if !inString && line[i] == '`' {
			i = keepTemplateInterpolations(line, i, &b)
			continue
		}
		if nextI, ok := ScanStringLiteral(line, i, &inString, &stringChar); ok {
			i = nextI
			continue
		}
		ch := line[i]
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			end := strings.Index(line[i+2:], "*/")
			if end != -1 {
				i = i + 2 + end + 1
				continue
			}
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func keepTemplateInterpolations(line string, open int, b *strings.Builder) int {
	i := open + 1
	for i < len(line) {
		switch {
		case line[i] == '\\':
			i += 2
			continue
		case line[i] == '`':
			b.WriteByte(' ')
			return i
		case line[i] == '$' && i+1 < len(line) && line[i+1] == '{':
			end := findInterpolationEnd(line, i+2)
			b.WriteByte(' ')
			b.WriteString(StripStringsAndComments(line[i+2 : end]))
			b.WriteByte(' ')
			i = end + 1
			continue
		}
		i++
	}
	return len(line)
}

func findInterpolationEnd(line string, from int) int {
	depth := 1
	inString := false
	var stringChar byte
	for j := from; j < len(line); j++ {
		if nextJ, ok := ScanStringLiteral(line, j, &inString, &stringChar); ok {
			j = nextJ
			continue
		}
		if line[j] == '/' && j+1 < len(line) && line[j+1] == '*' {
			if end := strings.Index(line[j+2:], "*/"); end != -1 {
				j = j + 2 + end + 1
				continue
			}
			return len(line)
		}
		switch line[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return len(line)
}
