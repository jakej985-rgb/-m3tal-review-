package rulekit

import (
	"path"
	"strings"
	"sync"
)

// SourceCodeMask marks code bytes while blanking comments and quoted literals.
// Newlines and byte offsets remain unchanged so matches map back to diff lines.
func SourceCodeMask(file, source string) []bool {
	mask := make([]bool, len(source))
	ext := strings.ToLower(path.Ext(file))
	python := ExtIs(ext, ".py")
	php := ExtIs(ext, ".php", ".phtml")
	hashComments := python || php || ExtIs(
		ext, ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env",
		".rb", ".rake", ".pl", ".pm", ".ex", ".exs", ".r", ".jl", ".nim", ".cr", ".tf", ".hcl", ".graphql", ".gql",
		".fish",
	)
	lineComment, blockComment := false, false
	var quote byte
	triple := false
	for i := 0; i < len(source); i++ {
		c := source[i]
		if c == '\n' {
			mask[i] = true
			lineComment = false
			continue
		}
		if lineComment {
			continue
		}
		if blockComment {
			if c == '*' && i+1 < len(source) && source[i+1] == '/' {
				i++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			if triple && i+2 < len(source) && source[i] == quote && source[i+1] == quote && source[i+2] == quote {
				i += 2
				quote = 0
				triple = false
				continue
			}
			if !triple && c == '\\' {
				i++
				continue
			}
			if !triple && c == quote {
				quote = 0
			}
			continue
		}
		if c == '/' && i+1 < len(source) {
			if source[i+1] == '/' {
				lineComment = true
				i++
				continue
			}
			if source[i+1] == '*' {
				blockComment = true
				i++
				continue
			}
		}
		if hashComments && c == '#' {
			if php && i+1 < len(source) && source[i+1] == '[' {
				// PHP 8 attribute: do not treat as comment
			} else {
				lineComment = true
				continue
			}
		}
		if c == '"' || c == '`' || (c == '\'' && apostropheString(ext)) {
			quote = c
			triple = python && i+2 < len(source) && source[i+1] == c && source[i+2] == c
			if triple {
				i += 2
			}
			continue
		}
		mask[i] = true
	}
	return mask
}

// OffsetInComment reports whether offset inside source is within a line or block comment.
func OffsetInComment(file, source string, offset int) bool {
	if offset < 0 {
		return false
	}
	if offset > len(source) {
		offset = len(source)
	}
	ext := strings.ToLower(path.Ext(file))
	php := ExtIs(ext, ".php", ".phtml")
	hashComments := ExtIs(
		ext, ".py", ".php", ".phtml", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg",
		".properties", ".env", ".rb", ".rake", ".pl", ".pm", ".ex", ".exs", ".r", ".jl", ".nim", ".cr", ".tf",
		".hcl", ".graphql", ".gql", ".fish",
	)
	var quote byte
	triple := false
	lineComment := false
	blockComment := false
	for i := 0; i < offset; i++ {
		c := source[i]
		if lineComment {
			if c == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			if c == '*' && i+1 < offset && source[i+1] == '/' {
				i++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			if triple && i+2 < offset && source[i] == quote && source[i+1] == quote && source[i+2] == quote {
				i += 2
				quote = 0
				triple = false
				continue
			}
			if !triple && c == '\\' {
				i++
				continue
			}
			if !triple && c == quote {
				quote = 0
			}
			continue
		}
		if c == '/' && i+1 < offset {
			if source[i+1] == '/' {
				lineComment = true
				i++
				continue
			}
			if source[i+1] == '*' {
				blockComment = true
				i++
				continue
			}
		}
		isSemiComment := ExtIs(ext, ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env") && c == ';'
		if (hashComments && c == '#') || isSemiComment {
			if php && c == '#' && i+1 < offset && source[i+1] == '[' {
				// PHP 8 attribute
			} else {
				lineComment = true
				continue
			}
		}
		if c == '"' || c == '`' || (c == '\'' && apostropheString(ext)) {
			quote = c
			triple = ext == ".py" && i+2 < offset && source[i+1] == c && source[i+2] == c
			if triple {
				i += 2
			}
		}
	}
	return lineComment || blockComment
}

func apostropheString(ext string) bool {
	switch ext {
	case ".rs", ".jl", ".hs", ".lhs", ".clj", ".cljs", ".cljc",
		".erl", ".hrl", ".nim", ".ml", ".mli", ".r", ".tf", ".hcl":
		return false
	default:
		return true
	}
}

var maskCache sync.Map // string -> []byte

// MaskNonCode blanks comments and quoted literals while preserving newlines and byte offsets.
func MaskNonCode(file, source string) []byte {
	key := file + "\x00" + source
	if cached, ok := maskCache.Load(key); ok {
		return cached.([]byte)
	}
	masked := maskNonCodeUncached(file, source)
	maskCache.Store(key, masked)
	return masked
}

func maskNonCodeUncached(file, source string) []byte {
	masked := []byte(source)
	code := SourceCodeMask(file, source)
	for i := range masked {
		if !code[i] && masked[i] != '\n' {
			masked[i] = ' '
		}
	}
	return masked
}

func IsCommentPrefix(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*")
}

// IsCommentOnlyLine reports whether text is a comment-only line for the given file extension.
func IsCommentOnlyLine(file, text string) bool {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*/") || strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "<!--") {
		return true
	}
	switch strings.ToLower(path.Ext(file)) {
	case ".py", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env",
		".rb", ".rake", ".pl", ".pm", ".ex", ".exs", ".r", ".jl", ".nim", ".cr", ".tf", ".hcl", ".graphql", ".gql", ".fish":
		return strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";")
	case ".php", ".phtml":
		return strings.HasPrefix(trimmed, "#")
	default:
		return false
	}
}

func MaskLineComment(src string, i int, b *strings.Builder) int {
	for i < len(src) && src[i] != '\n' {
		b.WriteByte(' ')
		i++
	}
	if i < len(src) {
		b.WriteByte('\n')
	}
	return i
}

func MaskBytePreservingNewline(ch byte, b *strings.Builder) {
	if ch == '\n' {
		b.WriteByte('\n')
		return
	}
	b.WriteByte(' ')
}

func MaskStringSpan(src string, start, end int, b *strings.Builder) {
	limit := min(end+1, len(src))
	for j := start; j < limit; j++ {
		MaskBytePreservingNewline(src[j], b)
	}
}

func MaskBlockComment(src string, i int, b *strings.Builder) int {
	b.WriteString("  ")
	i = i + 2
	for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
		MaskBytePreservingNewline(src[i], b)
		i++
	}
	return i + 1
}

func MaskDartSlashComment(src string, i int, b *strings.Builder) (int, bool) {
	if i+1 >= len(src) {
		return i, false
	}
	switch src[i+1] {
	case '/':
		return MaskLineComment(src, i, b), true
	case '*':
		return MaskBlockComment(src, i, b), true
	default:
		return i, false
	}
}

func ScanStringLiteral(s string, i int, inString *bool, stringChar *byte) (int, bool) {
	ch := s[i]
	if *inString {
		if ch == '\\' {
			return i + 1, true
		}
		if ch == *stringChar {
			*inString = false
		}
		return i, true
	}
	if ch == '"' || ch == '\'' || ch == '`' {
		*inString, *stringChar = true, ch
		return i, true
	}
	return i, false
}
