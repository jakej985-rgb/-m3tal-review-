package rulekit

import (
	"path"
	"strings"
	"sync"
)

func isHashCommentFile(file, ext string) bool {
	if ExtIs(
		ext, ".py", ".php", ".phtml", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env",
		".rb", ".rake", ".pl", ".pm", ".ex", ".exs", ".r", ".jl", ".nim", ".cr", ".tf", ".hcl", ".graphql", ".gql",
		".fish", ".dockerfile", ".mk",
	) {
		return true
	}
	base := strings.ToLower(path.Base(file))
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "containerfile" || strings.HasPrefix(base, "containerfile.") ||
		base == "makefile" || base == "gnumakefile"
}

func isXMLCommentExt(ext string) bool {
	return ExtIs(ext, ".html", ".htm", ".xml", ".svg", ".vue", ".svelte", ".md", ".markdown")
}

// SourceCodeMask marks code bytes while blanking comments and quoted literals.
// Newlines and byte offsets remain unchanged so matches map back to diff lines.
func SourceCodeMask(file, source string) []bool {
	return buildSourceMask(file, source, true)
}

// CommentFreeMask marks all non-comment bytes (preserving string literals and
// line-1 #! shebangs) while blanking line, block, and HTML/XML comments.
func CommentFreeMask(file, source string) []bool {
	return buildSourceMask(file, source, false)
}

func buildSourceMask(file, source string, maskStrings bool) []bool {
	mask := make([]bool, len(source))
	ext := strings.ToLower(path.Ext(file))
	python := ExtIs(ext, ".py", ".pyi")
	tripleQuoteLang := python || ExtIs(ext, ".kt", ".kts", ".java", ".swift", ".dart")
	php := ExtIs(ext, ".php", ".phtml")
	hashComments := isHashCommentFile(file, ext)
	slashComments := !ExtIs(ext, ".html", ".htm", ".xml", ".svg", ".md", ".markdown", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env", ".py", ".pyi", ".sh", ".bash", ".zsh", ".fish", ".rb", ".rake", ".pl", ".pm", ".ex", ".exs", ".r", ".jl", ".nim", ".cr", ".dockerfile", ".mk", ".sql", ".lua") &&
		!(hashComments && ext != ".php" && ext != ".phtml" && ext != ".tf" && ext != ".hcl" && ext != ".graphql" && ext != ".gql")
	xmlComments := isXMLCommentExt(ext)
	dashComments := ExtIs(ext, ".sql", ".lua")
	lineComment, blockComment, xmlComment := false, false, false
	var quote byte
	triple := false
	for i := 0; i < len(source); i++ {
		c := source[i]
		if c == '\n' {
			mask[i] = true
			lineComment = false
			// Single-line quoted strings (except raw backtick / triple-quoted) do not
			// span unescaped newlines cleanly in most languages, avoiding whole-file
			// state inversion on malformed snippets.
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
		if xmlComment {
			if c == '-' && i+2 < len(source) && source[i+1] == '-' && source[i+2] == '>' {
				i += 2
				xmlComment = false
			}
			continue
		}
		if quote != 0 {
			if !maskStrings {
				mask[i] = true
			}
			if triple && i+2 < len(source) && source[i] == quote && source[i+1] == quote && source[i+2] == quote {
				if !maskStrings {
					mask[i+1] = true
					mask[i+2] = true
				}
				i += 2
				quote = 0
				triple = false
				continue
			}
			rawBacktick := quote == '`' && ext == ".go"
			if !triple && !rawBacktick && c == '\\' {
				if !maskStrings && i+1 < len(source) {
					mask[i+1] = true
				}
				i++
				continue
			}
			if !triple && c == quote {
				quote = 0
			}
			continue
		}
		if xmlComments && c == '<' && i+3 < len(source) && source[i+1] == '!' && source[i+2] == '-' && source[i+3] == '-' {
			xmlComment = true
			i += 3
			continue
		}
		if slashComments && c == '/' && i+1 < len(source) {
			if source[i+1] == '/' {
				if !maskStrings && ext == ".go" && (i == 0 || source[i-1] == '\n') && strings.HasPrefix(source[i:], "//go:") {
					// Preserve Go compiler directives (e.g. //go:linkname) for RawPatterns.
					mask[i] = true
					continue
				}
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
		if dashComments && c == '-' && i+1 < len(source) && source[i+1] == '-' {
			lineComment = true
			i++
			continue
		}
		if hashComments && c == '#' {
			if i == 0 && len(source) > 1 && source[1] == '!' {
				// Preserve #! shebang on line 1 for script detection rules.
			} else if php && i+1 < len(source) && source[i+1] == '[' {
				// PHP 8 attribute: do not treat as comment
			} else {
				lineComment = true
				continue
			}
		}
		// Skip Rust-style character literals ('x' / '\'' / '"') so '"'-inside-char
		// never opens an unclosed double-quoted string while Rust lifetimes ('a) remain safe.
		if c == '\'' && !apostropheString(ext) {
			if end, ok := scanCharLiteralEnd(source, i); ok {
				if !maskStrings {
					for k := i; k <= end; k++ {
						mask[k] = true
					}
				}
				i = end
				continue
			}
		}
		if c == '"' || (c == '`' && !ExtIs(ext, ".md", ".markdown")) || (c == '\'' && apostropheString(ext)) {
			quote = c
			triple = tripleQuoteLang && (c == '"' || (python && c == '\'')) && i+2 < len(source) && source[i+1] == c && source[i+2] == c
			if !maskStrings {
				mask[i] = true
				if triple {
					mask[i+1] = true
					mask[i+2] = true
				}
			}
			if triple {
				i += 2
			}
			continue
		}
		mask[i] = true
	}
	return mask
}

func scanCharLiteralEnd(source string, start int) (int, bool) {
	if start+2 >= len(source) || source[start] != '\'' {
		return 0, false
	}
	if source[start+1] == '\\' {
		// Escaped char literal: '\'', '\"', '\n', '\x7f', '\u{...}'
		for j := start + 2; j < len(source) && j <= start+12; j++ {
			if source[j] == '\n' {
				return 0, false
			}
			if source[j] == '\'' {
				return j, true
			}
		}
		return 0, false
	}
	if source[start+1] != '\n' && source[start+2] == '\'' {
		return start + 2, true
	}
	return 0, false
}

// OffsetInComment reports whether offset inside source is within a line or block comment.
func OffsetInComment(file, source string, offset int) bool {
	if offset < 0 || len(source) == 0 {
		return false
	}
	if offset >= len(source) {
		offset = len(source) - 1
	}
	if source[offset] == '\n' {
		return false
	}
	mask := CommentFreeMask(file, source)
	return !mask[offset]
}

func apostropheString(ext string) bool {
	switch ext {
	case ".rs", ".jl", ".hs", ".lhs", ".clj", ".cljs", ".cljc",
		".erl", ".hrl", ".nim", ".ml", ".mli", ".r", ".tf", ".hcl",
		".html", ".htm", ".xml", ".svg", ".md", ".markdown", ".rst", ".adoc", ".txt":
		return false
	default:
		return true
	}
}

var (
	maskCache        sync.Map // string -> []byte
	commentMaskCache sync.Map // string -> []byte
)

// MaskComments blanks comments while keeping string literals and line-1 shebangs intact.
func MaskComments(file, source string) []byte {
	key := file + "\x00" + source
	if cached, ok := commentMaskCache.Load(key); ok {
		return cached.([]byte)
	}
	masked := []byte(source)
	keep := CommentFreeMask(file, source)
	for i := range masked {
		if !keep[i] && masked[i] != '\n' {
			masked[i] = ' '
		}
	}
	commentMaskCache.Store(key, masked)
	return masked
}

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
	if i+1 < len(src) && src[i] == '*' && src[i+1] == '/' {
		b.WriteString("  ")
		return i + 1
	}
	if i < len(src) {
		MaskBytePreservingNewline(src[i], b)
	}
	return i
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
