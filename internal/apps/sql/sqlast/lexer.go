package sqlast

import (
	"fmt"
	"strings"
	"unicode"
)

// TokenKind classifies a lexical token in PostgreSQL / ANSI SQL.
type TokenKind int

const (
	TokWord TokenKind = iota
	TokIdent
	TokString
	TokDollarQuote
	TokNumber
	TokSemi
	TokLParen
	TokRParen
	TokComma
	TokDot
	TokStar
	TokConcat
	TokOp
)

// Token represents a single SQL token with 1-based line and byte offsets.
type Token struct {
	Kind  TokenKind
	Raw   string // exact source slice
	Value string // unquoted value for TokIdent/TokString/TokDollarQuote; upper-case for TokWord
	Line  int    // 1-based starting line
	Start int    // starting byte offset
	End   int    // exclusive ending byte offset
}

// Diagnostic reports a lexical or syntactic error encountered while parsing SQL.
type Diagnostic struct {
	Line    int
	Message string
}

// IsWord reports whether tok is an unquoted keyword/identifier matching kw (case-insensitive).
func (t Token) IsWord(kw string) bool {
	return t.Kind == TokWord && t.Value == strings.ToUpper(kw)
}

// IdentValue returns the canonical identifier text (lower-cased for unquoted words, exact for quoted identifiers).
func (t Token) IdentValue() string {
	switch t.Kind {
	case TokIdent:
		return t.Value
	case TokWord:
		return strings.ToLower(t.Raw)
	default:
		return t.Raw
	}
}

// Lex tokenizes PostgreSQL / PL/pgSQL source while preserving 1-based line numbers
// and failing closed with structured diagnostics on unclosed quotes or comments.
func Lex(src string) ([]Token, []Diagnostic) {
	return lexWithBaseLine(src, 1)
}

func lexWithBaseLine(src string, baseLine int) ([]Token, []Diagnostic) {
	var tokens []Token
	var diags []Diagnostic
	line := baseLine
	n := len(src)

	for i := 0; i < n; {
		ch := src[i]

		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\f' || ch == '\v' {
			i++
			continue
		}
		if ch == '\n' {
			line++
			i++
			continue
		}

		// Line comment: -- ...
		if ch == '-' && i+1 < n && src[i+1] == '-' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Nested block comment: /* ... /* ... */ ... */
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			startLine := line
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if src[i] == '\n' {
					line++
					i++
					continue
				}
				if src[i] == '/' && i+1 < n && src[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			if depth > 0 {
				diags = append(diags, Diagnostic{
					Line:    startLine,
					Message: "unclosed block comment",
				})
			}
			continue
		}

		// Dollar-quoted string literal: $$...$$ or $tag$...$tag$
		if ch == '$' {
			if tag, ok := matchDollarTag(src, i); ok {
				start := i
				startLine := line
				bodyStart := i + len(tag)
				endIdx := strings.Index(src[bodyStart:], tag)
				if endIdx < 0 {
					// Count newlines to end of file and record diagnostic.
					line += strings.Count(src[bodyStart:], "\n")
					diags = append(diags, Diagnostic{
						Line:    startLine,
						Message: fmt.Sprintf("unclosed dollar-quoted literal %s", tag),
					})
					tokens = append(tokens, Token{
						Kind:  TokDollarQuote,
						Raw:   src[start:],
						Value: src[bodyStart:],
						Line:  startLine,
						Start: start,
						End:   n,
					})
					break
				}
				body := src[bodyStart : bodyStart+endIdx]
				end := bodyStart + endIdx + len(tag)
				line += strings.Count(body, "\n")
				tokens = append(tokens, Token{
					Kind:  TokDollarQuote,
					Raw:   src[start:end],
					Value: body,
					Line:  startLine,
					Start: start,
					End:   end,
				})
				i = end
				continue
			}
			// Positional parameter like $1, $2
			if i+1 < n && isDigit(src[i+1]) {
				start := i
				i++
				for i < n && isDigit(src[i]) {
					i++
				}
				tokens = append(tokens, Token{
					Kind:  TokOp,
					Raw:   src[start:i],
					Value: src[start:i],
					Line:  line,
					Start: start,
					End:   i,
				})
				continue
			}
		}

		// Escape string literal: E'...' or e'...'
		if (ch == 'E' || ch == 'e') && i+1 < n && src[i+1] == '\'' {
			tok, next, diag := scanQuotedString(src, i, i+1, line, true)
			tokens = append(tokens, tok)
			if diag != nil {
				diags = append(diags, *diag)
			}
			line += strings.Count(src[i:next], "\n")
			i = next
			continue
		}

		// Standard single-quoted string literal: '...'
		if ch == '\'' {
			tok, next, diag := scanQuotedString(src, i, i, line, false)
			tokens = append(tokens, tok)
			if diag != nil {
				diags = append(diags, *diag)
			}
			line += strings.Count(src[i:next], "\n")
			i = next
			continue
		}

		// Double-quoted identifier: "..."
		if ch == '"' {
			start := i
			startLine := line
			i++
			var val strings.Builder
			closed := false
			for i < n {
				if src[i] == '\n' {
					line++
				}
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						val.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				val.WriteByte(src[i])
				i++
			}
			if !closed {
				diags = append(diags, Diagnostic{
					Line:    startLine,
					Message: "unclosed double-quoted identifier",
				})
			}
			tokens = append(tokens, Token{
				Kind:  TokIdent,
				Raw:   src[start:i],
				Value: val.String(),
				Line:  startLine,
				Start: start,
				End:   i,
			})
			continue
		}

		// Numbers
		if isDigit(ch) {
			start := i
			for i < n && (isDigit(src[i]) || src[i] == '_') {
				i++
			}
			if i+1 < n && src[i] == '.' && isDigit(src[i+1]) {
				i++
				for i < n && (isDigit(src[i]) || src[i] == '_') {
					i++
				}
			}
			tokens = append(tokens, Token{
				Kind:  TokNumber,
				Raw:   src[start:i],
				Value: src[start:i],
				Line:  line,
				Start: start,
				End:   i,
			})
			continue
		}

		// Unquoted identifier or keyword
		if isIdentStart(ch) {
			start := i
			for i < n && isIdentPart(src[i]) {
				i++
			}
			raw := src[start:i]
			tokens = append(tokens, Token{
				Kind:  TokWord,
				Raw:   raw,
				Value: strings.ToUpper(raw),
				Line:  line,
				Start: start,
				End:   i,
			})
			continue
		}

		// Multi-char operators
		if ch == '|' && i+1 < n && src[i+1] == '|' {
			tokens = append(tokens, Token{Kind: TokConcat, Raw: "||", Value: "||", Line: line, Start: i, End: i + 2})
			i += 2
			continue
		}
		if (ch == ':' && i+1 < n && src[i+1] == ':') ||
			(ch == ':' && i+1 < n && src[i+1] == '=') ||
			(ch == '<' && i+1 < n && (src[i+1] == '>' || src[i+1] == '=')) ||
			(ch == '>' && i+1 < n && src[i+1] == '=') ||
			(ch == '!' && i+1 < n && src[i+1] == '=') ||
			(ch == '=' && i+1 < n && src[i+1] == '>') {
			raw := src[i : i+2]
			tokens = append(tokens, Token{Kind: TokOp, Raw: raw, Value: raw, Line: line, Start: i, End: i + 2})
			i += 2
			continue
		}

		// Single-char punctuation
		var kind TokenKind
		switch ch {
		case ';':
			kind = TokSemi
		case '(':
			kind = TokLParen
		case ')':
			kind = TokRParen
		case ',':
			kind = TokComma
		case '.':
			kind = TokDot
		case '*':
			kind = TokStar
		default:
			kind = TokOp
		}
		raw := src[i : i+1]
		tokens = append(tokens, Token{Kind: kind, Raw: raw, Value: raw, Line: line, Start: i, End: i + 1})
		i++
	}

	return tokens, diags
}

func scanQuotedString(src string, tokStart, quoteIdx, startLine int, backslashEscape bool) (Token, int, *Diagnostic) {
	n := len(src)
	i := quoteIdx + 1
	var val strings.Builder
	closed := false
	for i < n {
		c := src[i]
		if backslashEscape && c == '\\' && i+1 < n {
			val.WriteByte(src[i+1])
			i += 2
			continue
		}
		if c == '\'' {
			if i+1 < n && src[i+1] == '\'' {
				val.WriteByte('\'')
				i += 2
				continue
			}
			i++
			closed = true
			break
		}
		val.WriteByte(c)
		i++
	}
	var diag *Diagnostic
	if !closed {
		d := Diagnostic{
			Line:    startLine,
			Message: "unclosed single-quoted string literal",
		}
		diag = &d
	}
	return Token{
		Kind:  TokString,
		Raw:   src[tokStart:i],
		Value: val.String(),
		Line:  startLine,
		Start: tokStart,
		End:   i,
	}, i, diag
}

func matchDollarTag(src string, start int) (string, bool) {
	n := len(src)
	if start >= n || src[start] != '$' {
		return "", false
	}
	if start+1 < n && src[start+1] == '$' {
		return "$$", true
	}
	i := start + 1
	if i >= n || !isDollarTagStart(src[i]) {
		return "", false
	}
	i++
	for i < n && isDollarTagPart(src[i]) {
		i++
	}
	if i < n && src[i] == '$' {
		return src[start : i+1], true
	}
	return "", false
}

func isDollarTagStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isDollarTagPart(b byte) bool {
	return isDollarTagStart(b) || isDigit(b)
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || (b >= 0x80 && unicode.IsLetter(rune(b)))
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || isDigit(b) || b == '$'
}
