package repair

import (
	"context"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// ShellUnquotedVarFixer quotes unquoted shell variable expansions on the flagged line.
type ShellUnquotedVarFixer struct{}

func (ShellUnquotedVarFixer) Name() string {
	return "shell-unquoted-var-fixer"
}

func (ShellUnquotedVarFixer) CanFix(f review.Finding) bool {
	return f.Rule == "shell/bug/unquoted-var-expansion" || f.Rule == "shell/security/unquoted-rm-var"
}

// QuoteUnquotedShellVars wraps unquoted $VAR and ${VAR} tokens in double quotes
// while leaving tokens inside single quotes, double quotes, or comments untouched.
func QuoteUnquotedShellVars(line string) string {
	var b strings.Builder
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if !inSingle && ch == '\\' {
			b.WriteByte(ch)
			escaped = true
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			b.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			b.WriteString(line[i:])
			break
		}
		if !inSingle && !inDouble && ch == '$' && i+1 < len(line) {
			if tokLen := shellVarTokenLen(line[i:]); tokLen > 0 {
				b.WriteByte('"')
				b.WriteString(line[i : i+tokLen])
				b.WriteByte('"')
				i += tokLen - 1
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func shellVarTokenLen(s string) int {
	if len(s) < 2 || s[0] != '$' {
		return 0
	}
	if s[1] == '{' {
		depth := 1
		inSingle, inDouble, escaped := false, false, false
		for j := 2; j < len(s); j++ {
			ch := s[j]
			if escaped {
				escaped = false
				continue
			}
			if !inSingle && ch == '\\' {
				escaped = true
				continue
			}
			if !inDouble && ch == '\'' {
				inSingle = !inSingle
				continue
			}
			if !inSingle && ch == '"' {
				inDouble = !inDouble
				continue
			}
			if !inSingle {
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
					if depth == 0 {
						if j == 2 {
							return 0
						}
						return j + 1
					}
				}
			}
		}
		return 0
	}
	if !isIdentStart(s[1]) {
		return 0
	}
	j := 2
	for j < len(s) && (isIdentStart(s[j]) || (s[j] >= '0' && s[j] <= '9')) {
		j++
	}
	return j
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func (ShellUnquotedVarFixer) GenerateProposal(_ context.Context, _ string, f review.Finding, content []byte) (*Proposal, error) {
	if f.Line <= 0 {
		return nil, nil
	}
	text := string(content)
	lines := strings.Split(text, "\n")
	idx := f.Line - 1
	if idx < 0 || idx >= len(lines) {
		return nil, nil
	}

	orig := lines[idx]
	updated := QuoteUnquotedShellVars(orig)
	if updated == orig {
		return nil, nil
	}
	lines[idx] = updated
	proposed := strings.Join(lines, "\n")

	return NewProposal(
		"",
		f,
		ShellUnquotedVarFixer{}.Name(),
		f.File,
		text,
		proposed,
		"Double-quote shell variable expansion to prevent word splitting and globbing",
	), nil
}

// GHAMissingPermissionsFixer inserts top-level least-privilege permissions into a GitHub Actions workflow.
type GHAMissingPermissionsFixer struct{}

func (GHAMissingPermissionsFixer) Name() string {
	return "gha-missing-permissions-fixer"
}

func (GHAMissingPermissionsFixer) CanFix(f review.Finding) bool {
	return f.Rule == "repo/security/gha-missing-permissions"
}

func (GHAMissingPermissionsFixer) GenerateProposal(_ context.Context, _ string, f review.Finding, content []byte) (*Proposal, error) {
	text := string(content)
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "permissions:") {
			return nil, nil
		}
	}

	insertIdx := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "jobs:") {
			insertIdx = i
			break
		}
	}
	if insertIdx == -1 {
		insertIdx = 0
	}

	permLines := []string{"permissions:", "  contents: read", ""}
	newLines := make([]string, 0, len(lines)+len(permLines))
	newLines = append(newLines, lines[:insertIdx]...)
	newLines = append(newLines, permLines...)
	newLines = append(newLines, lines[insertIdx:]...)
	proposed := strings.Join(newLines, "\n")

	return NewProposal(
		"",
		f,
		GHAMissingPermissionsFixer{}.Name(),
		f.File,
		text,
		proposed,
		"Declare explicit least-privilege top-level permissions (contents: read)",
	), nil
}
