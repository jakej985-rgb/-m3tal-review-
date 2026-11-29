package repair

import (
	"context"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

var reShellUnquotedVarToken = regexp.MustCompile(`(^|[\s\[])(\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}))([\s\]\;]|$)`)

// ShellUnquotedVarFixer quotes unquoted shell variable expansions on the flagged line.
type ShellUnquotedVarFixer struct{}

func (ShellUnquotedVarFixer) Name() string {
	return "shell-unquoted-var-fixer"
}

func (ShellUnquotedVarFixer) CanFix(f review.Finding) bool {
	return f.Rule == "shell/bug/unquoted-var-expansion" || f.Rule == "shell/security/unquoted-rm-var"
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
	// Only quote tokens outside existing double/single quotes.
	updated := reShellUnquotedVarToken.ReplaceAllString(orig, `${1}"${2}"${3}`)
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
