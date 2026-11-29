package repair

import (
	"context"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestShellUnquotedVarFixer(t *testing.T) {
	content := "#!/bin/bash\nif [ -f $CONFIG_PATH ]; then\n  echo ok\nfi\n"
	finding := review.Finding{
		Rule:    "shell/bug/unquoted-var-expansion",
		File:    "scripts/deploy.sh",
		Line:    2,
		Message: "Unquoted variable expansion",
	}

	fixer := FindFixerForFinding(finding)
	if fixer == nil || fixer.Name() != "shell-unquoted-var-fixer" {
		t.Fatalf("expected shell-unquoted-var-fixer, got %v", fixer)
	}

	prop, err := fixer.GenerateProposal(context.Background(), "", finding, []byte(content))
	if err != nil {
		t.Fatalf("GenerateProposal failed: %v", err)
	}
	if prop == nil || !strings.Contains(prop.Patch, `if [ -f "$CONFIG_PATH" ]; then`) {
		t.Fatalf("expected quoted variable in patch, got %+v", prop)
	}
}

func TestShellUnquotedVarFixerPreservesExistingQuotes(t *testing.T) {
	content := "#!/bin/bash\ncp $SRC \"prefix $DEST suffix\"\n"
	finding := review.Finding{
		Rule:    "shell/bug/unquoted-var-expansion",
		File:    "scripts/copy.sh",
		Line:    2,
		Message: "Unquoted variable expansion",
	}
	prop, err := (ShellUnquotedVarFixer{}).GenerateProposal(context.Background(), "", finding, []byte(content))
	if err != nil {
		t.Fatalf("GenerateProposal failed: %v", err)
	}
	if prop == nil || !strings.Contains(prop.Patch, `+cp "$SRC" "prefix $DEST suffix"`) {
		t.Fatalf("expected $SRC quoted and $DEST preserved inside existing quotes, got %+v", prop)
	}
}

func TestGHAMissingPermissionsFixer(t *testing.T) {
	content := "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
	finding := review.Finding{
		Rule:    "repo/security/gha-missing-permissions",
		File:    ".github/workflows/ci.yml",
		Line:    1,
		Message: "GitHub Actions workflow omits explicit top-level permissions",
	}

	fixer := FindFixerForFinding(finding)
	if fixer == nil || fixer.Name() != "gha-missing-permissions-fixer" {
		t.Fatalf("expected gha-missing-permissions-fixer, got %v", fixer)
	}

	prop, err := fixer.GenerateProposal(context.Background(), "", finding, []byte(content))
	if err != nil {
		t.Fatalf("GenerateProposal failed: %v", err)
	}
	if prop == nil || !strings.Contains(prop.Patch, "+permissions:\n+  contents: read") {
		t.Fatalf("expected permissions block in patch, got %+v", prop)
	}
}

func TestShellUnquotedVarFixerNestedAndQuoted(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "nested parameter expansion",
			in:   "cp $SRC ${DEST:-${HOME}/out}",
			want: `cp "$SRC" "${DEST:-${HOME}/out}"`,
		},
		{
			name: "preserves double-quoted vars on same line",
			in:   `rm -rf $DIR; echo "keeping $OTHER files"`,
			want: `rm -rf "$DIR"; echo "keeping $OTHER files"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := QuoteUnquotedShellVars(tc.in); got != tc.want {
				t.Fatalf("QuoteUnquotedShellVars(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
