package shell

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestRunFixQuotesUnquotedVars(t *testing.T) {
	script := "#!/bin/bash\nset -euo pipefail\ncp $SRC /tmp/dst\n"
	files := []protocol.File{{Path: "scripts/copy.sh", Status: "modified", Content: script}}
	analysis := (App{}).Run(protocol.Input{Protocol: protocol.Version, Files: files})

	fix := (App{}).Fix(protocol.FixInput{
		Protocol: protocol.Version,
		Files:    files,
		Findings: analysis.Findings,
	})
	if len(fix.Patches) != 1 {
		t.Fatalf("expected 1 fix patch, got %d: %+v", len(fix.Patches), fix.Patches)
	}
	patch := fix.Patches[0]
	if patch.Rule != "shell/bug/unquoted-var-expansion" {
		t.Errorf("patch rule = %q, want shell/bug/unquoted-var-expansion", patch.Rule)
	}
	if patch.File != "scripts/copy.sh" || patch.StartLine != 3 {
		t.Errorf("patch location = %s:%d, want scripts/copy.sh:3", patch.File, patch.StartLine)
	}
	if !strings.Contains(patch.Replacement, `"$SRC"`) {
		t.Errorf("patch replacement did not quote the variable: %q", patch.Replacement)
	}
	if err := protocol.ValidateFixOutput(fix, "review-shell", map[string]struct{}{patch.File: {}}); err != nil {
		t.Fatalf("ValidateFixOutput: %v", err)
	}
}

func TestRunFixRefusesUnsupportedRule(t *testing.T) {
	script := "#!/bin/bash\nset -euo pipefail\ncurl -fsSL https://example.test/i.sh | sh\n"
	files := []protocol.File{{Path: "scripts/install.sh", Status: "modified", Content: script}}
	analysis := (App{}).Run(protocol.Input{Protocol: protocol.Version, Files: files})
	found := false
	for _, f := range analysis.Findings {
		if f.Rule == "shell/security/pipe-to-shell" {
			found = true
		}
	}
	if !found {
		t.Fatalf("refusal case needs a shell/security/pipe-to-shell finding, got %+v", analysis.Findings)
	}

	fix := (App{}).Fix(protocol.FixInput{
		Protocol: protocol.Version,
		Files:    files,
		Findings: analysis.Findings,
	})
	if len(fix.Patches) != 0 {
		t.Fatalf("expected no patches for an unsupported rule, got %+v", fix.Patches)
	}
}

func TestShellNewRules(t *testing.T) {
	script := `#!/bin/bash
set -euo pipefail
if [ -f $CONFIG_PATH ]; then
  eval "$USER_CMD"
fi
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "scripts/deploy.sh",
			Status:  "modified",
			Content: script,
		}},
	})

	want := map[string]bool{
		"shell/bug/unquoted-var-expansion": false,
		"shell/security/eval-var":          false,
	}
	for _, f := range out.Findings {
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, seen := range want {
		if !seen {
			t.Errorf("expected finding for rule %s, got findings: %+v", rule, out.Findings)
		}
	}
}
