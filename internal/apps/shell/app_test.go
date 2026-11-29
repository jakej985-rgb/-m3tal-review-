package shell

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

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
