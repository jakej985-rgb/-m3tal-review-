package python

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestPythonAppRun(t *testing.T) {
	code := `import subprocess
def run_cmd(user_input):
    subprocess.run(user_input, shell=True)
`
	app := App{}
	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:       "app.py",
			Status:     "modified",
			Content:    code,
			AddedLines: []int{3},
		}},
	})
	if len(out.Findings) == 0 {
		t.Fatalf("expected findings for shell=True, got none")
	}
}
