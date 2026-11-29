package python

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestPythonAppRuffFailureProducesErrorDiagnostic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake ruff")
	}
	binDir := t.TempDir()
	ruffPath := filepath.Join(binDir, "ruff")
	if err := os.WriteFile(ruffPath, []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "app.py",
			Status:  "modified",
			Content: "x = 1\n",
		}},
	})
	if len(out.Diagnostics) == 0 || out.Diagnostics[0].Level != "error" {
		t.Fatalf("expected error diagnostic when ruff exits 2, got %+v", out.Diagnostics)
	}
}
