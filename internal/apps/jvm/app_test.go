package jvm

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestJVMAppRun(t *testing.T) {
	code := `package demo;
public class Demo {
  public void run(String cmd) throws Exception {
    Runtime.getRuntime().exec(cmd);
  }
}
`
	app := App{}
	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:       "src/Demo.java",
			Status:     "modified",
			Content:    code,
			AddedLines: []int{4},
		}},
	})
	if len(out.Findings) == 0 {
		t.Fatalf("expected findings for Runtime.exec, got none")
	}
}
