package cpp

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestCppAppRun(t *testing.T) {
	code := `#include <stdio.h>
#include <string.h>
void copy_name(const char *src) {
  char buf[16];
  strcpy(buf, src);
}
`
	app := App{}
	out := app.Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:       "src/util.c",
			Status:     "modified",
			Content:    code,
			AddedLines: []int{5},
		}},
	})
	if len(out.Findings) == 0 {
		t.Fatalf("expected findings for unsafe strcpy, got none")
	}
}
