package ci

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func TestDebugLeftoverSkipsToolingDirs(t *testing.T) {
	ci := `export function run() {
  console.log("running step");
}
`
	for _, got := range (DebugRule{}).Check(rulekit.UnifiedDiff(".github/scripts/deploy.js", ci)) {
		if got.Rule == "debug-leftover" {
			t.Fatalf("CI script console.log flagged: %+v", got)
		}
	}
	app := `export function run() {
  console.log("debug");
}
`
	var flagged bool
	for _, got := range (DebugRule{}).Check(rulekit.UnifiedDiff("src/app.js", app)) {
		if got.Rule == "debug-leftover" {
			flagged = true
		}
	}
	if !flagged {
		t.Fatal("app console.log not flagged")
	}
}
