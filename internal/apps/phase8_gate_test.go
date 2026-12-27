package apps_test

import (
	"os"
	"strings"
	"testing"
)

// TestPhase8GateScript checks that the gate runs every Phase 8 suite and builds
// every app command. A bad fixture fails the gate because the gate runs
// TestRuleFixtures, and TestRuleFixtureRunnerRejectsNonFiringPositive and
// TestRuleFixtureRunnerRejectsFiringNegative prove that a bad fixture fails it.
func TestPhase8GateScript(t *testing.T) {
	data, err := os.ReadFile("../../scripts/phase8-check.sh")
	if err != nil {
		t.Fatalf("read phase8 gate: %v", err)
	}
	script := string(data)
	for _, want := range []string{
		"'Parity|Registry|Ownership'",
		"'Route'",
		"'TestRuleFixtures$|TestRuleFixtureCoverage$|TestRuleFixture.*Rejects'",
		"'TestDifferentialParity'",
		"./cmd/m3tal-review-go",
		"./cmd/m3tal-review-ts",
		"./cmd/m3tal-review-python",
		"./cmd/m3tal-review-shell",
		"./cmd/m3tal-review-sql",
		"./cmd/m3tal-review-repo",
		"./cmd/m3tal-review-rust",
		"./cmd/m3tal-review-cpp",
		"./cmd/m3tal-review-jvm",
		"./cmd/m3tal-review-dart",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("phase8-check.sh does not contain %q", want)
		}
	}
}
