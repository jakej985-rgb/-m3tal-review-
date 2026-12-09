package review

// retiredBuiltinRules holds built-in rule names that an app now owns. The rule
// source stays in the tree; DefaultRules does not register it. Phase 8.5 adds
// a name only after internal/apps/TestDifferentialParity proves that every app
// owner detects the defect on the same file and line.
//
// Rules whose language or file scope is wider than the app owner are not here;
// internal/apps/ownership_test.go records them as core-only with a reason.
var retiredBuiltinRules = map[string]struct{}{
	"cpp-unbounded-buffer":          {},
	"jvm-coroutine-leak":            {},
	"jvm-insecure-deserialization":  {},
	"rust-unsafe-safety-rationale":  {},
	"actions-script-injection":      {},
	"actions-write-all-permissions": {},
	"dockerfile-user":               {},
	"dockerfile-remote-add":         {},
	"unpinned-action":               {},
	"pipe-to-shell":                 {},
}

// RetiredBuiltinRules returns a copy of the retired rule names. Tests and the
// migration note use it to check that a retired rule is absent from list-rules.
func RetiredBuiltinRules() map[string]bool {
	out := make(map[string]bool, len(retiredBuiltinRules))
	for name := range retiredBuiltinRules {
		out[name] = true
	}
	return out
}
