package review

import (
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/ci"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/flutter"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/hardware"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/languages"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/security"
)

// HeuristicRules returns the extended per-domain heuristic and pattern-based rules
// run by "review" and "audit".
func HeuristicRules(repositoryRoot string) []Rule {
	var rules []Rule
	rules = append(rules, security.ExtendedRules(repositoryRoot)...)
	rules = append(rules, flutter.ExtendedRules(repositoryRoot)...)
	rules = append(rules, languages.ExtendedRules(repositoryRoot)...)
	rules = append(rules, hardware.Rules(repositoryRoot)...)
	return append(rules, ci.ExtendedRules(repositoryRoot)...)
}
