package review

import (
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/ci"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/flutter"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/languages"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/security"
)

// DefaultRules returns the rules run by "review" and "audit". Every
// staged-diff rule that is advertised in the README must be listed here.
// Rules retired by Phase 8.5 are built but not registered.
func DefaultRules(repositoryRoot string) []Rule {
	all := AllRules(repositoryRoot)
	if len(retiredBuiltinRules) == 0 {
		return all
	}
	rules := make([]Rule, 0, len(all))
	for _, r := range all {
		if _, retired := retiredBuiltinRules[r.Name()]; retired {
			continue
		}
		rules = append(rules, r)
	}
	return rules
}

// AllRules returns every built-in rule, including rules that DefaultRules no
// longer registers. Tests use it to keep a differential check on retired rules.
func AllRules(repositoryRoot string) []Rule {
	var rules []Rule
	rules = append(rules, ci.DefaultRules(repositoryRoot)...)
	rules = append(rules,
		RiskRule{RepositoryRoot: repositoryRoot},
		PolicyRule{RepositoryRoot: repositoryRoot},
		SlopRule{RepositoryRoot: repositoryRoot},
	)
	rules = append(rules, security.DefaultRules(repositoryRoot)...)
	rules = append(rules, flutter.DefaultRules(repositoryRoot)...)
	rules = append(rules, languages.DefaultRules(repositoryRoot)...)
	return append(rules, HeuristicRules(repositoryRoot)...)
}

// DefaultRulesWithOptions applies the degraded fallback to the rule set when
// the caller opted into degraded analysis.
func DefaultRulesWithOptions(repositoryRoot string, degraded bool) []Rule {
	rules := DefaultRules(repositoryRoot)
	if !degraded {
		return rules
	}
	for i, r := range rules {
		if slopRule, ok := r.(SlopRule); ok {
			slopRule.Degraded = true
			rules[i] = slopRule
		}
	}
	return rules
}
