package ci

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

// DefaultRules returns CI/hygiene rules registered in DefaultRules.
func DefaultRules(repositoryRoot string) []rulekit.Rule {
	return []rulekit.Rule{
		TodoRule{RepositoryRoot: repositoryRoot},
		DebugRule{RepositoryRoot: repositoryRoot},
		AgentSpecRule{RepositoryRoot: repositoryRoot},
	}
}

// ExtendedRules returns all CI, release-pipeline, and supply-chain workflow rules.
func ExtendedRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	rules := []rulekit.Rule{
		&ActionsScriptInjectionRule{Runtime: rt},
		&ReleaseRebaseRule{Runtime: rt},
		&SLSAProvenanceRule{Runtime: rt},
		&GhCliAssetRule{Runtime: rt},
		&ScopedTestDiscoveryRule{Runtime: rt},
		&OrphanedTestsRule{Runtime: rt},
		&TestAssertionBypassRule{Runtime: rt},
		&QualityGatePreflightRule{Runtime: rt},
	}
	return append(rules, patternRules(repositoryRoot)...)
}
