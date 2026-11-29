package languages

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

// DefaultRules returns language frontend and hot-path rules registered in DefaultRules.
func DefaultRules(repositoryRoot string) []rulekit.Rule {
	return []rulekit.Rule{
		HotPathRule{RepositoryRoot: repositoryRoot},
		RustSafetyRule{RepositoryRoot: repositoryRoot},
		RustFFIPanicRule{RepositoryRoot: repositoryRoot},
		RustAsyncLockRule{RepositoryRoot: repositoryRoot},
		JVMCoroutineLeakRule{RepositoryRoot: repositoryRoot},
		JVMInsecureDeserializationRule{RepositoryRoot: repositoryRoot},
		CPPUnboundedBufferRule{RepositoryRoot: repositoryRoot},
		CSharpAsyncRule{RepositoryRoot: repositoryRoot},
	}
}

// ExtendedRules returns language performance/decoding and pattern rules.
func ExtendedRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	rules := []rulekit.Rule{
		&UnboundedBufferRule{Runtime: rt},
		&RedundantJsonDecodeRule{Runtime: rt},
	}
	return append(rules, patternRules(repositoryRoot)...)
}
