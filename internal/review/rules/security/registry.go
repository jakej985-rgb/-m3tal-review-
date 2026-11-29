package security

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

// DefaultRules returns security rules registered in DefaultRules.
func DefaultRules(repositoryRoot string) []rulekit.Rule {
	return []rulekit.Rule{
		SecurityRule{RepositoryRoot: repositoryRoot},
		ShellRule{RepositoryRoot: repositoryRoot},
		TLSRule{RepositoryRoot: repositoryRoot},
		PermissionsRule{RepositoryRoot: repositoryRoot},
		SecretRule{RepositoryRoot: repositoryRoot},
		EntropyRule{RepositoryRoot: repositoryRoot},
		TraversalRule{RepositoryRoot: repositoryRoot},
		TaintRule{RepositoryRoot: repositoryRoot},
		ResolvedPathRule{RepositoryRoot: repositoryRoot},
		ClientTimeoutRule{RepositoryRoot: repositoryRoot},
		ScopeDefaultRule{RepositoryRoot: repositoryRoot},
		PluginTrustRule{RepositoryRoot: repositoryRoot},
		PrivilegedExecRule{RepositoryRoot: repositoryRoot},
		ProcessKillRule{RepositoryRoot: repositoryRoot},
		CredentialQueryRule{RepositoryRoot: repositoryRoot},
		CleartextTransportRule{RepositoryRoot: repositoryRoot},
		UnauthenticatedRouteRule{RepositoryRoot: repositoryRoot},
		CryptoRule{RepositoryRoot: repositoryRoot},
		DeserializationRule{RepositoryRoot: repositoryRoot},
		EvalRule{RepositoryRoot: repositoryRoot},
		XSSRule{RepositoryRoot: repositoryRoot},
		SQLiRule{RepositoryRoot: repositoryRoot},
	}
}

// ExtendedRules returns security heuristic and pattern rules.
func ExtendedRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	rules := []rulekit.Rule{
		&DNSRebindingRule{Runtime: rt},
		&FilepathContainmentRule{Runtime: rt},
		&CredentialFilePermRule{Runtime: rt},
	}
	return append(rules, patternRules(repositoryRoot)...)
}
