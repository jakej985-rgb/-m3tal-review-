package flutter

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

// DefaultRules returns Dart/Flutter/mobile rules registered in DefaultRules.
func DefaultRules(repositoryRoot string) []rulekit.Rule {
	return []rulekit.Rule{
		TouchTargetRule{RepositoryRoot: repositoryRoot},
		TestViewportChromeRule{RepositoryRoot: repositoryRoot},
		DesignSystemRule{RepositoryRoot: repositoryRoot},
		StaleStateRule{RepositoryRoot: repositoryRoot},
		ResourceLeakRule{RepositoryRoot: repositoryRoot},
		AsyncGapRule{RepositoryRoot: repositoryRoot},
		DeactivatedContextRule{RepositoryRoot: repositoryRoot},
		WatchOutsideBuildRule{RepositoryRoot: repositoryRoot},
		LifecycleSetStateRule{RepositoryRoot: repositoryRoot},
		FlutterSemanticsRule{RepositoryRoot: repositoryRoot},
		ScrollFocusRule{RepositoryRoot: repositoryRoot},
		A11yTestGapRule{RepositoryRoot: repositoryRoot},
	}
}

// ExtendedRules returns Dart/Flutter/mobile heuristic and pattern rules.
func ExtendedRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	rules := []rulekit.Rule{
		&AndroidSigningRule{Runtime: rt},
		&UncanceledStreamRule{Runtime: rt},
		&UnhandledStreamRule{Runtime: rt},
		&UnparentedLauncherRule{Runtime: rt},
		&UnflaggedTransportRule{Runtime: rt},
		&FlutterKeepAliveRule{Runtime: rt},
		&EventLoopStarvationRule{Runtime: rt},
		&RiverpodProviderInvalidationRule{Runtime: rt},
		&ImageCacheAspectRule{Runtime: rt},
		&ShortcutScopeRule{Runtime: rt},
		&LazyStreamSubscriptionRule{Runtime: rt},
	}
	return append(rules, patternRules(repositoryRoot)...)
}
