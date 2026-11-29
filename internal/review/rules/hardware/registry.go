package hardware

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

// Rules returns all hardware, robotics, and domain-specific rules.
func Rules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	return []rulekit.Rule{
		&NegativeAmountRule{Runtime: rt},
		&AsymmetricStorageRule{Runtime: rt},
		&HazardSafetyRule{Runtime: rt},
		&BackupRecoveryRule{Runtime: rt},
		&SimulationPermissionsRule{Runtime: rt},
		&HardwareDisconnectRule{Runtime: rt},
		&OptimisticActuationRule{Runtime: rt},
		&RouteGuardSchemaRule{Runtime: rt},
		&AmbiguousHardwareMatcherRule{Runtime: rt},
		&MockTelemetryBleedRule{Runtime: rt},
		&TransportHandleChurnRule{Runtime: rt},
		&CourseCompletionGatingRule{Runtime: rt},
		&LedgerReplaySnapshotRule{Runtime: rt},
		&UnverifiedHardwareActuationRule{Runtime: rt},
	}
}
