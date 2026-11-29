package review

import (
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/ci"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/flutter"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/hardware"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/languages"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rules/security"
	"github.com/jakej985-rgb/m3tal-review/internal/review/safetext"
)

// IsTestOrFixtureFile reports whether the path is a test file, test suite, test data, or fixture.
var IsTestOrFixtureFile = rulekit.IsTestOrFixtureFile

func isCommentOnlyLine(file, text string) bool {
	return rulekit.IsCommentOnlyLine(file, text)
}

func safeTerminalText(value string) string {
	return safetext.Terminal(value)
}

// Compatibility type aliases for rules migrated to domain subpackages.
type (
	// CI / hygiene
	TodoRule                   = ci.TodoRule
	DebugRule                  = ci.DebugRule
	AgentSpecRule              = ci.AgentSpecRule
	ActionsScriptInjectionRule = ci.ActionsScriptInjectionRule
	ReleaseRebaseRule          = ci.ReleaseRebaseRule
	SLSAProvenanceRule         = ci.SLSAProvenanceRule
	GhCliAssetRule             = ci.GhCliAssetRule
	ScopedTestDiscoveryRule    = ci.ScopedTestDiscoveryRule
	CIOrphanedTestsRule        = ci.OrphanedTestsRule
	TestAssertionBypassRule    = ci.TestAssertionBypassRule
	QualityGatePreflightRule   = ci.QualityGatePreflightRule

	// Security
	SecurityRule             = security.SecurityRule
	ShellRule                = security.ShellRule
	TLSRule                  = security.TLSRule
	PermissionsRule          = security.PermissionsRule
	SecretRule               = security.SecretRule
	EntropyRule              = security.EntropyRule
	TraversalRule            = security.TraversalRule
	TaintRule                = security.TaintRule
	ResolvedPathRule         = security.ResolvedPathRule
	ClientTimeoutRule        = security.ClientTimeoutRule
	ScopeDefaultRule         = security.ScopeDefaultRule
	PluginTrustRule          = security.PluginTrustRule
	PrivilegedExecRule       = security.PrivilegedExecRule
	ProcessKillRule          = security.ProcessKillRule
	CredentialQueryRule      = security.CredentialQueryRule
	CleartextTransportRule   = security.CleartextTransportRule
	UnauthenticatedRouteRule = security.UnauthenticatedRouteRule
	CryptoRule               = security.CryptoRule
	DeserializationRule      = security.DeserializationRule
	EvalRule                 = security.EvalRule
	XSSRule                  = security.XSSRule
	SQLiRule                 = security.SQLiRule
	DNSRebindingRule         = security.DNSRebindingRule
	FilepathContainmentRule  = security.FilepathContainmentRule
	CredentialFilePermRule   = security.CredentialFilePermRule

	// Flutter / Dart / Mobile
	TouchTargetRule                  = flutter.TouchTargetRule
	TestViewportChromeRule           = flutter.TestViewportChromeRule
	DesignSystemRule                 = flutter.DesignSystemRule
	StaleStateRule                   = flutter.StaleStateRule
	ResourceLeakRule                 = flutter.ResourceLeakRule
	AsyncGapRule                     = flutter.AsyncGapRule
	DeactivatedContextRule           = flutter.DeactivatedContextRule
	WatchOutsideBuildRule            = flutter.WatchOutsideBuildRule
	LifecycleSetStateRule            = flutter.LifecycleSetStateRule
	FlutterSemanticsRule             = flutter.FlutterSemanticsRule
	ScrollFocusRule                  = flutter.ScrollFocusRule
	A11yTestGapRule                  = flutter.A11yTestGapRule
	AndroidSigningRule               = flutter.AndroidSigningRule
	UncanceledStreamRule             = flutter.UncanceledStreamRule
	UnhandledStreamRule              = flutter.UnhandledStreamRule
	UnparentedLauncherRule           = flutter.UnparentedLauncherRule
	UnflaggedTransportRule           = flutter.UnflaggedTransportRule
	FlutterKeepAliveRule             = flutter.FlutterKeepAliveRule
	EventLoopStarvationRule          = flutter.EventLoopStarvationRule
	RiverpodProviderInvalidationRule = flutter.RiverpodProviderInvalidationRule
	ImageCacheAspectRule             = flutter.ImageCacheAspectRule
	ShortcutScopeRule                = flutter.ShortcutScopeRule
	LazyStreamSubscriptionRule       = flutter.LazyStreamSubscriptionRule

	// Languages / Performance
	HotPathRule                    = languages.HotPathRule
	RustSafetyRule                 = languages.RustSafetyRule
	RustFFIPanicRule               = languages.RustFFIPanicRule
	RustAsyncLockRule              = languages.RustAsyncLockRule
	JVMCoroutineLeakRule           = languages.JVMCoroutineLeakRule
	JVMInsecureDeserializationRule = languages.JVMInsecureDeserializationRule
	CPPUnboundedBufferRule         = languages.CPPUnboundedBufferRule
	CSharpAsyncRule                = languages.CSharpAsyncRule
	UnboundedBufferRule            = languages.UnboundedBufferRule
	RedundantJsonDecodeRule        = languages.RedundantJsonDecodeRule

	// Hardware / Domain
	NegativeAmountRule              = hardware.NegativeAmountRule
	AsymmetricStorageRule           = hardware.AsymmetricStorageRule
	HazardSafetyRule                = hardware.HazardSafetyRule
	BackupRecoveryRule              = hardware.BackupRecoveryRule
	SimulationPermissionsRule       = hardware.SimulationPermissionsRule
	HardwareDisconnectRule          = hardware.HardwareDisconnectRule
	OptimisticActuationRule         = hardware.OptimisticActuationRule
	RouteGuardSchemaRule            = hardware.RouteGuardSchemaRule
	AmbiguousHardwareMatcherRule    = hardware.AmbiguousHardwareMatcherRule
	MockTelemetryBleedRule          = hardware.MockTelemetryBleedRule
	TransportHandleChurnRule        = hardware.TransportHandleChurnRule
	CourseCompletionGatingRule      = hardware.CourseCompletionGatingRule
	LedgerReplaySnapshotRule        = hardware.LedgerReplaySnapshotRule
	UnverifiedHardwareActuationRule = hardware.UnverifiedHardwareActuationRule
)
