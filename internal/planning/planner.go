package planning

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/buildsystem"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

// PlanConfig controls how the planner filters analyzers.
type PlanConfig struct {
	Profile           string
	LanguageFilter    []string
	DisabledAnalyzers []string
	// AvailableCapabilities lists execution capabilities this build can
	// provide. A nil slice means the full KnownRequiredCapabilities set; an
	// explicitly empty slice means none. UnavailableCapabilities removes
	// capabilities from that set for deployments/tests that need to narrow it.
	AvailableCapabilities   []string
	UnavailableCapabilities []string
	// AmbiguousHeaderPolicy controls whether unresolved headers may be routed
	// to complete language-family analyzers. The default is "skip"; "family"
	// is the explicit opt-in.
	AmbiguousHeaderPolicy string
}

const (
	AmbiguousHeadersSkip   = "skip"
	AmbiguousHeadersFamily = "family"
)

// ParseAmbiguousHeaderPolicy validates and canonicalizes a policy string.
// Only "skip" (the default) and "family" are accepted.
func ParseAmbiguousHeaderPolicy(policy string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "", AmbiguousHeadersSkip:
		return AmbiguousHeadersSkip, nil
	case AmbiguousHeadersFamily:
		return AmbiguousHeadersFamily, nil
	default:
		return "", fmt.Errorf("invalid ambiguous header policy %q (expected %q or %q)", policy, AmbiguousHeadersSkip, AmbiguousHeadersFamily)
	}
}

// NormalizeAmbiguousHeaderPolicy resolves the policy string, defaulting to
// skip so an omitted or malformed policy can never silently broaden routing.
func NormalizeAmbiguousHeaderPolicy(policy string) string {
	normalized, err := ParseAmbiguousHeaderPolicy(policy)
	if err != nil {
		return AmbiguousHeadersSkip
	}
	return normalized
}

// AmbiguousFile describes an unresolved file that was not assigned a language.
type AmbiguousFile struct {
	Path       string   `json:"path"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
	Family     string   `json:"family,omitempty"`
}

// PlannedAnalyzer represents an analyzer selected to run with its rationale.
type PlannedAnalyzer struct {
	Analyzer AnalyzerMetadata `json:"analyzer"`
	Reason   string           `json:"reason"`
}

// SkippedAnalyzer represents an analyzer omitted from the run with its rationale.
type SkippedAnalyzer struct {
	Analyzer AnalyzerMetadata `json:"analyzer"`
	Reason   string           `json:"reason"`
}

// ExecutionPlan is the explainable plan produced by the analysis planner.
type ExecutionPlan struct {
	Selected        []PlannedAnalyzer `json:"selected"`
	Skipped         []SkippedAnalyzer `json:"skipped"`
	SemanticSupport map[string]string `json:"semantic_support"`
	// AmbiguousFiles preserves unresolved detections so plan output never
	// makes them disappear.
	AmbiguousFiles []AmbiguousFile `json:"ambiguous_files,omitempty"`
	// AmbiguousHeaderPolicy is the explicit routing policy for ambiguous
	// headers: "skip" by default, or "family" when opted in.
	AmbiguousHeaderPolicy string `json:"ambiguous_header_policy"`
}

// AllowsAmbiguousFamily reports whether complete language-family analyzers may
// receive unresolved headers under this plan.
func (p ExecutionPlan) AllowsAmbiguousFamily() bool {
	return NormalizeAmbiguousHeaderPolicy(p.AmbiguousHeaderPolicy) == AmbiguousHeadersFamily
}

// BuildPlan selects applicable analyzers based on repository detection, frameworks, build systems, and config.
func BuildPlan(det language.RepositoryDetection, frameworks []framework.FrameworkInfo, buildSystems []buildsystem.BuildSystemInfo, cfg PlanConfig, catalog []AnalyzerMetadata) ExecutionPlan {
	if err := ValidateAnalyzerMetadata(catalog); err != nil {
		panic("planning: invalid analyzer metadata: " + err.Error())
	}
	catalog = NormalizeAnalyzerCatalog(catalog)
	availableCapabilities := make(map[string]bool, len(requiredCapabilities))
	if cfg.AvailableCapabilities == nil {
		for _, capability := range KnownRequiredCapabilities() {
			availableCapabilities[capability] = true
		}
	} else {
		for _, capability := range cfg.AvailableCapabilities {
			if normalized := normalizeCapabilityToken(capability); normalized != "" {
				availableCapabilities[normalized] = true
			}
		}
	}
	for _, capability := range cfg.UnavailableCapabilities {
		delete(availableCapabilities, normalizeCapabilityToken(capability))
	}

	detectedLangs := make(map[string]int, len(det.Languages))
	for _, l := range det.Languages {
		detectedLangs[canonicalLanguageKey(l.ID, l.Name)] += l.FileCount
	}
	embeddedLangs := make(map[string]int, len(det.EmbeddedLanguages))
	embeddedRegions := make(map[string]int, len(det.EmbeddedLanguages))
	embeddedRegionCount := 0
	for _, l := range det.EmbeddedLanguages {
		key := canonicalLanguageKey(l.ID, l.Name)
		embeddedLangs[key] += l.FileCount
		embeddedRegions[key] += l.RegionCount
		embeddedRegionCount += l.RegionCount
	}
	detectedFW := make(map[string]framework.FrameworkInfo, len(frameworks))
	for _, fw := range frameworks {
		detectedFW[strings.ToLower(fw.Name)] = fw
	}
	buildNames := make([]string, 0, len(buildSystems))
	for _, bs := range buildSystems {
		buildNames = append(buildNames, bs.Name)
	}
	sort.Strings(buildNames)

	langFilter := language.NormalizeFilterSet(cfg.LanguageFilter)
	disabled := make(map[string]bool, len(cfg.DisabledAnalyzers))
	for _, d := range cfg.DisabledAnalyzers {
		if id := strings.ToLower(strings.TrimSpace(d)); id != "" {
			disabled[id] = true
		}
	}

	profile := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if profile == "" {
		profile = "fast"
	}
	policy := NormalizeAmbiguousHeaderPolicy(cfg.AmbiguousHeaderPolicy)

	ambiguousByFamily := make(map[string]int)
	plan := ExecutionPlan{
		SemanticSupport:       make(map[string]string),
		AmbiguousHeaderPolicy: policy,
	}
	for _, fd := range det.Files {
		if fd.Status != language.Ambiguous {
			continue
		}
		plan.AmbiguousFiles = append(plan.AmbiguousFiles, AmbiguousFile{
			Path:       fd.Path,
			Confidence: fd.Confidence,
			Evidence:   append([]string(nil), fd.Evidence...),
			Family:     fd.AmbiguousFamily,
		})
		if fd.AmbiguousFamily != "" {
			ambiguousByFamily[fd.AmbiguousFamily]++
		}
	}
	sort.Slice(plan.AmbiguousFiles, func(i, j int) bool {
		return plan.AmbiguousFiles[i].Path < plan.AmbiguousFiles[j].Path
	})

	for _, l := range det.Languages {
		key := canonicalLanguageKey(l.ID, l.Name)
		if caps, ok := language.CapabilitiesFor(key); ok && caps.Semantic {
			plan.SemanticSupport[key] = "supported"
		} else {
			plan.SemanticSupport[key] = "pending"
		}
	}

	ctx := planContext{
		detectedLangs:       detectedLangs,
		embeddedLangs:       embeddedLangs,
		embeddedRegions:     embeddedRegions,
		embeddedRegionCount: embeddedRegionCount,
		detectedFW:          detectedFW,
		buildNames:          buildNames,
		ambiguousByFamily:   ambiguousByFamily,
		policy:              policy,
		profile:             profile,
		files:               det.Files,
	}
	for _, a := range catalog {
		if disabled[strings.ToLower(a.ID)] {
			skipAnalyzer(&plan, a, "disabled by configuration")
			continue
		}
		if missing, known := firstMissingCapability(a.Requires, availableCapabilities); missing != "" {
			reason := fmt.Sprintf("requires unsupported capability %q", missing)
			if known {
				reason = fmt.Sprintf("requires unavailable capability %q", missing)
			}
			skipAnalyzer(&plan, a, reason)
			continue
		}
		if len(a.Profiles) > 0 && !containsIgnoreCase(a.Profiles, profile) {
			reason := fmt.Sprintf(
				"not enabled for profile %q (requires %s)",
				profile, strings.Join(a.Profiles, ", "),
			)
			skipAnalyzer(&plan, a, reason)
			continue
		}
		if len(langFilter) > 0 && len(a.Languages) > 0 && !language.FilterMatches(a.Languages, langFilter) {
			skipAnalyzer(&plan, a, "excluded by --language filter")
			continue
		}
		switch a.Kind {
		case KindLanguage, KindSemantic:
			ctx.addLanguageAnalyzer(&plan, a)
		case KindFramework, KindInfrastructure:
			ctx.addFrameworkAnalyzer(&plan, a)
		default:
			ctx.addDefaultAnalyzer(&plan, a)
		}
	}

	sortPlan(&plan)
	return plan
}

// planContext carries the detection snapshot shared by the per-kind selection
// helpers so the selection branches stay small and independently readable.
type planContext struct {
	detectedLangs       map[string]int
	embeddedLangs       map[string]int
	embeddedRegions     map[string]int
	embeddedRegionCount int
	detectedFW          map[string]framework.FrameworkInfo
	buildNames          []string
	ambiguousByFamily   map[string]int
	policy              string
	profile             string
	files               []language.FileDetection
}

func skipAnalyzer(plan *ExecutionPlan, analyzer AnalyzerMetadata, reason string) {
	plan.Skipped = append(plan.Skipped, SkippedAnalyzer{Analyzer: analyzer, Reason: reason})
}

func selectAnalyzer(plan *ExecutionPlan, analyzer AnalyzerMetadata, reason string) {
	plan.Selected = append(plan.Selected, PlannedAnalyzer{Analyzer: analyzer, Reason: reason})
}

// addLanguageAnalyzer selects or skips one language/semantic catalog entry.
func (c planContext) addLanguageAnalyzer(plan *ExecutionPlan, analyzer AnalyzerMetadata) {
	if len(analyzer.Languages) == 0 && analyzer.SupportsEmbedded() && !analyzer.CanReceiveWholeFiles() {
		if c.embeddedRegionCount == 0 {
			skipAnalyzer(plan, analyzer, "no embedded language regions detected")
			return
		}
		reason := fmt.Sprintf("detected %d embedded language region(s)", c.embeddedRegionCount)
		selectAnalyzer(plan, analyzer, reason)
		return
	}

	matchedLang, standaloneCount, embeddedEvidenceCount := c.languageEvidence(analyzer.Languages)
	fileCount := standaloneCount
	if !analyzer.CanReceiveWholeFiles() {
		fileCount = 0
	}
	embeddedCount := embeddedEvidenceCount
	if !analyzer.SupportsEmbedded() {
		embeddedCount = 0
	}
	ambigFamily, ambigFamilyCount := c.ambiguousEvidence(analyzer)
	ambigCount := 0
	if c.policy == AmbiguousHeadersFamily {
		ambigCount = ambigFamilyCount
	}

	if fileCount == 0 && embeddedCount == 0 && ambigCount == 0 {
		reason := languageSkipReason(
			analyzer, matchedLang, standaloneCount, embeddedEvidenceCount, ambigFamilyCount,
		)
		skipAnalyzer(plan, analyzer, reason)
		return
	}
	if fileCount == 0 && embeddedCount == 0 && ambigCount > 0 {
		selectAnalyzer(plan, analyzer, fmt.Sprintf(
			"%d ambiguous %s header(s) allowed by explicit family policy",
			ambigCount, languageLabel(ambigFamily),
		))
		return
	}
	reason := languageSelectionReason(matchedLang, fileCount, embeddedCount, ambigCount, ambigFamily)
	selectAnalyzer(plan, analyzer, reason)
}

func (c planContext) languageEvidence(declared []string) (string, int, int) {
	matchedLang := ""
	standaloneCount := 0
	embeddedEvidenceCount := 0
	for _, lang := range declared {
		for _, id := range language.ExpandLanguage(lang) {
			if c.detectedLangs[id] > 0 {
				matchedLang = firstNonEmpty(matchedLang, lang)
				standaloneCount = standaloneCount + c.detectedLangs[id]
			}
			if c.embeddedLangs[id] > 0 {
				matchedLang = firstNonEmpty(matchedLang, lang)
				embeddedEvidenceCount = embeddedEvidenceCount + c.embeddedLangs[id]
			}
		}
	}
	return matchedLang, standaloneCount, embeddedEvidenceCount
}

func (c planContext) ambiguousEvidence(analyzer AnalyzerMetadata) (string, int) {
	if !analyzer.CanReceiveWholeFiles() {
		return "", 0
	}
	return matchingAmbiguousFamily(analyzer.Languages, c.ambiguousByFamily)
}

func languageSkipReason(
	analyzer AnalyzerMetadata,
	matchedLang string,
	standaloneCount, embeddedEvidenceCount, ambigFamilyCount int,
) string {
	reason := fmt.Sprintf("no %s files detected", languageLabels(analyzer.Languages))
	switch {
	case standaloneCount > 0 && !analyzer.CanReceiveWholeFiles() && analyzer.SupportsEmbedded():
		return fmt.Sprintf(
			"only standalone %s content detected; analyzer declares embedded-only scope",
			languageLabel(matchedLang),
		)
	case embeddedEvidenceCount > 0 && !analyzer.SupportsEmbedded():
		return fmt.Sprintf(
			"only embedded %s content detected; analyzer does not declare embedded scope",
			languageLabel(matchedLang),
		)
	case ambigFamilyCount > 0:
		reason += fmt.Sprintf(
			"; %d ambiguous header(s) left unresolved (use --ambiguous-headers=family or an explicit language override)",
			ambigFamilyCount,
		)
	}
	return reason
}

func languageSelectionReason(matchedLang string, fileCount, embeddedCount, ambigCount int, ambigFamily string) string {
	reason := fmt.Sprintf("detected %d %s file(s)", fileCount, languageLabel(matchedLang))
	if fileCount == 0 {
		reason = fmt.Sprintf("embedded %s in %d host file(s)", languageLabel(matchedLang), embeddedCount)
	} else if embeddedCount > 0 {
		reason = fmt.Sprintf(
			"detected %d %s file(s); embedded in %d host file(s)",
			fileCount, languageLabel(matchedLang), embeddedCount,
		)
	}
	if ambigCount == 0 {
		return reason
	}
	return reason + fmt.Sprintf(
		"; %d ambiguous %s header(s) allowed by explicit family policy",
		ambigCount, languageLabel(ambigFamily),
	)
}

// addFrameworkAnalyzer selects or skips one framework/infrastructure entry.
func (c planContext) addFrameworkAnalyzer(plan *ExecutionPlan, analyzer AnalyzerMetadata) {
	matchedFW := c.matchedFramework(analyzer.Frameworks)
	if matchedFW == "" {
		skipAnalyzer(plan, analyzer, fmt.Sprintf("%s not detected", strings.Join(analyzer.Frameworks, "/")))
		return
	}
	if reason := c.frameworkScopeReason(analyzer, matchedFW); reason != "" {
		skipAnalyzer(plan, analyzer, reason)
		return
	}
	selectAnalyzer(plan, analyzer, fmt.Sprintf("detected %s", matchedFW))
}

func (c planContext) matchedFramework(names []string) string {
	index := slices.IndexFunc(names, func(name string) bool {
		_, ok := c.detectedFW[strings.ToLower(name)]
		return ok
	})
	if index < 0 {
		return ""
	}
	return names[index]
}

func (c planContext) frameworkScopeReason(analyzer AnalyzerMetadata, matchedFW string) string {
	if analyzer.SupportsEmbedded() && !analyzer.CanReceiveWholeFiles() {
		evidence := embeddedRegionEvidence(analyzer.Languages, c.embeddedRegions, c.embeddedRegionCount)
		if evidence == 0 {
			return fmt.Sprintf(
				"%s detected but no embedded %s regions detected",
				matchedFW, languageLabels(analyzer.Languages),
			)
		}
	}
	if !analyzer.IsRepositoryWide() && len(analyzer.FilePatterns) > 0 {
		roots := frameworkRootsFor(analyzer, c.detectedFW)
		if matchingScopeFiles(analyzer.FilePatterns, c.files, roots) == 0 {
			return fmt.Sprintf(
				"%s detected but no files match declared scope %s",
				matchedFW, strings.Join(analyzer.FilePatterns, ", "),
			)
		}
	}
	return ""
}

// addDefaultAnalyzer selects or skips one catalog entry that has no explicit
// language or framework kind.
func (c planContext) addDefaultAnalyzer(plan *ExecutionPlan, analyzer AnalyzerMetadata) {
	if containsIgnoreCase(analyzer.Requires, "dependencies") {
		if len(c.buildNames) == 0 {
			skipAnalyzer(plan, analyzer, "no package/build manifest detected")
			return
		}
		reason := fmt.Sprintf("detected build system(s): %s", strings.Join(c.buildNames, ", "))
		selectAnalyzer(plan, analyzer, reason)
		return
	}
	if analyzer.SupportsEmbedded() && !analyzer.CanReceiveWholeFiles() {
		evidence := embeddedRegionEvidence(analyzer.Languages, c.embeddedRegions, c.embeddedRegionCount)
		if evidence == 0 {
			skipAnalyzer(plan, analyzer, fmt.Sprintf("no embedded %s regions detected", languageLabels(analyzer.Languages)))
			return
		}
		reason := fmt.Sprintf("detected %d embedded %s region(s)", evidence, languageLabels(analyzer.Languages))
		selectAnalyzer(plan, analyzer, reason)
		return
	}
	if !analyzer.IsRepositoryWide() && len(analyzer.FilePatterns) > 0 {
		matched := matchingScopeFiles(analyzer.FilePatterns, c.files, nil)
		if matched == 0 {
			reason := fmt.Sprintf("no files match declared scope %s", strings.Join(analyzer.FilePatterns, ", "))
			skipAnalyzer(plan, analyzer, reason)
			return
		}
		reason := fmt.Sprintf(
			"enabled for profile %q; %d file(s) match declared scope %s",
			c.profile, matched, strings.Join(analyzer.FilePatterns, ", "),
		)
		selectAnalyzer(plan, analyzer, reason)
		return
	}
	reason := fmt.Sprintf("enabled for profile %q; %s", c.profile, analyzerScopeReason(analyzer))
	selectAnalyzer(plan, analyzer, reason)
}

func firstNonEmpty(current, candidate string) string {
	if current == "" {
		return candidate
	}
	return current
}

// firstMissingCapability returns the first required capability that this build
// cannot provide and whether the capability is known at all. It returns the
// original declaration so the skip reason is actionable.
func firstMissingCapability(required []string, available map[string]bool) (string, bool) {
	for _, capability := range required {
		normalized := normalizeCapabilityToken(capability)
		if normalized == "" {
			return capability, false
		}
		if !IsKnownRequiredCapability(normalized) {
			return capability, false
		}
		if !available[normalized] {
			return capability, true
		}
	}
	return "", false
}

func matchingScopeFiles(patterns []string, files []language.FileDetection, roots []string) int {
	count := 0
	for _, file := range files {
		if !language.IsRoutableFile(file) {
			continue
		}
		if len(roots) > 0 && !PathWithinRoots(file.Path, roots) {
			continue
		}
		if MatchAnyFilePattern(patterns, file.Path) {
			count++
		}
	}
	return count
}

// frameworkRootsFor mirrors execution routing: framework analyzers are scoped
// to the roots reported for each framework they declare.
func frameworkRootsFor(meta AnalyzerMetadata, detected map[string]framework.FrameworkInfo) []string {
	var roots []string
	for _, name := range meta.Frameworks {
		if info, ok := detected[strings.ToLower(name)]; ok {
			roots = append(roots, info.Roots...)
		}
	}
	return roots
}

// embeddedRegionEvidence counts the embedded regions an analyzer can route.
// An analyzer with no language declaration receives every embedded region.
func embeddedRegionEvidence(declared []string, byLanguage map[string]int, total int) int {
	if len(declared) == 0 {
		return total
	}
	seen := make(map[string]bool, len(declared))
	ids := make([]string, 0, len(declared))
	for _, lang := range declared {
		for _, id := range language.ExpandLanguage(lang) {
			if seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	evidence := 0
	for _, id := range ids {
		evidence = evidence + byLanguage[id]
	}
	return evidence
}

// sortPlan makes selection and skip output independent of catalog/map order.
func sortPlan(plan *ExecutionPlan) {
	sort.SliceStable(plan.Selected, func(i, j int) bool {
		if plan.Selected[i].Analyzer.ID != plan.Selected[j].Analyzer.ID {
			return plan.Selected[i].Analyzer.ID < plan.Selected[j].Analyzer.ID
		}
		return plan.Selected[i].Reason < plan.Selected[j].Reason
	})
	sort.SliceStable(plan.Skipped, func(i, j int) bool {
		if plan.Skipped[i].Analyzer.ID != plan.Skipped[j].Analyzer.ID {
			return plan.Skipped[i].Analyzer.ID < plan.Skipped[j].Analyzer.ID
		}
		return plan.Skipped[i].Reason < plan.Skipped[j].Reason
	})
}

func languageLabel(id string) string {
	if id == "" {
		return "language"
	}
	if definition, ok := language.DefinitionByID(id); ok {
		return definition.DisplayName
	}
	if family, ok := language.CanonicalFamily(id); ok {
		if family == language.FamilyC {
			return "C/C++"
		}
		return family
	}
	return id
}

func languageLabels(ids []string) string {
	labels := make([]string, 0, len(ids))
	for _, id := range ids {
		labels = append(labels, languageLabel(id))
	}
	if len(labels) == 0 {
		return "language"
	}
	return strings.Join(labels, "/")
}

func analyzerScopeReason(meta AnalyzerMetadata) string {
	if meta.IsRepositoryWide() {
		return "repository-wide scope"
	}
	if meta.SupportsEmbedded() && !meta.CanReceiveWholeFiles() {
		if len(meta.Languages) > 0 {
			return "embedded scope for " + languageLabels(meta.Languages)
		}
		return "embedded-only scope"
	}
	if len(meta.FilePatterns) > 0 {
		return "file scope " + strings.Join(meta.FilePatterns, ", ")
	}
	if len(meta.Languages) > 0 {
		return "language scope " + languageLabels(meta.Languages)
	}
	return "repository-wide fallback scope"
}

// canonicalLanguageKey resolves an ID or name to its canonical ID, falling
// back to a lowercase name for identifiers outside the built-in catalog.
func canonicalLanguageKey(id, name string) string {
	if id != "" {
		if canonical, ok := language.CanonicalID(id); ok {
			return canonical
		}
	}
	if canonical, ok := language.CanonicalID(name); ok {
		return canonical
	}
	if id != "" {
		return strings.ToLower(id)
	}
	return strings.ToLower(name)
}

// matchingAmbiguousFamily returns the family an analyzer fully covers and the
// number of unresolved files in that family. Partial claims (C-only or
// C++-only) never match.
func matchingAmbiguousFamily(declared []string, counts map[string]int) (string, int) {
	families := make([]string, 0, len(counts))
	for family := range counts {
		families = append(families, family)
	}
	sort.Strings(families)
	for _, family := range families {
		if counts[family] > 0 && language.DeclaresFamily(declared, family) {
			return family, counts[family]
		}
	}
	return "", 0
}

func containsIgnoreCase(list []string, target string) bool {
	return slices.ContainsFunc(list, func(item string) bool {
		return strings.EqualFold(item, target)
	})
}
