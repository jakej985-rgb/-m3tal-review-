package planning

import (
	"fmt"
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

	for _, a := range catalog {
		if disabled[strings.ToLower(a.ID)] {
			plan.Skipped = append(plan.Skipped, SkippedAnalyzer{Analyzer: a, Reason: "disabled by configuration"})
			continue
		}
		if missing, known := firstMissingCapability(a.Requires, availableCapabilities); missing != "" {
			reason := fmt.Sprintf("requires unsupported capability %q", missing)
			if known {
				reason = fmt.Sprintf("requires unavailable capability %q", missing)
			}
			plan.Skipped = append(plan.Skipped, SkippedAnalyzer{Analyzer: a, Reason: reason})
			continue
		}
		if len(a.Profiles) > 0 && !containsIgnoreCase(a.Profiles, profile) {
			plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
				Analyzer: a,
				Reason:   fmt.Sprintf("not enabled for profile %q (requires %s)", profile, strings.Join(a.Profiles, ", ")),
			})
			continue
		}
		if len(langFilter) > 0 && len(a.Languages) > 0 && !language.FilterMatches(a.Languages, langFilter) {
			plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
				Analyzer: a,
				Reason:   "excluded by --language filter",
			})
			continue
		}

		switch a.Kind {
		case KindLanguage, KindSemantic:
			if len(a.Languages) == 0 && a.SupportsEmbedded() && !a.CanReceiveWholeFiles() {
				if embeddedRegionCount == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{Analyzer: a, Reason: "no embedded language regions detected"})
					continue
				}
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("detected %d embedded language region(s)", embeddedRegionCount),
				})
				continue
			}
			matchedLang := ""
			standaloneCount := 0
			embeddedEvidenceCount := 0
			for _, lang := range a.Languages {
				for _, id := range language.ExpandLanguage(lang) {
					if n := detectedLangs[id]; n > 0 {
						if matchedLang == "" {
							matchedLang = lang
						}
						standaloneCount += n
					}
					if n := embeddedLangs[id]; n > 0 {
						if matchedLang == "" {
							matchedLang = lang
						}
						embeddedEvidenceCount += n
					}
				}
			}
			fileCount := standaloneCount
			if !a.CanReceiveWholeFiles() {
				fileCount = 0
			}
			embeddedCount := embeddedEvidenceCount
			if !a.SupportsEmbedded() {
				embeddedCount = 0
			}
			// Match the family once: the same count feeds routing under the
			// explicit family policy and the skip diagnostic under skip.
			ambigFamily, ambigFamilyCount := matchingAmbiguousFamily(a.Languages, ambiguousByFamily)
			if !a.CanReceiveWholeFiles() {
				ambigFamily = ""
				ambigFamilyCount = 0
			}
			ambigCount := 0
			if policy == AmbiguousHeadersFamily {
				ambigCount = ambigFamilyCount
			}
			if fileCount == 0 && embeddedCount == 0 && ambigCount == 0 {
				reason := fmt.Sprintf("no %s files detected", languageLabels(a.Languages))
				switch {
				case standaloneCount > 0 && !a.CanReceiveWholeFiles() && a.SupportsEmbedded():
					reason = fmt.Sprintf("only standalone %s content detected; analyzer declares embedded-only scope", languageLabel(matchedLang))
				case embeddedEvidenceCount > 0 && !a.SupportsEmbedded():
					reason = fmt.Sprintf("only embedded %s content detected; analyzer does not declare embedded scope", languageLabel(matchedLang))
				case ambigFamilyCount > 0:
					reason += fmt.Sprintf("; %d ambiguous header(s) left unresolved (use --ambiguous-headers=family or an explicit language override)", ambigFamilyCount)
				}
				plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
					Analyzer: a,
					Reason:   reason,
				})
				continue
			}
			if fileCount == 0 && embeddedCount == 0 && ambigCount > 0 {
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("%d ambiguous %s header(s) allowed by explicit family policy", ambigCount, languageLabel(ambigFamily)),
				})
				continue
			}
			reason := fmt.Sprintf("detected %d %s file(s)", fileCount, languageLabel(matchedLang))
			if fileCount == 0 {
				reason = fmt.Sprintf("embedded %s in %d host file(s)", languageLabel(matchedLang), embeddedCount)
			} else if embeddedCount > 0 {
				reason = fmt.Sprintf("detected %d %s file(s); embedded in %d host file(s)", fileCount, languageLabel(matchedLang), embeddedCount)
			}
			if ambigCount > 0 {
				reason += fmt.Sprintf("; %d ambiguous %s header(s) allowed by explicit family policy", ambigCount, languageLabel(ambigFamily))
			}
			plan.Selected = append(plan.Selected, PlannedAnalyzer{
				Analyzer: a,
				Reason:   reason,
			})

		case KindFramework, KindInfrastructure:
			matchedFW := ""
			for _, fw := range a.Frameworks {
				if _, ok := detectedFW[strings.ToLower(fw)]; ok {
					matchedFW = fw
					break
				}
			}
			if matchedFW == "" {
				plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("%s not detected", strings.Join(a.Frameworks, "/")),
				})
				continue
			}
			if a.SupportsEmbedded() && !a.CanReceiveWholeFiles() {
				evidence := embeddedRegionEvidence(a.Languages, embeddedRegions, embeddedRegionCount)
				if evidence == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
						Analyzer: a,
						Reason:   fmt.Sprintf("%s detected but no embedded %s regions detected", matchedFW, languageLabels(a.Languages)),
					})
					continue
				}
			}
			if !a.IsRepositoryWide() && len(a.FilePatterns) > 0 {
				if matchingScopeFiles(a.FilePatterns, det.Files, frameworkRootsFor(a, detectedFW)) == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
						Analyzer: a,
						Reason:   fmt.Sprintf("%s detected but no files match declared scope %s", matchedFW, strings.Join(a.FilePatterns, ", ")),
					})
					continue
				}
			}
			plan.Selected = append(plan.Selected, PlannedAnalyzer{
				Analyzer: a,
				Reason:   fmt.Sprintf("detected %s", matchedFW),
			})

		default:
			if containsIgnoreCase(a.Requires, "dependencies") {
				if len(buildNames) == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
						Analyzer: a,
						Reason:   "no package/build manifest detected",
					})
					continue
				}
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("detected build system(s): %s", strings.Join(buildNames, ", ")),
				})
				continue
			}
			if a.SupportsEmbedded() && !a.CanReceiveWholeFiles() {
				evidence := embeddedRegionEvidence(a.Languages, embeddedRegions, embeddedRegionCount)
				if evidence == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
						Analyzer: a,
						Reason:   fmt.Sprintf("no embedded %s regions detected", languageLabels(a.Languages)),
					})
					continue
				}
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("detected %d embedded %s region(s)", evidence, languageLabels(a.Languages)),
				})
				continue
			}
			if !a.IsRepositoryWide() && len(a.FilePatterns) > 0 {
				matched := matchingScopeFiles(a.FilePatterns, det.Files, nil)
				if matched == 0 {
					plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
						Analyzer: a,
						Reason:   fmt.Sprintf("no files match declared scope %s", strings.Join(a.FilePatterns, ", ")),
					})
					continue
				}
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("enabled for profile %q; %d file(s) match declared scope %s", profile, matched, strings.Join(a.FilePatterns, ", ")),
				})
				continue
			}
			plan.Selected = append(plan.Selected, PlannedAnalyzer{
				Analyzer: a,
				Reason:   fmt.Sprintf("enabled for profile %q; %s", profile, analyzerScopeReason(a)),
			})
		}
	}

	sortPlan(&plan)
	return plan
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
		if len(roots) > 0 && !matchesFrameworkRoot(file.Path, roots) {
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

func matchesFrameworkRoot(filePath string, roots []string) bool {
	for _, root := range roots {
		if root == "." || root == "" || filePath == root || strings.HasPrefix(filePath, root+"/") {
			return true
		}
	}
	return false
}

// embeddedRegionEvidence counts the embedded regions an analyzer can route.
// An analyzer with no language declaration receives every embedded region.
func embeddedRegionEvidence(declared []string, byLanguage map[string]int, total int) int {
	if len(declared) == 0 {
		return total
	}
	seen := make(map[string]bool, len(declared))
	evidence := 0
	for _, lang := range declared {
		for _, id := range language.ExpandLanguage(lang) {
			if seen[id] {
				continue
			}
			seen[id] = true
			evidence += byLanguage[id]
		}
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
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}
