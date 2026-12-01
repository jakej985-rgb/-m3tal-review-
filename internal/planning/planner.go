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
	detectedLangs := make(map[string]int, len(det.Languages))
	for _, l := range det.Languages {
		detectedLangs[canonicalLanguageKey(l.ID, l.Name)] += l.FileCount
	}
	embeddedLangs := make(map[string]int, len(det.EmbeddedLanguages))
	for _, l := range det.EmbeddedLanguages {
		embeddedLangs[canonicalLanguageKey(l.ID, l.Name)] += l.FileCount
	}
	detectedFW := make(map[string]framework.FrameworkInfo, len(frameworks))
	for _, fw := range frameworks {
		detectedFW[strings.ToLower(fw.Name)] = fw
	}
	buildNames := make([]string, 0, len(buildSystems))
	for _, bs := range buildSystems {
		buildNames = append(buildNames, bs.Name)
	}

	langFilter := language.NormalizeFilterSet(cfg.LanguageFilter)
	disabled := make(map[string]bool, len(cfg.DisabledAnalyzers))
	for _, d := range cfg.DisabledAnalyzers {
		disabled[d] = true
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
		if caps, ok := language.CapabilitiesFor(canonicalLanguageKey(l.ID, l.Name)); ok && caps.Semantic {
			plan.SemanticSupport[l.Name] = "supported"
		} else {
			plan.SemanticSupport[l.Name] = "pending"
		}
	}

	for _, a := range catalog {
		if disabled[a.ID] {
			plan.Skipped = append(plan.Skipped, SkippedAnalyzer{Analyzer: a, Reason: "disabled by configuration"})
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
			matchedLang := ""
			count := 0
			embeddedCount := 0
			for _, lang := range a.Languages {
				for _, id := range language.ExpandLanguage(lang) {
					if n := detectedLangs[id]; n > 0 {
						if matchedLang == "" {
							matchedLang = lang
						}
						count += n
					}
					if n := embeddedLangs[id]; n > 0 {
						if matchedLang == "" {
							matchedLang = lang
						}
						embeddedCount += n
					}
				}
			}
			// Match the family once: the same count feeds routing under the
			// explicit family policy and the skip diagnostic under skip.
			ambigFamily, ambigFamilyCount := matchingAmbiguousFamily(a.Languages, ambiguousByFamily)
			ambigCount := 0
			if policy == AmbiguousHeadersFamily {
				ambigCount = ambigFamilyCount
			}
			if count == 0 && embeddedCount == 0 && ambigCount == 0 {
				reason := fmt.Sprintf("no %s files detected", strings.Join(a.Languages, "/"))
				if ambigFamilyCount > 0 {
					reason += fmt.Sprintf("; %d ambiguous header(s) left unresolved (use --ambiguous-headers=family or an explicit language override)", ambigFamilyCount)
				}
				plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
					Analyzer: a,
					Reason:   reason,
				})
				continue
			}
			if count == 0 && embeddedCount == 0 && ambigCount > 0 {
				plan.Selected = append(plan.Selected, PlannedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("%d ambiguous %s header(s) allowed by explicit family policy", ambigCount, ambigFamily),
				})
				continue
			}
			if count == 0 && !a.SupportsEmbedded() && ambigCount == 0 {
				plan.Skipped = append(plan.Skipped, SkippedAnalyzer{
					Analyzer: a,
					Reason:   fmt.Sprintf("only embedded %s content detected; analyzer does not declare embedded scope", matchedLang),
				})
				continue
			}
			reason := fmt.Sprintf("detected %d %s file(s)", count, matchedLang)
			if count == 0 {
				reason = fmt.Sprintf("embedded %s in %d host file(s)", matchedLang, embeddedCount)
			} else if embeddedCount > 0 {
				reason = fmt.Sprintf("detected %d %s file(s); embedded in %d host file(s)", count, matchedLang, embeddedCount)
			}
			if ambigCount > 0 {
				reason += fmt.Sprintf("; %d ambiguous %s header(s) allowed by explicit family policy", ambigCount, ambigFamily)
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
			plan.Selected = append(plan.Selected, PlannedAnalyzer{
				Analyzer: a,
				Reason:   fmt.Sprintf("detected %s", matchedFW),
			})

		default:
			if containsIgnoreCase(a.Capabilities, "dependencies") {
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
			plan.Selected = append(plan.Selected, PlannedAnalyzer{
				Analyzer: a,
				Reason:   fmt.Sprintf("enabled for profile %q", profile),
			})
		}
	}

	return plan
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
