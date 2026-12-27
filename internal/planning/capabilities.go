package planning

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

// AnalyzerKind classifies an analyzer's role in the system.
type AnalyzerKind string

const (
	// ScopeFile means the analyzer accepts whole host files. ScopeEmbedded
	// means it accepts language regions extracted from a host file; when it is
	// the only non-repository scope, whole host files are excluded.
	// ScopeRepository means it consumes the repository as a whole rather than
	// a language- or pattern-selected subset.
	ScopeFile       = "file"
	ScopeEmbedded   = "embedded"
	ScopeRepository = "repository"

	KindLanguage       AnalyzerKind = "language"
	KindFramework      AnalyzerKind = "framework"
	KindInfrastructure AnalyzerKind = "infrastructure"
	KindCrossLanguage  AnalyzerKind = "crosslanguage"
	KindQuality        AnalyzerKind = "quality"
	KindSemantic       AnalyzerKind = "semantic"
)

// AnalyzerMetadata describes a registered analyzer and its applicability.
//
// Languages contains canonical language IDs and, only where the analyzer
// genuinely covers every member, canonical family IDs. Selection and routing
// never rely on an analyzer's display name. FilePatterns are repository-
// relative globs for files that do not carry one of the declared languages
// (for example AndroidManifest.xml or Dockerfiles). FilePatterns require file
// scope. An embedded-only analyzer cannot declare them. Scopes declares which
// inputs execution may route to the analyzer. An empty scope list preserves
// the historical file-only default. Capabilities lists what the analyzer
// provides. Requires lists the execution support it needs before it can run.
// An unknown or unavailable requirement is reported as an explicit planner
// skip.
type AnalyzerMetadata struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Kind       AnalyzerKind `json:"kind"`
	Languages  []string     `json:"languages,omitempty"`
	Frameworks []string     `json:"frameworks,omitempty"`
	Profiles   []string     `json:"profiles,omitempty"`
	// Capabilities is what the analyzer provides. Requires is the execution
	// support it must receive before it can run; unavailable requirements are
	// planner skips, while a provided capability is informational.
	Capabilities []string `json:"capabilities,omitempty"`
	Requires     []string `json:"requires,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	FilePatterns []string `json:"file_patterns,omitempty"`
	Description  string   `json:"description"`
}

// hasScope reports whether the analyzer declares one canonical scope.
func (m AnalyzerMetadata) hasScope(scope string) bool {
	return slices.ContainsFunc(m.Scopes, func(declared string) bool {
		return strings.EqualFold(declared, scope)
	})
}

// SupportsEmbedded reports whether the analyzer explicitly declares embedded
// region scope.
func (m AnalyzerMetadata) SupportsEmbedded() bool {
	return m.hasScope(ScopeEmbedded)
}

// HasFileScope reports whether the analyzer explicitly accepts whole host
// files. An empty scope list preserves the historical file-only default; an
// analyzer that declares only embedded scope receives no whole host files.
func (m AnalyzerMetadata) HasFileScope() bool {
	return len(m.Scopes) == 0 || m.hasScope(ScopeFile)
}

// CanReceiveWholeFiles reports whether planning and execution may route whole
// host files to the analyzer. Repository scope is a whole-file scope even
// though it is distinct from an explicit file scope.
func (m AnalyzerMetadata) CanReceiveWholeFiles() bool {
	return m.HasFileScope() || m.IsRepositoryWide()
}

// IsRepositoryWide reports whether the analyzer explicitly consumes the whole
// repository instead of a language- or pattern-selected subset.
func (m AnalyzerMetadata) IsRepositoryWide() bool {
	return m.hasScope(ScopeRepository)
}

// NormalizeAnalyzerMetadata canonicalizes IDs, scopes, capabilities, profiles,
// and file patterns at a planner/registry boundary. It does not mutate nested
// slices owned by the caller.
func NormalizeAnalyzerMetadata(meta AnalyzerMetadata) AnalyzerMetadata {
	meta.ID = strings.TrimSpace(meta.ID)
	meta.Name = strings.TrimSpace(meta.Name)
	meta.Description = strings.TrimSpace(meta.Description)
	meta.Languages = normalizeStringSet(meta.Languages, normalizeLanguageDeclaration)
	meta.Frameworks = normalizeStringSet(meta.Frameworks, strings.TrimSpace)
	meta.Profiles = normalizeStringSet(meta.Profiles, normalizeCapabilityToken)
	meta.Capabilities = normalizeStringSet(meta.Capabilities, normalizeCapabilityToken)
	meta.Requires = normalizeStringSet(meta.Requires, normalizeCapabilityToken)
	meta.Scopes = normalizeStringSet(meta.Scopes, normalizeCapabilityToken)
	meta.FilePatterns = NormalizeFilePatterns(meta.FilePatterns)
	return meta
}

// NormalizeAnalyzerCatalog returns a canonical, deterministically ordered copy
// of the catalog. Analyzer IDs are unique in a valid registry; sorting here
// also protects plan output from a caller-supplied map order.
func NormalizeAnalyzerCatalog(catalog []AnalyzerMetadata) []AnalyzerMetadata {
	out := make([]AnalyzerMetadata, len(catalog))
	for i, meta := range catalog {
		out[i] = NormalizeAnalyzerMetadata(meta)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return strings.Join(out[i].Languages, "\x00") < strings.Join(out[j].Languages, "\x00")
	})
	return out
}

// ValidateAnalyzerMetadata verifies the registry contract. It rejects unknown
// languages, duplicate IDs, unknown scopes, and unsafe file patterns. Unknown
// capabilities are not a structural error: the planner reports them as an
// explicit skip so a missing execution capability cannot silently broaden
// routing.
func ValidateAnalyzerMetadata(metas []AnalyzerMetadata) error {
	var problems []string
	ids := make(map[string]string, len(metas))
	for _, raw := range metas {
		if err := ValidateFilePatterns(raw.FilePatterns); err != nil {
			problems = append(problems, fmt.Sprintf("analyzer %q: %v", strings.TrimSpace(raw.ID), err))
		}
		meta := NormalizeAnalyzerMetadata(raw)
		if meta.ID == "" {
			problems = append(problems, "analyzer has an empty ID")
			continue
		}
		if previous, duplicate := ids[meta.ID]; duplicate {
			problems = append(problems, fmt.Sprintf(
				"analyzer ID %q is registered by both %q and %q",
				meta.ID, previous, meta.Name,
			))
		} else {
			ids[meta.ID] = meta.Name
		}
		for _, lang := range meta.Languages {
			if _, ok := language.NormalizeFilter(lang); !ok {
				problems = append(problems, fmt.Sprintf("analyzer %q declares unregistered language %q", meta.ID, lang))
			}
		}
		for _, scope := range meta.Scopes {
			switch scope {
			case ScopeFile, ScopeEmbedded, ScopeRepository:
			default:
				problems = append(problems, fmt.Sprintf("analyzer %q declares unknown file scope %q", meta.ID, scope))
			}
		}
		if len(meta.FilePatterns) > 0 && !meta.HasFileScope() {
			problems = append(problems, fmt.Sprintf("analyzer %q declares file patterns without file scope", meta.ID))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("invalid analyzer metadata:\n  - %s", strings.Join(problems, "\n  - "))
}

// requiredCapabilities is the subset that can appear in Requires. Provided-only
// categories such as framework or secrets are not execution prerequisites.
var requiredCapabilities = map[string]bool{
	"ast":          true,
	"static":       true,
	"semantic":     true,
	"flow":         true,
	"concurrency":  true,
	"typestate":    true,
	"repair":       true,
	"dependencies": true,
}

// IsKnownRequiredCapability reports whether a token can be an execution
// requirement. Provided-only categories are intentionally excluded.
func IsKnownRequiredCapability(capability string) bool {
	return requiredCapabilities[normalizeCapabilityToken(capability)]
}

// KnownRequiredCapabilities returns the execution capabilities this build can
// provide, sorted by name.
func KnownRequiredCapabilities() []string {
	out := make([]string, 0, len(requiredCapabilities))
	for capability := range requiredCapabilities {
		out = append(out, capability)
	}
	sort.Strings(out)
	return out
}

// MustDefaultAnalyzer returns one built-in analyzer's canonical metadata. The
// registry uses this shared table so analyzer metadata cannot drift between the
// planner catalog and the registered implementations.
func MustDefaultAnalyzer(id string) AnalyzerMetadata {
	for _, meta := range DefaultAnalyzers() {
		if meta.ID == id {
			return NormalizeAnalyzerMetadata(meta)
		}
	}
	panic("planning: unknown built-in analyzer " + id)
}

// DefaultAnalyzers returns the built-in analyzer catalog.
func DefaultAnalyzers() []AnalyzerMetadata {
	return []AnalyzerMetadata{
		{
			ID:           "lang-go",
			Name:         "Go language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"go"},
			Capabilities: []string{"ast", "static", "semantic", "repair"},
			Requires:     []string{"ast"},
			Scopes:       []string{ScopeFile},
			Description:  "Go AST, correctness, security, and slop analysis",
		},
		{
			ID:           "lang-python",
			Name:         "Python language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"python"},
			Capabilities: []string{"ast", "static", "repair"},
			Requires:     []string{"ast"},
			Scopes:       []string{ScopeFile},
			Description:  "Python AST, security, and slop analysis",
		},
		{
			ID:           "lang-js",
			Name:         "JavaScript language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"javascript"},
			Capabilities: []string{"ast", "static"},
			Requires:     []string{"ast"},
			Scopes:       []string{ScopeFile, ScopeEmbedded},
			Description:  "JavaScript security, bug, and slop analysis",
		},
		{
			ID:           "lang-ts",
			Name:         "TypeScript language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"typescript"},
			Capabilities: []string{"ast", "static"},
			Requires:     []string{"ast"},
			Scopes:       []string{ScopeFile},
			Description:  "TypeScript security, bug, and slop analysis",
		},
		{
			ID:           "lang-dart",
			Name:         "Dart language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"dart"},
			Capabilities: []string{"static"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile},
			Description:  "Dart static and pattern analysis",
		},
		{
			ID:           "lang-rust",
			Name:         "Rust language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"rust"},
			Capabilities: []string{"static"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile},
			Description:  "Rust safety, FFI, and async lock analysis",
		},
		{
			ID:           "lang-java",
			Name:         "Java language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"java", "kotlin"},
			Capabilities: []string{"static"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile},
			Description:  "Java and Kotlin security and concurrency analysis",
		},
		{
			ID:           "lang-cpp",
			Name:         "C/C++ language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"c", "cpp"},
			Capabilities: []string{"static"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile},
			Description:  "C/C++ buffer, exec, and header analysis",
		},
		{
			ID:           "lang-shell",
			Name:         "Shell language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"shell"},
			Capabilities: []string{"static"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile, ScopeEmbedded},
			Description:  "Shell script safety and injection analysis",
		},
		{
			ID:           "lang-sql",
			Name:         "SQL language analysis",
			Kind:         KindLanguage,
			Languages:    []string{"sql"},
			Capabilities: []string{"static", "ast", "semantic"},
			Requires:     []string{"static"},
			Scopes:       []string{ScopeFile},
			Description:  "PostgreSQL and Supabase SQL AST/semantic analysis (RLS, grants, PL/pgSQL)",
		},
		{
			ID:           "fw-flutter",
			Name:         "Flutter analysis",
			Kind:         KindFramework,
			Frameworks:   []string{"Flutter"},
			Languages:    []string{"dart"},
			Capabilities: []string{"framework"},
			Scopes:       []string{ScopeFile},
			Description:  "Flutter widget, accessibility, and lifecycle rules",
		},
		{
			ID:           "fw-react",
			Name:         "React analysis",
			Kind:         KindFramework,
			Frameworks:   []string{"React"},
			Languages:    []string{"javascript", "typescript"},
			Capabilities: []string{"framework"},
			Scopes:       []string{ScopeFile},
			Description:  "React hook and XSS sink rules",
		},
		{
			ID:           "fw-android",
			Name:         "Android analysis",
			Kind:         KindFramework,
			Frameworks:   []string{"Android"},
			Capabilities: []string{"framework"},
			Scopes:       []string{ScopeFile},
			FilePatterns: []string{"AndroidManifest.xml", "androidmanifest.xml"},
			Description:  "Android manifest security checks",
		},
		{
			ID:           "infra-docker",
			Name:         "Docker analysis",
			Kind:         KindInfrastructure,
			Frameworks:   []string{"Docker"},
			Capabilities: []string{"infrastructure"},
			Scopes:       []string{ScopeFile},
			FilePatterns: []string{"Dockerfile", "Dockerfile.*"},
			Description:  "Dockerfile security checks",
		},
		{
			ID:           "infra-gha",
			Name:         "GitHub Actions analysis",
			Kind:         KindInfrastructure,
			Frameworks:   []string{"GitHub Actions"},
			Capabilities: []string{"infrastructure"},
			Scopes:       []string{ScopeFile},
			FilePatterns: []string{".github/workflows/**/*.yml", ".github/workflows/**/*.yaml"},
			Description:  "Workflow pinning, permissions, and script injection checks",
		},
		{
			ID:           "infra-terraform",
			Name:         "Terraform analysis",
			Kind:         KindInfrastructure,
			Frameworks:   []string{"Terraform"},
			Capabilities: []string{"infrastructure"},
			Scopes:       []string{ScopeFile},
			FilePatterns: []string{"*.tf", "*.tfvars"},
			Description:  "Terraform CIDR and IaC misconfiguration checks",
		},
		{
			ID:           "cross-security",
			Name:         "Cross-language security",
			Kind:         KindCrossLanguage,
			Profiles:     []string{"fast", "security", "full"},
			Capabilities: []string{"secrets", "injection"},
			Scopes:       []string{ScopeRepository},
			Description:  "Secrets, credentials, and cross-language security patterns",
		},
		{
			ID:           "cross-deps",
			Name:         "Dependency analysis",
			Kind:         KindCrossLanguage,
			Profiles:     []string{"full", "security"},
			Capabilities: []string{"dependencies"},
			Requires:     []string{"dependencies"},
			Scopes:       []string{ScopeRepository},
			Description:  "Manifest pinning, licenses, and vulnerability checks",
		},
		{
			ID:           "semantic-go",
			Name:         "Go semantic analysis",
			Kind:         KindSemantic,
			Languages:    []string{"go"},
			Profiles:     []string{"full", "security"},
			Capabilities: []string{"flow", "concurrency", "typestate"},
			Requires:     []string{"flow", "concurrency", "typestate"},
			Scopes:       []string{ScopeFile},
			Description:  "Whole-program Go SSA flow, concurrency, and typestate engines",
		},
	}
}

func normalizeStringSet(values []string, normalize func(string) string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = normalize(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	slices.Sort(out)
	return out
}

func normalizeLanguageDeclaration(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if canonical, ok := language.NormalizeFilter(value); ok {
		return canonical
	}
	return strings.ToLower(value)
}

func normalizeCapabilityToken(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
