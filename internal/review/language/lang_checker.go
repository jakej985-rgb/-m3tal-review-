// Package language is the legacy per-file detection facade used by the review
// rules. Language classification is owned by internal/detection/language; this
// package only converts canonical results into the historical CodeLanguage and
// Confidence shape. It contains no language-detection extension table, shebang
// parser, or content sniffer of its own; IsLikelySourceFile is coverage policy.
package language

import (
	"path"
	"strings"
	"sync"

	detectionlanguage "github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

type CodeLanguage string

const (
	LanguageGo         CodeLanguage = "go"
	LanguageJavaScript CodeLanguage = "javascript"
	LanguageTypeScript CodeLanguage = "typescript"
	LanguagePython     CodeLanguage = "python"
	LanguageJava       CodeLanguage = "java"
	LanguageKotlin     CodeLanguage = "kotlin"
	LanguageC          CodeLanguage = "c"
	LanguageCpp        CodeLanguage = "cpp"
	LanguageCSharp     CodeLanguage = "csharp"
	LanguageRust       CodeLanguage = "rust"
	LanguageSwift      CodeLanguage = "swift"
	LanguageDart       CodeLanguage = "dart"
	LanguagePHP        CodeLanguage = "php"
	LanguageShell      CodeLanguage = "shell"
	LanguageUnknown    CodeLanguage = "unknown"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "High"
	ConfidenceMedium Confidence = "Medium"
	ConfidenceLow    Confidence = "Low"
)

type DetectionResult struct {
	Language   CodeLanguage `json:"language"`
	Confidence Confidence   `json:"confidence"`
	Reason     string       `json:"reason"`
}

var (
	defaultOverridesMu sync.RWMutex
	defaultOverrides   map[string]string
)

// SetDefaultOverrides configures global default language overrides.
func SetDefaultOverrides(overrides map[string]string) {
	defaultOverridesMu.Lock()
	defer defaultOverridesMu.Unlock()
	if len(overrides) == 0 {
		defaultOverrides = nil
		return
	}
	defaultOverrides = make(map[string]string, len(overrides))
	for k, v := range overrides {
		defaultOverrides[k] = v
	}
}

// GetDefaultOverrides returns a copy of the active global default language overrides.
func GetDefaultOverrides() map[string]string {
	defaultOverridesMu.RLock()
	defer defaultOverridesMu.RUnlock()
	if len(defaultOverrides) == 0 {
		return nil
	}
	res := make(map[string]string, len(defaultOverrides))
	for k, v := range defaultOverrides {
		res[k] = v
	}
	return res
}

// NormalizeLanguage canonicalizes a legacy language name, alias, or display
// name to a language the review rules can analyze. Unregistered names and
// canonical languages without a review analyzer (for example yaml, terraform,
// and dockerfile) become LanguageUnknown rather than creating an unsupported
// rule target.
func NormalizeLanguage(name string) CodeLanguage {
	id, ok := detectionlanguage.CanonicalID(name)
	if !ok {
		return LanguageUnknown
	}
	return reviewLanguage(id)
}

// reviewLanguage narrows a canonical ID to the languages the legacy review
// rules can analyze. Review rules historically treated non-code files
// (Dockerfile, Terraform, YAML, HTML, ...) as LanguageUnknown; preserving that
// conversion keeps those rules working without a second detection table.
func reviewLanguage(id string) CodeLanguage {
	switch CodeLanguage(id) {
	case LanguageGo, LanguageJavaScript, LanguageTypeScript, LanguagePython,
		LanguageJava, LanguageKotlin, LanguageC, LanguageCpp, LanguageCSharp,
		LanguageRust, LanguageSwift, LanguageDart, LanguagePHP, LanguageShell:
		return CodeLanguage(id)
	default:
		return LanguageUnknown
	}
}

// CodeChecker identifies the language from file path, overrides, and content.
// It is a compatibility adapter: detection is delegated to the canonical
// detector so review rules and repository detection cannot disagree.
type CodeChecker struct {
	Overrides map[string]string
}

// NewChecker creates a CodeChecker with specified language overrides.
func NewChecker(overrides map[string]string) *CodeChecker {
	return &CodeChecker{Overrides: overrides}
}

// Language reports the detected language for backwards compatibility.
func (c CodeChecker) Language(file string) CodeLanguage {
	return c.Detect(file, nil).Language
}

// Detect identifies the language with confidence metric and reason. An
// ambiguous or binary result is reported as LanguageUnknown because the legacy
// shape has no ambiguity state; callers must not guess a concrete language.
func (c CodeChecker) Detect(file string, content []byte) DetectionResult {
	overrides := c.Overrides
	if overrides == nil {
		overrides = GetDefaultOverrides()
	}

	fd := detectionlanguage.DetectFile(file, content, overrides)
	lang := LanguageUnknown
	// Review rules historically treated manifests (go.mod, Cargo.toml,
	// Dockerfile, pubspec.yaml, ...) as non-source. Explicit overrides are
	// applied before filename detection and do not set IsManifest, so an
	// override still selects the requested language.
	if fd.Status == detectionlanguage.Detected && !fd.IsManifest {
		lang = reviewLanguage(fd.LanguageID)
	}
	confidence := confidenceFor(fd)
	if lang == LanguageUnknown {
		// A canonical language with no review analyzer is not a confident
		// review target, even when the detector itself was confident.
		confidence = ConfidenceLow
	}

	return DetectionResult{
		Language:   lang,
		Confidence: confidence,
		Reason:     strings.Join(fd.Evidence, "; "),
	}
}

func confidenceFor(fd detectionlanguage.FileDetection) Confidence {
	if fd.Status != detectionlanguage.Detected {
		return ConfidenceLow
	}
	switch {
	case fd.Confidence >= 0.9:
		return ConfidenceHigh
	case fd.Confidence >= 0.7:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

// Detect is a convenience function using global default configuration.
func Detect(file string, content []byte) DetectionResult {
	return (CodeChecker{}).Detect(file, content)
}

// DetectWithOverrides detects language with specific explicit overrides.
func DetectWithOverrides(file string, content []byte, overrides map[string]string) DetectionResult {
	return (CodeChecker{Overrides: overrides}).Detect(file, content)
}

// IsLikelySourceFile reports common source-code extensions that may not have
// a dedicated analyzer. Audits use this to avoid reporting a complete pass
// when a source file was skipped by every language-aware rule. Ambiguous .h
// headers are included because they are not assigned a language without an
// explicit policy.
func IsLikelySourceFile(file string) bool {
	ext := strings.ToLower(path.Ext(file))
	switch ext {
	case ".h", ".rb", ".rake", ".scala", ".sc", ".dart", ".vue", ".svelte",
		".sql", ".lua", ".r", ".m", ".mm", ".pl", ".pm", ".ex", ".exs",
		".erl", ".hrl", ".clj", ".cljs", ".cljc", ".groovy", ".gradle",
		".fish", ".elm", ".hs", ".lhs",
		".jl", ".nim", ".nix", ".proto", ".graphql", ".gql",
		".tf", ".hcl", ".sol", ".v", ".sv", ".asm", ".s":
		return true
	default:
		return false
	}
}
