package language

// DetectionStatus classifies how a file was identified.
type DetectionStatus string

const (
	Detected  DetectionStatus = "detected"
	Ambiguous DetectionStatus = "ambiguous"
	Unknown   DetectionStatus = "unknown"
	Excluded  DetectionStatus = "excluded"
	// Binary reports a file identified from name/extension metadata only,
	// because its content is binary or not valid UTF-8.
	Binary DetectionStatus = "binary"
)

// FileDetection records the language classification and supporting evidence for a single file.
type FileDetection struct {
	Path               string           `json:"path"`
	Language           string           `json:"language,omitempty"`
	LanguageID         string           `json:"language_id,omitempty"`
	SecondaryLanguages []string         `json:"secondary_languages,omitempty"`
	Embedded           []EmbeddedRegion `json:"embedded,omitempty"`
	Confidence         float64          `json:"confidence"`
	Status             DetectionStatus  `json:"status"`
	IsManifest         bool             `json:"is_manifest,omitempty"`
	Evidence           []string         `json:"evidence,omitempty"`
	// AmbiguousFamily names the language family a file could belong to when
	// its status is Ambiguous. It is empty when the ambiguity cannot be
	// attributed to a single family. The family is metadata only: it never
	// assigns a language or makes the file eligible for a language-specific
	// analyzer without an explicit policy.
	AmbiguousFamily string `json:"ambiguous_family,omitempty"`
}

// IsRoutableStatus reports whether execution may hand a file with this status
// to an analyzer. Excluded and binary files are inventory-only evidence; they
// are never routed, and planning must use the same predicate.
func IsRoutableStatus(status DetectionStatus) bool {
	return status != Excluded && status != Binary
}

// IsRoutableFile reports whether detection marked a file eligible for routing.
func IsRoutableFile(file FileDetection) bool {
	return IsRoutableStatus(file.Status)
}

// EmbeddedRegion describes a contiguous region of a host file whose content is
// written in another language. StartByte and EndByte are byte offsets into the
// host file; EndByte is exclusive. StartLine/StartColumn and EndLine/EndColumn
// are 1-based coordinates derived from those byte offsets, with columns counted
// in bytes. The region content is host-file content: detectors never synthesize
// source text for an embedded language.
type EmbeddedRegion struct {
	LanguageID  string   `json:"language_id"`
	Language    string   `json:"language,omitempty"`
	StartByte   int      `json:"start_byte"`
	EndByte     int      `json:"end_byte"`
	StartLine   int      `json:"start_line"`
	StartColumn int      `json:"start_column"`
	EndLine     int      `json:"end_line"`
	EndColumn   int      `json:"end_column"`
	Evidence    []string `json:"evidence,omitempty"`
}

// EmbeddedLanguageInfo summarizes an embedded language across the repository.
// FileCount counts host files containing at least one region of the language;
// RegionCount counts the regions themselves. Neither value contributes to
// LanguageInfo.FileCount, which remains the standalone source count.
type EmbeddedLanguageInfo struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	FileCount   int      `json:"file_count"`
	RegionCount int      `json:"region_count"`
	Confidence  float64  `json:"confidence"`
	Evidence    []string `json:"evidence,omitempty"`
}

// LanguageInfo summarizes a detected language across the repository.
type LanguageInfo struct {
	ID         string   `json:"id,omitempty"`
	Name       string   `json:"name"`
	Tier       int      `json:"tier"`
	FileCount  int      `json:"file_count"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
}

// RepositoryDetection is the full language detection result for a repository.
type RepositoryDetection struct {
	Languages []LanguageInfo  `json:"languages"`
	Files     []FileDetection `json:"files"`
	Unknown   []string        `json:"unknown,omitempty"`
	Ambiguous []string        `json:"ambiguous,omitempty"`
	Excluded  []string        `json:"excluded,omitempty"`
	// Binary lists files whose content is binary or undecodable. They are
	// classified from name metadata only and never counted as source files.
	Binary []string `json:"binary,omitempty"`
	// Warnings carries actionable configuration diagnostics (for example an
	// override targeting an unregistered language) without aborting detection.
	Warnings []string `json:"warnings,omitempty"`
	// EmbeddedLanguages summarizes secondary language coverage separately from
	// standalone source languages, so embedded content never inflates counts.
	EmbeddedLanguages []EmbeddedLanguageInfo `json:"embedded_languages,omitempty"`
}

// DetectConfig holds explicit user overrides for language detection.
//
// Override targets must resolve to a registered language ID, display name, or
// alias (see CanonicalID). Migration note: earlier builds accepted arbitrary
// override strings and turned them into ad-hoc languages. Unregistered targets
// are now rejected — the file is reported as unknown with an actionable
// diagnostic and a RepositoryDetection warning instead of inventing a language
// bucket that no analyzer can ever handle.
type DetectConfig struct {
	Overrides map[string]string // glob pattern or extension -> language ID, display name, or alias
}

// LanguageCapability honestly documents what m3tal-review supports for a language.
type LanguageCapability struct {
	ID         string   `json:"id,omitempty"`
	Name       string   `json:"name"`
	Tier       int      `json:"tier"`
	Extensions []string `json:"extensions"`
	Detection  bool     `json:"detection"`
	Basic      bool     `json:"basic_analysis"`
	Static     bool     `json:"static_analysis"`
	AST        bool     `json:"ast_analysis"`
	Semantic   bool     `json:"semantic_analysis"`
	Flow       bool     `json:"flow_analysis"`
	Repair     bool     `json:"repair"`
}
