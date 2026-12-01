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
	Path               string          `json:"path"`
	Language           string          `json:"language,omitempty"`
	LanguageID         string          `json:"language_id,omitempty"`
	SecondaryLanguages []string        `json:"secondary_languages,omitempty"`
	Confidence         float64         `json:"confidence"`
	Status             DetectionStatus `json:"status"`
	IsManifest         bool            `json:"is_manifest,omitempty"`
	Evidence           []string        `json:"evidence,omitempty"`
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
