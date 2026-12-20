package analyzers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// AnalyzerState represents the execution outcome of a single planned analyzer.
type AnalyzerState string

const (
	StateCompleted AnalyzerState = "completed"
	StateCached    AnalyzerState = "cached"
	StateMissing   AnalyzerState = "missing"
	StateFailed    AnalyzerState = "failed"
	StateCanceled  AnalyzerState = "canceled"
)

// AnalyzerStatus records an analyzer's execution outcome and any failure details.
type AnalyzerStatus struct {
	ID    string        `json:"id"`
	State AnalyzerState `json:"state"`
	Error string        `json:"error,omitempty"`
}

// ExecutionReport summarizes all findings and per-analyzer statuses from RunPlan.
type ExecutionReport struct {
	Findings   []review.Finding `json:"findings"`
	Statuses   []AnalyzerStatus `json:"statuses"`
	RanIDs     []string         `json:"ran_ids"`
	Incomplete bool             `json:"incomplete"`
}

// TargetFile represents a single file or embedded region handed to an
// analyzer. For a primary file, Content is the whole file and Region is nil.
// For an embedded region, Content is the projected region text aligned to the
// host file's line/column coordinates and Region records the source range.
type TargetFile struct {
	Path       string
	Language   string
	LanguageID string
	// IsManifest marks detector-declared manifests such as go.mod or
	// pubspec.yaml. Language analyzers do not receive them through language
	// routing; an analyzer that needs a manifest must declare a FilePattern or
	// repository scope.
	IsManifest bool
	Embedded   []language.EmbeddedRegion
	Region     *language.EmbeddedRegion
	Content    string
	// Status, Confidence, Evidence, and AmbiguousFamily retain the detector's
	// classification on the analyzer input. A family analyzer receiving an
	// unresolved header under an explicit policy can therefore see that the
	// file is still ambiguous rather than treating it as a resolved C++ file.
	Status          language.DetectionStatus
	Confidence      float64
	Evidence        []string
	AmbiguousFamily string
}

// Request is the input passed to an Analyzer.
type Request struct {
	Root  string
	Files []TargetFile
}

// Result is the output produced by an Analyzer.
type Result struct {
	AnalyzerID string
	Findings   []review.Finding
	Incomplete bool
	Error      string
}

// Analyzer is the uniform contract implemented by all language, framework,
// infrastructure, and cross-language analyzers.
type Analyzer interface {
	Metadata() planning.AnalyzerMetadata
	Analyze(ctx context.Context, req Request) (Result, error)
}

// Registry stores registered analyzers keyed by ID.
type Registry struct {
	mu        sync.RWMutex
	analyzers map[string]Analyzer
}

// NewRegistry creates an empty analyzer registry.
func NewRegistry() *Registry {
	return &Registry{
		analyzers: make(map[string]Analyzer),
	}
}

// Register adds an analyzer to the registry. Raw metadata is validated before
// normalization so unsafe file patterns cannot be cleaned into an acceptable
// form; invalid registration panics because Register has no error return.
func (r *Registry) Register(a Analyzer) {
	meta := planning.NormalizeAnalyzerMetadata(a.Metadata())
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, existed := r.analyzers[meta.ID]
	r.analyzers[meta.ID] = a
	catalog := make([]planning.AnalyzerMetadata, 0, len(r.analyzers))
	for _, registered := range r.analyzers {
		catalog = append(catalog, registered.Metadata())
	}
	if err := planning.ValidateAnalyzerMetadata(catalog); err != nil {
		if existed {
			r.analyzers[meta.ID] = previous
		} else {
			delete(r.analyzers, meta.ID)
		}
		panic("analyzers: invalid analyzer registration: " + err.Error())
	}
}

// Lookup returns an analyzer by ID.
func (r *Registry) Lookup(id string) (Analyzer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.analyzers[id]
	return a, ok
}

// Catalog returns canonical metadata for all registered analyzers sorted by ID.
// Normalization happens here so every planner/CLI boundary sees the same IDs,
// scopes, and file patterns regardless of how an analyzer literal was written.
func (r *Registry) Catalog() []planning.AnalyzerMetadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]planning.AnalyzerMetadata, 0, len(r.analyzers))
	for _, a := range r.analyzers {
		out = append(out, a.Metadata())
	}
	return planning.NormalizeAnalyzerCatalog(out)
}

// RunPlan executes all selected analyzers in parallel and returns an ExecutionReport
// preserving per-analyzer status, failures, and deterministic findings.
func (r *Registry) RunPlan(ctx context.Context, plan planning.ExecutionPlan, root string, files []TargetFile, _ language.RepositoryDetection, frameworks []framework.FrameworkInfo, configKey string, cache *ResultCache) ExecutionReport {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var rep ExecutionReport

	byLang := make(map[string][]TargetFile)
	embeddedByLang := make(map[string][]TargetFile)
	for _, f := range files {
		for _, key := range targetLanguageKeys(f) {
			byLang[key] = append(byLang[key], f)
		}
		for _, region := range f.Embedded {
			projected, ok := projectEmbeddedTarget(f, region)
			if !ok {
				continue
			}
			for _, key := range languageKeys(projected.LanguageID, projected.Language) {
				embeddedByLang[key] = append(embeddedByLang[key], projected)
			}
		}
	}
	fwRoots := make(map[string][]string, len(frameworks))
	for _, fw := range frameworks {
		fwRoots[strings.ToLower(fw.Name)] = fw.Roots
	}

	for _, planned := range plan.Selected {
		a, ok := r.Lookup(planned.Analyzer.ID)
		if !ok {
			mu.Lock()
			rep.Statuses = append(rep.Statuses, AnalyzerStatus{
				ID:    planned.Analyzer.ID,
				State: StateMissing,
				Error: "analyzer not registered",
			})
			rep.Incomplete = true
			mu.Unlock()
			continue
		}
		// Route from the registered implementation, not the plan's copy. A
		// stale or forged plan must not broaden execution scope.
		registeredMeta := planning.NormalizeAnalyzerMetadata(a.Metadata())
		targetFiles := selectFilesForAnalyzer(
			registeredMeta, files, byLang, embeddedByLang, fwRoots,
			plan.AllowsAmbiguousFamily(),
		)
		wg.Add(1)
		go func(an Analyzer, id string, tf []TargetFile) {
			defer wg.Done()
			useCache := cache != nil && id != "semantic-go" && id != "cross-deps"
			if useCache {
				if cached, hit := cache.Get(id, configKey, tf); hit {
					mu.Lock()
					rep.Findings = append(rep.Findings, cached...)
					rep.RanIDs = append(rep.RanIDs, id)
					rep.Statuses = append(rep.Statuses, AnalyzerStatus{ID: id, State: StateCached})
					mu.Unlock()
					return
				}
			}
			res, err := an.Analyze(ctx, Request{Root: root, Files: tf})
			if err != nil {
				state := StateFailed
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					state = StateCanceled
				}
				mu.Lock()
				rep.Statuses = append(rep.Statuses, AnalyzerStatus{ID: id, State: state, Error: err.Error()})
				rep.Incomplete = true
				mu.Unlock()
				return
			}
			if useCache && !res.Incomplete {
				cache.Put(id, configKey, tf, res.Findings)
			}
			mu.Lock()
			rep.Findings = append(rep.Findings, res.Findings...)
			rep.RanIDs = append(rep.RanIDs, id)
			if res.Incomplete {
				rep.Incomplete = true
				rep.Statuses = append(rep.Statuses, AnalyzerStatus{ID: id, State: StateFailed, Error: res.Error})
			} else {
				rep.Statuses = append(rep.Statuses, AnalyzerStatus{ID: id, State: StateCompleted})
			}
			mu.Unlock()
		}(a, registeredMeta.ID, targetFiles)
	}
	wg.Wait()

	sort.Strings(rep.RanIDs)
	sort.Slice(rep.Statuses, func(i, j int) bool {
		return rep.Statuses[i].ID < rep.Statuses[j].ID
	})
	stampEmbeddedRanges(rep.Findings, files)
	rep.Findings = review.PrioritizeFindings(review.AssignFindingIDs(dedupeFindings(rep.Findings)))
	return rep
}

func selectFilesForAnalyzer(meta planning.AnalyzerMetadata, all []TargetFile, byLang, embeddedByLang map[string][]TargetFile, fwRoots map[string][]string, allowAmbiguousFamily bool) []TargetFile {
	// meta is normalized by RunPlan; routing uses the registered implementation.
	// Framework roots constrain normal selection, but repository scope is an
	// explicit request for the whole inventory and must not be narrowed.
	var roots []string
	if !meta.IsRepositoryWide() && meta.Kind == planning.KindFramework {
		for _, fw := range meta.Frameworks {
			roots = append(roots, fwRoots[strings.ToLower(fw)]...)
		}
	}

	seen := make(map[string]bool)
	var out []TargetFile
	add := func(f TargetFile) {
		if !language.IsRoutableStatus(f.Status) {
			return
		}
		key := targetIdentity(f)
		if seen[key] {
			return
		}
		if len(roots) > 0 && !planning.PathWithinRoots(f.Path, roots) {
			return
		}
		seen[key] = true
		out = append(out, f)
	}
	addEmbedded := func() {
		for _, f := range all {
			for _, region := range f.Embedded {
				if projected, ok := projectEmbeddedTarget(f, region); ok {
					add(projected)
				}
			}
		}
	}

	// A repository-wide analyzer declares that it needs the whole inventory.
	// Empty selectors preserve the historical repository-wide fallback for
	// file-scoped analyzers. Declared embedded-only analyzers still receive
	// only projected regions, never whole host files.
	switch {
	case meta.IsRepositoryWide():
		for _, f := range all {
			add(f)
		}
		addEmbeddedIfDeclared(meta, addEmbedded)
	case len(meta.Languages) == 0 && len(meta.FilePatterns) == 0:
		if meta.HasFileScope() {
			for _, f := range all {
				add(f)
			}
		}
		addEmbeddedIfDeclared(meta, addEmbedded)
	default:
		if meta.HasFileScope() {
			addLanguageFiles(add, meta.Languages, byLang)
			addPatternFiles(add, meta.FilePatterns, all)
		}
		if meta.SupportsEmbedded() {
			if len(meta.Languages) > 0 {
				addLanguageFiles(add, meta.Languages, embeddedByLang)
			} else {
				addEmbedded()
			}
		}
		if allowAmbiguousFamily && meta.HasFileScope() && len(meta.Languages) > 0 {
			addAmbiguousFamilyFiles(add, meta.Languages, all)
		}
	}
	return out
}

func addLanguageFiles(add func(TargetFile), languages []string, byLang map[string][]TargetFile) {
	for _, lang := range languages {
		for _, key := range languageRoutingKeys(lang) {
			addLanguageKey(add, byLang[key])
		}
	}
}

func languageRoutingKeys(lang string) []string {
	keys := language.ExpandLanguage(lang)
	if len(keys) == 0 {
		return []string{lang}
	}
	return keys
}

func addLanguageKey(add func(TargetFile), files []TargetFile) {
	addMatchingFiles(add, files, func(f TargetFile) bool {
		return !f.IsManifest
	})
}

func addPatternFiles(add func(TargetFile), patterns []string, files []TargetFile) {
	if len(patterns) == 0 {
		return
	}
	addMatchingFiles(add, files, func(f TargetFile) bool {
		return planning.MatchAnyFilePattern(patterns, f.Path)
	})
}

func addAmbiguousFamilyFiles(add func(TargetFile), languages []string, files []TargetFile) {
	addMatchingFiles(add, files, func(f TargetFile) bool {
		return f.Status == language.Ambiguous && f.AmbiguousFamily != "" &&
			language.DeclaresFamily(languages, f.AmbiguousFamily)
	})
}

func addEmbeddedIfDeclared(meta planning.AnalyzerMetadata, addEmbedded func()) {
	if meta.SupportsEmbedded() {
		addEmbedded()
	}
}

func addMatchingFiles(add func(TargetFile), files []TargetFile, keep func(TargetFile) bool) {
	for _, f := range files {
		if keep(f) {
			add(f)
		}
	}
}

// targetLanguageKeys returns every key a primary file is indexed under: its
// display name and canonical ID. Embedded languages are indexed as projected
// regions instead of re-indexing the whole host file.
func targetLanguageKeys(f TargetFile) []string {
	return languageKeys(f.LanguageID, f.Language)
}

func languageKeys(id, name string) []string {
	var keys []string
	add := func(v string) {
		if v == "" {
			return
		}
		keys = append(keys, v)
		if canonical, ok := language.CanonicalID(v); ok && canonical != v {
			keys = append(keys, canonical)
		}
	}
	add(id)
	add(name)
	return keys
}

func targetIdentity(f TargetFile) string {
	if f.Region == nil {
		return f.Path
	}
	return fmt.Sprintf("%s#%d-%d", f.Path, f.Region.StartByte, f.Region.EndByte)
}

// projectEmbeddedTarget slices a host file to one region and prefixes newlines
// (and first-line padding) so analyzer line numbers are host-file line numbers.
func projectEmbeddedTarget(f TargetFile, region language.EmbeddedRegion) (TargetFile, bool) {
	if region.StartByte < 0 || region.EndByte <= region.StartByte || region.EndByte > len(f.Content) {
		return TargetFile{}, false
	}
	prefix := strings.Repeat("\n", max(0, region.StartLine-1)) +
		strings.Repeat(" ", max(0, region.StartColumn-1))
	out := f
	out.LanguageID = region.LanguageID
	out.Language = region.Language
	if out.Language == "" {
		out.Language = region.LanguageID
	}
	out.Embedded = nil
	out.Content = prefix + f.Content[region.StartByte:region.EndByte]
	out.Region = &region
	return out, true
}

// stampEmbeddedRanges annotates findings that fall inside exactly one embedded
// region with that region's host-file range. Findings already carrying a range
// are left untouched. Host and embedded analyzers can then deduplicate on the
// same range identity instead of only the host line.
func stampEmbeddedRanges(findings []review.Finding, files []TargetFile) {
	regionsByFile := make(map[string][]language.EmbeddedRegion)
	for _, f := range files {
		for _, region := range f.Embedded {
			regionsByFile[f.Path] = append(regionsByFile[f.Path], region)
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.EndByte > f.StartByte {
			continue
		}
		var matched *language.EmbeddedRegion
		matches := 0
		for j := range regionsByFile[f.File] {
			region := &regionsByFile[f.File][j]
			if f.Line < region.StartLine || f.Line > region.EndLine {
				continue
			}
			matched = region
			matches++
		}
		if matches != 1 {
			continue
		}
		f.StartByte = matched.StartByte
		f.EndByte = matched.EndByte
		f.StartColumn = matched.StartColumn
		f.EndColumn = matched.EndColumn
	}
}

// dedupeFindings removes host/embedded duplicates using range identity when it
// is available: host file + start/end byte + rule. Findings without a range
// retain the line-level key so non-embedded findings keep their prior behavior.
func dedupeFindings(findings []review.Finding) []review.Finding {
	if len(findings) < 2 {
		return findings
	}
	sorted := make([]review.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		if sorted[i].StartByte != sorted[j].StartByte {
			return sorted[i].StartByte < sorted[j].StartByte
		}
		if sorted[i].EndByte != sorted[j].EndByte {
			return sorted[i].EndByte < sorted[j].EndByte
		}
		if sorted[i].Line != sorted[j].Line {
			return sorted[i].Line < sorted[j].Line
		}
		if sorted[i].Rule != sorted[j].Rule {
			return sorted[i].Rule < sorted[j].Rule
		}
		return sorted[i].Message < sorted[j].Message
	})
	seen := make(map[string]bool, len(sorted))
	out := make([]review.Finding, 0, len(sorted))
	for _, f := range sorted {
		key := fmt.Sprintf("%s\x00%d\x00%s", f.File, f.Line, f.Rule)
		if f.EndByte > f.StartByte {
			key = fmt.Sprintf("%s\x00%d\x00%d\x00%s", f.File, f.StartByte, f.EndByte, f.Rule)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
