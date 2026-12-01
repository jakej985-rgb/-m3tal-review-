package analyzers

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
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

// Register adds an analyzer to the registry.
func (r *Registry) Register(a Analyzer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.analyzers[a.Metadata().ID] = a
}

// Lookup returns an analyzer by ID.
func (r *Registry) Lookup(id string) (Analyzer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.analyzers[id]
	return a, ok
}

// Catalog returns metadata for all registered analyzers sorted by ID.
func (r *Registry) Catalog() []planning.AnalyzerMetadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]planning.AnalyzerMetadata, 0, len(r.analyzers))
	for _, a := range r.analyzers {
		out = append(out, a.Metadata())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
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
		targetFiles := selectFilesForAnalyzer(planned.Analyzer, files, byLang, embeddedByLang, fwRoots, plan.AllowsAmbiguousFamily())
		wg.Add(1)
		go func(an Analyzer, tf []TargetFile) {
			defer wg.Done()
			id := an.Metadata().ID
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
		}(a, targetFiles)
	}
	wg.Wait()

	sort.Strings(rep.RanIDs)
	sort.Slice(rep.Statuses, func(i, j int) bool {
		return rep.Statuses[i].ID < rep.Statuses[j].ID
	})
	rep.Findings = review.PrioritizeFindings(review.AssignFindingIDs(dedupeFindings(rep.Findings)))
	return rep
}

func selectFilesForAnalyzer(meta planning.AnalyzerMetadata, all []TargetFile, byLang, embeddedByLang map[string][]TargetFile, fwRoots map[string][]string, allowAmbiguousFamily bool) []TargetFile {
	if len(meta.Languages) == 0 {
		if meta.Kind == planning.KindInfrastructure {
			return filterInfraFiles(meta.ID, all)
		}
		return all
	}
	var roots []string
	if meta.Kind == planning.KindFramework {
		for _, fw := range meta.Frameworks {
			roots = append(roots, fwRoots[strings.ToLower(fw)]...)
		}
	}

	seen := make(map[string]bool)
	var out []TargetFile
	add := func(f TargetFile) {
		key := targetIdentity(f)
		if seen[key] {
			return
		}
		if len(roots) > 0 && !matchesAnyRoot(f.Path, roots) {
			return
		}
		seen[key] = true
		out = append(out, f)
	}
	for _, lang := range meta.Languages {
		keys := language.ExpandLanguage(lang)
		if len(keys) == 0 {
			keys = []string{lang}
		}
		for _, key := range keys {
			for _, f := range byLang[key] {
				add(f)
			}
		}
	}
	if meta.SupportsEmbedded() {
		for _, lang := range meta.Languages {
			keys := language.ExpandLanguage(lang)
			if len(keys) == 0 {
				keys = []string{lang}
			}
			for _, key := range keys {
				for _, f := range embeddedByLang[key] {
					add(f)
				}
			}
		}
	}
	if allowAmbiguousFamily && len(meta.Languages) > 0 {
		for _, f := range all {
			if f.Status != language.Ambiguous || f.AmbiguousFamily == "" {
				continue
			}
			if language.DeclaresFamily(meta.Languages, f.AmbiguousFamily) {
				add(f)
			}
		}
	}
	if meta.ID == "fw-android" {
		for _, f := range all {
			if seen[f.Path] || !strings.EqualFold(filepath.Base(f.Path), "androidmanifest.xml") {
				continue
			}
			if len(roots) > 0 && !matchesAnyRoot(f.Path, roots) {
				continue
			}
			seen[f.Path] = true
			out = append(out, f)
		}
	}
	return out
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

// dedupeFindings removes host/embedded duplicates using the contract key:
// host file + range (line is the available range coordinate) + rule identity.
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
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func matchesAnyRoot(filePath string, roots []string) bool {
	for _, r := range roots {
		if r == "." || r == "" {
			return true
		}
		if filePath == r || strings.HasPrefix(filePath, r+"/") {
			return true
		}
	}
	return false
}

func filterInfraFiles(id string, all []TargetFile) []TargetFile {
	var out []TargetFile
	for _, f := range all {
		lower := strings.ToLower(filepath.ToSlash(f.Path))
		base := filepath.Base(lower)
		switch id {
		case "infra-docker":
			if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
				base == ".dockerignore" ||
				strings.Contains(base, "compose") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
				out = append(out, f)
			}
		case "infra-gha":
			if strings.HasPrefix(lower, ".github/workflows/") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
				out = append(out, f)
			}
		case "infra-terraform":
			if strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tfvars") {
				out = append(out, f)
			}
		default:
			out = append(out, f)
		}
	}
	return out
}
