package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/analyzers/registry"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/buildsystem"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

type detectCLIOptions struct {
	Target             string
	Format             string
	Profile            string
	Language           []string
	AmbiguousHeaders   string
	MaxFiles           int
	MaxBytes           int64
	MaxFileBytes       int64
	MaxDepth           int
	ScanTimeout        time.Duration
	IgnoreAcknowledged bool
}

func parseDetectCLIOptions(args []string) (detectCLIOptions, error) {
	opts := detectCLIOptions{
		Target:           ".",
		Format:           "text",
		Profile:          "fast",
		AmbiguousHeaders: planning.AmbiguousHeadersSkip,
		MaxFiles:         10000,
		MaxBytes:         128 << 20,
		MaxFileBytes:     2 << 20,
		MaxDepth:         64,
		ScanTimeout:      2 * time.Minute,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--format" && i+1 < len(args):
			i++
			opts.Format = args[i]
		case strings.HasPrefix(arg, "--format="):
			_, opts.Format, _ = strings.Cut(arg, "=")
		case arg == "--profile" && i+1 < len(args):
			i++
			opts.Profile = args[i]
		case strings.HasPrefix(arg, "--profile="):
			_, opts.Profile, _ = strings.Cut(arg, "=")
		case arg == "--language" && i+1 < len(args):
			i++
			opts.Language = append(opts.Language, strings.Split(args[i], ",")...)
		case strings.HasPrefix(arg, "--language="):
			_, v, _ := strings.Cut(arg, "=")
			opts.Language = append(opts.Language, strings.Split(v, ",")...)
		case arg == "--ambiguous-headers" && i+1 < len(args):
			i++
			opts.AmbiguousHeaders = args[i]
		case strings.HasPrefix(arg, "--ambiguous-headers="):
			_, opts.AmbiguousHeaders, _ = strings.Cut(arg, "=")
		case arg == "--max-files" || arg == "--max-bytes" || arg == "--max-file-bytes" || arg == "--max-depth" || arg == "--scan-timeout":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("%s requires a value", arg)
			}
			i++
			if err := opts.setScanLimit(arg, args[i]); err != nil {
				return opts, err
			}
		case strings.HasPrefix(arg, "--max-files=") || strings.HasPrefix(arg, "--max-bytes=") || strings.HasPrefix(arg, "--max-file-bytes=") || strings.HasPrefix(arg, "--max-depth=") || strings.HasPrefix(arg, "--scan-timeout="):
			name, value, _ := strings.Cut(arg, "=")
			if err := opts.setScanLimit(name, value); err != nil {
				return opts, err
			}
		case arg == "--ignore-acknowledged":
			opts.IgnoreAcknowledged = true
		case !strings.HasPrefix(arg, "-"):
			opts.Target = arg
		default:
			return opts, fmt.Errorf("unknown flag %q", arg)
		}
	}
	if opts.Format != "text" && opts.Format != "json" {
		return opts, fmt.Errorf("invalid --format %q (expected text or json)", opts.Format)
	}
	if err := language.ValidateLanguageFilter(opts.Language); err != nil {
		return opts, err
	}
	policy, err := planning.ParseAmbiguousHeaderPolicy(opts.AmbiguousHeaders)
	if err != nil {
		return opts, fmt.Errorf("--ambiguous-headers: %w", err)
	}
	opts.AmbiguousHeaders = policy
	return opts, nil
}

func (o *detectCLIOptions) setScanLimit(name, raw string) error {
	switch name {
	case "--scan-timeout":
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s requires a positive duration", name)
		}
		o.ScanTimeout = d
		return nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		return fmt.Errorf("%s requires a positive integer", name)
	}
	switch name {
	case "--max-files":
		o.MaxFiles = int(value)
	case "--max-bytes":
		o.MaxBytes = value
	case "--max-file-bytes":
		o.MaxFileBytes = value
	case "--max-depth":
		o.MaxDepth = int(value)
	}
	return nil
}

func (o detectCLIOptions) scanOptions() scanner.ScanOptions {
	opts := scanner.ScanOptions{
		MaxFiles:     o.MaxFiles,
		MaxBytes:     o.MaxBytes,
		MaxFileBytes: o.MaxFileBytes,
		MaxDepth:     o.MaxDepth,
	}
	if o.ScanTimeout > 0 {
		opts.Deadline = time.Now().Add(o.ScanTimeout)
	}
	return opts
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runScanCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	inv, err := scanner.Scan(opts.Target, opts.scanOptions())
	if err != nil {
		return err
	}
	if opts.Format == "json" {
		return printJSON(inv)
	}
	fmt.Printf("Repository: %s\nFiles: %d\nManifests: %d\n", inv.Root, len(inv.Files), len(inv.Manifests))
	if inv.Truncated {
		fmt.Printf("Scan truncated: %d reason(s)\n", len(inv.Skipped))
		for _, skipped := range inv.Skipped {
			fmt.Printf("  %s: %s\n", skipped.Path, skipped.Reason)
		}
	}
	return nil
}

// repositoryAnalysis is the single detection + planning snapshot shared by
// detect, plan/explain-plan, and check. Keeping it in one place prevents the
// three command surfaces from drifting into different detection or planner
// results.
type repositoryAnalysis struct {
	Inventory            scanner.RepositoryInventory
	Detection            language.RepositoryDetection
	Frameworks           []framework.FrameworkInfo
	FrameworkDiagnostics []string
	ScanSkipped          []scanner.SkipReason
	BuildSystems         []buildsystem.BuildSystemInfo
	Registry             *analyzers.Registry
	Plan                 planning.ExecutionPlan
}

func loadRepositoryAnalysis(opts detectCLIOptions) (repositoryAnalysis, error) {
	inv, err := scanner.Scan(opts.Target, opts.scanOptions())
	if err != nil {
		return repositoryAnalysis{}, err
	}
	det := language.Detect(inv, language.DetectConfig{Overrides: loadLanguageOverrides(inv.Root)})
	frameworkDetection := framework.DetectAll(inv)
	fws := frameworkDetection.Frameworks
	builds := buildsystem.Detect(inv)
	reg := registry.New()
	plan := planning.BuildPlan(det, fws, builds, planning.PlanConfig{
		Profile:               opts.Profile,
		LanguageFilter:        opts.Language,
		AmbiguousHeaderPolicy: opts.AmbiguousHeaders,
		AvailableCapabilities: planning.KnownRequiredCapabilities(),
	}, reg.Catalog())
	return repositoryAnalysis{
		Inventory:            inv,
		Detection:            det,
		Frameworks:           fws,
		FrameworkDiagnostics: frameworkDetection.Diagnostics,
		ScanSkipped:          inv.Skipped,
		BuildSystems:         builds,
		Registry:             reg,
		Plan:                 plan,
	}, nil
}

func runDetectCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	analysis, err := loadRepositoryAnalysis(opts)
	if err != nil {
		return err
	}
	det := analysis.Detection
	fws := analysis.Frameworks
	builds := analysis.BuildSystems

	if opts.Format == "json" {
		return printJSON(struct {
			Languages            language.RepositoryDetection  `json:"languages"`
			Frameworks           []framework.FrameworkInfo     `json:"frameworks"`
			FrameworkDiagnostics []string                      `json:"framework_diagnostics,omitempty"`
			ScanTruncated        bool                          `json:"scan_truncated,omitempty"`
			ScanSkipped          []scanner.SkipReason          `json:"scan_skipped,omitempty"`
			BuildSystems         []buildsystem.BuildSystemInfo `json:"build_systems"`
			Plan                 planning.ExecutionPlan        `json:"plan"`
		}{Languages: det, Frameworks: fws, FrameworkDiagnostics: analysis.FrameworkDiagnostics, ScanTruncated: analysis.Inventory.Truncated, ScanSkipped: analysis.ScanSkipped, BuildSystems: builds, Plan: analysis.Plan})
	}

	if len(analysis.FrameworkDiagnostics) > 0 {
		fmt.Println("Framework diagnostics:")
		for _, diagnostic := range analysis.FrameworkDiagnostics {
			fmt.Println("  " + diagnostic)
		}
	}
	if analysis.Inventory.Truncated {
		fmt.Printf("Scan truncated: %d reason(s)\n", len(analysis.ScanSkipped))
		for _, skipped := range analysis.ScanSkipped {
			fmt.Printf("  %s: %s\n", skipped.Path, skipped.Reason)
		}
	}
	fmt.Println("Detected languages:")
	for _, l := range det.Languages {
		fmt.Printf("  %-14s %4d file(s)  confidence=%.2f\n", l.Name, l.FileCount, l.Confidence)
	}
	if len(det.EmbeddedLanguages) > 0 {
		fmt.Println("Embedded languages (not counted as standalone):")
		for _, l := range det.EmbeddedLanguages {
			fmt.Printf("  %-14s %4d host file(s), %3d region(s)  confidence=%.2f\n", l.Name, l.FileCount, l.RegionCount, l.Confidence)
		}
	}
	printAmbiguousFiles(det, nil)
	if len(fws) > 0 {
		fmt.Println("Detected frameworks & infrastructure:")
		for _, f := range fws {
			fmt.Printf("  %-14s (%s)  confidence=%.2f\n", f.Name, f.Kind, f.Confidence)
		}
	}
	if len(builds) > 0 {
		fmt.Println("Detected build systems:")
		for _, b := range builds {
			fmt.Printf("  %-14s (%s)\n", b.Name, b.Manifest)
		}
	}
	fmt.Printf("Planned analyzers: %d selected, %d skipped\n", len(analysis.Plan.Selected), len(analysis.Plan.Skipped))
	return nil
}

func runLanguagesCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	caps := language.SupportedLanguages()
	if opts.Format == "json" {
		return printJSON(caps)
	}
	fmt.Printf("%-12s %-4s %-7s %-6s %-6s %-8s %-6s %-6s\n", "LANGUAGE", "TIER", "DETECT", "AST", "SEM", "FLOW", "REPAIR", "EXTENSIONS")
	for _, c := range caps {
		fmt.Printf("%-12s %-4d %-7t %-6t %-6t %-8t %-6t %s\n",
			c.Name, c.Tier, c.Detection, c.AST, c.Semantic, c.Flow, c.Repair, strings.Join(c.Extensions, ","))
	}
	return nil
}

func runAnalyzersCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	all := registry.New().Catalog()
	var filtered []planning.AnalyzerMetadata
	langSet := language.NormalizeFilterSet(opts.Language)
	for _, a := range all {
		// Match planner semantics: a language filter narrows analyzers that
		// declare languages, but repository-wide and pattern-scoped analyzers
		// remain visible because they are not language-specific.
		if len(langSet) > 0 && len(a.Languages) > 0 && !language.FilterMatches(a.Languages, langSet) {
			continue
		}
		filtered = append(filtered, a)
	}
	if opts.Format == "json" {
		return printJSON(filtered)
	}
	for _, a := range filtered {
		fmt.Printf("%-18s %-14s %s\n", a.ID, a.Kind, a.Description)
	}
	return nil
}

func runExplainCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	analysis, err := loadRepositoryAnalysis(opts)
	if err != nil {
		return err
	}
	plan := analysis.Plan

	if opts.Format == "json" {
		return printJSON(plan)
	}
	fmt.Println("Selected analyzers:")
	for _, s := range plan.Selected {
		fmt.Printf("  [x] %-28s (%s)\n", s.Analyzer.Name, s.Reason)
	}
	fmt.Println("Skipped analyzers:")
	for _, sk := range plan.Skipped {
		fmt.Printf("  [ ] %-28s (%s)\n", sk.Analyzer.Name, sk.Reason)
	}
	fmt.Printf("Ambiguous header policy: %s\n", plan.AmbiguousHeaderPolicy)
	printAmbiguousPlanFiles(plan)
	return nil
}

func runMultiLangCheckCommand(args []string) error {
	const (
		maxCheckFileBytes  int64 = 2 << 20
		maxCheckTotalBytes int64 = 64 << 20
	)
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	analysis, err := loadRepositoryAnalysis(opts)
	if err != nil {
		return err
	}
	inv := analysis.Inventory
	det := analysis.Detection
	fws := analysis.Frameworks
	plan := analysis.Plan
	reg := analysis.Registry
	scanSkipped := append([]scanner.SkipReason(nil), analysis.ScanSkipped...)

	langByPath := make(map[string]language.FileDetection, len(det.Files))
	for _, fd := range det.Files {
		langByPath[fd.Path] = fd
	}
	var targetFiles []analyzers.TargetFile
	var skippedFiles []string
	var totalBytes int64
	for _, f := range inv.Files {
		fd := langByPath[f.Path]
		if f.Excluded || f.Binary || !language.IsRoutableStatus(fd.Status) {
			continue
		}
		if f.Size > maxCheckFileBytes || totalBytes+f.Size > maxCheckTotalBytes {
			skippedFiles = append(skippedFiles, f.Path)
			continue
		}
		data, err := os.ReadFile(filepath.Join(inv.Root, filepath.FromSlash(f.Path)))
		if err != nil {
			skippedFiles = append(skippedFiles, f.Path)
			continue
		}
		totalBytes += int64(len(data))
		targetFiles = append(targetFiles, analyzers.TargetFile{
			Path:            f.Path,
			Language:        fd.Language,
			LanguageID:      fd.LanguageID,
			IsManifest:      fd.IsManifest,
			Embedded:        fd.Embedded,
			Content:         string(data),
			Status:          fd.Status,
			Confidence:      fd.Confidence,
			Evidence:        fd.Evidence,
			AmbiguousFamily: fd.AmbiguousFamily,
		})
	}

	cachePath := filepath.Join(inv.Root, ".m3tal-review", "cache", "analyzers.json")
	cache := analyzers.LoadResultCache(version, cachePath)
	configKey := fmt.Sprintf("profile=%s;lang=%s;ambiguous_headers=%s", opts.Profile, strings.Join(opts.Language, ","), plan.AmbiguousHeaderPolicy)
	rep := reg.RunPlan(context.Background(), plan, inv.Root, targetFiles, det, fws, configKey, cache)
	_ = cache.Save(cachePath)
	rep.Findings = review.ApplyFindingFilters("", rep.Findings, inv.Root, true)
	rep.Findings = review.AssignFindingIDs(rep.Findings)
	var ackedFindings []review.AcknowledgedFinding
	var staleAcks []review.StaleAcknowledgement
	if !opts.IgnoreAcknowledged && inv.Root != "" {
		ackPath := review.AcknowledgementsFilePath(inv.Root)
		if err := ensureReviewStorageSafe(inv.Root, ackPath); err == nil {
			if acks, err := review.ReadAcknowledgements(ackPath); err == nil && len(acks) > 0 {
				rep.Findings, ackedFindings, staleAcks = review.ApplyAcknowledgements(
					rep.Findings,
					acks,
					time.Now().UTC(),
					func(f review.Finding) string {
						if f.Snippet != "" {
							return f.Snippet
						}
						return review.ReadLineSnippet(inv.Root, f.File, f.Line, true)
					},
				)
			}
		}
	}

	unresolvedAmbiguous := unresolvedAmbiguousFiles(plan)
	analyzersIncomplete := rep.Incomplete
	if inv.Truncated || len(analysis.FrameworkDiagnostics) > 0 || len(skippedFiles) > 0 || len(unresolvedAmbiguous) > 0 {
		rep.Incomplete = true
	}
	if opts.Format == "json" {
		if err := printJSON(struct {
			Analyzers                []string                      `json:"analyzers"`
			Statuses                 []analyzers.AnalyzerStatus    `json:"statuses"`
			Incomplete               bool                          `json:"incomplete,omitempty"`
			SkippedFiles             []string                      `json:"skipped_files,omitempty"`
			ScanSkipped              []scanner.SkipReason          `json:"scan_skipped,omitempty"`
			AmbiguousFiles           []planning.AmbiguousFile      `json:"ambiguous_files,omitempty"`
			UnresolvedAmbiguousFiles []string                      `json:"unresolved_ambiguous_files,omitempty"`
			AmbiguousHeaderPolicy    string                        `json:"ambiguous_header_policy"`
			Findings                 []review.Finding              `json:"findings"`
			AcknowledgedFindings     []review.AcknowledgedFinding  `json:"acknowledged_findings,omitempty"`
			StaleAcknowledgements    []review.StaleAcknowledgement `json:"stale_acknowledgements,omitempty"`
		}{
			Analyzers:                rep.RanIDs,
			Statuses:                 rep.Statuses,
			Incomplete:               rep.Incomplete,
			SkippedFiles:             skippedFiles,
			ScanSkipped:              scanSkipped,
			AmbiguousFiles:           plan.AmbiguousFiles,
			UnresolvedAmbiguousFiles: unresolvedAmbiguous,
			AmbiguousHeaderPolicy:    plan.AmbiguousHeaderPolicy,
			Findings:                 rep.Findings,
			AcknowledgedFindings:     ackedFindings,
			StaleAcknowledgements:    staleAcks,
		}); err != nil {
			return err
		}
	} else {
		printAmbiguousFiles(det, unresolvedAmbiguous)
		if len(det.Ambiguous) > 0 {
			fmt.Printf("Ambiguous header policy: %s\n", plan.AmbiguousHeaderPolicy)
			if len(unresolvedAmbiguous) > 0 {
				fmt.Println("Resolve unresolved ambiguous files with language_overrides (for example {\".h\": \"cpp\"}) or pass --ambiguous-headers=family.")
			}
		}
		fmt.Printf("Ran %d analyzer(s), found %d issue(s).\n", len(rep.RanIDs), len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("%s:%d [%s] %s: %s\n", f.File, f.Line, f.Severity, f.Rule, f.Message)
		}
		if len(ackedFindings) > 0 {
			fmt.Printf("Acknowledged findings (%d):\n", len(ackedFindings))
			for _, af := range ackedFindings {
				fmt.Printf("  [%s] %s:%d (%s) [%s] — %q (by %s)\n",
					displayText(string(af.Acknowledgement.Status)),
					displayText(af.Finding.File), af.Finding.Line,
					displayText(af.Finding.Rule), displayText(af.Finding.ID),
					displayText(af.Acknowledgement.Reason), displayText(af.Acknowledgement.Actor))
			}
		}
		if len(staleAcks) > 0 {
			fmt.Printf("Re-opened acknowledgements (%d):\n", len(staleAcks))
			for _, sa := range staleAcks {
				fmt.Printf("  [%s] %s:%d (%s) [%s] — %s\n",
					displayText(string(sa.Acknowledgement.Status)),
					displayText(sa.Acknowledgement.File), sa.Acknowledgement.Line,
					displayText(sa.Acknowledgement.Rule), displayText(sa.Acknowledgement.ID),
					displayText(sa.Reason))
			}
		}
		if len(skippedFiles) > 0 {
			fmt.Printf("Skipped %d file(s) exceeding size budget.\n", len(skippedFiles))
		}
		if inv.Truncated {
			fmt.Printf("Scan truncated with %d reason(s).\n", len(scanSkipped))
			for _, skipped := range scanSkipped {
				fmt.Printf("  %s: %s\n", skipped.Path, skipped.Reason)
			}
		}
	}
	if rep.Incomplete {
		reasons := make([]string, 0, 4)
		if analyzersIncomplete {
			reasons = append(reasons, "one or more analyzers failed or were missing")
		}
		if inv.Truncated {
			reasons = append(reasons, fmt.Sprintf("scan was truncated by a budget or deadline (%d reason(s))", len(scanSkipped)))
		}
		if len(analysis.FrameworkDiagnostics) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d framework manifest diagnostic(s) degraded detection", len(analysis.FrameworkDiagnostics)))
		}
		if len(skippedFiles) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d file(s) were skipped by size limits", len(skippedFiles)))
		}
		if len(unresolvedAmbiguous) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d ambiguous file(s) were not analyzed", len(unresolvedAmbiguous)))
		}
		return fmt.Errorf("check incomplete: %s", strings.Join(reasons, "; "))
	}
	if len(rep.Findings) > 0 {
		return fmt.Errorf("check failed: %d finding(s) detected", len(rep.Findings))
	}
	return nil
}

// unresolvedAmbiguousFiles returns ambiguous detections that no selected
// analyzer is allowed to receive. A complete family analyzer covers ambiguity
// only when the plan explicitly opts into the family policy.
func unresolvedAmbiguousFiles(plan planning.ExecutionPlan) []string {
	var uncovered []string
	for _, f := range plan.AmbiguousFiles {
		if !ambiguousFileCovered(f, plan) {
			uncovered = append(uncovered, f.Path)
		}
	}
	return uncovered
}

// ambiguousFileCovered reports whether a selected whole-file analyzer fully
// covers an ambiguous file under the plan's explicit family policy.
func ambiguousFileCovered(file planning.AmbiguousFile, plan planning.ExecutionPlan) bool {
	if file.Family == "" || !plan.AllowsAmbiguousFamily() {
		return false
	}
	for _, selected := range plan.Selected {
		// Embedded-only analyzers never receive a whole ambiguous file.
		receivesWholeFiles := selected.Analyzer.CanReceiveWholeFiles()
		if receivesWholeFiles && language.DeclaresFamily(selected.Analyzer.Languages, file.Family) {
			return true
		}
	}
	return false
}

// printAmbiguousFiles keeps unresolved classifications visible in human output.
// A non-nil unresolved list marks the files that were not analyzed.
func printAmbiguousFiles(det language.RepositoryDetection, unresolved []string) {
	if len(det.Ambiguous) == 0 {
		return
	}
	byPath := make(map[string]language.FileDetection, len(det.Files))
	for _, fd := range det.Files {
		byPath[fd.Path] = fd
	}
	notAnalyzed := make(map[string]bool, len(unresolved))
	for _, path := range unresolved {
		notAnalyzed[path] = true
	}
	fmt.Printf("Ambiguous files (%d):\n", len(det.Ambiguous))
	for _, path := range det.Ambiguous {
		fd := byPath[path]
		suffix := ""
		if unresolved != nil && notAnalyzed[path] {
			suffix = " [not analyzed]"
		}
		fmt.Printf("  %-40s confidence=%.2f  %s%s\n", path, fd.Confidence, strings.Join(fd.Evidence, "; "), suffix)
	}
}

func printAmbiguousPlanFiles(plan planning.ExecutionPlan) {
	if len(plan.AmbiguousFiles) == 0 {
		return
	}
	fmt.Printf("Ambiguous files (%d):\n", len(plan.AmbiguousFiles))
	for _, f := range plan.AmbiguousFiles {
		fmt.Printf("  %-40s confidence=%.2f  %s\n", f.Path, f.Confidence, strings.Join(f.Evidence, "; "))
	}
	if plan.AmbiguousHeaderPolicy == planning.AmbiguousHeadersSkip {
		fmt.Println("Resolve with an explicit language override or pass --ambiguous-headers=family to allow complete C/C++ family analyzers.")
	}
}
