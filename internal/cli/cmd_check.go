package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
	Target   string
	Format   string
	Profile  string
	Language []string
}

func parseDetectCLIOptions(args []string) (detectCLIOptions, error) {
	opts := detectCLIOptions{
		Target:  ".",
		Format:  "text",
		Profile: "fast",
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
	return opts, nil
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
	inv, err := scanner.Scan(opts.Target, scanner.ScanOptions{})
	if err != nil {
		return err
	}
	if opts.Format == "json" {
		return printJSON(inv)
	}
	fmt.Printf("Repository: %s\nFiles: %d\nManifests: %d\n", inv.Root, len(inv.Files), len(inv.Manifests))
	return nil
}

func runDetectCommand(args []string) error {
	opts, err := parseDetectCLIOptions(args)
	if err != nil {
		return err
	}
	inv, err := scanner.Scan(opts.Target, scanner.ScanOptions{})
	if err != nil {
		return err
	}
	det := language.Detect(inv, language.DetectConfig{})
	fws := framework.Detect(inv)
	builds := buildsystem.Detect(inv)

	if opts.Format == "json" {
		return printJSON(struct {
			Languages    language.RepositoryDetection  `json:"languages"`
			Frameworks   []framework.FrameworkInfo     `json:"frameworks"`
			BuildSystems []buildsystem.BuildSystemInfo `json:"build_systems"`
		}{Languages: det, Frameworks: fws, BuildSystems: builds})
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
		if len(langSet) > 0 && !language.FilterMatches(a.Languages, langSet) {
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
	inv, err := scanner.Scan(opts.Target, scanner.ScanOptions{})
	if err != nil {
		return err
	}
	det := language.Detect(inv, language.DetectConfig{})
	fws := framework.Detect(inv)
	builds := buildsystem.Detect(inv)
	plan := planning.BuildPlan(det, fws, builds, planning.PlanConfig{
		Profile:        opts.Profile,
		LanguageFilter: opts.Language,
	}, registry.New().Catalog())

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
	inv, err := scanner.Scan(opts.Target, scanner.ScanOptions{})
	if err != nil {
		return err
	}
	det := language.Detect(inv, language.DetectConfig{})
	promoteAmbiguousHeaders(&det)
	fws := framework.Detect(inv)
	builds := buildsystem.Detect(inv)

	reg := registry.New()
	plan := planning.BuildPlan(det, fws, builds, planning.PlanConfig{
		Profile:        opts.Profile,
		LanguageFilter: opts.Language,
	}, reg.Catalog())

	langByPath := make(map[string]language.FileDetection, len(det.Files))
	for _, fd := range det.Files {
		langByPath[fd.Path] = fd
	}
	var targetFiles []analyzers.TargetFile
	var skippedFiles []string
	var totalBytes int64
	for _, f := range inv.Files {
		if f.Excluded || f.Binary {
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
		fd := langByPath[f.Path]
		lang := fd.Language
		langID := fd.LanguageID
		if lang == "" && fd.Status == language.Ambiguous && strings.EqualFold(filepath.Ext(f.Path), ".h") {
			lang = "C++"
			langID = "cpp"
		}
		targetFiles = append(targetFiles, analyzers.TargetFile{
			Path:       f.Path,
			Language:   lang,
			LanguageID: langID,
			Embedded:   fd.Embedded,
			Content:    string(data),
		})
	}

	cachePath := filepath.Join(inv.Root, ".m3tal-review", "cache", "analyzers.json")
	cache := analyzers.LoadResultCache(version, cachePath)
	configKey := fmt.Sprintf("profile=%s;lang=%s", opts.Profile, strings.Join(opts.Language, ","))
	rep := reg.RunPlan(context.Background(), plan, inv.Root, targetFiles, det, fws, configKey, cache)
	_ = cache.Save(cachePath)
	if len(skippedFiles) > 0 {
		rep.Incomplete = true
	}
	if opts.Format == "json" {
		if err := printJSON(struct {
			Analyzers    []string                   `json:"analyzers"`
			Statuses     []analyzers.AnalyzerStatus `json:"statuses"`
			Incomplete   bool                       `json:"incomplete,omitempty"`
			SkippedFiles []string                   `json:"skipped_files,omitempty"`
			Findings     []review.Finding           `json:"findings"`
		}{Analyzers: rep.RanIDs, Statuses: rep.Statuses, Incomplete: rep.Incomplete, SkippedFiles: skippedFiles, Findings: rep.Findings}); err != nil {
			return err
		}
	} else {
		fmt.Printf("Ran %d analyzer(s), found %d issue(s).\n", len(rep.RanIDs), len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("%s:%d [%s] %s: %s\n", f.File, f.Line, f.Severity, f.Rule, f.Message)
		}
		if len(skippedFiles) > 0 {
			fmt.Printf("Skipped %d file(s) exceeding size budget.\n", len(skippedFiles))
		}
	}
	if rep.Incomplete {
		return fmt.Errorf("check incomplete: one or more analyzers failed, were missing, or files were skipped")
	}
	if len(rep.Findings) > 0 {
		return fmt.Errorf("check failed: %d finding(s) detected", len(rep.Findings))
	}
	return nil
}

func promoteAmbiguousHeaders(det *language.RepositoryDetection) {
	if det == nil {
		return
	}
	promoted := 0
	promotedPaths := make(map[string]bool)
	for i := range det.Files {
		fd := &det.Files[i]
		if fd.Status == language.Ambiguous && fd.Language == "" && strings.EqualFold(filepath.Ext(fd.Path), ".h") {
			fd.Language = "C++"
			fd.LanguageID = "cpp"
			fd.Status = language.Detected
			promotedPaths[fd.Path] = true
			promoted++
		}
	}
	if promoted == 0 {
		return
	}
	// Promoted files are no longer ambiguous, so keep the aggregate lists
	// consistent with per-file statuses.
	if len(det.Ambiguous) > 0 {
		remaining := make([]string, 0, len(det.Ambiguous))
		for _, path := range det.Ambiguous {
			if !promotedPaths[path] {
				remaining = append(remaining, path)
			}
		}
		det.Ambiguous = remaining
	}
	for i := range det.Languages {
		if det.Languages[i].Name == "C++" {
			det.Languages[i].FileCount += promoted
			return
		}
	}
	det.Languages = append(det.Languages, language.LanguageInfo{
		ID:         "cpp",
		Name:       "C++",
		Tier:       1,
		FileCount:  promoted,
		Confidence: 0.6,
		Evidence:   []string{"ambiguous .h header fallback"},
	})
}
