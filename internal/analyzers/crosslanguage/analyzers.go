package crosslanguage

import (
	"context"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/analysis/pipeline"
	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/repo"
	"github.com/jakej985-rgb/m3tal-review/internal/deps"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

// SecurityAnalyzer runs cross-language secrets and credential checks.
type SecurityAnalyzer struct{}

func (SecurityAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.AnalyzerMetadata{
		ID: "cross-security", Name: "Cross-language security", Kind: planning.KindCrossLanguage,
		Profiles:     []string{"fast", "security", "full"},
		Capabilities: []string{"secrets", "injection"},
		Description:  "Secrets, credentials, and cross-language security patterns",
	}
}

func (SecurityAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	pFiles := make([]protocol.File, 0, len(req.Files))
	for _, f := range req.Files {
		pFiles = append(pFiles, protocol.File{Path: f.Path, Status: "modified", Content: f.Content})
	}
	out := (repo.App{}).Run(protocol.Input{Protocol: protocol.Version, Files: pFiles})
	findings := make([]review.Finding, 0, len(out.Findings))
	for _, f := range out.Findings {
		findings = append(findings, review.Finding{
			Rule: f.Rule, Category: f.Category, Severity: f.Severity, Confidence: f.Confidence,
			File: f.File, Line: f.Line, Message: f.Message, Remediation: f.Remediation, Snippet: f.Evidence,
		})
	}
	return analyzers.Result{AnalyzerID: "cross-security", Findings: findings}, nil
}

// DepsAnalyzer runs Go module hygiene and license policy checks.
type DepsAnalyzer struct{}

func (DepsAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.AnalyzerMetadata{
		ID: "cross-deps", Name: "Dependency analysis", Kind: planning.KindCrossLanguage,
		Profiles:     []string{"full", "security"},
		Capabilities: []string{"dependencies"},
		Description:  "Manifest pinning, licenses, and vulnerability checks",
	}
}

func (DepsAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	if req.Root == "" {
		return analyzers.Result{AnalyzerID: "cross-deps"}, nil
	}
	_, findings, err := deps.CheckDependencies(req.Root, deps.CheckOptions{LicensePolicy: deps.LicensePolicy{AllowUnknown: true}})
	if err != nil {
		return analyzers.Result{AnalyzerID: "cross-deps"}, err
	}
	return analyzers.Result{AnalyzerID: "cross-deps", Findings: findings}, nil
}

// SemanticGoAnalyzer runs whole-program Go SSA semantic analysis.
type SemanticGoAnalyzer struct{}

func (SemanticGoAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.AnalyzerMetadata{
		ID: "semantic-go", Name: "Go semantic analysis", Kind: planning.KindSemantic,
		Languages:    []string{"Go"},
		Profiles:     []string{"full", "security"},
		Capabilities: []string{"flow", "concurrency", "typestate"},
		Description:  "Whole-program Go SSA flow, concurrency, and typestate engines",
	}
}

func (SemanticGoAnalyzer) Analyze(ctx context.Context, req analyzers.Request) (analyzers.Result, error) {
	if req.Root == "" {
		return analyzers.Result{AnalyzerID: "semantic-go"}, nil
	}
	res, err := pipeline.Run(ctx, pipeline.Options{Dir: req.Root})
	if err != nil {
		return analyzers.Result{AnalyzerID: "semantic-go"}, err
	}
	if res == nil {
		return analyzers.Result{AnalyzerID: "semantic-go"}, nil
	}
	var errs []string
	if res.LoadError != "" {
		errs = append(errs, "load: "+res.LoadError)
	}
	for _, a := range res.Analyzers {
		if a.Status == "failed" || a.Status == "timeout" {
			errs = append(errs, a.Name+": "+a.Status)
		} else if a.Truncated {
			errs = append(errs, a.Name+": truncated")
		}
	}
	return analyzers.Result{
		AnalyzerID: "semantic-go",
		Findings:   review.ReviewFindingsFromAnalysis(res.Findings, req.Root),
		Incomplete: len(errs) > 0,
		Error:      strings.Join(errs, "; "),
	}, nil
}

// RegisterAll registers all cross-language and semantic analyzers.
func RegisterAll(reg *analyzers.Registry) {
	reg.Register(SecurityAnalyzer{})
	reg.Register(DepsAnalyzer{})
	reg.Register(SemanticGoAnalyzer{})
}
