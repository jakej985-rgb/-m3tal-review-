package languages

import (
	"context"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/cpp"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/golang"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/jvm"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/python"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/rust"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/ts"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

type protocolRunner func(protocol.Input) protocol.Output

type protocolAdapter struct {
	meta planning.AnalyzerMetadata
	run  protocolRunner
}

func (a protocolAdapter) Metadata() planning.AnalyzerMetadata {
	return a.meta
}

func (a protocolAdapter) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	pFiles := make([]protocol.File, 0, len(req.Files))
	for _, f := range req.Files {
		pFiles = append(pFiles, protocol.File{
			Path:    f.Path,
			Status:  "modified",
			Content: f.Content,
		})
	}
	out := a.run(protocol.Input{
		Protocol: protocol.Version,
		Run:      protocol.RunInfo{Root: req.Root, Scope: "working-tree", Mode: "review"},
		Files:    pFiles,
	})
	findings := make([]review.Finding, 0, len(out.Findings))
	for _, f := range out.Findings {
		findings = append(findings, review.Finding{
			Rule:        f.Rule,
			Category:    f.Category,
			Severity:    f.Severity,
			Confidence:  f.Confidence,
			File:        f.File,
			Line:        f.Line,
			Message:     f.Message,
			Remediation: f.Remediation,
			Signature:   f.Fingerprint,
			Snippet:     f.Evidence,
		})
	}
	var errs []string
	for _, u := range out.Unanalyzed {
		errs = append(errs, u.File+": "+u.Reason)
	}
	for _, d := range out.Diagnostics {
		if strings.EqualFold(d.Level, "error") {
			errs = append(errs, d.Message)
		}
	}
	return analyzers.Result{
		AnalyzerID: a.meta.ID,
		Findings:   findings,
		Incomplete: len(errs) > 0,
		Error:      strings.Join(errs, "; "),
	}, nil
}

// RegisterAll registers all Tier 1 language analyzers into reg.
func RegisterAll(reg *analyzers.Registry) {
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-go"), run: golang.Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-python"), run: (python.App{}).Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-js"), run: (ts.App{}).Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-ts"), run: (ts.App{}).Run})
	reg.Register(DartAnalyzer{})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-rust"), run: (rust.App{}).Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-java"), run: (jvm.App{}).Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-shell"), run: (shell.App{}).Run})
	reg.Register(protocolAdapter{meta: planning.MustDefaultAnalyzer("lang-cpp"), run: (cpp.App{}).Run})
}
