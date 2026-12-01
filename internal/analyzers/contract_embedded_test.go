package analyzers

import (
	"context"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

type embeddedCaptureAnalyzer struct {
	meta     planning.AnalyzerMetadata
	files    []TargetFile
	findings []review.Finding
}

func (a *embeddedCaptureAnalyzer) Metadata() planning.AnalyzerMetadata { return a.meta }

func (a *embeddedCaptureAnalyzer) Analyze(_ context.Context, req Request) (Result, error) {
	a.files = append(a.files, req.Files...)
	return Result{Findings: a.findings}, nil
}

func embeddedHTMLFixture(t *testing.T) (string, []language.EmbeddedRegion) {
	t.Helper()
	content := "<html>\n" +
		"<script>\n" +
		"const x = 1;\n" +
		"</script>\n" +
		"<script>\n" +
		"  alert(2);\n" +
		"</script>\n" +
		"</html>\n"
	first := strings.Index(content, "const x = 1;")
	second := strings.Index(content, "  alert(2);")
	if first < 0 || second < 0 {
		t.Fatal("fixture markers missing")
	}
	regions := []language.EmbeddedRegion{
		{
			LanguageID: "javascript", Language: "JavaScript",
			StartByte: first, EndByte: first + len("const x = 1;"),
			StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 13,
			Evidence: []string{"HTML inline script body"},
		},
		{
			LanguageID: "javascript", Language: "JavaScript",
			StartByte: second, EndByte: second + len("  alert(2);"),
			StartLine: 6, StartColumn: 1, EndLine: 6, EndColumn: 12,
			Evidence: []string{"HTML inline script body"},
		},
	}
	return content, regions
}

func TestRunPlanRoutesEmbeddedRegionsOnlyToEmbeddedScopedAnalyzer(t *testing.T) {
	content, regions := embeddedHTMLFixture(t)
	target := TargetFile{
		Path:       "page.html",
		Language:   "HTML",
		LanguageID: "html",
		Embedded:   regions,
		Content:    content,
	}
	embeddedMeta := planning.AnalyzerMetadata{
		ID:        "lang-js",
		Kind:      planning.KindLanguage,
		Languages: []string{"JavaScript"},
		Scopes:    []string{planning.ScopeFile, planning.ScopeEmbedded},
	}
	a := &embeddedCaptureAnalyzer{meta: embeddedMeta}
	reg := NewRegistry()
	reg.Register(a)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: embeddedMeta, Reason: "test"}}}
	reg.RunPlan(context.Background(), plan, "/repo", []TargetFile{target}, language.RepositoryDetection{}, nil, "", nil)

	if len(a.files) != 2 {
		t.Fatalf("expected two embedded targets, got %+v", a.files)
	}
	if a.files[0].Region == nil || a.files[0].Region.StartByte != regions[0].StartByte {
		t.Fatalf("first target did not preserve its source region: %+v", a.files[0].Region)
	}
	if !strings.HasPrefix(a.files[0].Content, "\n\nconst x = 1;") {
		t.Fatalf("first target is not host-line aligned: %q", a.files[0].Content)
	}
	if !strings.HasPrefix(a.files[1].Content, "\n\n\n\n\n  alert(2);") {
		t.Fatalf("second target is not host-line aligned: %q", a.files[1].Content)
	}

	fileOnlyMeta := planning.AnalyzerMetadata{
		ID:        "lang-js-file-only",
		Kind:      planning.KindLanguage,
		Languages: []string{"JavaScript"},
		Scopes:    []string{planning.ScopeFile},
	}
	b := &embeddedCaptureAnalyzer{meta: fileOnlyMeta}
	reg2 := NewRegistry()
	reg2.Register(b)
	plan2 := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: fileOnlyMeta, Reason: "test"}}}
	reg2.RunPlan(context.Background(), plan2, "/repo", []TargetFile{target}, language.RepositoryDetection{}, nil, "", nil)
	if len(b.files) != 0 {
		t.Fatalf("file-scoped analyzer must not receive embedded regions, got %+v", b.files)
	}
}

func TestRunPlanDeduplicatesHostAndEmbeddedFindings(t *testing.T) {
	content, regions := embeddedHTMLFixture(t)
	regions = regions[:1]
	target := TargetFile{
		Path:       "page.html",
		Language:   "HTML",
		LanguageID: "html",
		Embedded:   regions,
		Content:    content,
	}
	hostMeta := planning.AnalyzerMetadata{ID: "host-html", Kind: planning.KindLanguage, Languages: []string{"HTML"}}
	embeddedMeta := planning.AnalyzerMetadata{
		ID:        "lang-js",
		Kind:      planning.KindLanguage,
		Languages: []string{"JavaScript"},
		Scopes:    []string{planning.ScopeFile, planning.ScopeEmbedded},
	}
	dup := review.Finding{File: "page.html", Line: 3, Rule: "dup/rule", Severity: "medium"}
	host := &embeddedCaptureAnalyzer{meta: hostMeta, findings: []review.Finding{dup}}
	embedded := &embeddedCaptureAnalyzer{meta: embeddedMeta, findings: []review.Finding{dup}}
	reg := NewRegistry()
	reg.Register(host)
	reg.Register(embedded)
	plan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{
		{Analyzer: hostMeta, Reason: "test"},
		{Analyzer: embeddedMeta, Reason: "test"},
	}}
	rep := reg.RunPlan(context.Background(), plan, "/repo", []TargetFile{target}, language.RepositoryDetection{}, nil, "", nil)

	if len(rep.Findings) != 1 {
		t.Fatalf("expected host/embedded duplicate to collapse to one finding, got %+v", rep.Findings)
	}
	if rep.Findings[0].File != "page.html" || rep.Findings[0].Line != 3 {
		t.Fatalf("deduped finding lost its host location: %+v", rep.Findings[0])
	}
	if rep.Findings[0].StartByte != regions[0].StartByte || rep.Findings[0].EndByte != regions[0].EndByte {
		t.Fatalf("deduped finding lost its host range: %+v", rep.Findings[0])
	}
	if rep.Findings[0].StartColumn != 1 || rep.Findings[0].EndColumn != 13 {
		t.Fatalf("deduped finding lost its host columns: %+v", rep.Findings[0])
	}
}

func TestDedupeFindingsUsesRangeIdentity(t *testing.T) {
	first := review.Finding{File: "page.html", Line: 3, Rule: "dup/rule", StartByte: 10, EndByte: 20}
	second := review.Finding{File: "page.html", Line: 3, Rule: "dup/rule", StartByte: 30, EndByte: 40}
	duplicate := first

	got := dedupeFindings([]review.Finding{first, second, duplicate})
	if len(got) != 2 {
		t.Fatalf("expected two findings with distinct ranges, got %+v", got)
	}
	if got[0].StartByte != 10 || got[1].StartByte != 30 {
		t.Fatalf("range identity was not preserved: %+v", got)
	}
}

func TestDedupeFindingsKeepsLineFallbackWithoutRange(t *testing.T) {
	finding := review.Finding{File: "main.go", Line: 7, Rule: "lint/rule"}
	duplicate := finding
	duplicate.Message = "same line, same rule"

	got := dedupeFindings([]review.Finding{finding, duplicate})
	if len(got) != 1 {
		t.Fatalf("expected line fallback to collapse duplicates, got %+v", got)
	}
}
