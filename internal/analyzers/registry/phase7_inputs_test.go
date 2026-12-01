package registry

import (
	"context"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/framework"
	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
)

type recordingAnalyzer struct {
	meta  planning.AnalyzerMetadata
	files []analyzers.TargetFile
}

func (r *recordingAnalyzer) Metadata() planning.AnalyzerMetadata { return r.meta }

func (r *recordingAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	r.files = append([]analyzers.TargetFile(nil), req.Files...)
	return analyzers.Result{AnalyzerID: r.meta.ID}, nil
}

func TestPhase7AnalyzerInputsRespectLanguageEmbeddedAndFrameworkScopes(t *testing.T) {
	html := "<html><script>alert(1)</script></html>"
	region := language.EmbeddedRegion{
		StartByte: 14, EndByte: 22, StartLine: 1, StartColumn: 15, EndLine: 1, EndColumn: 23,
		LanguageID: "javascript", Language: "JavaScript",
	}
	targets := []analyzers.TargetFile{
		{Path: "web/plain.js", LanguageID: "javascript", Language: "JavaScript", Content: "alert(1);"},
		{Path: "web/app.tsx", LanguageID: "typescript", Language: "TypeScript", Content: "const x: any = 1;"},
		{Path: "page.html", LanguageID: "html", Language: "HTML", Content: html, Embedded: []language.EmbeddedRegion{region}},
	}

	js := &recordingAnalyzer{meta: planning.MustDefaultAnalyzer("lang-js")}
	jsReg := analyzers.NewRegistry()
	jsReg.Register(js)
	jsPlan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: js.meta, Reason: "phase 7 fixture"}}}
	jsRep := jsReg.RunPlan(context.Background(), jsPlan, "/repo", targets, language.RepositoryDetection{}, nil, "", nil)
	if jsRep.Incomplete || len(js.files) != 2 {
		t.Fatalf("JavaScript analyzer inputs = %+v, report = %+v; want plain file and one embedded region", js.files, jsRep)
	}
	if js.files[0].Path != "web/plain.js" || js.files[0].Region != nil {
		t.Fatalf("JavaScript whole-file input = %+v", js.files[0])
	}
	if js.files[1].Path != "page.html" || js.files[1].Region == nil || strings.TrimSpace(js.files[1].Content) != "alert(1)" {
		t.Fatalf("JavaScript embedded input = %+v", js.files[1])
	}
	for _, file := range js.files {
		if file.Path == "web/app.tsx" {
			t.Fatalf("JavaScript analyzer received a TypeScript-only file: %+v", js.files)
		}
	}

	android := &recordingAnalyzer{meta: planning.MustDefaultAnalyzer("fw-android")}
	androidReg := analyzers.NewRegistry()
	androidReg.Register(android)
	androidPlan := planning.ExecutionPlan{Selected: []planning.PlannedAnalyzer{{Analyzer: android.meta, Reason: "phase 7 fixture"}}}
	androidRep := androidReg.RunPlan(context.Background(), androidPlan, "/repo", []analyzers.TargetFile{
		{Path: "app/src/main/AndroidManifest.xml", Content: "<manifest/>"},
		{Path: "other/src/main/AndroidManifest.xml", Content: "<manifest/>"},
		{Path: "app/src/main/App.kt", LanguageID: "kotlin", Language: "Kotlin", Content: "fun main() {}"},
	}, language.RepositoryDetection{}, []framework.FrameworkInfo{{Name: "Android", Roots: []string{"app"}}}, "", nil)
	if androidRep.Incomplete || len(android.files) != 1 || android.files[0].Path != "app/src/main/AndroidManifest.xml" {
		t.Fatalf("Android analyzer inputs = %+v, report = %+v; want only its root manifest", android.files, androidRep)
	}
}
