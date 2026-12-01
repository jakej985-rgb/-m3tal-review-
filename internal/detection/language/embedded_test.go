package language

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

func TestDetectEmbeddedHTMLAndWorkflowCoverage(t *testing.T) {
	root := t.TempDir()
	html := "<html>\n" +
		"<script>console.log(1)</script>\n" +
		"<script>\n" +
		"  alert(2)\n" +
		"</script>\n" +
		"</html>\n"
	workflow := "name: CI\n" +
		"on: push\n" +
		"jobs:\n" +
		"  test:\n" +
		"    runs-on: ubuntu-latest\n" +
		"    steps:\n" +
		"      - run: echo hi\n" +
		"      - run: |\n" +
		"          echo one\n" +
		"          echo two\n"
	writeFile(t, filepath.Join(root, "page.html"), html)
	writeFile(t, filepath.Join(root, "app.js"), "console.log('standalone');\n")
	writeFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"), workflow)

	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	det := Detect(inv, DetectConfig{})

	byPath := make(map[string]FileDetection, len(det.Files))
	for _, fd := range det.Files {
		byPath[fd.Path] = fd
	}
	page := byPath["page.html"]
	if page.Status != Detected || page.LanguageID != "html" {
		t.Fatalf("expected HTML primary detection, got %+v", page)
	}
	if len(page.Embedded) != 2 {
		t.Fatalf("expected two inline script regions, got %+v", page.Embedded)
	}
	for _, region := range page.Embedded {
		if region.LanguageID != "javascript" || region.Language != "JavaScript" {
			t.Fatalf("expected JavaScript region, got %+v", region)
		}
	}
	if got, want := page.SecondaryLanguages, []string{"JavaScript"}; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("secondary languages = %v, want %v", got, want)
	}
	if err := ValidateEmbeddedRegions(html, page.Embedded); err != nil {
		t.Fatalf("HTML regions violate the range contract: %v", err)
	}
	if page.Embedded[0].StartLine != 2 || page.Embedded[1].StartLine != 3 {
		t.Fatalf("unexpected HTML region line numbers: %+v", page.Embedded)
	}

	ci := byPath[".github/workflows/ci.yml"]
	if ci.Status != Detected || ci.LanguageID != "yaml" {
		t.Fatalf("expected YAML primary detection, got %+v", ci)
	}
	if len(ci.Embedded) != 2 {
		t.Fatalf("expected two workflow run regions, got %+v", ci.Embedded)
	}
	for _, region := range ci.Embedded {
		if region.LanguageID != "shell" {
			t.Fatalf("expected Shell region, got %+v", region)
		}
	}
	if ci.Embedded[0].StartLine != 7 || ci.Embedded[1].StartLine != 9 {
		t.Fatalf("unexpected workflow region line numbers: %+v", ci.Embedded)
	}
	if !strings.Contains(workflow[ci.Embedded[1].StartByte:ci.Embedded[1].EndByte], "echo two") {
		t.Fatalf("workflow block region does not cover its commands: %q", workflow[ci.Embedded[1].StartByte:ci.Embedded[1].EndByte])
	}
	if err := ValidateEmbeddedRegions(workflow, ci.Embedded); err != nil {
		t.Fatalf("workflow regions violate the range contract: %v", err)
	}

	// Standalone JavaScript and embedded JavaScript remain separate counts.
	primary := make(map[string]int, len(det.Languages))
	for _, lang := range det.Languages {
		primary[lang.ID] = lang.FileCount
	}
	if primary["html"] != 1 || primary["javascript"] != 1 || primary["yaml"] != 1 {
		t.Fatalf("unexpected standalone counts: %+v", primary)
	}
	if _, ok := primary["shell"]; ok {
		t.Fatalf("embedded Shell must not appear as a standalone language: %+v", det.Languages)
	}
	embedded := make(map[string]EmbeddedLanguageInfo, len(det.EmbeddedLanguages))
	for _, lang := range det.EmbeddedLanguages {
		embedded[lang.ID] = lang
	}
	if got := embedded["javascript"]; got.FileCount != 1 || got.RegionCount != 2 {
		t.Fatalf("JavaScript embedded summary = %+v, want 1 host file / 2 regions", got)
	}
	if got := embedded["shell"]; got.FileCount != 1 || got.RegionCount != 2 {
		t.Fatalf("Shell embedded summary = %+v, want 1 host file / 2 regions", got)
	}
}

func TestValidateEmbeddedRegionsRejectsInvalidRanges(t *testing.T) {
	content := "0123456789"
	valid := newEmbeddedRegion(content, 1, 4, "javascript", "test")
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{valid}); err != nil {
		t.Fatalf("valid region rejected: %v", err)
	}

	overlapA := newEmbeddedRegion(content, 1, 5, "javascript", "test")
	overlapB := newEmbeddedRegion(content, 4, 8, "javascript", "test")
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{overlapA, overlapB}); err == nil {
		t.Fatal("overlapping regions must be rejected")
	}

	outOfOrderA := newEmbeddedRegion(content, 5, 8, "javascript", "test")
	outOfOrderB := newEmbeddedRegion(content, 1, 4, "javascript", "test")
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{outOfOrderA, outOfOrderB}); err == nil {
		t.Fatal("out-of-order regions must be rejected")
	}

	outOfBounds := newEmbeddedRegion(content, 8, 20, "javascript", "test")
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{outOfBounds}); err == nil {
		t.Fatal("out-of-bounds regions must be rejected")
	}

	badCoords := valid
	badCoords.StartLine++
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{badCoords}); err == nil {
		t.Fatal("line/column metadata that disagrees with byte offsets must be rejected")
	}

	badLanguage := valid
	badLanguage.LanguageID = "not-a-language"
	if err := ValidateEmbeddedRegions(content, []EmbeddedRegion{badLanguage}); err == nil {
		t.Fatal("unregistered region languages must be rejected")
	}
}

func TestEmbeddedHTMLIgnoresExternalScriptTags(t *testing.T) {
	content := "<html><script src=\"app.js\"></script><script>alert(1)</script></html>"
	regions := htmlScriptRegions(content)
	if len(regions) != 1 {
		t.Fatalf("expected one inline script region, got %+v", regions)
	}
	if got := content[regions[0].StartByte:regions[0].EndByte]; got != "alert(1)" {
		t.Fatalf("region = %q, want alert(1)", got)
	}
}

func TestEmbeddedSourceFallsBackToHeaderOutsideInventory(t *testing.T) {
	header := "<html><script>alert(1)</script></html>"
	got := embeddedSource(scanner.RepositoryInventory{Root: "/path/that/does/not/exist"}, scanner.FileEntry{
		Path:   "page.html",
		Header: header,
	})
	if got != header {
		t.Fatalf("expected header fallback, got %q", got)
	}
}

func TestDetectWorkflowWithoutRunStepsHasNoEmbeddedShell(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
	inv, err := scanner.Scan(root, scanner.ScanOptions{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	det := Detect(inv, DetectConfig{})
	for _, fd := range det.Files {
		if fd.Path == ".github/workflows/ci.yml" && len(fd.Embedded) != 0 {
			t.Fatalf("workflow without run steps produced embedded regions: %+v", fd.Embedded)
		}
	}
	if len(det.EmbeddedLanguages) != 0 {
		t.Fatalf("workflow without run steps inflated embedded summaries: %+v", det.EmbeddedLanguages)
	}
}

func TestEmbeddedSourceRejectsInvalidUTF8(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "page.html")
	if err := os.WriteFile(path, []byte("<html>\xff\xfe</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := embeddedSource(scanner.RepositoryInventory{Root: root}, scanner.FileEntry{
		Path:   "page.html",
		Header: "<html>valid header</html>",
	})
	if got != "" {
		t.Fatalf("invalid UTF-8 content must not be content-sniffed, got %q", got)
	}
}
