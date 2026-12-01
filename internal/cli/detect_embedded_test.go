package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectCommandExplainsEmbeddedCoverage(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("page.html", "<html>\n<script>alert(1)</script>\n</html>\n")
	write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: echo hi\n")

	text, err := captureStdout(func() error {
		return executeWithArgs("detect", []string{root})
	})
	if err != nil {
		t.Fatalf("detect text: %v\n%s", err, text)
	}
	for _, want := range []string{
		"Detected languages:",
		"Embedded languages (not counted as standalone):",
		"JavaScript",
		"Shell",
		"host file(s)",
		"region(s)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("detect text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Detected languages:\n  Shell") {
		t.Fatalf("embedded Shell must not be printed as a standalone language:\n%s", text)
	}

	raw, err := captureStdout(func() error {
		return executeWithArgs("detect", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("detect json: %v\n%s", err, raw)
	}
	var payload struct {
		Languages struct {
			Languages []struct {
				ID        string `json:"id"`
				FileCount int    `json:"file_count"`
			} `json:"languages"`
			EmbeddedLanguages []struct {
				ID          string `json:"id"`
				FileCount   int    `json:"file_count"`
				RegionCount int    `json:"region_count"`
			} `json:"embedded_languages"`
		} `json:"languages"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decode detect JSON: %v\n%s", err, raw)
	}
	primary := make(map[string]int, len(payload.Languages.Languages))
	for _, lang := range payload.Languages.Languages {
		primary[lang.ID] = lang.FileCount
	}
	if primary["html"] != 1 || primary["yaml"] != 1 {
		t.Fatalf("standalone counts = %+v, want one HTML and one YAML source", primary)
	}
	if _, ok := primary["shell"]; ok {
		t.Fatalf("embedded Shell leaked into standalone JSON languages: %+v", primary)
	}
	embedded := make(map[string]int, len(payload.Languages.EmbeddedLanguages))
	for _, lang := range payload.Languages.EmbeddedLanguages {
		embedded[lang.ID] = lang.RegionCount
	}
	if embedded["javascript"] != 1 || embedded["shell"] != 1 {
		t.Fatalf("embedded region counts = %+v, want one JS and one Shell region", embedded)
	}
}
