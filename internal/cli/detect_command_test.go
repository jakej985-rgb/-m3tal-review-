package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectCommandReportsBinaryAmbiguousAndCanonicalIDs(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"main.go":         "package main\n\nfunc main() {}\n",
		"api.h":           "int x;\n",
		"blob.bin":        "int x;\x00\x00",
		"undecodable.txt": "\xff\xfe bad\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out, err := captureStdout(func() error {
		return executeWithArgs("detect", []string{"--format", "json", root})
	})
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, out)
	}

	var payload struct {
		Languages struct {
			Files []struct {
				Path       string `json:"path"`
				Status     string `json:"status"`
				LanguageID string `json:"language_id"`
			} `json:"files"`
			Binary    []string `json:"binary"`
			Ambiguous []string `json:"ambiguous"`
		} `json:"languages"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("decode detect JSON: %v\n%s", err, out)
	}

	status := make(map[string]string, len(payload.Languages.Files))
	ids := make(map[string]string, len(payload.Languages.Files))
	for _, f := range payload.Languages.Files {
		status[f.Path] = f.Status
		ids[f.Path] = f.LanguageID
	}
	wantStatus := map[string]string{
		"main.go":         "detected",
		"api.h":           "ambiguous",
		"blob.bin":        "binary",
		"undecodable.txt": "binary",
	}
	for path, want := range wantStatus {
		if status[path] != want {
			t.Errorf("%s status = %q, want %q", path, status[path], want)
		}
	}
	if ids["main.go"] != "go" {
		t.Errorf("main.go language_id = %q, want go", ids["main.go"])
	}
	if len(payload.Languages.Binary) != 2 {
		t.Errorf("binary list = %v, want blob.bin and undecodable.txt", payload.Languages.Binary)
	}
	if len(payload.Languages.Ambiguous) != 1 || payload.Languages.Ambiguous[0] != "api.h" {
		t.Errorf("ambiguous list = %v, want [api.h]", payload.Languages.Ambiguous)
	}
}
