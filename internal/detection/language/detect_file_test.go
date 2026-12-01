package language

import (
	"bytes"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/repository/scanner"
)

func TestDetectFileMatchesRepositoryClassifier(t *testing.T) {
	overrides := map[string]string{
		"legacy.h":          "c",
		"*.custom":          "python",
		"internal/**/*.cfg": "go",
		"scripts/run":       "shell",
		"deploy/release.go": "javascript",
	}
	fixtures := []struct {
		file    string
		content []byte
	}{
		{"main.go", nil},
		{"app.tsx", nil},
		{"types.h", nil},
		{"api/service.h", []byte("namespace api { class Service {}; }")},
		{"include/lib.h", []byte("#include <stdio.h>\ntypedef struct { int id; } t;\n")},
		{"legacy.h", nil},
		{"models/data.custom", nil},
		{"internal/auth/handler.cfg", nil},
		{"scripts/run", nil},
		{"deploy/release.go", nil},
		{"bin/tool", []byte("#!/usr/bin/env bash\necho hi\n")},
		{"data.xyz", nil},
		{"main.C", nil},
	}

	for _, tc := range fixtures {
		normPath := filepath.ToSlash(tc.file)
		header, binary := scanner.HeaderFromContent(tc.content)
		entry := scanner.FileEntry{
			Path:   normPath,
			Ext:    strings.ToLower(path.Ext(normPath)),
			Base:   path.Base(normPath),
			Size:   int64(len(tc.content)),
			Header: header,
			Binary: binary,
		}
		want := classifyFile(entry, scanner.RepositoryInventory{}, DetectConfig{Overrides: overrides}, false, false)
		got := DetectFile(tc.file, tc.content, overrides)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("DetectFile(%q) diverged from classifyFile:\n got: %+v\nwant: %+v", tc.file, got, want)
		}
	}
}

func TestDetectFileUsesBoundedHeader(t *testing.T) {
	prefix := bytes.Repeat([]byte(" "), scanner.HeaderReadBytes)

	lateCpp := append(append([]byte{}, prefix...), []byte("\nnamespace api { class Service {}; }\n")...)
	if got := DetectFile("include/late.h", lateCpp, nil); got.Status != Ambiguous {
		t.Fatalf("C++ syntax beyond the header bound must not classify the file, got %+v", got)
	}

	lateNUL := append(append([]byte{}, prefix...), 0)
	if got := DetectFile("notes.txt", lateNUL, nil); got.Status == Binary {
		t.Fatalf("NUL beyond the header bound must not mark the file binary, got %+v", got)
	}

	earlyNUL := append([]byte("abc\x00"), prefix...)
	if got := DetectFile("notes.txt", earlyNUL, nil); got.Status != Binary {
		t.Fatalf("NUL inside the header bound must mark the file binary, got %+v", got)
	}
}

func TestDetectFileRejectsXMLTranslationTypeScript(t *testing.T) {
	for _, content := range []string{
		"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<TS version=\"2.1\"></TS>\n",
		"\n<TS version=\"2.1\"></TS>\n",
	} {
		got := DetectFile("translations/de.ts", []byte(content), nil)
		if got.Status != Ambiguous {
			t.Errorf("Qt .ts translation must be ambiguous, got %+v", got)
		}
		if got.LanguageID != "" {
			t.Errorf("Qt .ts translation must not be assigned a language, got %+v", got)
		}
	}

	got := DetectFile("models/user.ts", []byte("export interface User { id: string; }\n"), nil)
	if got.Status != Detected || got.LanguageID != "typescript" {
		t.Fatalf("ordinary TypeScript must stay detected, got %+v", got)
	}
}

func TestDetectFileShebangCoverage(t *testing.T) {
	cases := []struct {
		file string
		line string
		want string
	}{
		{"bin/deploy", "#!/bin/bash", "shell"},
		{"bin/deploy", "#!/bin/zsh", "shell"},
		{"scripts/tool", "#!/usr/bin/env python3", "python"},
		{"build/server", "#!/usr/bin/env node", "javascript"},
		{"scripts/php", "#!/usr/bin/php", "php"},
		{"scripts/ruby", "#!/usr/bin/env ruby", "ruby"},
	}
	for _, tc := range cases {
		got := DetectFile(tc.file, []byte(tc.line+"\n"), nil)
		if got.Status != Detected || got.LanguageID != tc.want {
			t.Errorf("DetectFile(%q, %q) = %+v, want %q", tc.file, tc.line, got, tc.want)
		}
	}
}

func TestOverridePrecedencePreservesLegacyOrder(t *testing.T) {
	overrides := map[string]string{
		"**/main.go":  "python",
		"src/main.go": "go",
		"**/legacy.h": "cpp",
		"legacy.h":    "c",
	}

	if got := DetectFile("src/main.go", nil, overrides); got.LanguageID != "go" {
		t.Fatalf("exact path must beat a longer path glob, got %+v", got)
	}
	if got := DetectFile("nested/legacy.h", nil, overrides); got.LanguageID != "c" {
		t.Fatalf("exact basename must beat a longer basename glob, got %+v", got)
	}
	if got := DetectFile("nested/main.go", nil, overrides); got.LanguageID != "python" {
		t.Fatalf("path glob should still resolve unmatched paths, got %+v", got)
	}
}

func TestDetectFileOverrideFormats(t *testing.T) {
	overrides := map[string]string{
		"scripts/run":        "shell",
		"*.custom":           "python",
		"internal/**/*.stub": "go",
		"legacy.h":           "c",
		".rule":              "rust",
	}
	cases := []struct {
		file string
		want string
	}{
		{"scripts/run", "shell"},
		{"models/data.custom", "python"},
		{"internal/auth/handler.stub", "go"},
		{"src/legacy.h", "c"},
		{"rules/main.rule", "rust"},
	}
	for _, tc := range cases {
		got := DetectFile(tc.file, nil, overrides)
		if got.Status != Detected || got.LanguageID != tc.want {
			t.Errorf("DetectFile(%q) = %+v, want language %q", tc.file, got, tc.want)
		}
		if got.Confidence != 1.0 {
			t.Errorf("override for %q should have confidence 1.0, got %+v", tc.file, got)
		}
	}
}
