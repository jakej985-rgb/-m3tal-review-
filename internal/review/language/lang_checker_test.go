package language

import (
	"os"
	"strings"
	"testing"

	detectionlanguage "github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func TestCodeCheckerMatchesCanonicalDetection(t *testing.T) {
	cppHeader := []byte("namespace api {\nclass Service {\npublic:\n    void run();\n};\n}\n")
	cHeader := []byte("#ifndef LIB_H\n#define LIB_H\n#include <stdio.h>\ntypedef struct { int id; } record_t;\n#endif\n")

	fixtures := []struct {
		file    string
		content []byte
	}{
		{"main.go", nil},
		{"app.jsx", nil},
		{"app.tsx", nil},
		{"script.py", nil},
		{"Main.java", nil},
		{"Main.kt", nil},
		{"main.c", nil},
		{"main.cpp", nil},
		{"main.cxx", nil},
		{"main.hh", nil},
		{"Main.cs", nil},
		{"main.rs", nil},
		{"main.swift", nil},
		{"main.dart", nil},
		{"index.php", nil},
		{"README.md", nil},
		{"UPPERCASE.JS", nil},
		{"package-lock.json", nil},
		{"types.h", nil},
		{"include/lib.h", cHeader},
		{"api/service.h", cppHeader},
		{"bin/deploy", []byte("#!/bin/bash\necho deploying\n")},
		{"scripts/tool", []byte("#!/usr/bin/env python3\nimport sys\n")},
		{"build/server", []byte("#!/usr/bin/env node\nconsole.log(1)\n")},
		{"scripts/interactive", []byte("#!/usr/bin/env fish\necho fishy\n")},
		{"data.bin", nil},
		{"main.C", nil},
		{"scripts/php", []byte("#!/usr/bin/php\n<?php echo 1;\n")},
		{"translations/de.ts", []byte("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<TS version=\"2.1\"></TS>\n")},
		{"internal/cmd/entrypoint", []byte("package main\nfunc main() {}\n")},
		{"config.inc", []byte("<?php echo 1;\n")},
		{"include/blob.h", []byte{0x00, 0x01, 0x02}},
	}

	for _, tc := range fixtures {
		canonical := detectionlanguage.DetectFile(tc.file, tc.content, nil)
		want := LanguageUnknown
		if canonical.Status == detectionlanguage.Detected {
			// Every detected fixture in this table is a language the review
			// rules support, so parity must be exact: no conversion may intervene.
			want = CodeLanguage(canonical.LanguageID)
		}

		got := (CodeChecker{}).Detect(tc.file, tc.content)
		if got.Language != want {
			t.Errorf("Detect(%q).Language = %q, canonical = %q (status %s)", tc.file, got.Language, want, canonical.Status)
		}
		wantConfidence := confidenceFor(canonical)
		if want == LanguageUnknown {
			wantConfidence = ConfidenceLow
		}
		if got.Confidence != wantConfidence {
			t.Errorf("Detect(%q).Confidence = %q, want %q", tc.file, got.Confidence, wantConfidence)
		}
		if wantReason := strings.Join(canonical.Evidence, "; "); got.Reason != wantReason {
			t.Errorf("Detect(%q).Reason = %q, want %q", tc.file, got.Reason, wantReason)
		}
	}
}

func TestLegacyCheckerContainsNoSecondDetector(t *testing.T) {
	source, err := os.ReadFile("lang_checker.go")
	if err != nil {
		t.Fatalf("read adapter source: %v", err)
	}
	text := string(source)

	// These are the building blocks of the retired second detector. Their
	// presence would mean detection logic has crept back into the adapter.
	banned := []string{
		"regexp.MustCompile",
		"func detectShebang",
		"func sniffContent",
		"func isLikelyCppContent",
		"func isLikelyCContent",
		"cppKeywordsPattern",
		`case ".go":`,
		`case ".py":`,
		`case ".cpp":`,
		`case ".hh":`,
		`case ".c++":`,
		`case ".csx":`,
		`case ".phtml":`,
		"map[string]CodeLanguage",
	}
	for _, token := range banned {
		if strings.Contains(text, token) {
			t.Errorf("legacy adapter must not contain independent detection logic %q", token)
		}
	}

	// And it must actually delegate to the canonical detector.
	for _, token := range []string{"detectionlanguage.DetectFile", "func reviewLanguage"} {
		if !strings.Contains(text, token) {
			t.Errorf("legacy adapter must delegate through %q", token)
		}
	}
}

func TestLegacyExtensionAliasesFollowCanonicalPolicy(t *testing.T) {
	// These aliases were supported by the old checker. .hh/.c++/.h++ are C++,
	// .csx is C#, and .phtml is PHP. Uppercase .C/.H are not separate aliases
	// under the canonical case-insensitive extension policy (#204): .C is C,
	// while .H is the ambiguous .h header and stays unknown (#206).
	cases := map[string]CodeLanguage{
		"main.hh":    LanguageCpp,
		"main.c++":   LanguageCpp,
		"main.h++":   LanguageCpp,
		"main.csx":   LanguageCSharp,
		"main.phtml": LanguagePHP,
		"main.C":     LanguageC,
		"main.H":     LanguageUnknown,
	}
	for file, want := range cases {
		if got := (CodeChecker{}).Language(file); got != want {
			t.Errorf("Language(%q) = %q, want %q", file, got, want)
		}
	}
}

func TestCodeCheckerMatchesEveryCanonicalExtension(t *testing.T) {
	for _, def := range detectionlanguage.Catalog() {
		for _, ext := range def.Extensions {
			file := "fixture" + ext
			canonical := detectionlanguage.DetectFile(file, nil, nil)
			if canonical.Status != detectionlanguage.Detected || canonical.LanguageID != def.ID {
				t.Fatalf("canonical detection for %q = %+v, want detected %q", ext, canonical, def.ID)
			}
			want := reviewLanguage(def.ID)
			if got := (CodeChecker{}).Language(file); got != want {
				t.Errorf("Language(%q) = %q, want %q from canonical %q", file, got, want, def.ID)
			}
		}
	}
}

func TestManifestFilesRemainUnknownForReviewRules(t *testing.T) {
	for _, file := range []string{"go.mod", "Cargo.toml", "pubspec.yaml", "Dockerfile", "Makefile", "Jenkinsfile"} {
		canonical := detectionlanguage.DetectFile(file, nil, nil)
		if canonical.Status != detectionlanguage.Detected || !canonical.IsManifest {
			t.Fatalf("expected %q to be a detected manifest, got %+v", file, canonical)
		}
		if got := (CodeChecker{}).Language(file); got != LanguageUnknown {
			t.Errorf("manifest %q must remain unknown to review rules, got %q", file, got)
		}
	}

	// An explicit override still wins over manifest classification.
	if got := NewChecker(map[string]string{"go.mod": "go"}).Language("go.mod"); got != LanguageGo {
		t.Fatalf("explicit manifest override should select go, got %q", got)
	}
}

func TestCanonicalOnlyLanguagesConvertToUnknown(t *testing.T) {
	cases := []struct {
		file string
		id   string
	}{
		{"config.yaml", "yaml"},
		{"main.tf", "terraform"},
		{"index.html", "html"},
		{"main.rb", "ruby"},
		{"Dockerfile", "dockerfile"},
	}
	for _, tc := range cases {
		canonical := detectionlanguage.DetectFile(tc.file, nil, nil)
		if canonical.Status != detectionlanguage.Detected || canonical.LanguageID != tc.id {
			t.Fatalf("canonical detection for %q = %+v, want %q", tc.file, canonical, tc.id)
		}
		if got := (CodeChecker{}).Language(tc.file); got != LanguageUnknown {
			t.Errorf("canonical-only language %q should convert to unknown for review rules, got %q", tc.id, got)
		}
		if got := NormalizeLanguage(tc.id); got != LanguageUnknown {
			t.Errorf("NormalizeLanguage(%q) = %q, want unknown", tc.id, got)
		}
	}
}

func TestCodeCheckerShebangAmbiguityAndBinaryBehavior(t *testing.T) {
	cases := []struct {
		file     string
		content  []byte
		want     CodeLanguage
		wantConf Confidence
	}{
		{"bin/deploy", []byte("#!/bin/bash\necho hi\n"), LanguageShell, ConfidenceHigh},
		{"scripts/tool", []byte("#!/usr/bin/env python3\nimport sys\n"), LanguagePython, ConfidenceHigh},
		{"build/server", []byte("#!/usr/bin/env node\nconsole.log(1)\n"), LanguageJavaScript, ConfidenceHigh},
		{"scripts/php", []byte("#!/usr/bin/php\n<?php echo 1;\n"), LanguagePHP, ConfidenceHigh},
		{"scripts/ruby", []byte("#!/usr/bin/env ruby\nputs 1\n"), LanguageUnknown, ConfidenceLow},
		{"scripts/fish", []byte("#!/usr/bin/env fish\necho hi\n"), LanguageUnknown, ConfidenceLow},
		{"translations/de.ts", []byte("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<TS version=\"2.1\"></TS>\n"), LanguageUnknown, ConfidenceLow},
		{"internal/cmd/entrypoint", []byte("package main\nfunc main() {}\n"), LanguageUnknown, ConfidenceLow},
		// .inc PHP was legacy content sniffing; canonical detection does not
		// classify .inc, so it remains unknown for review rules.
		{"config.inc", []byte("<?php echo 1;\n"), LanguageUnknown, ConfidenceLow},
		{"include/api.h", []byte("namespace api { class Service {}; }\n"), LanguageCpp, ConfidenceMedium},
		{"include/lib.h", []byte("#include <stdio.h>\ntypedef struct { int id; } t;\n"), LanguageUnknown, ConfidenceLow},
		{"include/blob.h", []byte{0x00, 0x01, 0x02}, LanguageUnknown, ConfidenceLow},
	}
	for _, tc := range cases {
		res := (CodeChecker{}).Detect(tc.file, tc.content)
		if res.Language != tc.want || res.Confidence != tc.wantConf {
			t.Errorf("Detect(%q) = %+v, want language %q confidence %q", tc.file, res, tc.want, tc.wantConf)
		}
	}
}

func TestAmbiguousHeaderIsNeverForcedToCpp(t *testing.T) {
	res := (CodeChecker{}).Detect("types.h", nil)
	if res.Language != LanguageUnknown {
		t.Fatalf("ambiguous header must not be coerced to a language, got %+v", res)
	}
	if res.Confidence != ConfidenceLow {
		t.Fatalf("ambiguous header should be low confidence, got %+v", res)
	}
	canonical := detectionlanguage.DetectFile("types.h", nil, nil)
	if canonical.Status != detectionlanguage.Ambiguous {
		t.Fatalf("canonical detection should preserve ambiguity, got %+v", canonical)
	}
}

func TestLanguageOverridesUseCanonicalMatching(t *testing.T) {
	overrides := map[string]string{
		"scripts/run":          "shell",
		"*.custom":             "python",
		"internal/**/*.stub":   "go",
		"legacy.h":             "c",
		".rule":                "rust",
		"deploy/production.go": "javascript",
	}
	checker := NewChecker(overrides)

	cases := []struct {
		file string
		want CodeLanguage
	}{
		{"scripts/run", LanguageShell},               // exact path
		{"models/data.custom", LanguagePython},       // basename glob
		{"internal/auth/handler.stub", LanguageGo},   // recursive path glob
		{"src/legacy.h", LanguageC},                  // basename exact
		{"rules/main.rule", LanguageRust},            // extension
		{"deploy/production.go", LanguageJavaScript}, // path exact beats extension
	}

	for _, tc := range cases {
		res := checker.Detect(tc.file, nil)
		if res.Language != tc.want {
			t.Errorf("Detect(%q) = %+v, want %q", tc.file, res, tc.want)
		}
		if res.Confidence != ConfidenceHigh {
			t.Errorf("override for %q should be high confidence, got %+v", tc.file, res)
		}
		if !strings.HasPrefix(res.Reason, "explicit config override: ") {
			t.Errorf("override for %q should explain the matched pattern, got %q", tc.file, res.Reason)
		}
	}
}

func TestUnregisteredOverrideDoesNotInventLanguage(t *testing.T) {
	res := (CodeChecker{Overrides: map[string]string{".go": "cobol"}}).Detect("main.go", nil)
	if res.Language != LanguageUnknown {
		t.Fatalf("unregistered override target must be unknown, got %+v", res)
	}
	if !strings.Contains(res.Reason, "unregistered language") {
		t.Fatalf("expected actionable override diagnostic, got %q", res.Reason)
	}
}

func TestGlobalDefaultOverrides(t *testing.T) {
	defer SetDefaultOverrides(nil)

	SetDefaultOverrides(map[string]string{
		"*.rule": "rust",
	})

	// Unconfigured CodeChecker{} picks up global overrides.
	checker := CodeChecker{}
	res := checker.Detect("rules/main.rule", nil)
	if res.Language != LanguageRust || res.Confidence != ConfidenceHigh {
		t.Fatalf("expected global override to detect rust, got %+v", res)
	}

	// Instance overrides take precedence over globals.
	res = NewChecker(map[string]string{"rules/main.rule": "go"}).Detect("rules/main.rule", nil)
	if res.Language != LanguageGo {
		t.Fatalf("instance override should win over global, got %+v", res)
	}
}

func TestIsLikelySourceFileIncludesAmbiguousHeaders(t *testing.T) {
	if !IsLikelySourceFile("include/types.h") {
		t.Fatal("ambiguous .h headers must surface as a possible unanalyzed source file")
	}
}

func TestNormalizeLanguageUsesCanonicalCatalog(t *testing.T) {
	cases := map[string]CodeLanguage{
		"golang":    LanguageGo,
		"C++":       LanguageCpp,
		"c#":        LanguageCSharp,
		"python":    LanguagePython,
		"unknown":   LanguageUnknown,
		"CustomDSL": LanguageUnknown,
	}
	for input, want := range cases {
		if got := NormalizeLanguage(input); got != want {
			t.Errorf("NormalizeLanguage(%q) = %q, want %q", input, got, want)
		}
	}
}
