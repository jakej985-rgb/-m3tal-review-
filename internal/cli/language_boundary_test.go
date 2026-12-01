package cli

import (
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/detection/language"
)

func TestParseDetectCLIOptionsValidatesLanguage(t *testing.T) {
	for _, value := range []string{"go", "golang", "C++", "C/C++", "c-family"} {
		if _, err := parseDetectCLIOptions([]string{"--language", value}); err != nil {
			t.Errorf("--language %q should be accepted: %v", value, err)
		}
	}
	if _, err := parseDetectCLIOptions([]string{"--language", "cobol"}); err == nil {
		t.Fatal("unregistered --language values must be rejected")
	} else if !strings.Contains(err.Error(), "cobol") {
		t.Fatalf("error %q must name the offending value", err)
	} else if strings.ContainsAny(err.Error(), "\n\r") {
		t.Fatalf("CLI filter error must be single-line, got %q", err.Error())
	}
	if _, err := parseDetectCLIOptions([]string{"--language", ""}); err == nil {
		t.Fatal("empty --language values must be rejected")
	}
}

func TestPromoteAmbiguousHeadersSkipsBinary(t *testing.T) {
	det := language.RepositoryDetection{
		Files: []language.FileDetection{
			{Path: "binary.h", Status: language.Binary},
			{Path: "undecodable.h", Status: language.Binary},
			{Path: "ambig.h", Status: language.Ambiguous},
		},
		Ambiguous: []string{"binary.h", "undecodable.h", "ambig.h"},
	}
	promoteAmbiguousHeaders(&det)

	for _, path := range []string{"binary.h", "undecodable.h"} {
		for _, fd := range det.Files {
			if fd.Path != path {
				continue
			}
			if fd.Status != language.Binary || fd.Language != "" || fd.LanguageID != "" {
				t.Fatalf("binary header %s must not be promoted: %+v", path, fd)
			}
		}
	}
	for _, fd := range det.Files {
		if fd.Path == "ambig.h" {
			if fd.Status != language.Detected || fd.Language != "C++" || fd.LanguageID != "cpp" {
				t.Fatalf("ambiguous header should be promoted to C++: %+v", fd)
			}
		}
	}
	if len(det.Ambiguous) != 2 || det.Ambiguous[0] != "binary.h" || det.Ambiguous[1] != "undecodable.h" {
		t.Fatalf("promoted headers must leave the ambiguous list, got %v", det.Ambiguous)
	}
	if len(det.Languages) != 1 {
		t.Fatalf("expected one promoted language summary, got %+v", det.Languages)
	}
	got := det.Languages[0]
	if got.ID != "cpp" || got.Name != "C++" || got.Tier != 1 || got.FileCount != 1 {
		t.Fatalf("unexpected promoted summary: %+v", got)
	}
}
