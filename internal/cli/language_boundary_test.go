package cli

import (
	"strings"
	"testing"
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

func TestParseDetectCLIOptionsValidatesAmbiguousHeaderPolicy(t *testing.T) {
	for _, value := range []string{"skip", "family", "FAMILY"} {
		opts, err := parseDetectCLIOptions([]string{"--ambiguous-headers", value})
		if err != nil {
			t.Fatalf("--ambiguous-headers %q should be accepted: %v", value, err)
		}
		if opts.AmbiguousHeaders != "skip" && opts.AmbiguousHeaders != "family" {
			t.Fatalf("--ambiguous-headers %q normalized to %q", value, opts.AmbiguousHeaders)
		}
	}
	if _, err := parseDetectCLIOptions([]string{"--ambiguous-headers", "all"}); err == nil {
		t.Fatal("unknown ambiguous-header policies must be rejected")
	} else if !strings.Contains(err.Error(), "ambiguous-headers") {
		t.Fatalf("error must name the flag, got %q", err)
	}
}
