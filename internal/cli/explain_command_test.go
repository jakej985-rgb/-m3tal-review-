package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplainCommandPrintsRuleOnValidInput(t *testing.T) {
	out, err := captureStdout(func() error {
		return executeWithArgs("explain", []string{"todo-marker"})
	})
	if err != nil {
		t.Fatalf("explain todo-marker: %v", err)
	}
	for _, want := range []string{"todo-marker", "TODO/FIXME/XXX", "Example:", "Remediation:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("explain output missing %q:\n%s", want, out)
		}
	}
}

func TestExplainCommandUsageErrorIsActionable(t *testing.T) {
	out, err := captureStdout(func() error {
		return executeWithArgs("explain", nil)
	})
	if err == nil {
		t.Fatalf("explain without a rule must fail, printed:\n%s", out)
	}
	if !strings.Contains(err.Error(), "usage: m3tal-review explain <rule>") {
		t.Fatalf("expected an actionable usage error, got %v", err)
	}
	if strings.TrimSpace(out) != "" {
		t.Fatalf("usage error must not print partial rule output, got %q", out)
	}
}

// TestExplainCommandRejectsFlagStyleInvocation locks the exact invocation that
// looked like a silent failure: explain takes one rule name, not a repository
// path with flags. It must fail loudly rather than print nothing and exit 0.
func TestExplainCommandRejectsFlagStyleInvocation(t *testing.T) {
	_, err := captureStdout(func() error {
		return executeWithArgs("explain", []string{"--language", "C/C++", "."})
	})
	if err == nil {
		t.Fatal("flag-style explain invocation must fail")
	}
	if !strings.Contains(err.Error(), "usage: m3tal-review explain <rule>") {
		t.Fatalf("expected an actionable usage error, got %v", err)
	}
}

func TestExplainCommandUnknownRuleFails(t *testing.T) {
	_, err := captureStdout(func() error {
		return executeWithArgs("explain", []string{"cobol-not-a-rule"})
	})
	if err == nil || !strings.Contains(err.Error(), "unknown rule") {
		t.Fatalf("expected an unknown-rule error, got %v", err)
	}
}

func TestRunDispatchesExplain(t *testing.T) {
	out, err := captureStdout(func() error {
		return Run([]string{"explain", "todo-marker"})
	})
	if err != nil {
		t.Fatalf("Run(explain): %v", err)
	}
	if !strings.Contains(out, "todo-marker") {
		t.Fatalf("Run(explain) produced no rule output:\n%s", out)
	}
}

func TestAnalyzersCommandLanguageAliasAndFamily(t *testing.T) {
	goOut, err := captureStdout(func() error {
		return executeWithArgs("analyzers", []string{"--language", "go"})
	})
	if err != nil {
		t.Fatalf("analyzers --language go: %v", err)
	}
	golangOut, err := captureStdout(func() error {
		return executeWithArgs("analyzers", []string{"--language", "golang"})
	})
	if err != nil {
		t.Fatalf("analyzers --language golang: %v", err)
	}
	if goOut != golangOut {
		t.Fatalf("analyzers alias parity broken:\n go: %q\n golang: %q", goOut, golangOut)
	}

	for _, filter := range []string{"C++", "C/C++", "c-family"} {
		out, err := captureStdout(func() error {
			return executeWithArgs("analyzers", []string{"--language", filter})
		})
		if err != nil {
			t.Fatalf("analyzers --language %q: %v", filter, err)
		}
		if !strings.Contains(out, "lang-cpp") {
			t.Fatalf("analyzers --language %q did not return lang-cpp:\n%s", filter, out)
		}
	}
}

func TestCheckCommandFamilyFilterSelectsCppAnalyzer(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.c"), []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(func() error {
		return executeWithArgs("check", []string{"--language", "c-family", "--format", "json", root})
	})
	if err != nil {
		t.Fatalf("check --language c-family: %v\n%s", err, out)
	}
	if !strings.Contains(out, "\"lang-cpp\"") {
		t.Fatalf("check --language c-family did not run lang-cpp:\n%s", out)
	}
}

func TestPlanCommandAcceptsCanonicalFiltersAndRejectsUnknown(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.c"), []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		filter string
		want   string
	}{
		{filter: "golang", want: "Go language analysis"},
		{filter: "C/C++", want: "C/C++ language analysis"},
		{filter: "c-family", want: "C/C++ language analysis"},
	}
	for _, tc := range tests {
		out, err := captureStdout(func() error {
			return executeWithArgs("plan", []string{root, "--language", tc.filter})
		})
		if err != nil {
			t.Fatalf("plan --language %q: %v\n%s", tc.filter, err, out)
		}
		if !strings.Contains(out, "Selected analyzers:") || !strings.Contains(out, tc.want) {
			t.Fatalf("plan --language %q did not select %q:\n%s", tc.filter, tc.want, out)
		}
	}

	out, err := captureStdout(func() error {
		return executeWithArgs("plan", []string{root, "--language", "cobol"})
	})
	if err == nil || !strings.Contains(err.Error(), "cobol") {
		t.Fatalf("plan must reject unregistered --language, got %v (output %q)", err, out)
	}
}
