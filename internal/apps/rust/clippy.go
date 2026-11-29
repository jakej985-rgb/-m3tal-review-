package rust

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

type clippyMessage struct {
	Reason  string `json:"reason"`
	Message *struct {
		Level   string `json:"level"`
		Message string `json:"message"`
		Code    *struct {
			Code string `json:"code"`
		} `json:"code"`
		Spans []struct {
			FileName  string `json:"file_name"`
			LineStart int    `json:"line_start"`
			IsPrimary bool   `json:"is_primary"`
		} `json:"spans"`
	} `json:"message"`
}

func clippyRules() []protocol.RuleInfo {
	return []protocol.RuleInfo{
		{ID: "rust/bug/clippy-diagnostic", Category: protocol.CategoryBug, Severity: protocol.SeverityMedium, Summary: "Optional cargo clippy diagnostic"},
	}
}

func clippyAllowed(cfg map[string]any) bool {
	if cfg != nil {
		if v, ok := cfg["allow_clippy"].(bool); ok && v {
			return true
		}
	}
	return os.Getenv("M3TAL_REVIEW_ALLOW_CLIPPY") == "1" ||
		os.Getenv("M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS") == "1"
}

func isolatedToolEnv(extraKeys ...string) []string {
	allow := map[string]bool{
		"PATH":        true,
		"HOME":        true,
		"TMPDIR":      true,
		"TEMP":        true,
		"TMP":         true,
		"USER":        true,
		"LANG":        true,
		"LC_ALL":      true,
		"TERM":        true,
		"SYSTEMROOT":  true,
		"USERPROFILE": true,
	}
	for _, k := range extraKeys {
		allow[k] = true
	}
	var env []string
	for _, entry := range os.Environ() {
		if k, _, ok := strings.Cut(entry, "="); ok && allow[k] {
			env = append(env, entry)
		}
	}
	return env
}

func filesMatchWorkingTree(repoRoot string, files []protocol.File) bool {
	for _, f := range files {
		if f.Status == "deleted" {
			continue
		}
		diskBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(f.Path)))
		if err != nil || string(diskBytes) != f.Content {
			return false
		}
	}
	return true
}

// analyzeWithClippy runs cargo clippy --message-format=json only when explicitly consented,
// when cargo and Cargo.toml exist, and when input file contents match the working tree.
func analyzeWithClippy(repoRoot string, cfg map[string]any, files []protocol.File, allowedByFile map[string]func(int) bool) ([]protocol.Finding, *protocol.Diagnostic) {
	if repoRoot == "" || len(allowedByFile) == 0 {
		return nil, nil
	}
	if !clippyAllowed(cfg) {
		return nil, nil
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "Cargo.toml")); err != nil {
		return nil, nil
	}
	if _, err := exec.LookPath("cargo"); err != nil {
		return nil, nil
	}
	if !filesMatchWorkingTree(repoRoot, files) {
		return nil, &protocol.Diagnostic{
			Level:   "info",
			Message: "clippy skipped: input content differs from working tree",
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "cargo", "clippy", "--message-format=json", "--quiet")
	cmd.Dir = repoRoot
	cmd.Env = isolatedToolEnv("CARGO_HOME", "RUSTUP_HOME")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	runErr := cmd.Run()

	if stdout.Len() == 0 {
		if runErr != nil {
			return nil, &protocol.Diagnostic{
				Level:   "error",
				Message: fmt.Sprintf("cargo clippy exited without output: %v", runErr),
			}
		}
		return nil, nil
	}
	var out []protocol.Finding
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		var msg clippyMessage
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil || msg.Reason != "compiler-message" || msg.Message == nil {
			continue
		}
		for _, sp := range msg.Message.Spans {
			if !sp.IsPrimary || sp.LineStart <= 0 {
				continue
			}
			norm := filepath.ToSlash(sp.FileName)
			allowed, ok := allowedByFile[norm]
			if !ok || !allowed(sp.LineStart) {
				continue
			}
			sev := protocol.SeverityMedium
			if msg.Message.Level == "error" {
				sev = protocol.SeverityHigh
			}
			code := "clippy"
			if msg.Message.Code != nil && msg.Message.Code.Code != "" {
				code = msg.Message.Code.Code
			}
			out = append(out, protocol.Finding{
				Rule:        "rust/bug/clippy-diagnostic",
				Category:    protocol.CategoryBug,
				Severity:    sev,
				Confidence:  protocol.ConfidenceHigh,
				File:        norm,
				Line:        sp.LineStart,
				Message:     "clippy[" + code + "]: " + strings.TrimSpace(msg.Message.Message),
				Remediation: "Resolve the cargo clippy diagnostic.",
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return out, &protocol.Diagnostic{
			Level:   "error",
			Message: fmt.Sprintf("cargo clippy output scan failed: %v", err),
		}
	}
	return out, nil
}
