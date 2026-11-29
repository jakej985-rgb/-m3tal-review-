package rust

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

// analyzeWithClippy runs cargo clippy --message-format=json when cargo and Cargo.toml exist.
// Missing cargo or non-repo invocations degrade gracefully to nil.
func analyzeWithClippy(repoRoot string, allowedByFile map[string]func(int) bool) []protocol.Finding {
	if repoRoot == "" || len(allowedByFile) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "Cargo.toml")); err != nil {
		return nil
	}
	if _, err := exec.LookPath("cargo"); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "cargo", "clippy", "--message-format=json", "--quiet")
	cmd.Dir = repoRoot
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	if stdout.Len() == 0 {
		return nil
	}
	var out []protocol.Finding
	scanner := bufio.NewScanner(&stdout)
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
	return out
}
