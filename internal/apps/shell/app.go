package shell

import (
	_ "embed"
	"encoding/json"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell/bug"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell/security"
	"github.com/jakej985-rgb/m3tal-review/internal/apps/shell/slop"
	"github.com/jakej985-rgb/m3tal-review/internal/repair"
	"github.com/jakej985-rgb/m3tal-review/protocol"
)

//go:embed review-app.json
var embeddedManifest []byte

type manifest struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Extensions   []string `json:"extensions"`
	FilePatterns []string `json:"file_patterns"`
	Inputs       []string `json:"inputs"`
}

func loadManifest() manifest {
	var m manifest
	_ = json.Unmarshal(embeddedManifest, &m)
	return m
}

var catalog = func() []protocol.RuleInfo {
	var all []protocol.RuleInfo
	all = append(all, bug.Rules()...)
	all = append(all, security.Rules()...)
	all = append(all, slop.Rules()...)
	return all
}()

// App implements the Go-based Shell & CI review app.
type App struct{}

// Describe returns the review-app/1 capability description for review-shell.
func (App) Describe() protocol.DescribeResult {
	m := loadManifest()
	return protocol.DescribeResult{
		Protocol:     protocol.Version,
		Kind:         protocol.Kind,
		App:          protocol.AppInfo{Name: m.Name, Version: m.Version},
		Extensions:   m.Extensions,
		FilePatterns: m.FilePatterns,
		Inputs:       m.Inputs,
		Capabilities: []string{protocol.CapabilityFix},
		Rules:        catalog,
	}
}

// Fix generates deterministic patches for shell/bug/unquoted-var-expansion and shell/security/unquoted-rm-var.
func (App) Fix(in protocol.FixInput) protocol.FixOutput {
	m := loadManifest()
	filesByPath := make(map[string]string, len(in.Files))
	for _, f := range in.Files {
		filesByPath[f.Path] = f.Content
	}
	var patches []protocol.Patch
	for _, f := range in.Findings {
		if f.Rule != "shell/bug/unquoted-var-expansion" && f.Rule != "shell/security/unquoted-rm-var" {
			continue
		}
		content, ok := filesByPath[f.File]
		if !ok || f.Line <= 0 {
			continue
		}
		lines := strings.Split(content, "\n")
		if f.Line > len(lines) {
			continue
		}
		orig := lines[f.Line-1]
		updated := repair.QuoteUnquotedShellVars(orig)
		if updated == orig {
			continue
		}
		patches = append(patches, protocol.Patch{
			Rule:        f.Rule,
			File:        f.File,
			StartLine:   f.Line,
			EndLine:     f.Line,
			Replacement: updated,
			Summary:     "Double-quote shell variable expansion",
		})
	}
	return protocol.FixOutput{
		Protocol: protocol.Version,
		App:      protocol.AppInfo{Name: m.Name, Version: m.Version},
		Patches:  patches,
	}
}

// Run analyzes Shell/CI files using the bug, security, and slop submodules.
func (App) Run(in protocol.Input) protocol.Output {
	start := time.Now()
	m := loadManifest()
	var findings []protocol.Finding
	var unanalyzed []protocol.UnanalyzedFile

	for _, f := range in.Files {
		if f.Status == "deleted" {
			unanalyzed = append(unanalyzed, protocol.UnanalyzedFile{File: f.Path, Reason: "deleted"})
			continue
		}
		if strings.TrimSpace(f.Content) == "" {
			continue
		}
		addedSet := makeLineSet(f.AddedLines)
		allowed := func(line int) bool {
			return addedSet == nil || addedSet[line]
		}
		lines := strings.Split(f.Content, "\n")
		lowerPath := strings.ToLower(f.Path)
		isWorkflow := strings.HasSuffix(lowerPath, ".yml") || strings.HasSuffix(lowerPath, ".yaml")
		isShell := false
		for _, ext := range m.Extensions {
			if strings.HasSuffix(lowerPath, strings.ToLower(ext)) {
				isShell = true
				break
			}
		}
		findings = append(findings, bug.Analyze(f.Path, lines, allowed, isWorkflow)...)
		findings = append(findings, security.Analyze(f.Path, lines, allowed, isWorkflow)...)
		findings = append(findings, slop.Analyze(f.Path, lines, allowed, isShell)...)
	}

	return protocol.Output{
		Protocol:   protocol.Version,
		App:        protocol.AppInfo{Name: m.Name, Version: m.Version},
		Findings:   findings,
		Unanalyzed: unanalyzed,
		Stats: protocol.Stats{
			Files:      len(in.Files),
			Rules:      len(catalog),
			DurationMs: time.Since(start).Milliseconds(),
		},
	}
}

func makeLineSet(lines []int) map[int]bool {
	if len(lines) == 0 {
		return nil
	}
	s := make(map[int]bool, len(lines))
	for _, l := range lines {
		s[l] = true
	}
	return s
}
