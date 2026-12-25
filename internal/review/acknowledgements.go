package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// AcknowledgementStatus describes why a finding has been explicitly resolved
// rather than silently ignored.
type AcknowledgementStatus string

const (
	AckStatusAcknowledged  AcknowledgementStatus = "acknowledged"
	AckStatusFalsePositive AcknowledgementStatus = "false-positive"
	AckStatusAcceptedRisk  AcknowledgementStatus = "accepted-risk"
	AckStatusWontFix       AcknowledgementStatus = "wont-fix"
)

// ValidAcknowledgementStatuses lists supported acknowledgement statuses.
var ValidAcknowledgementStatuses = map[AcknowledgementStatus]bool{
	AckStatusAcknowledged:  true,
	AckStatusFalsePositive: true,
	AckStatusAcceptedRisk:  true,
	AckStatusWontFix:       true,
}

// Acknowledgement records an explicit, auditable resolution for a finding ID.
type Acknowledgement struct {
	ID          string                `json:"id"`
	Rule        string                `json:"rule"`
	File        string                `json:"file"`
	Line        int                   `json:"line,omitempty"`
	Status      AcknowledgementStatus `json:"status"`
	Reason      string                `json:"reason"`
	Actor       string                `json:"actor"`
	CreatedAt   time.Time             `json:"created_at"`
	ExpiresAt   *time.Time            `json:"expires_at,omitempty"`
	SnippetHash string                `json:"snippet_hash,omitempty"`
}

// AcknowledgedFinding pairs a matched finding with its active acknowledgement.
type AcknowledgedFinding struct {
	Finding         Finding         `json:"finding"`
	Acknowledgement Acknowledgement `json:"acknowledgement"`
}

// StaleAcknowledgement records an acknowledgement that did not suppress a
// finding because it expired, the underlying line changed, or it no longer matches.
type StaleAcknowledgement struct {
	Acknowledgement Acknowledgement `json:"acknowledgement"`
	Reason          string          `json:"reason"` // "expired" | "code-changed" | "not-found"
}

// AcknowledgementsFilePath returns the canonical path for repository acknowledgements.
func AcknowledgementsFilePath(repositoryRoot string) string {
	return filepath.Join(repositoryRoot, ".m3tal-review", "acknowledgements.json")
}

// ComputeSnippetHash returns a 16-char lowercase hex SHA-256 prefix of the
// whitespace-trimmed snippet lines (empty string if blank).
func ComputeSnippetHash(snippet string) string {
	lines := strings.Split(strings.ReplaceAll(snippet, "\r\n", "\n"), "\n")
	trimmed := make([]string, 0, len(lines))
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t != "" {
			trimmed = append(trimmed, t)
		}
	}
	if len(trimmed) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(trimmed, "\n")))
	return hex.EncodeToString(sum[:])[:16]
}

// ReadLineSnippet safely reads the 1-indexed line at file:line from the
// repository snapshot or working tree. Returns "" if unavailable.
func ReadLineSnippet(repositoryRoot, file string, line int, workingTree bool) string {
	if repositoryRoot == "" || file == "" || line <= 0 {
		return ""
	}
	data, err := readRuleSource(repositoryRoot, file, workingTree)
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

// ReadAcknowledgements loads acknowledgements from path. Symlinks are rejected
// and a missing file returns an empty slice without error.
func ReadAcknowledgements(path string) ([]Acknowledgement, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []Acknowledgement{}, nil
		}
		return nil, fmt.Errorf("read acknowledgements %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink acknowledgements file: %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("acknowledgements path is not a regular file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read acknowledgements %q: %w", path, err)
	}
	if len(data) > 8<<20 {
		return nil, fmt.Errorf("acknowledgements file exceeds 8 MiB")
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return []Acknowledgement{}, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var acks []Acknowledgement
		if err := json.Unmarshal(data, &acks); err != nil {
			return nil, fmt.Errorf("parse acknowledgements %q: %w", path, err)
		}
		return acks, nil
	}
	var wrapper struct {
		Acknowledgements []Acknowledgement `json:"acknowledgements"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, fmt.Errorf("parse acknowledgements %q: %w", path, err)
	}
	if wrapper.Acknowledgements == nil {
		return []Acknowledgement{}, nil
	}
	return wrapper.Acknowledgements, nil
}

// WriteAcknowledgements sorts acks deterministically and writes them atomically to path.
func WriteAcknowledgements(path string, acks []Acknowledgement) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create acknowledgements directory: %w", err)
	}
	sorted := make([]Acknowledgement, len(acks))
	copy(sorted, acks)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		if sorted[i].Rule != sorted[j].Rule {
			return sorted[i].Rule < sorted[j].Rule
		}
		return sorted[i].ID < sorted[j].ID
	})
	data, err := json.MarshalIndent(sorted, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal acknowledgements: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "acknowledgements-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp acknowledgements file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	_ = tmp.Chmod(0o644)
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp acknowledgements file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp acknowledgements file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp acknowledgements file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace acknowledgements file: %w", err)
	}
	cleanup = false
	return nil
}

// ApplyAcknowledgements partitions findings into active (blocking) findings and
// visible acknowledged findings. Expired acknowledgements and entries whose
// underlying code snippet changed are returned in stale and keep their finding active.
func ApplyAcknowledgements(
	findings []Finding,
	acks []Acknowledgement,
	now time.Time,
	snippetFn func(Finding) string,
) (active []Finding, acknowledged []AcknowledgedFinding, stale []StaleAcknowledgement) {
	findings = AssignFindingIDs(findings)
	if len(acks) == 0 {
		return findings, nil, nil
	}
	byID := make(map[string]Acknowledgement, len(acks))
	for _, a := range acks {
		if a.ID != "" {
			byID[a.ID] = a
		}
	}
	active = make([]Finding, 0, len(findings))
	for _, f := range findings {
		ack, ok := byID[f.ID]
		if !ok {
			active = append(active, f)
			continue
		}
		if ack.ExpiresAt != nil && !ack.ExpiresAt.IsZero() && now.After(*ack.ExpiresAt) {
			stale = append(stale, StaleAcknowledgement{
				Acknowledgement: ack,
				Reason:          "expired",
			})
			active = append(active, f)
			continue
		}
		if ack.SnippetHash != "" && snippetFn != nil {
			if cur := snippetFn(f); cur != "" && ComputeSnippetHash(cur) != ack.SnippetHash {
				stale = append(stale, StaleAcknowledgement{
					Acknowledgement: ack,
					Reason:          "code-changed",
				})
				active = append(active, f)
				continue
			}
		}
		acknowledged = append(acknowledged, AcknowledgedFinding{
			Finding:         f,
			Acknowledgement: ack,
		})
	}
	return active, acknowledged, stale
}

// UpsertAcknowledgement inserts or updates an acknowledgement by ID and returns
// the resulting slice plus the audit action (ActionAdd or ActionEdit).
func UpsertAcknowledgement(acks []Acknowledgement, entry Acknowledgement) ([]Acknowledgement, SuppressionAction) {
	out := make([]Acknowledgement, len(acks))
	copy(out, acks)
	for i := range out {
		if out[i].ID == entry.ID {
			out[i] = entry
			return out, ActionEdit
		}
	}
	return append(out, entry), ActionAdd
}

// RevokeAcknowledgement removes an acknowledgement by ID.
func RevokeAcknowledgement(acks []Acknowledgement, id string) ([]Acknowledgement, *Acknowledgement, bool) {
	for i, a := range acks {
		if a.ID == id {
			removed := a
			out := make([]Acknowledgement, 0, len(acks)-1)
			out = append(out, acks[:i]...)
			out = append(out, acks[i+1:]...)
			return out, &removed, true
		}
	}
	return acks, nil, false
}
