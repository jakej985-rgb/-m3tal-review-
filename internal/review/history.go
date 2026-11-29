package review

import (
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/review/history"
)

// HistoryEntry is the JSONL history record owned by internal/review/history.
type HistoryEntry = history.HistoryEntry

type (
	PruneOptions = history.PruneOptions
	PruneItem    = history.PruneItem
	PruneResult  = history.PruneResult
)

func NewHistoryEntry(report Report) HistoryEntry {
	status := "passed"

	if !report.Passed {
		status = "failed"
	}
	if len(report.UnanalyzedFiles) > 0 {
		status = "incomplete"
	}

	return HistoryEntry{
		Scope:        report.Scope,
		RunID:        report.RunID,
		Timestamp:    report.Timestamp,
		Status:       status,
		FindingCount: len(report.Findings),
		Summary:      report.Summary,
	}
}

func ReadHistory(path string) ([]HistoryEntry, error) {
	return history.ReadHistory(path)
}

func AppendHistory(path string, entry HistoryEntry) error {
	return history.AppendHistory(path, entry)
}

func PruneHistory(repositoryRoot string, opts PruneOptions) (PruneResult, error) {
	return history.PruneHistory(repositoryRoot, opts)
}

func ParseRetentionDuration(s string) (time.Duration, error) {
	return history.ParseRetentionDuration(s)
}

func ParseRetentionSize(s string) (int64, error) {
	return history.ParseRetentionSize(s)
}
