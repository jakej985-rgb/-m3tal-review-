package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/git"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

func runResolveCommand(args []string) error {
	workingDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}
	repositoryRoot, err := git.RepositoryRoot(workingDir)
	if err != nil {
		return err
	}
	return runResolveCommandInRepo(repositoryRoot, args)
}

func runResolveCommandInRepo(repositoryRoot string, args []string) error {
	ackPath := review.AcknowledgementsFilePath(repositoryRoot)
	auditPath := filepath.Join(repositoryRoot, ".m3tal-review", "suppressions", "audit.jsonl")
	if err := ensureReviewStorageSafe(repositoryRoot, ackPath, auditPath); err != nil {
		return err
	}

	if len(args) > 0 {
		switch args[0] {
		case "list", "ls":
			return runResolveList(ackPath, args[1:])
		case "revoke", "rm", "remove":
			return runResolveRevoke(ackPath, auditPath, args[1:])
		case "prune":
			return runResolvePrune(repositoryRoot, ackPath, auditPath, args[1:])
		case "-h", "--help", "help":
			printResolveUsage()
			return nil
		}
	}
	return runResolveAdd(repositoryRoot, ackPath, auditPath, args)
}

func printResolveUsage() {
	fmt.Println("Usage:")
	fmt.Println("  m3tal-review resolve [<finding-id>] [--file <path> --rule <rule> [--line N]] --reason <text> [--status acknowledged|false-positive|accepted-risk|wont-fix] [--expires-in <dur>] [--actor <name>] [--allow-no-expiry]")
	fmt.Println("  m3tal-review resolve list [--format text|json]")
	fmt.Println("  m3tal-review resolve revoke <finding-id> [--reason <text>] [--actor <name>]")
	fmt.Println("  m3tal-review resolve prune [--dry-run]")
}

func runResolveAdd(repositoryRoot, ackPath, auditPath string, args []string) error {
	var (
		findingID     string
		filePath      string
		ruleName      string
		lineNum       int
		reason        string
		statusRaw     = string(review.AckStatusAcknowledged)
		expiresInStr  string
		actor         string
		allowNoExpiry bool
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := ""
		hasValue := false
		if idx := strings.IndexByte(arg, '='); idx >= 0 && strings.HasPrefix(arg, "--") {
			arg, value = arg[:idx], arg[idx+1:]
			hasValue = true
		}
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("option %s requires a value", arg)
			}
			i++
			return args[i], nil
		}
		switch arg {
		case "--file":
			v, err := next()
			if err != nil {
				return err
			}
			filePath = review.NormalizeFindingPath(v)
		case "--rule":
			v, err := next()
			if err != nil {
				return err
			}
			ruleName = strings.TrimSpace(v)
		case "--line":
			v, err := next()
			if err != nil {
				return err
			}
			l, err := strconv.Atoi(v)
			if err != nil || l < 0 {
				return fmt.Errorf("invalid line %q", v)
			}
			lineNum = l
		case "--reason":
			v, err := next()
			if err != nil {
				return err
			}
			reason = strings.TrimSpace(v)
		case "--status":
			v, err := next()
			if err != nil {
				return err
			}
			statusRaw = strings.ToLower(strings.TrimSpace(v))
		case "--expires-in":
			v, err := next()
			if err != nil {
				return err
			}
			expiresInStr = strings.TrimSpace(v)
		case "--actor":
			v, err := next()
			if err != nil {
				return err
			}
			actor = strings.TrimSpace(v)
		case "--allow-no-expiry":
			allowNoExpiry = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown resolve option %q", arg)
			}
			if findingID != "" {
				return fmt.Errorf("unexpected extra argument %q", arg)
			}
			findingID = strings.TrimSpace(arg)
		}
	}

	status := review.AcknowledgementStatus(statusRaw)
	if !review.ValidAcknowledgementStatuses[status] {
		return fmt.Errorf("invalid --status %q; expected acknowledged, false-positive, accepted-risk, or wont-fix", statusRaw)
	}
	if reason == "" {
		return fmt.Errorf("option --reason is required")
	}
	if findingID == "" && (filePath == "" || ruleName == "") {
		return fmt.Errorf("provide a <finding-id> or both --file and --rule")
	}

	var matched *review.Finding
	if latestRep, ok := readLatestReport(repositoryRoot, ""); ok {
		for i := range latestRep.Findings {
			f := &latestRep.Findings[i]
			if findingID != "" && f.ID == findingID {
				matched = f
				break
			}
			if findingID == "" &&
				review.NormalizeFindingPath(f.File) == filePath &&
				f.Rule == ruleName &&
				(lineNum == 0 || f.Line == lineNum) {
				matched = f
				break
			}
		}
		if matched == nil {
			for i := range latestRep.AcknowledgedFindings {
				f := &latestRep.AcknowledgedFindings[i].Finding
				if findingID != "" && f.ID == findingID {
					matched = f
					break
				}
				if findingID == "" &&
					review.NormalizeFindingPath(f.File) == filePath &&
					f.Rule == ruleName &&
					(lineNum == 0 || f.Line == lineNum) {
					matched = f
					break
				}
			}
		}
	}

	var severity string
	var snippet string
	if matched != nil {
		findingID = matched.ID
		ruleName = matched.Rule
		filePath = review.NormalizeFindingPath(matched.File)
		lineNum = matched.Line
		severity = matched.Severity
		snippet = matched.Snippet
	} else {
		if findingID == "" {
			synth := review.Finding{Rule: ruleName, File: filePath, Line: lineNum}
			findingID = review.FindingID(synth)
		} else if filePath == "" || ruleName == "" {
			return fmt.Errorf("finding %q not found in latest report; pass --file and --rule to resolve explicitly", findingID)
		}
	}

	if strings.EqualFold(severity, "critical") && expiresInStr == "" && !allowNoExpiry {
		return fmt.Errorf("critical finding %s requires --expires-in (or --allow-no-expiry)", findingID)
	}

	var expiresAt *time.Time
	if expiresInStr != "" {
		d, err := review.ParseRetentionDuration(expiresInStr)
		if err != nil {
			return err
		}
		t := time.Now().UTC().Add(d)
		expiresAt = &t
	}

	if snippet == "" {
		snippet = review.ReadLineSnippet(repositoryRoot, filePath, lineNum, true)
	}
	if actor == "" {
		actor = resolveDefaultActor()
	}

	entry := review.Acknowledgement{
		ID:          findingID,
		Rule:        ruleName,
		File:        filePath,
		Line:        lineNum,
		Status:      status,
		Reason:      reason,
		Actor:       actor,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   expiresAt,
		SnippetHash: review.ComputeSnippetHash(snippet),
	}

	acks, err := review.ReadAcknowledgements(ackPath)
	if err != nil {
		return err
	}
	updated, action := review.UpsertAcknowledgement(acks, entry)
	if err := review.WriteAcknowledgements(ackPath, updated); err != nil {
		return err
	}

	if _, err := review.AppendSuppressionEvent(auditPath, review.SuppressionEvent{
		Action:        action,
		SuppressionID: entry.ID,
		Rule:          entry.Rule,
		File:          entry.File,
		Line:          entry.Line,
		Reason:        fmt.Sprintf("[%s] %s", entry.Status, entry.Reason),
		Actor:         entry.Actor,
		ExpiresAt:     entry.ExpiresAt,
	}); err != nil {
		return fmt.Errorf("record acknowledgement audit event: %w", err)
	}

	expiryNote := ""
	if entry.ExpiresAt != nil {
		expiryNote = fmt.Sprintf(", expires %s", entry.ExpiresAt.Format("2006-01-02"))
	}
	fmt.Printf("Resolved finding %s as %s (%s at %s:%d%s)\n",
		displayText(entry.ID), displayText(string(entry.Status)), displayText(entry.Rule),
		displayText(entry.File), entry.Line, expiryNote)
	return nil
}

func runResolveList(ackPath string, args []string) error {
	format := "text"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--format":
			if i+1 >= len(args) {
				return fmt.Errorf("option --format requires a value (text|json)")
			}
			i++
			format = args[i]
		case "--format=json":
			format = "json"
		case "--format=text":
			format = "text"
		default:
			return fmt.Errorf("unknown resolve list option %q", args[i])
		}
	}
	acks, err := review.ReadAcknowledgements(ackPath)
	if err != nil {
		return err
	}
	if format == "json" {
		data, err := json.MarshalIndent(acks, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	if len(acks) == 0 {
		fmt.Println("No acknowledgements recorded.")
		return nil
	}
	now := time.Now().UTC()
	fmt.Printf("Acknowledgements (%d):\n", len(acks))
	for _, a := range acks {
		loc := a.File
		if a.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, a.Line)
		}
		extra := ""
		if a.ExpiresAt != nil && !a.ExpiresAt.IsZero() {
			if now.After(*a.ExpiresAt) {
				extra = fmt.Sprintf(" [EXPIRED %s]", a.ExpiresAt.Format("2006-01-02"))
			} else {
				extra = fmt.Sprintf(" [expires %s]", a.ExpiresAt.Format("2006-01-02"))
			}
		}
		fmt.Printf("  [%s] %s (%s) [%s] — %q (by %s)%s\n",
			displayText(string(a.Status)), displayText(loc), displayText(a.Rule),
			displayText(a.ID), displayText(a.Reason), displayText(a.Actor), extra)
	}
	return nil
}

func runResolveRevoke(ackPath, auditPath string, args []string) error {
	var id, reason, actor string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--reason":
			if i+1 >= len(args) {
				return fmt.Errorf("option --reason requires a value")
			}
			i++
			reason = strings.TrimSpace(args[i])
		case "--actor":
			if i+1 >= len(args) {
				return fmt.Errorf("option --actor requires a value")
			}
			i++
			actor = strings.TrimSpace(args[i])
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown resolve revoke option %q", arg)
			}
			id = strings.TrimSpace(arg)
		}
	}
	if id == "" {
		return fmt.Errorf("usage: m3tal-review resolve revoke <finding-id> [--reason <text>] [--actor <name>]")
	}
	acks, err := review.ReadAcknowledgements(ackPath)
	if err != nil {
		return err
	}
	updated, removed, ok := review.RevokeAcknowledgement(acks, id)
	if !ok {
		return fmt.Errorf("acknowledgement %q not found", id)
	}
	if err := review.WriteAcknowledgements(ackPath, updated); err != nil {
		return err
	}
	if actor == "" {
		actor = resolveDefaultActor()
	}
	if reason == "" {
		reason = "revoked"
	}
	if _, err := review.AppendSuppressionEvent(auditPath, review.SuppressionEvent{
		Action:        review.ActionRemove,
		SuppressionID: removed.ID,
		Rule:          removed.Rule,
		File:          removed.File,
		Line:          removed.Line,
		Reason:        reason,
		Actor:         actor,
	}); err != nil {
		return fmt.Errorf("record revoke audit event: %w", err)
	}
	fmt.Printf("Revoked acknowledgement %s (%s at %s)\n",
		displayText(removed.ID), displayText(removed.Rule), displayText(removed.File))
	return nil
}

func runResolvePrune(repositoryRoot, ackPath, auditPath string, args []string) error {
	dryRun := false
	for _, arg := range args {
		switch arg {
		case "--dry-run":
			dryRun = true
		default:
			return fmt.Errorf("unknown resolve prune option %q", arg)
		}
	}
	acks, err := review.ReadAcknowledgements(ackPath)
	if err != nil {
		return err
	}
	if len(acks) == 0 {
		fmt.Println("No acknowledgements to prune.")
		return nil
	}

	var latestIDs map[string]bool
	if rep, ok := readLatestReport(repositoryRoot, "working-tree"); ok {
		latestIDs = make(map[string]bool, len(rep.Findings)+len(rep.AcknowledgedFindings))
		for _, f := range rep.Findings {
			latestIDs[f.ID] = true
		}
		for _, af := range rep.AcknowledgedFindings {
			latestIDs[af.Finding.ID] = true
		}
	}

	now := time.Now().UTC()
	var kept []review.Acknowledgement
	type prunedEntry struct {
		ack    review.Acknowledgement
		action review.SuppressionAction
		reason string
	}
	var pruned []prunedEntry
	for _, a := range acks {
		if a.ExpiresAt != nil && !a.ExpiresAt.IsZero() && now.After(*a.ExpiresAt) {
			pruned = append(pruned, prunedEntry{ack: a, action: review.ActionExpire, reason: "expired"})
			continue
		}
		if latestIDs != nil && !latestIDs[a.ID] {
			pruned = append(pruned, prunedEntry{ack: a, action: review.ActionRemove, reason: "not-found in latest audit report"})
			continue
		}
		kept = append(kept, a)
	}

	if dryRun {
		fmt.Printf("Would prune %d acknowledgement(s) (keep %d).\n", len(pruned), len(kept))
		return nil
	}
	if len(pruned) == 0 {
		fmt.Println("No stale acknowledgements found.")
		return nil
	}
	if err := review.WriteAcknowledgements(ackPath, kept); err != nil {
		return err
	}
	actor := resolveDefaultActor()
	for _, p := range pruned {
		_, _ = review.AppendSuppressionEvent(auditPath, review.SuppressionEvent{
			Action:        p.action,
			SuppressionID: p.ack.ID,
			Rule:          p.ack.Rule,
			File:          p.ack.File,
			Line:          p.ack.Line,
			Reason:        p.reason,
			Actor:         actor,
		})
	}
	fmt.Printf("Pruned %d acknowledgement(s) (kept %d).\n", len(pruned), len(kept))
	return nil
}

func readLatestReport(repositoryRoot, scopeFilter string) (review.Report, bool) {
	historyPath := filepath.Join(repositoryRoot, ".m3tal-review", "history.jsonl")
	entries, err := review.ReadHistory(historyPath)
	if err != nil || len(entries) == 0 {
		return review.Report{}, false
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if scopeFilter != "" && e.Scope != scopeFilter {
			continue
		}
		repPath := filepath.Join(repositoryRoot, ".m3tal-review", "reports", e.RunID+".json")
		if err := ensureReviewStorageSafe(repositoryRoot, repPath); err != nil {
			continue
		}
		rep, err := review.ReadReport(repPath)
		if err == nil {
			return rep, true
		}
	}
	return review.Report{}, false
}

func resolveDefaultActor() string {
	for _, env := range []string{"M3TAL_ACTOR", "USER", "USERNAME", "LOGNAME"} {
		if val := strings.TrimSpace(os.Getenv(env)); val != "" {
			return val
		}
	}
	return "system"
}
