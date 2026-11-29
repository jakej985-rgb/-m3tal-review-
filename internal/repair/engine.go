package repair

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

// ApprovalHandler determines whether a verified proposal should be applied to the real repository.
type ApprovalHandler func(proposal *Proposal, verification review.RemediationVerificationResult) (bool, error)

// RepairEngine coordinates the isolated generation, validation, and remediation of code findings.
type RepairEngine struct {
	RepoRoot          string
	Fixers            []Fixer
	Rules             []review.Rule
	MaxAttempts       int
	AuditPath         string
	PreferWorktree    bool
	DryRun            bool
	TestRunnerFactory func(sandboxDir string) func() error
	ApprovalHandler   ApprovalHandler
}

// RepairResult encapsulates the result of a repair execution for a finding.
type RepairResult struct {
	Finding    review.Finding                       `json:"finding"`
	Proposal   *Proposal                            `json:"proposal,omitempty"`
	Attempts   int                                  `json:"attempts"`
	Validation review.RemediationVerificationResult `json:"validation"`
	Outcome    RepairOutcome                        `json:"outcome"`
	Applied    bool                                 `json:"applied"`
	AuditPath  string                               `json:"audit_path"`
	AuditError string                               `json:"audit_error,omitempty"`
	Error      error                                `json:"error,omitempty"`
}

// NewRepairEngine constructs a RepairEngine with canonical defaults.
func NewRepairEngine(repoRoot string, rules []review.Rule) *RepairEngine {
	return &RepairEngine{
		RepoRoot:       repoRoot,
		Fixers:         AllowlistedFixers(),
		Rules:          rules,
		MaxAttempts:    3,
		AuditPath:      filepath.Join(repoRoot, ".m3tal-review", "repairs.jsonl"),
		PreferWorktree: false,
	}
}

// RepairFinding executes the constrained, isolated repair workflow for a single finding.
func (e *RepairEngine) RepairFinding(ctx context.Context, finding review.Finding) (*RepairResult, error) {
	auditPath := e.AuditPath
	if auditPath == "" {
		auditPath = filepath.Join(e.RepoRoot, ".m3tal-review", "repairs.jsonl")
	}

	result := &RepairResult{
		Finding:   finding,
		AuditPath: auditPath,
	}

	var auditErr error

	// recordAudit appends the durable audit entry and surfaces persistence
	// failures: a repair whose audit record cannot be written is reported
	// with AuditError/Error set even though the outcome itself stands.
	recordAudit := func(entry RepairAuditEntry) {
		if err := AppendRepairAudit(auditPath, entry); err != nil {
			result.AuditError = fmt.Sprintf("repair audit persistence failed: %v", err)
			auditErr = fmt.Errorf("%s", result.AuditError)
			if result.Error == nil {
				result.Error = auditErr
			}
		}
	}

	// 1. Check fixer eligibility
	var fixer Fixer
	for _, candidate := range e.Fixers {
		if candidate != nil && candidate.CanFix(finding) {
			fixer = candidate
			break
		}
	}
	if fixer == nil && len(e.Fixers) == 0 {
		fixer = FindFixerForFinding(finding)
	}
	if fixer == nil {
		result.Outcome = OutcomeNoFixer
		entry := RepairAuditEntry{
			RepairID:        fmt.Sprintf("rep-%d", time.Now().UnixNano()),
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			Outcome:         OutcomeNoFixer,
			Attempts:        0,
			Error:           "no allowlisted deterministic fixer eligible for finding",
		}
		recordAudit(entry)
		return result, auditErr
	}

	maxAttempts := e.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}

	var finalProposal *Proposal
	var finalVerification review.RemediationVerificationResult
	var validationLogs strings.Builder
	var lastErr error
	attempts := 0
	verifiedFixed := false

	repairID := fmt.Sprintf("rep-%d", time.Now().UnixNano())

	// Ensure target file path is safe before reading
	if err := ValidateTargetFilePath(e.RepoRoot, finding.File); err != nil {
		result.Outcome = OutcomeVerificationFailed
		result.Error = err
		entry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			TargetFile:      finding.File,
			Outcome:         OutcomeVerificationFailed,
			Attempts:        1,
			Error:           err.Error(),
		}
		recordAudit(entry)
		return result, auditErr
	}

	targetPath := filepath.Join(e.RepoRoot, finding.File)
	baseContent, err := os.ReadFile(targetPath)
	if err != nil {
		result.Outcome = OutcomeVerificationFailed
		result.Error = err
		entry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			TargetFile:      finding.File,
			Outcome:         OutcomeVerificationFailed,
			Attempts:        1,
			Error:           err.Error(),
		}
		recordAudit(entry)
		return result, auditErr
	}

	currentContent := string(baseContent)
	currentFinding := finding

	// 2. Bounded attempt loop
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		attempts++

		// Generate proposal based on candidate content
		prop, err := fixer.GenerateProposal(ctx, e.RepoRoot, currentFinding, []byte(currentContent))
		if err != nil {
			lastErr = err
			validationLogs.WriteString(fmt.Sprintf("Attempt %d: fixer %s failed: %v\n", attempt, fixer.Name(), err))
			break
		}
		if prop == nil {
			validationLogs.WriteString(fmt.Sprintf("Attempt %d: fixer %s produced no changes\n", attempt, fixer.Name()))
			break
		}

		// Ensure proposal diff is always canonical against repository baseline
		prop = NewProposal(
			fmt.Sprintf("%s-%d", repairID, attempt),
			finding,
			fixer.Name(),
			finding.File,
			string(baseContent),
			prop.ProposedContent,
			prop.Explanation,
		)
		finalProposal = prop

		// Validate patch boundaries
		if err := ValidatePatchBoundaries(e.RepoRoot, prop.TargetFile, prop.Patch); err != nil {
			lastErr = err
			validationLogs.WriteString(fmt.Sprintf("Attempt %d: patch boundary validation failed: %v\n", attempt, err))
			break // Security violation, abort immediately
		}

		// Create isolated temporary sandbox
		sb, err := NewSandbox(e.RepoRoot, e.PreferWorktree)
		if err != nil {
			lastErr = err
			validationLogs.WriteString(fmt.Sprintf("Attempt %d: sandbox creation failed: %v\n", attempt, err))
			break
		}

		// Run isolated verification within sandbox with guaranteed cleanup
		func() {
			defer func() {
				if err := sb.Close(); err != nil {
					validationLogs.WriteString(fmt.Sprintf("Attempt %d: sandbox cleanup warning: %v\n", attempt, err))
				}
			}()

			// Generate diffs representing original defect vs repaired snapshot
			origDiff := FileToAddedDiff(prop.TargetFile, prop.OriginalContent)
			repairedDiff := FileToAddedDiff(prop.TargetFile, prop.ProposedContent)

			// Scope verification rules to sandbox directory so rule source reads the repaired sandbox files
			sandboxRules := scopeRulesToDir(e.Rules, sb.TempDir)

			// Capture the baseline BEFORE applying the proposal: rules read
			// file contents from the sandbox, so once the repaired content is
			// written the original diff can no longer be evaluated correctly.
			baselineFindings := review.NewEngine(sandboxRules...).RunContext(ctx, origDiff)

			// Apply proposal inside sandbox
			if err := sb.ApplyProposal(prop); err != nil {
				lastErr = err
				validationLogs.WriteString(fmt.Sprintf("Attempt %d: apply proposal in sandbox: %v\n", attempt, err))
				return
			}

			// Targeted test runner
			var testRunner func() error
			if e.TestRunnerFactory != nil {
				testRunner = e.TestRunnerFactory(sb.TempDir)
			} else if hasGoMod(sb.TempDir) {
				testRunner = defaultGoTestRunner(sb.TempDir)
			}

			// Execute VerifyRemediation
			vRes := review.VerifyRemediationWithBaseline(ctx, finding, origDiff, repairedDiff, sandboxRules, testRunner, baselineFindings)
			finalVerification = vRes
			validationLogs.WriteString(fmt.Sprintf("Attempt %d: status=%s explanation=%s\n", attempt, vRes.Status, vRes.Explanation))

			if vRes.Status == "fixed" {
				verifiedFixed = true
			} else if vRes.Status == "unfixed" && len(vRes.RemainingFindings) > 0 {
				for _, rf := range vRes.RemainingFindings {
					if rf.Rule == finding.Rule && rf.File == finding.File {
						currentFinding = rf
						currentContent = prop.ProposedContent
						break
					}
				}
			}
		}()

		if verifiedFixed {
			break
		}
	}

	result.Proposal = finalProposal
	result.Attempts = attempts
	result.Validation = finalVerification
	if !verifiedFixed {
		result.Error = lastErr
	}

	// 3. Evaluate outcome
	if !verifiedFixed {
		if attempts >= maxAttempts {
			result.Outcome = OutcomeAttemptLimitExceeded
		} else {
			result.Outcome = OutcomeVerificationFailed
		}

		// Durable audit trail entry for failed/discarded proposal
		auditEntry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			Patch:           safePatch(finalProposal),
			TargetFile:      finding.File,
			Attempts:        attempts,
			Validation:      finalVerification,
			ValidationLogs:  validationLogs.String(),
			Outcome:         result.Outcome,
			Approved:        false,
			Applied:         false,
			Error:           errString(lastErr),
		}
		recordAudit(auditEntry)
		return result, auditErr
	}

	// 4. Verification succeeded: handle explicit approval
	if e.DryRun {
		result.Outcome = OutcomeDryRun
		result.Applied = false
		auditEntry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			Patch:           finalProposal.Patch,
			TargetFile:      finalProposal.TargetFile,
			Attempts:        attempts,
			Validation:      finalVerification,
			ValidationLogs:  validationLogs.String(),
			Outcome:         OutcomeDryRun,
			Approved:        false,
			Applied:         false,
		}
		recordAudit(auditEntry)
		return result, auditErr
	}

	// Snapshot the verified proposal. The approval callback receives a copy
	// so it cannot mutate the verified content; afterwards the proposal is
	// re-checked to guarantee what gets applied is what was verified.
	verifiedContent := finalProposal.ProposedContent
	verifiedPatch := finalProposal.Patch

	approved := false
	if ctxErr := ctx.Err(); ctxErr != nil {
		// Never request approval or apply after cancellation.
		result.Error = fmt.Errorf("repair cancelled before approval: %w", ctxErr)
	} else if e.ApprovalHandler != nil {
		propCopy := *finalProposal
		appr, err := e.ApprovalHandler(&propCopy, finalVerification)
		if err != nil {
			result.Error = err
			result.Outcome = OutcomeRejected
		} else {
			approved = appr
		}
	}

	if approved && (finalProposal.ProposedContent != verifiedContent || finalProposal.Patch != verifiedPatch) {
		approved = false
		result.Error = fmt.Errorf("proposal mutated after sandbox verification; refusing to apply unverified content")
	}

	if !approved {
		// Discard proposal, user's working tree remains untouched
		result.Outcome = OutcomeRejected
		result.Applied = false

		auditEntry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			Patch:           finalProposal.Patch,
			TargetFile:      finalProposal.TargetFile,
			Attempts:        attempts,
			Validation:      finalVerification,
			ValidationLogs:  validationLogs.String(),
			Outcome:         OutcomeRejected,
			Approved:        false,
			Applied:         false,
		}
		recordAudit(auditEntry)
		return result, auditErr
	}

	// 5. Explicitly approved: apply to the real repository working tree
	// GUARANTEE: NEVER auto-commit, NEVER push. Only modify the targeted file.
	if err := ApplyProposalToFile(e.RepoRoot, finalProposal); err != nil {
		result.Outcome = OutcomeVerificationFailed
		result.Applied = false
		result.Error = fmt.Errorf("failed to apply approved proposal to working tree: %w", err)

		auditEntry := RepairAuditEntry{
			RepairID:        repairID,
			Timestamp:       time.Now().UTC(),
			OriginalFinding: finding,
			FixerName:       fixer.Name(),
			Patch:           finalProposal.Patch,
			TargetFile:      finalProposal.TargetFile,
			Attempts:        attempts,
			Validation:      finalVerification,
			ValidationLogs:  validationLogs.String(),
			Outcome:         OutcomeVerificationFailed,
			Approved:        true,
			Applied:         false,
			Error:           errString(result.Error),
		}
		recordAudit(auditEntry)
		if auditErr != nil {
			return result, fmt.Errorf("%v; %w", result.Error, auditErr)
		}
		return result, result.Error
	}

	result.Outcome = OutcomeApprovedAndApplied
	result.Applied = true

	auditEntry := RepairAuditEntry{
		RepairID:        repairID,
		Timestamp:       time.Now().UTC(),
		OriginalFinding: finding,
		FixerName:       fixer.Name(),
		Patch:           finalProposal.Patch,
		TargetFile:      finalProposal.TargetFile,
		Attempts:        attempts,
		Validation:      finalVerification,
		ValidationLogs:  validationLogs.String(),
		Outcome:         OutcomeApprovedAndApplied,
		Approved:        true,
		Applied:         true,
	}
	recordAudit(auditEntry)
	return result, auditErr
}

// RepairFindings repairs a collection of findings sequentially.
func (e *RepairEngine) RepairFindings(ctx context.Context, findings []review.Finding) ([]RepairResult, error) {
	results := make([]RepairResult, 0, len(findings))
	for _, f := range findings {
		res, err := e.RepairFinding(ctx, f)
		if err != nil && res == nil {
			return results, err
		}
		if res != nil {
			results = append(results, *res)
		}
	}
	return results, nil
}

func hasGoMod(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil
}

func defaultGoTestRunner(dir string) func() error {
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "./...")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("go test failed: %s: %w", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
}

func safePatch(p *Proposal) string {
	if p == nil {
		return ""
	}
	return p.Patch
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// sandboxScoper is implemented by rules that can retarget their source
// reads to a sandbox directory (e.g. ruleRuntime-based pattern rules).
type sandboxScoper interface {
	ScopeToSandbox(dir string)
}

func scopeRulesToDir(rules []review.Rule, dir string) []review.Rule {
	if len(rules) == 0 {
		return rules
	}
	scoped := make([]review.Rule, len(rules))
	for i, r := range rules {
		// Rules with unexported runtime state cannot be retargeted via
		// reflection; copy them and use their scoping method instead.
		if _, ok := r.(sandboxScoper); ok {
			if c := copyRuleValue(r); c != nil {
				if sc, ok := c.(sandboxScoper); ok {
					sc.ScopeToSandbox(dir)
					scoped[i] = c
					continue
				}
			}
		}
		scoped[i] = scopeRuleFields(r, dir)
	}
	return scoped
}

// copyRuleValue returns a shallow copy of a rule (pointer or value) so
// scoping mutations never leak into the caller's rule set.
func copyRuleValue(r review.Rule) review.Rule {
	val := reflect.ValueOf(r)
	switch {
	case val.Kind() == reflect.Pointer && !val.IsNil():
		cp := reflect.New(val.Elem().Type())
		cp.Elem().Set(val.Elem())
		if nr, ok := cp.Interface().(review.Rule); ok {
			return nr
		}
	case val.Kind() == reflect.Struct:
		cp := reflect.New(val.Type())
		cp.Elem().Set(val)
		if nr, ok := cp.Interface().(review.Rule); ok {
			return nr
		}
	}
	return nil
}

func scopeRuleFields(r review.Rule, dir string) review.Rule {
	val := reflect.ValueOf(r)
	if val.Kind() == reflect.Struct {
		valCopy := reflect.New(val.Type()).Elem()
		valCopy.Set(val)
		setScopeFields(valCopy, dir)
		if newRule, ok := valCopy.Interface().(review.Rule); ok {
			return newRule
		}
	} else if val.Kind() == reflect.Pointer && val.Elem().Kind() == reflect.Struct {
		valCopy := reflect.New(val.Elem().Type())
		valCopy.Elem().Set(val.Elem())
		setScopeFields(valCopy.Elem(), dir)
		if newRule, ok := valCopy.Interface().(review.Rule); ok {
			return newRule
		}
	}
	return r
}

func setScopeFields(v reflect.Value, dir string) {
	field := v.FieldByName("RepositoryRoot")
	if field.IsValid() && field.CanSet() && field.Kind() == reflect.String {
		field.SetString(dir)
	}
	fieldWT := v.FieldByName("WorkingTree")
	if fieldWT.IsValid() && fieldWT.CanSet() && fieldWT.Kind() == reflect.Bool {
		fieldWT.SetBool(true)
	}
}
