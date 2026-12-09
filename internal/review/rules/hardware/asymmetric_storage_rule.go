package hardware

import (
	"context"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"regexp"
	"strconv"
	"strings"
)

// AsymmetricStorageRule detects classes that wrap multiple storage backends
// (e.g. SharedPreferences and StorageService) where some methods check both
// backends, but other CRUD methods check only one backend, causing silent data loss
// or failure when only the second backend is provided.
type AsymmetricStorageRule struct {
	rulekit.Runtime
}

func (AsymmetricStorageRule) Name() string { return "asymmetric-storage-wrapper" }

var (
	sourceFileRe = regexp.MustCompile(`\.(?:dart|ts|js|go|java|kt)$`)

	// dualStorageFieldsRe matches having both prefs and storage fields in a class.
	prefsFieldRe   = regexp.MustCompile(`\b(?:SharedPreferences\??|\bprefs\b|_prefs\b)`)
	storageFieldRe = regexp.MustCompile(`\b(?:StorageService\??|\bstorage\b|_storage\b)`)

	// dualCheckRe matches checking both backends in a method.
	dualCheckRe = regexp.MustCompile(`(?:\b_?prefs\b[^\n]*\?\?|\b_?storage\b[^\n]*\?\?|else\s+if\s*\(\s*_?storage\b)`)

	// singlePrefsCheckRe matches methods that only guard on prefs.
	singlePrefsCheckRe = regexp.MustCompile(`if\s*\(\s*_?prefs\s*!=\s*null\s*\)`)

	// storageAccessRe matches actual access or checking of the storage member.
	storageAccessRe = regexp.MustCompile(`(?:\b_?storage\s*(?:\.|\?\.|!=|==)|\belse\s+if\b[^\n]*\b_?storage\b)`)
)

func (r AsymmetricStorageRule) Check(diff string) []rulekit.Finding {
	return r.CheckContext(context.Background(), diff)
}

func (r AsymmetricStorageRule) CheckContext(ctx context.Context, diff string) []rulekit.Finding {
	var findings []rulekit.Finding
	seen := make(map[string]bool)

	for _, block := range rulekit.SourceBlocks(diff, r.RepositoryRoot, r.WorkingTree) {
		if err := ctx.Err(); err != nil {
			return findings
		}
		if !sourceFileRe.MatchString(block.File) || rulekit.IsTestOrFixtureFile(block.File) {
			continue
		}

		scanText := block.Text
		startLine := block.FirstLine
		if fullData, err := rulekit.ReadRuleSource(r.RepositoryRoot, block.File, r.WorkingTree); err == nil && len(fullData) > 0 {
			scanText = string(fullData)
			startLine = 1
		}

		// Does this file/block contain references to both prefs and storage?
		hasPrefs := prefsFieldRe.MatchString(scanText)
		hasStorage := storageFieldRe.MatchString(scanText)
		hasDualCheck := dualCheckRe.MatchString(scanText)

		if !hasPrefs || !hasStorage || !hasDualCheck {
			continue
		}

		lines := strings.Split(scanText, "\n")
		for i, line := range lines {
			lineNum := startLine + i
			// Check if this line guards on prefs only
			if singlePrefsCheckRe.MatchString(line) {
				// Verify if the next ~10 lines have an else if or access for storage
				hasStorageBranch := false
				for j := 1; j < 12 && i+j < len(lines); j++ {
					if storageAccessRe.MatchString(lines[i+j]) {
						hasStorageBranch = true
						break
					}
				}

				if !hasStorageBranch {
					key := block.File + ":" + strconv.Itoa(lineNum)
					if !seen[key] {
						seen[key] = true
						findings = append(findings, rulekit.Finding{
							Rule:        "asymmetric-storage-wrapper",
							Severity:    "high",
							File:        block.File,
							Line:        lineNum,
							Message:     "Storage wrapper supports multiple backends but method guards exclusively on prefs, ignoring the alternative storage backend",
							Remediation: "Ensure all CRUD methods check and persist across the configured storage instance or delegate to a unified storage abstraction.",
						})
					}
				}
			}
		}
	}

	return findings
}
