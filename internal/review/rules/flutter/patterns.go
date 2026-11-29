package flutter

import (
	"regexp"

	"github.com/jakej985-rgb/m3tal-review/internal/review/language"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func patternRules(repositoryRoot string) []rulekit.Rule {
	rt := rulekit.Runtime{RepositoryRoot: repositoryRoot}
	return []rulekit.Rule{
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "android-manifest",
			Severity:       "medium",
			FilePattern:    regexp.MustCompile(`(?:^|/)AndroidManifest\.xml$`),
			ExcludePattern: regexp.MustCompile(`(?:^|/)src/debug\w*/`),
			Raw:            true,
			SkipLine:       regexp.MustCompile(`^\s*<!--`),
			Remediation:    "Review the manifest attribute: disable the risky feature or add compensating controls (backup rules, network security config, build-type gating).",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`android:allowBackup\s*=\s*["']true["']`), Message: "android:allowBackup=true permits adb backup and device-to-device transfer of app data; verify backup rules exclude credentials and sensitive stores"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`android:usesCleartextTraffic\s*=\s*["']true["']`), Message: "android:usesCleartextTraffic=true permits plain-HTTP traffic app-wide"},
				{Language: language.LanguageUnknown, Pattern: regexp.MustCompile(`android:debuggable\s*=\s*["']true["']`), Message: "android:debuggable=true must never ship in release builds"},
			},
		},
	}
}
