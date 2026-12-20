package frameworks

import (
	"context"
	"regexp"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/analyzers"
	"github.com/jakej985-rgb/m3tal-review/internal/planning"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

var (
	reAsyncSetState  = regexp.MustCompile(`\bsetState\s*\(`)
	reDartAwait      = regexp.MustCompile(`\bawait\b`)
	reDartMounted    = regexp.MustCompile(`\bmounted\b`)
	reDartAsyncBlock = regexp.MustCompile(`\basync\s*\*?\s*\{`)
	reReactDanger    = regexp.MustCompile(`dangerouslySetInnerHTML\s*=`)
	reUseEffectAsync = regexp.MustCompile(`useEffect\s*\(\s*async\b`)
)

// FlutterAnalyzer checks Flutter-specific widget lifecycle issues.
type FlutterAnalyzer struct{}

func (FlutterAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.MustDefaultAnalyzer("fw-flutter")
}

func (FlutterAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	var findings []review.Finding
	for _, f := range req.Files {
		if !strings.HasSuffix(f.Path, ".dart") || rulekit.IsTestOrFixtureFile(f.Path) {
			continue
		}
		masked := string(rulekit.MaskNonCode(f.Path, f.Content))
		rawLines := strings.Split(f.Content, "\n")
		maskedLines := strings.Split(masked, "\n")

		sawAwait := false
		awaitDepth := 0
		braceDepth := 0
		sawMountedAfterAwait := false

		for idx, line := range maskedLines {
			if reDartAwait.MatchString(line) {
				if !sawAwait {
					awaitDepth = max(1, braceDepth)
				}
				sawAwait = true
				sawMountedAfterAwait = false
			}
			if sawAwait && reDartMounted.MatchString(line) {
				sawMountedAfterAwait = true
			}
			if sawAwait && !sawMountedAfterAwait && reAsyncSetState.MatchString(line) {
				raw := ""
				if idx < len(rawLines) {
					raw = strings.TrimSpace(rawLines[idx])
				}
				findings = append(findings, review.Finding{
					Rule: "flutter/bug/setstate-after-await", Category: "bug", Severity: "medium", Confidence: "medium",
					File: f.Path, Line: idx + 1, Message: "setState() called after await without mounted check",
					Snippet: raw, Remediation: "Check 'if (!mounted) return;' before calling setState() after await.",
				})
			}
			for i := 0; i < len(line); i++ {
				switch line[i] {
				case '{':
					braceDepth++
				case '}':
					if braceDepth > 0 {
						braceDepth--
					}
					if sawAwait && braceDepth < awaitDepth {
						sawAwait = false
						sawMountedAfterAwait = false
					}
				}
			}
		}
	}
	return analyzers.Result{AnalyzerID: "fw-flutter", Findings: findings}, nil
}

// ReactAnalyzer checks React-specific hooks and XSS sinks.
type ReactAnalyzer struct{}

func (ReactAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.MustDefaultAnalyzer("fw-react")
}

func (ReactAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	var findings []review.Finding
	for _, f := range req.Files {
		for idx, raw := range strings.Split(f.Content, "\n") {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") {
				continue
			}
			if reReactDanger.MatchString(raw) {
				findings = append(findings, review.Finding{
					Rule: "react/security/dangerously-set-inner-html", Category: "security", Severity: "high", Confidence: "high",
					File: f.Path, Line: idx + 1, Message: "dangerouslySetInnerHTML risks DOM XSS",
					Snippet: trimmed, Remediation: "Render escaped JSX or sanitize HTML with DOMPurify.",
				})
			}
			if reUseEffectAsync.MatchString(raw) {
				findings = append(findings, review.Finding{
					Rule: "react/bug/async-use-effect", Category: "bug", Severity: "medium", Confidence: "high",
					File: f.Path, Line: idx + 1, Message: "useEffect callback cannot be async (returns a Promise instead of cleanup function)",
					Snippet: trimmed, Remediation: "Define an inner async function inside useEffect and call it.",
				})
			}
		}
	}
	return analyzers.Result{AnalyzerID: "fw-react", Findings: findings}, nil
}

// AndroidAnalyzer checks Android manifest security configurations.
type AndroidAnalyzer struct{}

func (AndroidAnalyzer) Metadata() planning.AnalyzerMetadata {
	return planning.MustDefaultAnalyzer("fw-android")
}

func (AndroidAnalyzer) Analyze(_ context.Context, req analyzers.Request) (analyzers.Result, error) {
	var findings []review.Finding
	for _, f := range req.Files {
		if !strings.HasSuffix(strings.ToLower(f.Path), "androidmanifest.xml") {
			continue
		}
		lines := strings.Split(f.Content, "\n")
		for idx, line := range lines {
			if strings.Contains(line, `android:debuggable="true"`) {
				findings = append(findings, review.Finding{
					Rule: "android/security/debuggable-app", Category: "security", Severity: "high", Confidence: "high",
					File: f.Path, Line: idx + 1, Message: "AndroidManifest.xml sets android:debuggable=\"true\"",
					Snippet: strings.TrimSpace(line), Remediation: "Remove android:debuggable=\"true\" from release manifests.",
				})
			}
			if strings.Contains(line, `android:usesCleartextTraffic="true"`) {
				findings = append(findings, review.Finding{
					Rule: "android/security/cleartext-traffic", Category: "security", Severity: "high", Confidence: "high",
					File: f.Path, Line: idx + 1, Message: "AndroidManifest.xml enables cleartext HTTP traffic",
					Snippet: strings.TrimSpace(line), Remediation: "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS.",
				})
			}
		}
	}
	return analyzers.Result{AnalyzerID: "fw-android", Findings: findings}, nil
}

// RegisterAll registers all framework analyzers.
func RegisterAll(reg *analyzers.Registry) {
	reg.Register(FlutterAnalyzer{})
	reg.Register(ReactAnalyzer{})
	reg.Register(AndroidAnalyzer{})
}
