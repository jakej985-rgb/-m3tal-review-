package languages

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
			RuleName:       "default-http-client",
			Severity:       "low",
			FilePattern:    regexp.MustCompile(`\.go$`),
			ExcludePattern: regexp.MustCompile(`(?:^|/)(?:tests?|testdata|fixtures?)(?:/|$)|_test\.go$`),
			Remediation:    "Use an http.Client with an explicit Timeout for outbound requests.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`\bhttp\.DefaultClient\.(?:Do|Get|Post|PostForm|Head)\b|\bhttp\.(?:Get|Post|PostForm|Head)\s*\(`), Message: "HTTP call via http.DefaultClient or package-level helper has no timeout"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "server-timeouts",
			Severity:    "medium",
			Raw:         true,
			Remediation: "Configure ReadHeaderTimeout/IdleTimeout/WriteTimeout to mitigate Slowloris.",
			MatchAbsent: regexp.MustCompile(`Timeout`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`http\.ListenAndServe\s*\(|http\.Server\s*\{[^}]{0,300}`), Message: "HTTP server without visible timeout configuration"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "js-common-mistakes",
			Severity:    "low",
			Remediation: "Use Object.keys/Object.entries or guard with hasOwnProperty; always pass a radix to parseInt; avoid unawaited callbacks in forEach; do not make useEffect callbacks async.",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageJavaScript, Pattern: regexp.MustCompile(`for\s*\(\s*(?:var\s+|let\s+|const\s+)?[\w$]+\s+in\s+`), Message: "for...in iterates the prototype chain; use Object.keys or hasOwnProperty"},
				{Language: language.LanguageTypeScript, Pattern: regexp.MustCompile(`for\s*\(\s*(?:var\s+|let\s+|const\s+)?[\w$]+\s+in\s+`), Message: "for...in iterates the prototype chain; use Object.keys or hasOwnProperty"},
				{Language: language.LanguageJavaScript, Pattern: regexp.MustCompile(`parseInt\s*\(\s*[^,()]*\s*\)`), Message: "parseInt without radix argument"},
				{Language: language.LanguageTypeScript, Pattern: regexp.MustCompile(`parseInt\s*\(\s*[^,()]*\s*\)`), Message: "parseInt without radix argument"},
				{Language: language.LanguageJavaScript, Pattern: regexp.MustCompile(`\.(?:forEach)\s*\(\s*async\b`), Message: "Array.prototype.forEach does not await async callbacks; iterations run concurrently and promises are ignored; use for...of or Promise.all(map(...))"},
				{Language: language.LanguageTypeScript, Pattern: regexp.MustCompile(`\.(?:forEach)\s*\(\s*async\b`), Message: "Array.prototype.forEach does not await async callbacks; iterations run concurrently and promises are ignored; use for...of or Promise.all(map(...))"},
				{Language: language.LanguageJavaScript, Pattern: regexp.MustCompile(`\buseEffect\s*\(\s*async\b`), Message: "React useEffect callback cannot be async because it returns a Promise instead of an optional cleanup function; define and invoke an async function inside the effect body"},
				{Language: language.LanguageTypeScript, Pattern: regexp.MustCompile(`\buseEffect\s*\(\s*async\b`), Message: "React useEffect callback cannot be async because it returns a Promise instead of an optional cleanup function; define and invoke an async function inside the effect body"},
			},
		},
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "unbounded-read",
			Severity:       "low",
			Remediation:    "Bound reads from untrusted sources with io.LimitReader or size checks.",
			ExcludePattern: regexp.MustCompile(`(?:_test\.[a-z]+|(?:^|/)testdata/)`),
			SkipLine:       regexp.MustCompile(`LimitReader|CopyN|MaxBytesReader|ReadAtLeast|WithMaxBytes`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`\b(?:io|ioutil)\.ReadAll\s*\(`), Message: "Unbounded read; consider io.LimitReader for untrusted input"},
				{Language: language.LanguageKotlin, Pattern: regexp.MustCompile(`\.body(?:\?|!!)?\.(?:string|bytes)\s*\(|(?:inputStream|byteStream|getInputStream)\b[^\n]{0,140}?(?:readBytes|readText|bufferedReader|readLines)`), Message: "Unbounded response/body read; consider bounding with a size limit"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "rpc-stdin-scanner",
			Severity:    "low",
			Remediation: "Bound the stdin scanner buffer (scanner.Buffer) so oversized RPC frames cannot kill the plugin mid-request.",
			Suppress:    regexp.MustCompile(`\.Buffer\s*\(\s*make\s*\(\s*\[\]byte`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`\bbufio\.NewScanner\s*\(\s*os\.Stdin`), Message: "stdin scanner uses the default 64KB buffer; oversized frames terminate the process"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "rust-unsafe",
			Severity:    "medium",
			Remediation: "Review unsafe blocks carefully; prefer safe abstractions.",
			Suppress:    regexp.MustCompile(`(?i)//[/!*]?\s*SAFETY\s*:`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageRust, Pattern: regexp.MustCompile(`\bunsafe\s*\{`), Message: "unsafe block usage"},
			},
		},
		&rulekit.PatternRule{
			Runtime:         rt,
			RuleName:        "missing-timeout",
			Severity:        "low",
			Remediation:     "Pass an explicit timeout to outbound calls to avoid hanging on unresponsive servers.",
			InspectCallArgs: true,
			MatchAbsent:     regexp.MustCompile(`\btimeout\s*=`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguagePython, Pattern: regexp.MustCompile(`\brequests\.(?:get|post|put|delete|patch|head|options|request)\s*\(`), Message: "requests call without visible timeout= parameter"},
				{Language: language.LanguageGo, Pattern: regexp.MustCompile(`http\.ListenAndServeTLS\s*\(`), Message: "TLS HTTP server without visible timeout configuration"},
			},
		},
		&rulekit.PatternRule{
			Runtime:     rt,
			RuleName:    "unsafe-c-functions",
			Severity:    "high",
			Remediation: "Replace unsafe C functions with bounded alternatives (snprintf, strncpy_s, fgets).",
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageC, Pattern: regexp.MustCompile(`\b(?:gets|strcpy|strcat|sprintf|vsprintf|scanf)\s*\(`), Message: "Unbounded/unsafe C library function"},
				{Language: language.LanguageCpp, Pattern: regexp.MustCompile(`\b(?:gets|strcpy|strcat|sprintf|vsprintf|scanf)\s*\(`), Message: "Unbounded/unsafe C library function"},
			},
		},
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "missing-error-wrap",
			Severity:       "low",
			Raw:            true,
			Remediation:    "Use %w with fmt.Errorf to preserve error wrapping and causality chain with errors.Is/As.",
			ExcludePattern: missingErrorWrapExcludePattern,
			MatchAbsent:    regexp.MustCompile(`%w`),
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: missingErrorWrapPattern, Message: "fmt.Errorf with %s/%v loses error wrapping; use %w"},
			},
		},
		&rulekit.PatternRule{
			Runtime:        rt,
			RuleName:       "goroutine-leak-candidate",
			Severity:       "medium",
			Remediation:    "Ensure goroutines have termination signaling (context.Context or sync.WaitGroup) to prevent leaks.",
			ExcludePattern: goroutineLeakExcludePattern,
			MatchAbsent:    goroutineLeakMatchAbsent,
			Patterns: []rulekit.LangPattern{
				{Language: language.LanguageGo, Pattern: goroutineLeakPattern, Message: "Unbounded goroutine spawned without termination signaling"},
			},
		},
	}
}

var (
	missingErrorWrapExcludePattern = regexp.MustCompile(`(?:_test\.go$|(?:^|/)testdata/)`)
	missingErrorWrapPattern        = regexp.MustCompile(`\bfmt\.Errorf\s*\(\s*"[^"]*%[sv][^"]*"\s*,[^)]*\b(?:err|error)\b`)

	goroutineLeakExcludePattern = regexp.MustCompile(`(?:_test\.go$|(?:^|/)testdata/)`)
	goroutineLeakMatchAbsent    = regexp.MustCompile(
		`(?i)(?:Context|\.Done\(\)|\.Close\(\)|time\.After|<-|select\s*\{|WaitGroup|ticker|break|return)`,
	)
	goroutineLeakPattern = regexp.MustCompile(`\bgo\s+func\s*\(\s*\)\s*\{[\s\S]{0,300}?\}\s*\(\s*\)`)
)
