package cli

import (
	"fmt"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

type reviewOptions struct {
	Profile            string
	WithTools          bool
	ToolPaths          map[string]string
	Degraded           bool
	Only               []string
	Skip               []string
	FailOn             string
	Base               string
	Baseline           string
	IgnoreAcknowledged bool
	Format             string
	Snippets           bool
	WriteBaseline      string
	CheckRun           bool
	CheckRunSHA        string
	PRComment          bool
	Unstaged           bool
	Include            []string
	Exclude            []string
	SortBy             string
	SummaryOnly        bool
	MaxFindings        int
	MaxDiffSize        int64
	Jobs               int
	Rule               string
	Framework          []string
	RulesFile          string
	PluginDir          string
	AllowRepoPlugins   bool
	Progress           *bool
	Semantic           semanticCLIOptions
	Apps               bool
	NoApps             bool
	AppPaths           []string
	AppTimeout         time.Duration
	FileContents       map[string][]byte
	// seen records which flags were explicitly passed, so user config
	// defaults only fill in flags the user did not set.
	seen map[string]bool
}

func parseReviewOptions(args []string) (reviewOptions, error) {
	options := reviewOptions{
		Profile:     "fast",
		Format:      "text",
		MaxDiffSize: 64 << 20,
		ToolPaths:   make(map[string]string),
		seen:        map[string]bool{},
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := ""
		hasValue := false
		if idx := strings.Index(arg, "="); idx >= 0 && strings.HasPrefix(arg, "--") {
			arg, value = arg[:idx], arg[idx+1:]
			hasValue = true
		}
		options.seen[arg] = true
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", arg)
			}
			i++
			return args[i], nil
		}
		switch arg {
		case "--with-tools":
			options.WithTools = true
		case "--ignore-acknowledged":
			options.IgnoreAcknowledged = true
		case "--progress":
			p := true
			options.Progress = &p
		case "--no-progress":
			p := false
			options.Progress = &p
		case "--profile":
			v, err := next()
			if err != nil {
				return options, err
			}
			if v != "fast" && v != "full" && v != "security" && v != "slop" && v != "ci" {
				return options, fmt.Errorf("invalid profile %q; expected fast, full, security, slop, or ci", v)
			}
			options.Profile = v
		case "--only":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Only = splitRuleList(v)
		case "--skip":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Skip = splitRuleList(v)
		case "--fail-on":
			v, err := next()
			if err != nil {
				return options, err
			}
			if !validSeverityName(v) {
				return options, fmt.Errorf("invalid --fail-on %q; expected info, low, medium, high, or critical", v)
			}
			options.FailOn = v
		case "--baseline":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Baseline = v
		case "--unstaged":
			options.Unstaged = true
		case "--check-run":
			options.CheckRun = true
		case "--pr-comment":
			options.PRComment = true
		case "--check-run-sha":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.CheckRunSHA = v
		case "--write-baseline":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.WriteBaseline = v
		case "--include":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Include = splitRuleList(v)
		case "--exclude":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Exclude = splitRuleList(v)
		case "--sort-by":
			v, err := next()
			if err != nil {
				return options, err
			}
			if v != "severity" && v != "file" && v != "rule" {
				return options, fmt.Errorf("invalid --sort-by %q; expected severity, file, or rule", v)
			}
			options.SortBy = v
		case "--summary-only":
			options.SummaryOnly = true
		case "--max-findings":
			v, err := next()
			if err != nil {
				return options, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return options, fmt.Errorf("invalid --max-findings %q; expected a positive integer", v)
			}
			options.MaxFindings = n
		case "--max-diff-size":
			v, err := next()
			if err != nil {
				return options, err
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				return options, fmt.Errorf("invalid --max-diff-size %q; expected bytes", v)
			}
			options.MaxDiffSize = n
		case "--rule":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Rule = v
			options.Only = []string{v}
		case "--jobs":
			v, err := next()
			if err != nil {
				return options, err
			}
			n, err := parseJobsValue(v)
			if err != nil {
				return options, err
			}
			options.Jobs = n
		case "--base":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Base = v
		case "--format":
			v, err := next()
			if err != nil {
				return options, err
			}
			if v != "text" && v != "sarif" && v != "github" && v != "github-pr" && v != "json" && v != "junit" && v != "codeclimate" && v != "jsonl" && v != "html" {
				return options, fmt.Errorf("invalid --format %q; expected text, sarif, github, github-pr, json, junit, codeclimate, jsonl, or html", v)
			}
			options.Format = v
		case "--snippets":
			options.Snippets = true
		case "--degraded", "--allow-degraded":
			options.Degraded = true
		case "--tool-path":
			v, err := next()
			if err != nil {
				return options, err
			}
			parts := strings.SplitN(v, "=", 2)
			if len(parts) == 2 {
				options.ToolPaths[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		case "--gitleaks-path":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.ToolPaths["gitleaks"] = v
		case "--gosec-path":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.ToolPaths["gosec"] = v
		case "--osv-scanner-path":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.ToolPaths["osv-scanner"] = v
		case "--framework":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.Framework = append(options.Framework, splitRuleList(v)...)
		case "--rules":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.RulesFile = v
		case "--plugin-dir":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.PluginDir = v
		case "--allow-repo-plugins":
			options.AllowRepoPlugins = true
		case "--apps":
			options.Apps = true
		case "--no-apps":
			options.NoApps = true
		case "--app-path":
			v, err := next()
			if err != nil {
				return options, err
			}
			options.AppPaths = append(options.AppPaths, v)
		case "--app-timeout":
			v, err := next()
			if err != nil {
				return options, err
			}
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 || d > apps.MaxTimeout {
				return options, fmt.Errorf("invalid --app-timeout %q (must be > 0 and <= %s)", v, apps.MaxTimeout)
			}
			options.AppTimeout = d
		default:
			if handled, err := options.Semantic.parseSemanticFlag(arg, next); handled {
				if err != nil {
					return options, err
				}
				break
			}
			if strings.HasPrefix(arg, "--tool-path=") {
				v := strings.TrimPrefix(arg, "--tool-path=")
				parts := strings.SplitN(v, "=", 2)
				if len(parts) == 2 {
					options.ToolPaths[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
				}
				break
			}
			if strings.HasPrefix(arg, "--gitleaks-path=") {
				options.ToolPaths["gitleaks"] = strings.TrimPrefix(arg, "--gitleaks-path=")
				break
			}
			if strings.HasPrefix(arg, "--gosec-path=") {
				options.ToolPaths["gosec"] = strings.TrimPrefix(arg, "--gosec-path=")
				break
			}
			if strings.HasPrefix(arg, "--osv-scanner-path=") {
				options.ToolPaths["osv-scanner"] = strings.TrimPrefix(arg, "--osv-scanner-path=")
				break
			}
			return options, fmt.Errorf("unknown review option %q; usage: m3tal-review review [--profile fast|full] [--with-tools] [--only rules] [--skip rules] [--fail-on severity] [--base ref] [--baseline file] [--format text|sarif|github|github-pr|json|junit|codeclimate|jsonl|html] [--snippets]", arg)
		}
	}
	// Profile presets restrict the rule set for common workflows (explicit
	// --only/--rule flags take precedence).
	if len(options.Only) == 0 {
		switch options.Profile {
		case "security":
			options.Only = []string{"*/security/*", "hardcoded-credential", "exposed-secret", "secret-file", "secret-material", "ssrf", "dns-rebinding-ssrf", "negative-amount-bypass", "idor-unverified-access", "filepath-containment-bypass", "command-injection", "open-redirect", "template-injection", "prototype-pollution", "archive-extraction", "xxe", "injection-other", "unsafe-code", "jwt-misuse", "hardcoded-session-secret", "tls-verification", "weak-crypto-params", "timing-unsafe-compare", "insecure-randomness", "insecure-permissions", "cors-misconfig", "cookie-flags", "web-storage-secrets", "postmessage-origin", "xss-extra-sinks", "deserialization-gadgets", "weak-encoding-crypto", "websocket-origin", "path-traversal", "weak-cryptography", "unsafe-deserialization", "dangerous-eval", "cross-site-scripting", "sql-injection", "risky-shell-execution", "world-writable-file-mode", "insecure-tls-verification", "review-risk", "query-token-exposure", "plaintext-secret-storage", "actions-credential-url", "privileged-service-execution", "shell-script-safety", "credential-file-permissions", "default-http-client", "android-manifest", "request-taint"}
		case "slop":
			options.Only = []string{"code-slop", "*/slop/*"}
		case "ci":
			options.Only = []string{"unpinned-action", "pull-request-target", "actions-script-injection", "pipe-to-shell", "unpinned-image", "ci-secret-exposure", "container-privilege", "dockerfile-remote-add", "dockerfile-user", "secret-file", "secret-material", "actions-credential-url", "workflow-force-push", "shell/security/actions-unpinned-uses", "shell/security/actions-write-all", "shell/security/pipe-to-shell", "repo/security/docker-root-user", "repo/security/docker-remote-add", "repo/security/docker-latest-tag", "repo/security/gha-script-injection", "repo/security/gha-missing-permissions", "repo/bug/gha-secrets-in-if", "repo/security/k8s-privileged", "repo/security/hardcoded-secret", "repo/security/env-secret-committed"}
		}
	}
	return options, nil
}

func splitRuleList(value string) []string {
	var names []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			names = append(names, part)
		}
	}
	return names
}

func validSeverityName(s string) bool {
	switch s {
	case "info", "low", "medium", "high", "critical":
		return true
	}
	return false
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// filterRules applies --only/--skip against rule names.
func filterRules(rules []review.Rule, only, skip []string) []review.Rule {
	if len(only) == 0 && len(skip) == 0 {
		return rules
	}
	var out []review.Rule
	for _, rule := range rules {
		if ruleAllowed(only, skip, rule.Name()) {
			out = append(out, rule)
		}
	}
	return out
}

// workingTreeRules returns rules configured to read the working tree instead
// of the git index (used by audit, review --base, and review --unstaged).
func workingTreeRules(rules []review.Rule) []review.Rule {
	for i, rule := range rules {
		if rule == nil {
			continue
		}
		if aware, ok := rule.(review.WorkingTreeAware); ok {
			aware.EnableWorkingTree()
			continue
		}
		rv := reflect.ValueOf(rule)
		if rv.Kind() == reflect.Struct {
			if f := rv.FieldByName("WorkingTree"); f.IsValid() && f.Kind() == reflect.Bool {
				cp := reflect.New(rv.Type()).Elem()
				cp.Set(rv)
				cp.FieldByName("WorkingTree").SetBool(true)
				if updated, ok := cp.Interface().(review.Rule); ok {
					rules[i] = updated
				}
			}
		} else if rv.Kind() == reflect.Pointer && !rv.IsNil() && rv.Elem().Kind() == reflect.Struct {
			if f := rv.Elem().FieldByName("WorkingTree"); f.IsValid() && f.CanSet() && f.Kind() == reflect.Bool {
				f.SetBool(true)
			}
		}
	}
	return rules
}

// filterFindingsByPath keeps findings whose file matches any --include glob
// and drops those matching any --exclude glob. Empty lists match everything.
func filterFindingsByPath(findings []review.Finding, include, exclude []string) []review.Finding {
	if len(include) == 0 && len(exclude) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if len(include) > 0 && !pathMatchesAny(include, f.File) {
			continue
		}
		if len(exclude) > 0 && pathMatchesAny(exclude, f.File) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func pathMatchesAny(globs []string, path string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, path); ok {
			return true
		}
		if ok, _ := filepath.Match(g, filepath.Base(path)); ok {
			return true
		}
	}
	return false
}

// sortFindings orders findings deterministically by the requested key.
func sortFindings(findings []review.Finding, sortBy string) []review.Finding {
	if sortBy == "" {
		return findings
	}
	sorted := make([]review.Finding, len(findings))
	copy(sorted, findings)
	switch sortBy {
	case "severity":
		sort.SliceStable(sorted, func(i, j int) bool {
			ri, rj := severityRank(sorted[i].Severity), severityRank(sorted[j].Severity)
			if ri != rj {
				return ri > rj
			}
			if sorted[i].File != sorted[j].File {
				return sorted[i].File < sorted[j].File
			}
			return sorted[i].Line < sorted[j].Line
		})
	case "file":
		sort.SliceStable(sorted, func(i, j int) bool {
			if sorted[i].File != sorted[j].File {
				return sorted[i].File < sorted[j].File
			}
			return sorted[i].Line < sorted[j].Line
		})
	case "rule":
		sort.SliceStable(sorted, func(i, j int) bool {
			if sorted[i].Rule != sorted[j].Rule {
				return sorted[i].Rule < sorted[j].Rule
			}
			return sorted[i].File < sorted[j].File
		})
	}
	return sorted
}

func rulePatternMatches(pattern, ruleName string) bool {
	if pattern == ruleName {
		return true
	}
	if strings.ContainsAny(pattern, "*?[") {
		if ok, err := path.Match(pattern, ruleName); err == nil && ok {
			return true
		}
	}
	return false
}

// ruleAllowed reports whether ruleName survives --only/--skip filters.
func ruleAllowed(only, skip []string, ruleName string) bool {
	for _, s := range skip {
		if rulePatternMatches(s, ruleName) {
			return false
		}
	}
	if len(only) == 0 {
		return true
	}
	for _, s := range only {
		if rulePatternMatches(s, ruleName) {
			return true
		}
	}
	return false
}
