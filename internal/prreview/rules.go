package prreview

import (
	"strings"
)

// RuleDoc describes the rationale and remediation for a deterministic review rule.
type RuleDoc struct {
	Name        string
	Category    string
	Severity    string
	Description string
	Example     string
	Rationale   string
	Remediation string
}

var catalog = map[string]RuleDoc{
	"pipe-to-shell": {
		Name:        "pipe-to-shell",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Direct execution of arbitrary shell command strings via system shells (sh/bash/cmd/powershell).",
		Example:     `exec.Command("sh", "-c", userInput)`,
		Rationale:   "Passing unparsed or concatenated strings directly to shell interpreters enables command injection and arbitrary code execution.",
		Remediation: "Invoke specific binary paths directly with explicit argument slices without passing through a shell interpreter.",
	},
	"code-slop": {
		Name:        "code-slop",
		Category:    "Maintainability",
		Severity:    "Low",
		Description: "Code-quality heuristics: redundant boolean comparisons, empty blocks, deep nesting, and unreachable code.",
		Example:     `if isValid == true { ... }`,
		Rationale:   "Redundant comparisons and structural slop reduce code readability and increase cognitive overhead.",
		Remediation: "Simplify conditional statements directly: `if isValid { ... }`.",
	},
	"sql-injection": {
		Name:        "sql-injection",
		Category:    "Security",
		Severity:    "Critical",
		Description: "String-built SQL queries via formatting or concatenation.",
		Example:     `fmt.Sprintf("SELECT * FROM users WHERE id=%s", id)`,
		Rationale:   "Unparameterized queries allow attackers to manipulate SQL semantics and extract or corrupt database records.",
		Remediation: "Use parameterized queries with placeholder arguments: `db.Query(\"SELECT * FROM users WHERE id=$1\", id)`.",
	},
	"exposed-secret": {
		Name:        "exposed-secret",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Hardcoded secret, private key, or provider API token committed in source.",
		Example:     `const apiKey = "AKIAIOSFODNN7EXAMPLE"`,
		Rationale:   "Committed credentials can be harvested from version control history and abused by unauthorized parties.",
		Remediation: "Rotate the exposed credential immediately and load secrets at runtime from environment variables or a secrets manager.",
	},
	"insecure-permissions": {
		Name:        "insecure-permissions",
		Category:    "Security",
		Severity:    "High",
		Description: "Files or directories created with world-writable permissions (0777 or 0666).",
		Example:     `os.Chmod("config.json", 0777)`,
		Rationale:   "World-writable files allow unprivileged local processes to modify application state and achieve local privilege escalation.",
		Remediation: "Restrict file permissions to owner-only or group-restricted modes such as 0600 or 0640.",
	},
	"debug-leftover": {
		Name:        "debug-leftover",
		Category:    "Quality",
		Severity:    "Medium",
		Description: "Debug statements or breakpoints left in production code paths.",
		Example:     `fmt.Println("DEBUG: token is", token)`,
		Rationale:   "Debug statements can leak sensitive variables into production logs and clutter standard output.",
		Remediation: "Remove debug statements or use leveled, structured logging with appropriate redaction.",
	},
	"trailing-whitespace": {
		Name:        "trailing-whitespace",
		Category:    "Style",
		Severity:    "Low",
		Description: "Trailing whitespace at the end of lines.",
		Example:     `func Hello() {    `,
		Rationale:   "Trailing whitespace causes noisy git diffs and violates standard formatting guidelines.",
		Remediation: "Strip trailing spaces from all modified lines.",
	},
	"command-injection": {
		Name:        "command-injection",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Untrusted or dynamic input passed into OS command execution.",
		Example:     `exec.Command("sh", "-c", "ls "+dir)`,
		Rationale:   "Shell interpolation or unvalidated command arguments allow attackers to execute arbitrary commands.",
		Remediation: "Invoke binaries directly with argument arrays and validate or allowlist user-controlled values.",
	},
	"ssrf": {
		Name:        "ssrf",
		Category:    "Security",
		Severity:    "High",
		Description: "Outbound HTTP request constructed from user-controlled URLs or hosts.",
		Example:     `http.Get(userURL)`,
		Rationale:   "Unvalidated outbound URLs can probe internal services, cloud metadata endpoints, or localhost ports.",
		Remediation: "Allowlist permitted schemes/hosts and block private, loopback, and link-local IP ranges.",
	},
	"path-traversal": {
		Name:        "path-traversal",
		Category:    "Security",
		Severity:    "High",
		Description: "File path joined or opened with untrusted input without root containment.",
		Example:     `os.ReadFile(filepath.Join(baseDir, reqPath))`,
		Rationale:   "Relative segments (`../`) or symlinks can escape the intended directory and read/write arbitrary files.",
		Remediation: "Validate paths with `filepath.IsLocal` and `filepath.Rel` after resolving symlinks.",
	},
	"hardcoded-credential": {
		Name:        "hardcoded-credential",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Hardcoded password, token, or secret literal in source code.",
		Example:     `password := "super-secret-123"`,
		Rationale:   "Embedded credentials are exposed to anyone with repository access and cannot be rotated cleanly.",
		Remediation: "Load credentials from environment variables or a secret manager.",
	},
	"xxe": {
		Name:        "xxe",
		Category:    "Security",
		Severity:    "High",
		Description: "XML parser configured without disabling external entities or DTDs.",
		Example:     `DocumentBuilderFactory.newInstance()`,
		Rationale:   "External entity resolution can disclose local files or trigger SSRF.",
		Remediation: "Disable DOCTYPE declarations and external entity resolution on the XML parser.",
	},
	"unsafe-deserialization": {
		Name:        "unsafe-deserialization",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Deserializing untrusted data with unsafe formats (pickle, yaml.load, ObjectInputStream).",
		Example:     `pickle.loads(payload)`,
		Rationale:   "Unsafe deserializers can instantiate arbitrary types and achieve remote code execution.",
		Remediation: "Use safe data-only formats (JSON) or safe loaders (`yaml.safe_load`).",
	},
	"dangerous-eval": {
		Name:        "dangerous-eval",
		Category:    "Security",
		Severity:    "Critical",
		Description: "Dynamic code evaluation via eval, exec, or new Function.",
		Example:     `eval(userExpr)`,
		Rationale:   "Evaluating untrusted strings executes arbitrary code in the application context.",
		Remediation: "Replace dynamic evaluation with a safe parser or explicit dispatch table.",
	},
	"cross-site-scripting": {
		Name:        "cross-site-scripting",
		Category:    "Security",
		Severity:    "High",
		Description: "Unescaped dynamic content written to HTML/DOM sinks.",
		Example:     `el.innerHTML = userInput`,
		Rationale:   "Injected markup or scripts execute in the victim's browser session.",
		Remediation: "Use `textContent` or context-aware HTML escaping/sanitization.",
	},
	"weak-cryptography": {
		Name:        "weak-cryptography",
		Category:    "Security",
		Severity:    "Medium",
		Description: "Use of broken hash or cipher algorithms (MD5, SHA1, DES, RC4, ECB).",
		Example:     `md5.Sum(data)`,
		Rationale:   "Weak primitives are vulnerable to collision and brute-force attacks.",
		Remediation: "Use modern algorithms such as SHA-256, AES-GCM, or Argon2/bcrypt for passwords.",
	},
	"unpinned-action": {
		Name:        "unpinned-action",
		Category:    "CI/CD",
		Severity:    "Medium",
		Description: "GitHub Actions step references a mutable tag instead of a full 40-char commit SHA.",
		Example:     `uses: actions/checkout@v4`,
		Rationale:   "Mutable tags can be re-pointed if an upstream action repository is compromised.",
		Remediation: "Pin actions to a full 40-character commit SHA with a version comment.",
	},
	"actions-script-injection": {
		Name:        "actions-script-injection",
		Category:    "CI/CD",
		Severity:    "Critical",
		Description: "Untrusted GitHub event context interpolated directly inside workflow `run:` scripts.",
		Example:     `run: echo "${{ github.event.comment.body }}"`,
		Rationale:   "Attackers can craft PR titles, branch names, or comments to execute arbitrary shell commands in CI.",
		Remediation: "Pass untrusted expressions through `env:` variables and quote `\"${VAR}\"` in `run:`.",
	},
	"todo-marker": {
		Name:        "todo-marker",
		Category:    "Quality",
		Severity:    "Info",
		Description: "TODO, FIXME, or XXX marker added in comments or task headings.",
		Example:     `// TODO: handle error`,
		Rationale:   "Unresolved markers can indicate incomplete error handling or deferred work.",
		Remediation: "Resolve the TODO or link it to a tracked issue.",
	},
}

// LookupRule retrieves rule documentation by rule name.
func LookupRule(name string) *RuleDoc {
	norm := strings.ToLower(strings.TrimSpace(name))
	if doc, ok := catalog[norm]; ok {
		return &doc
	}
	return nil
}
