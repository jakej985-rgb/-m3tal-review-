package security

import (
	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
	"strings"
	"testing"
)

// Modeled on M3tal-core api/plugins.go: chi param -> filepath.Join -> RemoveAll.
func TestTaintRuleCatchesChiParamFilesystemTraversal(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func UninstallPlugin(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	home, _ := os.UserHomeDir()
	userPluginDir := filepath.Join(home, ".config", "m3tal", "plugins", name)
	if err := os.RemoveAll(userPluginDir); err != nil {
		http.Error(w, err.Error(), 500)
	}
}
`
	findings := (TaintRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src))
	var taint []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" {
			taint = append(taint, f)
		}
	}
	if len(taint) == 0 {
		t.Fatalf("expected request-taint finding, got %+v", findings)
	}
	if taint[0].Severity != "high" {
		t.Fatalf("severity = %s; want high", taint[0].Severity)
	}
}

// Modeled on M3tal-core InstallPlugin: JSON body -> findPluginDeb -> sudo dpkg.
func TestTaintRuleCatchesBodyToExecChain(t *testing.T) {
	src := `package api

import (
	"encoding/json"
	"net/http"
	"os/exec"
)

type InstallRequest struct {
	Package string ` + "`json:\"package\"`" + `
	Mode    string ` + "`json:\"mode\"`" + `
}

func InstallPlugin(w http.ResponseWriter, r *http.Request) {
	var req InstallRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	target := req.Package
	debPath, _ := findPluginDeb(target)
	cmd := exec.Command("sudo", "dpkg", "-i", debPath)
	_ = cmd.Run()
}
`
	findings := (TaintRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src))
	var taint []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" && f.Severity == "high" {
			taint = append(taint, f)
		}
	}
	if len(taint) == 0 {
		t.Fatalf("expected request-taint finding for exec sink, got %+v", findings)
	}
}

func TestTaintRuleIgnoresUnrelatedSinks(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	_ = name
	if err := os.RemoveAll("/var/lib/fixed-plugin-dir"); err != nil {
		return
	}
}
`
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src)) {
		if f.Rule == "request-taint" {
			t.Fatalf("unexpected taint finding on literal path: %+v", f)
		}
	}
}

func TestTaintRuleIgnoresTaintedContentToFixedPath(t *testing.T) {
	src := `package api

import (
	"encoding/json"
	"net/http"
	"os"
)

func SaveSettings(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	data, _ := json.Marshal(req)
	if err := os.WriteFile("/etc/m3tal/settings.json", data, 0644); err != nil {
		return
	}
}
`
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/settings.go", src)) {
		if f.Rule == "request-taint" {
			t.Fatalf("request-controlled content to fixed path flagged: %+v", f)
		}
	}
}

func TestWildcardDefaultScopeCatchesStarFallback(t *testing.T) {
	src := `package state

func NormalizePermissions(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if validScope(s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}
`
	findings := (ScopeDefaultRule{}).Check(rulekit.UnifiedDiff("core/state/permissions.go", src))
	if len(findings) != 1 || findings[0].Rule != "wildcard-default-scope" || findings[0].Severity != "high" {
		t.Fatalf("findings = %+v; want one high wildcard-default-scope", findings)
	}
}

func TestWildcardDefaultScopeIgnoresRejectingNormalizer(t *testing.T) {
	src := `package state

func NormalizePermissions(scopes []string) ([]string, error) {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if !validScope(s) {
			return nil, ErrInvalidScope
		}
		out = append(out, s)
	}
	return out, nil
}
`
	for _, f := range (ScopeDefaultRule{}).Check(rulekit.UnifiedDiff("core/state/permissions.go", src)) {
		if f.Rule == "wildcard-default-scope" {
			t.Fatalf("unexpected wildcard-default-scope: %+v", f)
		}
	}
}

func TestPluginTrustCatchesAutoStartAndEnvCreds(t *testing.T) {
	src := `package plugins

import (
	"os/exec"
	"path/filepath"
)

type PluginSpec struct {
	Command string
}

func (m *Manager) DiscoverAndAutoStart() {
	for _, dir := range []string{"./plugins", filepath.Join(m.home, "plugins")} {
		_ = dir
	}
	spec := loadSpec()
	cmd := exec.Command(spec.Command)
	cmd.Env = append(os.Environ(), "M3TAL_API_KEY="+resolveCoreAPIKey(), "M3TAL_API_TOKEN="+resolveCoreAPIKey())
	_ = cmd.Start()
}
`
	findings := (PluginTrustRule{}).Check(rulekit.UnifiedDiff("pkg/plugins/host.go", src))
	var autoStart, envCred, cwdPath bool
	for _, f := range findings {
		if f.Rule != "plugin-trust" {
			continue
		}
		switch {
		case strings.Contains(f.Message, "auto-start"):
			autoStart = true
		case strings.Contains(f.Message, "Credential-bearing"):
			envCred = true
		case strings.Contains(f.Message, "working-directory-relative"):
			cwdPath = true
		}
	}
	if !autoStart || !envCred || !cwdPath {
		t.Fatalf("missing plugin-trust findings: autoStart=%v envCred=%v cwdPath=%v all=%+v", autoStart, envCred, cwdPath, findings)
	}
}

func TestPrivilegedExecCatchesSudoDpkgInHandler(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
)

func InstallPlugin(w http.ResponseWriter, r *http.Request) {
	debPath := findDeb(chi.URLParam(r, "pkg"))
	cmd := exec.Command("sudo", "dpkg", "-i", debPath)
	_ = cmd.Run()
}
`
	findings := (PrivilegedExecRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src))
	if len(findings) != 1 || findings[0].Severity != "high" {
		t.Fatalf("findings = %+v; want one high privileged-pkg-exec", findings)
	}
}

func TestPrivilegedExecSkipsNonHTTPFiles(t *testing.T) {
	src := `package main

import "os/exec"

func main() {
	cmd := exec.Command("sudo", "dpkg", "-i", "/fixed/path.deb")
	_ = cmd.Run()
}
`
	for _, f := range (PrivilegedExecRule{}).Check(rulekit.UnifiedDiff("cmd/tool/main.go", src)) {
		if f.Rule == "privileged-pkg-exec" {
			t.Fatalf("unexpected privileged-pkg-exec outside HTTP code: %+v", f)
		}
	}
}

func TestProcessKillCatchesRequestPID(t *testing.T) {
	src := `package api

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
)

func KillProcess(w http.ResponseWriter, r *http.Request) {
	pid, _ := strconv.Atoi(chi.URLParam(r, "pid"))
	proc, _ := findProcess(pid)
	_ = proc.Kill()
}
`
	findings := (ProcessKillRule{}).Check(rulekit.UnifiedDiff("api/handlers.go", src))
	if len(findings) != 1 || findings[0].Rule != "process-kill-abuse" {
		t.Fatalf("findings = %+v; want one process-kill-abuse", findings)
	}
}

func TestCredentialQueryCatchesTokenParam(t *testing.T) {
	src := `package api

import "net/http"

func Handler(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	_ = token
}
`
	findings := (CredentialQueryRule{}).Check(rulekit.UnifiedDiff("api/auth.go", src))
	if len(findings) != 1 || findings[0].Severity != "low" {
		t.Fatalf("findings = %+v; want one low credential-in-query", findings)
	}
}

func TestHardcodedCredentialIgnoresMemberAccessAndLockfiles(t *testing.T) {
	jsx := `export function KeyRow({ apiKey }) {
  const [isRevealed, setRevealed] = useState(false);
  return <span>{isRevealed ? apiKey.token : '•••'}</span>;
}
`
	for _, f := range []rulekit.Rule{SecurityRule{}} {
		for _, got := range f.Check(rulekit.UnifiedDiff("src/Settings.jsx", jsx)) {
			if got.Rule == "hardcoded-credential" {
				t.Fatalf("member access flagged: %+v", got)
			}
		}
	}
	lock := `{
  "node_modules/js-tokens": {
    "version": "4.0.0",
    "resolved": "https://registry.npmjs.org/js-tokens/-/js-tokens-4.0.0.tgz"
  }
}
`
	for _, got := range (SecurityRule{}).Check(rulekit.UnifiedDiff("package-lock.json", lock)) {
		if got.Rule == "hardcoded-credential" {
			t.Fatalf("lockfile package name flagged: %+v", got)
		}
	}
	// Real literal still flags.
	real := `const config = { api_key: "sk-live-abc123def456ghi789" };
`
	var flagged bool
	for _, got := range (SecurityRule{}).Check(rulekit.UnifiedDiff("src/config.js", real)) {
		if got.Rule == "hardcoded-credential" {
			flagged = true
		}
	}
	if !flagged {
		t.Fatal("literal api_key not flagged")
	}
}

func TestEntropyRuleSkipsGeneratedFiles(t *testing.T) {
	gosum := `github.com/foo/bar v1.2.3 h1:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08=
github.com/foo/bar v1.2.3/go.mod h1:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08=
`
	for _, got := range (EntropyRule{}).Check(rulekit.UnifiedDiff("go.sum", gosum)) {
		if got.Rule == "high-entropy-secret" {
			t.Fatalf("go.sum hash flagged: %+v", got)
		}
	}
}

// Two functions reusing the same identifier must not share taint: only the
// handler that derives debPath from request input may flag.
func TestTaintRuleScopesTaintPerFunction(t *testing.T) {
	src := `package api

import (
	"encoding/json"
	"net/http"
	"os/exec"
)

type Req struct {
	Package string ` + "`json:\"package\"`" + `
}

func InstallPlugin(w http.ResponseWriter, r *http.Request) {
	var req Req
	_ = json.NewDecoder(r.Body).Decode(&req)
	target := req.Package
	debPath, _ := findPluginDeb(target)
	cmd := exec.Command("sudo", "dpkg", "-i", debPath)
	_ = cmd.Run()
}

func DownloadPluginDeb(w http.ResponseWriter, r *http.Request) {
	debPath := "/var/cache/pkgs/tool.deb"
	http.ServeFile(w, r, debPath)
}
`
	findings := (TaintRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src))
	var taint []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" {
			taint = append(taint, f)
		}
	}
	if len(taint) != 1 {
		t.Fatalf("expected exactly 1 request-taint finding (InstallPlugin only), got %+v", taint)
	}
	if taint[0].Line > 20 {
		t.Fatalf("finding should be in InstallPlugin (exec.Command ~line 18), got line %d", taint[0].Line)
	}
}

// A sanitizer/validator call on the tainted identifier clears the flow.
func TestTaintRuleClearsSanitizedIdentifier(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func UninstallPlugin(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if _, err := sanitizePluginName(name); err != nil {
		http.Error(w, "bad name", 400)
		return
	}
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".config", "m3tal", "plugins", name)
	_ = os.RemoveAll(dir)
}
`
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/plugins.go", src)) {
		if f.Rule == "request-taint" {
			t.Fatalf("sanitized name still flagged: %+v", f)
		}
	}
}

// Transformer-style guards: assignment through filepath.Base stays clean.
func TestTaintRuleClearsTransformedIdentifier(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func ServeIcon(w http.ResponseWriter, r *http.Request) {
	raw := chi.URLParam(r, "file")
	name := filepath.Base(raw)
	_ = os.Remove(name)
}
`
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/icons.go", src)) {
		if f.Rule == "request-taint" {
			t.Fatalf("filepath.Base-transformed value flagged: %+v", f)
		}
	}
}

// Unguarded taint in a function that validates elsewhere downgrades to medium.
func TestTaintRuleDowngradesGuardedFunction(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if _, err := sanitizePluginName(name); err != nil {
		return
	}
	other := chi.URLParam(r, "other")
	_ = os.RemoveAll(filepath.Join("/tmp/x", other))
}
`
	var found *rulekit.Finding
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/x.go", src)) {
		if f.Rule == "request-taint" {
			cp := f
			found = &cp
		}
	}
	if found == nil {
		t.Fatal("expected request-taint finding for unguarded 'other'")
	}
	if found.Severity != "medium" || found.Confidence != "medium" {
		t.Fatalf("guarded-function finding = severity %s confidence %s; want medium/medium", found.Severity, found.Confidence)
	}
}

// Manifest-declared names are taint sources in manifest-parsing files.
func TestTaintRuleCatchesManifestNameToPath(t *testing.T) {
	src := `package plugins

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Spec struct {
	Name string ` + "`yaml:\"name\"`" + `
}

type Manifest struct {
	Spec Spec ` + "`yaml:\"spec\"`" + `
}

func LoadConfig(m *Manifest) {
	var m2 Manifest
	_ = yaml.Unmarshal([]byte(""), &m2)
	p := filepath.Join("/etc/plugins", m.Spec.Name, "config.json")
	_, _ = os.ReadFile(p)
}
`
	var found bool
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("pkg/plugins/host.go", src)) {
		if f.Rule == "request-taint" {
			found = true
		}
	}
	if !found {
		t.Fatal("manifest-declared name reaching path sink not flagged")
	}
}

// Env assignments with credential names flag even without os.Environ().
func TestPluginTrustCatchesEnvAssignWithoutEnviron(t *testing.T) {
	src := `package plugins

import "os/exec"

func start() {
	cmd := exec.Command("./plugin")
	cmd.Env = append(pluginBaseEnv(),
		"M3TAL_API_KEY="+coreKey,
		"M3TAL_API_TOKEN="+coreKey,
	)
	_ = cmd.Start()
}
`
	var envCred bool
	for _, f := range (PluginTrustRule{}).Check(rulekit.UnifiedDiff("pkg/plugins/host.go", src)) {
		if f.Rule == "plugin-trust" && strings.Contains(f.Message, "Credential-bearing") {
			envCred = true
		}
	}
	if !envCred {
		t.Fatal("credential env assignment without os.Environ() not flagged")
	}
}

// An assignment and a sink sharing a line (separated by ';') must propagate
// taint to the sink.
func TestTaintRuleSameLineAssignmentThenSink(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"
)

func Delete(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	path := filepath.Join("/var/data", name); _ = os.RemoveAll(path)
}
`
	var found bool
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/delete.go", src)) {
		if f.Rule == "request-taint" {
			found = true
		}
	}
	if !found {
		t.Fatal("same-line assignment followed by sink not flagged")
	}
}

// A sink gated by a validator in the same if-statement header is clean.
func TestTaintRuleSameLineValidatedSink(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
)

func Delete(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if err := validateName(name); err == nil { _ = os.Remove(name) }
}
`
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/delete.go", src)) {
		if f.Rule == "request-taint" {
			t.Fatalf("validated same-line sink flagged: %+v", f)
		}
	}
}

// A validator placed after the sink must not clean the earlier use.
func TestTaintRuleValidatorAfterSinkStillFlags(t *testing.T) {
	src := `package api

import (
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
)

func Delete(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	_ = os.RemoveAll(name)
	_ = validateName(name)
}
`
	var found bool
	for _, f := range (TaintRule{}).Check(rulekit.UnifiedDiff("api/delete.go", src)) {
		if f.Rule == "request-taint" {
			found = true
		}
	}
	if !found {
		t.Fatal("sink before validator not flagged")
	}
}

func TestPythonCrossFileTaintSQLInjection(t *testing.T) {
	routesSrc := `from flask import request
from app.db import db_query

def get_user():
    uid = request.args.get("id")
    db_query(uid)
`
	dbSrc := `import sqlite3

def db_query(user_id):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
`
	diff := rulekit.UnifiedDiff("app/routes.py", routesSrc) + rulekit.UnifiedDiff("app/db.py", dbSrc)

	rule := TaintRule{}
	findings := rule.Check(diff)

	var sqlFindings []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" && strings.Contains(f.Message, "SQL") {
			sqlFindings = append(sqlFindings, f)
		}
	}

	if len(sqlFindings) == 0 {
		t.Fatalf("expected cross-file SQL taint finding, got %+v", findings)
	}
	if sqlFindings[0].File != "app/db.py" {
		t.Errorf("expected finding in app/db.py, got %s", sqlFindings[0].File)
	}
}

func TestPythonCrossFileTaintShellExecution(t *testing.T) {
	serverSrc := `from worker import execute_worker

@app.post("/run")
def run_task(cmd):
    execute_worker(cmd)
`
	workerSrc := `import os

def execute_worker(command):
    os.system(command)
`
	diff := rulekit.UnifiedDiff("server.py", serverSrc) + rulekit.UnifiedDiff("worker.py", workerSrc)

	rule := TaintRule{}
	findings := rule.Check(diff)

	var shellFindings []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" && strings.Contains(f.Message, "shell") {
			shellFindings = append(shellFindings, f)
		}
	}

	if len(shellFindings) == 0 {
		t.Fatalf("expected cross-file shell taint finding, got %+v", findings)
	}
	if shellFindings[0].File != "worker.py" {
		t.Errorf("expected finding in worker.py, got %s", shellFindings[0].File)
	}
}

func TestTypeScriptCrossFileTaintSQLInjection(t *testing.T) {
	controllerSrc := `import { fetchUserData } from "../services/db";

export function handleUser(req, res) {
  const id = req.query.id;
  fetchUserData(id);
}
`
	dbSrc := `import { db } from "./client";

export function fetchUserData(userId: string) {
  db.query("SELECT * FROM users WHERE id = " + userId);
}
`
	diff := rulekit.UnifiedDiff("src/controllers/user.ts", controllerSrc) + rulekit.UnifiedDiff("src/services/db.ts", dbSrc)

	rule := TaintRule{}
	findings := rule.Check(diff)

	var sqlFindings []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" && strings.Contains(f.Message, "SQL") {
			sqlFindings = append(sqlFindings, f)
		}
	}

	if len(sqlFindings) == 0 {
		t.Fatalf("expected TypeScript cross-file SQL taint finding, got %+v", findings)
	}
	if sqlFindings[0].File != "src/services/db.ts" {
		t.Errorf("expected finding in src/services/db.ts, got %s", sqlFindings[0].File)
	}
}

func TestTypeScriptCrossFileTaintShellExecution(t *testing.T) {
	routeSrc := `import { runWorker } from "../../lib/worker";

export async function POST(req) {
  const cmd = req.body.command;
  runWorker(cmd);
}
`
	workerSrc := `import child_process from "child_process";

export function runWorker(taskCommand: string) {
  child_process.exec(taskCommand);
}
`
	diff := rulekit.UnifiedDiff("app/api/route.ts", routeSrc) + rulekit.UnifiedDiff("lib/worker.ts", workerSrc)

	rule := TaintRule{}
	findings := rule.Check(diff)

	var shellFindings []rulekit.Finding
	for _, f := range findings {
		if f.Rule == "request-taint" && strings.Contains(f.Message, "shell") {
			shellFindings = append(shellFindings, f)
		}
	}

	if len(shellFindings) == 0 {
		t.Fatalf("expected TypeScript cross-file shell taint finding, got %+v", findings)
	}
	if shellFindings[0].File != "lib/worker.ts" {
		t.Errorf("expected finding in lib/worker.ts, got %s", shellFindings[0].File)
	}
}
