package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePRReviewOptions(t *testing.T) {
	args := []string{
		"--base", "origin/main",
		"--pr", "42",
		"--repo", "myorg/myrepo",
		"--interactive",
		"--post-gh",
		"--comment-only",
		"--output", "report.md",
		"--handle-comment", "@m3tal-review explain pipe-to-shell",
	}

	opts, err := parsePRReviewOptions(args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if opts.Base != "origin/main" {
		t.Errorf("expected origin/main, got %s", opts.Base)
	}
	if opts.PRNumber != 42 {
		t.Errorf("expected 42, got %d", opts.PRNumber)
	}
	if opts.Repo != "myorg/myrepo" {
		t.Errorf("expected myorg/myrepo, got %s", opts.Repo)
	}
	if !opts.Interactive {
		t.Errorf("expected Interactive to be true")
	}
	if !opts.PostGH {
		t.Errorf("expected PostGH to be true")
	}
	if !opts.CommentOnly {
		t.Errorf("expected CommentOnly to be true")
	}
	if opts.OutputFile != "report.md" {
		t.Errorf("expected report.md, got %s", opts.OutputFile)
	}
	if opts.HandleComment != "@m3tal-review explain pipe-to-shell" {
		t.Errorf("expected handle-comment body, got %s", opts.HandleComment)
	}
}

func TestInstallWorkflowCmd(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "m3tal-workflow-test-*")
	if err != nil {
		t.Fatalf("mkdir temp: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Initialize real git repo
	cmd := exec.Command("git", "init", tempDir)
	if err := cmd.Run(); err != nil {
		t.Fatalf("git init: %v", err)
	}

	origWd, _ := os.Getwd()
	_ = os.Chdir(tempDir)
	defer os.Chdir(origWd)

	// Run install workflow
	if err := runInstallWorkflow([]string{}); err != nil {
		t.Fatalf("runInstallWorkflow failed: %v", err)
	}

	workflowPath := filepath.Join(tempDir, ".github", "workflows", "m3tal-review.yml")
	content, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatalf("read workflow file: %v", err)
	}

	if !strings.Contains(string(content), "Pure-Code AI-Like Review") {
		t.Errorf("expected workflow content to contain Pure-Code AI-Like Review")
	}
	if !strings.Contains(string(content), "m3tal-review pr-review") {
		t.Errorf("expected workflow content to call m3tal-review pr-review")
	}

	// Test idempotency / force flag
	if err := runInstallWorkflow([]string{}); err == nil {
		t.Errorf("expected error when overwriting without --force")
	}
	if err := runInstallWorkflow([]string{"--force"}); err != nil {
		t.Errorf("expected success with --force: %v", err)
	}
}

func TestParsePRReviewOptionsSemanticAndApps(t *testing.T) {
	opts, err := parsePRReviewOptions([]string{"--pr=42", "--semantic", "--no-apps", "--post-gh"})
	if err != nil {
		t.Fatalf("parsePRReviewOptions failed: %v", err)
	}
	if opts.PRNumber != 42 || !opts.Semantic || !opts.NoApps || !opts.PostGH {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
	opts2, err := parsePRReviewOptions([]string{"--no-semantic"})
	if err != nil {
		t.Fatalf("parsePRReviewOptions --no-semantic failed: %v", err)
	}
	if !opts2.NoSemantic {
		t.Fatalf("expected NoSemantic=true, got %+v", opts2)
	}
}

func TestGetUnifiedDiffUsesMergeBase(t *testing.T) {
	repoDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	runGit("config", "user.name", "Tester")
	runGit("config", "user.email", "tester@example.com")

	if err := os.WriteFile(filepath.Join(repoDir, "shared.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "shared.txt")
	runGit("commit", "-m", "init")

	// Branch off main, then advance main with an unrelated file.
	runGit("checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repoDir, "feat.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "feat.go")
	runGit("commit", "-m", "feat commit")

	runGit("checkout", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "upstream.yml"), []byte("added-on-main: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "upstream.yml")
	runGit("commit", "-m", "main advance")

	runGit("checkout", "feat")
	diff, err := getUnifiedDiff(repoDir, "main")
	if err != nil {
		t.Fatalf("getUnifiedDiff failed: %v", err)
	}
	if !strings.Contains(diff, "feat.go") {
		t.Fatalf("expected feat.go in diff, got:\n%s", diff)
	}
	if strings.Contains(diff, "upstream.yml") {
		t.Fatalf("expected diff against merge-base to exclude upstream.yml from main, got:\n%s", diff)
	}
}

func TestIsSafeGitRefAndRejectsFlagLikeBaseRef(t *testing.T) {
	if isSafeGitRef("") || isSafeGitRef("--output=evil") || isSafeGitRef("-n") || isSafeGitRef("a..b") || isSafeGitRef("main branch") {
		t.Fatal("expected unsafe git refs to be rejected")
	}
	if !isSafeGitRef("main") || !isSafeGitRef("origin/release-1.0") || !isSafeGitRef("HEAD~1") {
		t.Fatal("expected standard git refs to be accepted")
	}
	if _, err := getUnifiedDiff(t.TempDir(), "--output=/tmp/should-fail"); err == nil {
		t.Fatal("expected getUnifiedDiff to reject flag-like baseRef")
	}
}
