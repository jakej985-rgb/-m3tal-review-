package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jakej985-rgb/m3tal-review/internal/git"
)

func installHook(force bool) error {
	workingDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}
	if err := git.Available(); err != nil {
		return err
	}
	repositoryRoot, err := git.RepositoryRoot(workingDir)
	if err != nil {
		return err
	}
	hooksDir, err := gitHooksPath(repositoryRoot)
	if err != nil {
		return err
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	content := "#!/bin/sh\n# Installed by m3tal-review\nm3tal-review review\n"
	if existing, err := os.ReadFile(hookPath); err == nil {
		if strings.Contains(string(existing), "m3tal-review") && !force {
			return fmt.Errorf("pre-commit hook already contains m3tal-review; use --force to replace it")
		}
		if !force {
			return fmt.Errorf("pre-commit hook already exists at %s; use --force to overwrite", displayText(hookPath))
		}
	}
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return fmt.Errorf("create hooks directory: %w", err)
	}
	if err := os.WriteFile(hookPath, []byte(content), 0755); err != nil {
		return fmt.Errorf("write pre-commit hook: %w", err)
	}
	fmt.Println("Installed pre-commit hook:", displayText(hookPath))
	return nil
}

// gitHooksPath resolves the hooks directory via git rev-parse.
func gitHooksPath(repositoryRoot string) (string, error) {
	// "git rev-parse --git-path hooks" handles worktrees and custom git dirs.
	output, err := runCommand(context.Background(), repositoryRoot, "git", "-c", "core.fsmonitor=false", "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("resolve git hooks path: %w", err)
	}
	hooks := strings.TrimSpace(string(output))
	if !filepath.IsAbs(hooks) {
		hooks = filepath.Join(repositoryRoot, hooks)
	}
	return hooks, nil
}
