package cli

import (
	"os"

	"github.com/jakej985-rgb/m3tal-review/internal/git"
	"github.com/jakej985-rgb/m3tal-review/internal/lsp"
)

func runLSPCommand() error {
	workingDir, err := os.Getwd()
	if err != nil {
		return err
	}
	repoRoot, _ := git.RepositoryRoot(workingDir)
	server := lsp.NewLSPServer(os.Stdin, os.Stdout, repoRoot, version)
	return server.Serve()
}
