package cli

import (
	"os"
	"strconv"

	"github.com/jakej985-rgb/m3tal-review/internal/dashboard"
	"github.com/jakej985-rgb/m3tal-review/internal/git"
)

func runDashboardCommand(commandArgs []string) error {
	port := 8080
	for i := 0; i < len(commandArgs); i++ {
		if commandArgs[i] == "--port" && i+1 < len(commandArgs) {
			if p, err := strconv.Atoi(commandArgs[i+1]); err == nil && p > 0 {
				port = p
			}
			i++
		}
	}
	workingDir, err := os.Getwd()
	if err != nil {
		return err
	}
	repoRoot, err := git.RepositoryRoot(workingDir)
	if err != nil {
		repoRoot = workingDir
	}
	return dashboard.StartDashboardServer(repoRoot, port)
}
