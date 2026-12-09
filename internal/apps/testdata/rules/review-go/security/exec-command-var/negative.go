package fixture

import "os/exec"

func run() {
	_ = exec.Command("git", "status")
}
