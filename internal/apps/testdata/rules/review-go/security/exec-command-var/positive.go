package fixture

import "os/exec"

func run(name string) {
	_ = exec.Command(name)
}
