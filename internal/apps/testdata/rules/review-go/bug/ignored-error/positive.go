package fixture

import "os"

func write() {
	_ = os.WriteFile("out.txt", []byte("x"), 0o644)
}
