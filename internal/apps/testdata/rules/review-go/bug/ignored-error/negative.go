package fixture

import "os"

func write() error {
	return os.WriteFile("out.txt", []byte("x"), 0o644)
}
