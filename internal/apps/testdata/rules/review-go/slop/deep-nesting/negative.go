package fixture

func nested(a, b, c bool) {
	if a {
		if b {
			if c {
				println("flat enough")
			}
		}
	}
}
