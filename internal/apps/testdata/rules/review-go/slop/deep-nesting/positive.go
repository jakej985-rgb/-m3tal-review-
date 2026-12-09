package fixture

func nested(a, b, c, d bool) {
	if a {
		if b {
			if c {
				if d {
					println("deep")
				}
			}
		}
	}
}
