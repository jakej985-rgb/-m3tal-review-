package fixture

func closeAll(items []string) {
	for range items {
		defer println("done")
	}
}
