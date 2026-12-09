package fixture

import "net/http"

func fetch() {
	http.Get("https://example.test/status")
}
