package fixture

import "net/http"

func fetch(target string) {
	http.Get(target)
}
