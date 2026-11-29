package review

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func TestChiMissingRecoveryAcceptsCustomRecoverer(t *testing.T) {
	src := `package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func NewRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(apiMiddleware.Recoverer)
	return r
}
`
	for _, pack := range []FrameworkPack{ChiPack("")} {
		for _, rule := range pack.Rules {
			if rule.Name() != "chi-missing-recovery" {
				continue
			}
			for _, got := range rule.Check(rulekit.UnifiedDiff("api/server.go", src)) {
				t.Fatalf("custom Recoverer flagged: %+v", got)
			}
		}
	}
	bare := `package api

import "github.com/go-chi/chi/v5"

func NewRouter() chi.Router {
	return chi.NewRouter()
}
`
	var flagged bool
	for _, pack := range []FrameworkPack{ChiPack("")} {
		for _, rule := range pack.Rules {
			if rule.Name() == "chi-missing-recovery" && len(rule.Check(rulekit.UnifiedDiff("api/server.go", bare))) > 0 {
				flagged = true
			}
		}
	}
	if !flagged {
		t.Fatal("bare chi.NewRouter without Recoverer not flagged")
	}
}
