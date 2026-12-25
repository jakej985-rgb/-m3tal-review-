package security

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

func secretMaterialRule(t *testing.T) rulekit.Rule {
	t.Helper()
	for _, r := range ExtendedRules("") {
		if r.Name() == "secret-material" {
			return r
		}
	}
	t.Fatal("secret-material rule not found")
	return nil
}

func TestSecretMaterialFilter_LoopbackTestURLs(t *testing.T) {
	rule := secretMaterialRule(t)

	safeCases := []struct {
		name string
		file string
		body string
	}{
		{
			name: "docs postgres loopback test url",
			file: "docs/media-storage.md",
			body: "export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55432/infernal_test\n",
		},
		{
			name: "readme postgres loopback test url",
			file: "scripts/media-integration/README.md",
			body: "DB_URL=postgres://postgres:postgres@127.0.0.1:55432/infernal_test\n",
		},
		{
			name: "ts script loopback test url",
			file: "scripts/media-integration/apply_migrations.ts",
			body: `const dbUrl = "postgres://postgres:postgres@127.0.0.1:55432/infernal_test";` + "\n",
		},
		{
			name: "localhost test db with simple non-matching password",
			file: "scripts/setup.ts",
			body: `const url = "postgres://app:simplepass@localhost:5432/infernal_test";` + "\n",
		},
		{
			name: "plpgsql forbidden key name blocklist",
			file: "supabase/migrations/33_media_storage.sql",
			body: "v_forbidden text[] := ARRAY['aws_secret_access_key', 'secret_access_key', 'sk_live_'];\n",
		},
		{
			name: "aws doc test vector secret key",
			file: "docs/sigv4.md",
			body: `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"` + "\n",
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			if got := rule.Check(rulekit.UnifiedDiff(tc.file, tc.body)); len(got) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", tc.name, got)
			}
		})
	}

	unsafeCases := []struct {
		name string
		file string
		body string
	}{
		{
			name: "high entropy prod password on loopback",
			file: "config.ts",
			body: `const db = "postgres://admin:Pr0dS3cr3t!9xK2m@127.0.0.1:5432/prod";` + "\n",
		},
		{
			name: "non-loopback database url",
			file: "deploy.sh",
			body: "DATABASE_URL=postgres://admin:hunter2secret@db.internal:5432/app\n",
		},
		{
			name: "password containing at-sign on remote host",
			file: "config.go",
			body: `url := "https://user:Sup3rSecretP@ssw0rd@example.com/x"` + "\n",
		},
		{
			name: "real aws_secret_access_key assignment",
			file: "aws.env",
			body: `aws_secret_access_key = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="` + "\n",
		},
		{
			name: "real stripe live key",
			file: "pay.ts",
			body: `const key = "` + "sk_" + `live_51AbCdEfGhIjKlMnOpQrStUvWx";` + "\n",
		},
	}

	for _, tc := range unsafeCases {
		t.Run("unsafe/"+tc.name, func(t *testing.T) {
			if got := rule.Check(rulekit.UnifiedDiff(tc.file, tc.body)); len(got) == 0 {
				t.Fatalf("expected secret-material finding for %s, got 0", tc.name)
			}
		})
	}
}
