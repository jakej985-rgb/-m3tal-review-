package security

import (
	"strconv"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"
)

// credPermDiff builds a new-file diff for the rule, matching the review
// package's extraDiff helper so the moved cases keep their exact input.
func credPermDiff(file, body string) string {
	n := strings.Count(body, "\n")
	if !strings.HasSuffix(body, "\n") {
		n++
	}
	lines := strings.Split(body, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var b strings.Builder
	b.WriteString("diff --git a/" + file + " b/" + file + "\n")
	b.WriteString("new file mode 100644\n")
	b.WriteString("--- /dev/null\n")
	b.WriteString("+++ b/" + file + "\n")
	b.WriteString("@@ -0,0 +1," + strconv.Itoa(n) + " @@\n")
	for _, line := range lines {
		b.WriteString("+" + line + "\n")
	}
	return b.String()
}

func credPermFindings(t *testing.T, file, src string) []rulekit.Finding {
	t.Helper()
	return (CredentialFilePermRule{}).Check(credPermDiff(file, src))
}

// Credential files written with permissive/default permissions must flag.
func TestCredentialFilePermGo(t *testing.T) {
	src := `package auth

func (m *OAuthToken) SaveToken() error {
	data, _ := json.Marshal(m)
	return os.WriteFile(m.FilePath, data, 0644)
}

func WriteConfig(path string, data []byte) error {
	return os.WriteFile(path, data, 0600)
}
`
	diff := credPermDiff("auth/oauth.go", src)
	findings := (CredentialFilePermRule{}).Check(diff)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", findings)
	}
	if findings[0].Severity != "medium" {
		t.Fatalf("expected medium for explicit 0644, got %s", findings[0].Severity)
	}
}

func TestCredentialFilePermPython(t *testing.T) {
	src := `import os

def store_token(file_path, token):
    with open(file_path, encoding="utf8", mode="w") as f:
        json.dump(token, f)

def save_report(path, data):
    with open(path, "w") as f:
        f.write(data)
`
	diff := credPermDiff("auth/token.py", src)
	findings := (CredentialFilePermRule{}).Check(diff)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding (store_token only), got %+v", findings)
	}
}

func TestCredentialFilePermPythonUmaskAndChmod(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"conditional umask still flags", `def save_token(path, token, private_mode):
    if private_mode:
        os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"inline conditional umask still flags", `def save_token(path, token, private_mode):
    if private_mode: os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"umask in comment still flags", `def save_token(path, token):
    # os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"umask restored before write flags", `def save_token(path, token):
    old = os.umask(0o077)
    os.umask(old)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"unconditional restrictive umask suppresses", `def save_token(path, token):
    old = os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 0},
		{"multiline signature with umask suppresses", `def save_token(path,
               token):
    os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 0},
		{"multiline umask call suppresses", `def save_token(path, token):
    os.umask(
        0o077
    )
    with open(path, "w") as f:
        f.write(token)
`, 0},
		{"multiline conditional umask still flags", `def save_token(path, token, private_mode):
    if private_mode:
        os.umask(
            0o077
        )
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"header comment with conditional umask still flags", `def save_token(path, token, private_mode):  # store token
    if private_mode:
        os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"header comment with unconditional umask suppresses", `def save_token(path, token):  # store token
    os.umask(0o077)
    with open(path, "w") as f:
        f.write(token)
`, 0},
		{"permissive umask flags", `def save_token(path, token):
    os.umask(0o022)
    with open(path, "w") as f:
        f.write(token)
`, 1},
		{"pathlib chmod 0o600 suppresses", `def save_token(token_path, secret):
    token_path.write_text(secret)
    token_path.chmod(0o600)
`, 0},
		{"os.chmod 0o600 suppresses", `def save_token(token_path, secret):
    with open(token_path, "w") as f:
        f.write(secret)
    os.chmod(token_path, 0o600)
`, 0},
		{"pathlib chmod with S_IROTH flags", `def save_token(token_path, secret):
    token_path.write_text(secret)
    token_path.chmod(0o600 | stat.S_IROTH)
`, 1},
		{"os.chmod 0o644 flags", `def save_token(token_path, secret):
    with open(token_path, "w") as f:
        f.write(secret)
    os.chmod(token_path, 0o644)
`, 1},
		{"unrelated chmod does not suppress", `def save_token(token_path, cache_dir, secret):
    os.chmod(cache_dir, 0o700)
    with open(token_path, "w") as f:
        f.write(secret)
`, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := credPermFindings(t, "auth/token.py", tc.src)
			if len(got) != tc.want {
				t.Fatalf("expected %d findings, got %d: %+v", tc.want, len(got), got)
			}
		})
	}
}

func TestCredentialFilePermGoModes(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"0o644 flags", `package auth

func SaveToken(p string, d []byte) error {
	return os.WriteFile(p, d, 0o644)
}
`, 1},
		{"os.ModePerm flags", `package auth

func SaveToken(p string, d []byte) error {
	return os.WriteFile(p, d, os.ModePerm)
}
`, 1},
		{"masked ModePerm dir is private", `package auth

func SaveToken(dir string) error {
	return os.MkdirAll(dir, os.ModePerm&^0077)
}
`, 0},
		{"0o600 is private", `package auth

func SaveToken(p string, d []byte) error {
	return os.WriteFile(p, d, 0o600)
}
`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := credPermFindings(t, "auth/store.go", tc.src)
			if len(got) != tc.want {
				t.Fatalf("expected %d findings, got %d: %+v", tc.want, len(got), got)
			}
		})
	}
}
