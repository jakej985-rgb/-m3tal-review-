package review

import (
	"strings"
	"testing"
)

func extraDiff(file, body string) string {
	return "diff --git a/" + file + " b/" + file + "\nnew file mode 100644\n--- /dev/null\n+++ b/" + file + "\n@@ -0,0 +1," + itoa(countLines(body)) + " @@\n" + prefixLines(body)
}

func countLines(s string) int {
	n := 0
	for _, c := range s {
		if c == '\n' {
			n++
		}
	}
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

func prefixLines(s string) string {
	out := ""
	for _, l := range splitLines(s) {
		out += "+" + l + "\n"
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '\n' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func rulesByName(t *testing.T, names ...string) []Rule {
	t.Helper()
	all := HeuristicRules("/tmp/nonexistent-root")
	var out []Rule
	for _, r := range all {
		for _, n := range names {
			if r.Name() == n {
				out = append(out, r)
			}
		}
	}
	if len(out) != len(names) {
		t.Fatalf("missing rules, got %d want %d", len(out), len(names))
	}
	return out
}

func hasFinding(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestExtraRulesDetections(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"ssrf", "main.go", "package main\nimport \"net/http\"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\thttp.Get(r.URL.Query().Get(\"u\"))\n}\n"},
		{"command-injection", "main.py", "import subprocess, os\ndef f():\n    subprocess.call(\"ls \" + os.environ[\"D\"], shell=True)\n"},
		{"open-redirect", "app.py", "from flask import redirect, request\n@app.route('/')\ndef i():\n    return redirect(request.args.get('next'))\n"},
		{"template-injection", "app.py", "from flask import render_template_string, request\ndef i():\n    return render_template_string(request.args.get('t'))\n"},
		{"prototype-pollution", "app.js", "function f(req, out) {\n  Object.assign(out, req.body)\n}\n"},
		{"archive-extraction", "app.py", "import zipfile\ndef f(z):\n    zipfile.ZipFile(z).extractall('/tmp/x')\n"},
		{"xxe", "Parser.java", "class P {\n  void f() throws Exception {\n    javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder();\n  }\n}\n"},
		{"jwt-misuse", "auth.py", "import jwt\ndef f(t):\n    return jwt.decode(t, key, algorithms=['none'])\n"},
		{"hardcoded-session-secret", "config.go", "package main\nconst JWT_SECRET = \"supersecretvalue123\"\n"},
		{"tls-verification", "main.js", "const https = require('https');\nconst opts = { rejectUnauthorized: false };\n"},
		{"timing-unsafe-compare", "auth.py", "def f(password, expected_password):\n    return password == expected_password\n"},
		{"insecure-randomness", "main.js", "function t() {\n  return Math.random()\n}\n"},
		{"web-storage-secrets", "app.js", "function f(t) {\n  localStorage.setItem('auth_token', t)\n}\n"},
		{"postmessage-origin", "app.js", "window.addEventListener('message', function(e) { console.log(e.data) })\n"},
		{"xss-extra-sinks", "app.js", "function f(el, html) {\n  el.insertAdjacentHTML('beforeend', html)\n}\n"},
		{"unpinned-action", ".github/workflows/ci.yml", "name: ci\non: push\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n"},
		{"pull-request-target", ".github/workflows/ci.yml", "on:\n  pull_request_target:\njobs:\n  x:\n    runs-on: ubuntu-latest\n"},
		{"actions-script-injection", ".github/workflows/ci.yml", "on: push\njobs:\n  x:\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"},
		{"pipe-to-shell", "install.sh", "#!/bin/sh\ncurl -fsSL https://x.test/i.sh | sh\n"},
		{"container-privilege", "docker-compose.yml", "services:\n  app:\n    privileged: true\n"},
		{"dockerfile-remote-add", "Dockerfile", "FROM alpine:3.19\nADD https://x.test/a.tar /a\n"},
		{"deserialization-gadgets", "Parser.java", "class P {\n  void f(String s) throws Exception {\n    Object o = new XMLDecoder(new ByteArrayInputStream(s.getBytes())).readObject();\n  }\n}\n"},
		{"secret-material", "deploy.sh", "DATABASE_URL=postgres://admin:hunter2secret@db.internal:5432/app\n"},
		{"weak-encoding-crypto", "crypt.py", "import base64\ndef f(d):\n    return base64.b64encode(d)\n"},
		{"websocket-origin", "ws.go", "package main\nfunc h(c *websocket.Conn) {\n\tupgrader.CheckOrigin = func(r *http.Request) bool { return true }\n}\n"},
		{"dockerfile-user", "Dockerfile", "FROM alpine:3.19\nUSER root\nCMD [\"sh\"]\n"},
		{"js-common-mistakes", "app.js", "function f(o) {\n  for (k in o) { console.log(k) }\n  return parseInt(o.n)\n}\n"},
		{"dynamic-code-loading", "loader.py", "import importlib\ndef f(name):\n    return importlib.import_module(name)\n"},
		{"log-injection", "app.py", "import logging, request\ndef f():\n    logging.info('got ' + request.args.get('q'))\n"},
		{"nosql-injection", "app.js", "db.users.find({ name: req.query.name, $where: '1==1' })\n"},
		{"graphql-injection", "q.js", "const q = gql`query { user(id: ${uid}) { name } }`\n"},
		{"email-header-injection", "mail.py", "def f(to):\n    msg['Subject'] = 'Hi ' + request.args.get('n')\n"},
		{"unbounded-read", "main.go", "package main\nimport \"io\"\nfunc f(r io.Reader) []byte {\n\tb, _ := io.ReadAll(r)\n\treturn b\n}\n"},
		// client-timeouts moved to ClientTimeoutRule (see plugin_rpc_taint_test.go).
		{"rust-unsafe", "lib.rs", "fn f(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestSecretFileRule(t *testing.T) {
	diff := extraDiff("config/.env.production", "SECRET=abc\n")
	r := rulesByName(t, "secret-file")[0]
	if !hasFinding(r.Check(diff), "secret-file") {
		t.Fatal("secret-file did not flag .env.production")
	}
	diff2 := extraDiff("main.go", "package main\n")
	if hasFinding(r.Check(diff2), "secret-file") {
		t.Fatal("secret-file flagged normal file")
	}
}

func TestUnpinnedActionSkipsSHA(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	diff := extraDiff(".github/workflows/ci.yml", "on: push\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@"+sha+"\n")
	r := rulesByName(t, "unpinned-action")[0]
	if hasFinding(r.Check(diff), "unpinned-action") {
		t.Fatal("pinned SHA action flagged")
	}
}

func TestMissingTimeoutAndEnvPassthrough(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"missing-timeout", "app.py", "import requests\ndef f(u):\n    return requests.get(u)\n"},
		{"missing-timeout", "main.go", "package main\nimport \"net/http\"\nfunc s() {\n\thttp.ListenAndServeTLS(\":443\", \"c\", \"k\", nil)\n}\n"},
		{"env-passthrough", "main.go", "package main\nimport \"os/exec\"\nfunc f() {\n\tcmd := exec.Command(\"ls\")\n\tcmd.Env = os.Environ()\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestUnstagedReadyDetectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"xss-extra-sinks", "app.js", "function f(h) {\n  document.write(h)\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestWave7Detectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"unsafe-c-functions", "util.c", "#include <stdio.h>\nvoid f(char *p) {\n    char b[16];\n    strcpy(b, p);\n}\n"},
		{"iac-exposure", "main.tf", "resource \"aws_security_group\" \"x\" {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"},
		{"postmessage-origin", "app.js", "window.postMessage(data, '*')\n"},
		{"dynamic-code-loading", "app.php", "<?php\ncall_user_func($_GET['fn']);\n"},
		{"secret-material", "keys.txt", "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestWave8Detectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"weak-crypto-params", "h.py", "import hashlib\ndef f(d):\n    return hashlib.md5(d).hexdigest()\n"},
		{"jwt-misuse", "auth.py", "import jwt\ndef f(t):\n    return jwt.decode(t, key, options={\"verify_signature\": False})\n"},
		{"deserialization-gadgets", "P.java", "class P {\n  void f(String s) {\n    XStream xs = new XStream();\n  }\n}\n"},
		{"secret-material", "k.txt", "sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaa\n"},
		{"tls-verification", "c.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nctx.check_hostname = False\n"},
		{"bind-all-interfaces", "srv.go", "package main\nimport \"net\"\nfunc f() {\n\tnet.Listen(\"tcp\", \":8080\")\n}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestWave910Detectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"unsafe-code", "link.go", "package main\nimport _ \"unsafe\"\n//go:linkname nanotime runtime.nanotime\nfunc nanotime() int64\n"},
		{"unsafe-code", "n.py", "import ctypes\ndef f(p):\n    return ctypes.string_at(p)\n"},
		{"cleartext-websocket", "app.js", "const ws = new WebSocket(\"ws://example.com/socket\")\n"},
		{"secret-material", "k.txt", "dop_v1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"},
		{"container-privilege", "deploy.yml", "securityContext:\n  runAsUser: 0\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestPhaseADetectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"xss-extra-sinks", "v.go", "package main\nimport \"html/template\"\nfunc f() template.HTML {\n\treturn template.HTML(\"<b>\")\n}\n"},
		{"xss-extra-sinks", "v.blade.php", "<div>{!! $userInput !!}</div>\n"},
		{"template-injection", "v.php", "<?php\n$tpl->render($_GET['page']);\n"},
		{"email-header-injection", "m.py", "import smtplib, request\ndef f():\n    smtplib.SMTP('h').sendmail('a@b.c', request.args.get('t'), 'x')\n"},
		{"secret-material", ".netrc", "machine example.com login deploy password hunter2abc\n"},
		{"terraform-secret", "main.tf", "resource \"aws_db_instance\" \"db\" {\n  password = \"Sup3rSecretValue\"\n}\n"},
		{"k8s-committed-secret", "sec.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: creds\ndata:\n  password: aHVudGVyMg==\n"},
		{"tls-verification", "c.go", "package main\nimport \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS10}\n"},
		{"pipe-to-shell", "fetch.sh", "#!/bin/sh\ncurl -k https://x.test/i.sh | sh\n"},
		{"cookie-flags", "app.py", "def f(r):\n    r.set_cookie('session', t, remember=True)\n"},
		{"sensitive-data-logging", "main.go", "package main\nimport \"log\"\nfunc f(t string) {\n\tlog.Printf(\"token=%s\", t)\n}\n"},
		{"insecure-protocol", "cfg.py", "URL = \"ftp://files.example.com/pub\"\n"},
		{"injection-other", "h.php", "<?php\nheader('Location: ' . $_GET['next']);\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestSpreadsheetFormulaInjection(t *testing.T) {
	cases := []struct {
		file string
		body string
	}{
		{"export.py", "import csv, request\ndef f():\n    w = csv.writer(r)\n    w.writerow([request.args.get('name')])\n"},
		{"export.js", "const out = csvStringify(rows.map(r => req.query.name))\n"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, "spreadsheet-formula-injection") {
				if !hasFinding(r.Check(diff), "spreadsheet-formula-injection") {
					t.Errorf("rule did not fire on %s", tc.file)
				}
			}
		})
	}
}

func TestPhaseBDetectors(t *testing.T) {
	cases := []struct {
		rule string
		file string
		body string
	}{
		{"dynamic-code-loading", "d.go", "package main\nimport \"net/http\"\nfunc f(w http.ResponseWriter, r *http.Request) {\n\t_ = r.FormValue(\"x\")\n\tm := reflect.ValueOf(1).MethodByName(r.FormValue(\"m\"))\n\t_ = m\n}\n"},
		{"unsafe-code", "s.go", "package main\nimport \"syscall\"\nfunc f() {\n\tsyscall.Exec(\"/bin/sh\", nil, nil)\n}\n"},
		{"unsafe-code", "t.py", "import tempfile\ndef f():\n    return tempfile.mktemp()\n"},
		{"injection-other", "p.py", "import os, request\ndef f():\n    os.chmod(request.args[\"f\"], 0o777)\n"},
		{"dynamic-code-loading", "r.js", "const re = new RegExp(req.query.pattern)\n"},
		{"dynamic-code-loading", "P.java", "class P {\n  void f() {\n    new ProcessImpl(new String[]{\"cmd\"});\n  }\n}\n"},
		{"container-privilege", "pod.yml", "spec:\n  hostPath:\n    path: /etc\n  serviceAccountName: default\n"},
		{"iac-exposure", "iam.tf", "resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({\n    Action = \"*\"\n  })\n}\n"},
		{"ci-secret-exposure", ".github/workflows/reusable.yml", "jobs:\n  call:\n    uses: org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n"},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.body)
			for _, r := range rulesByName(t, tc.rule) {
				if !hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("rule %s did not fire on %s", tc.rule, tc.file)
				}
			}
		})
	}
}

func TestPhase1PairedPositiveNegativeFixtures(t *testing.T) {
	type fixtureCase struct {
		rule     string
		file     string
		positive string // must trigger rule
		negative string // must NOT trigger rule
	}

	cases := []fixtureCase{
		{
			rule:     "secret-file",
			file:     ".env",
			positive: "DB_PASS=production123\n",
			negative: "# normal file content",
		},
		{
			rule:     "websocket-origin",
			file:     "ws.go",
			positive: "package main\nimport \"net/http\"\nfunc h() {\n\tupgrader.CheckOrigin = func(r *http.Request) bool { return true }\n}\n",
			negative: "package main\nimport \"net/http\"\nfunc h() {\n\tupgrader.CheckOrigin = func(r *http.Request) bool { return allowedHosts[r.Header.Get(\"Origin\")] }\n}\n",
		},
		{
			rule:     "websocket-origin",
			file:     "server.js",
			positive: "const io = require('socket.io')(server, { cors: { origin: '*' } });\n",
			negative: "const io = require('socket.io')(server, { cors: { origin: ['https://example.com'] } });\n",
		},
		{
			rule:     "websocket-origin",
			file:     "app.py",
			positive: "class SocketHandler(websocket.WebSocketHandler):\n    def check_origin(self, origin):\n        return True\n",
			negative: "class SocketHandler(websocket.WebSocketHandler):\n    def check_origin(self, origin):\n        return origin == 'https://trusted.domain'\n",
		},
		{
			rule:     "timing-unsafe-compare",
			file:     "auth.go",
			positive: "package auth\nfunc Verify(token, expectedToken string) bool {\n\treturn token == expectedToken\n}\n",
			negative: "package auth\nimport \"crypto/subtle\"\nfunc Verify(token, expectedToken string) bool {\n\treturn subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) == 1\n}\n",
		},
		{
			rule:     "timing-unsafe-compare",
			file:     "auth.py",
			positive: "def verify_api_key(api_key, expected_key):\n    return api_key == expected_key\n",
			negative: "import hmac\ndef verify_api_key(api_key, expected_key):\n    return hmac.compare_digest(api_key, expected_key)\n",
		},
		{
			rule:     "timing-unsafe-compare",
			file:     "auth.js",
			positive: "function verifySecret(secret, expectedSecret) {\n  return secret === expectedSecret;\n}\n",
			negative: "const crypto = require('crypto');\nfunction verifySecret(secret, expectedSecret) {\n  return crypto.timingSafeEqual(Buffer.from(secret), Buffer.from(expectedSecret));\n}\n",
		},
		{
			rule:     "web-storage-secrets",
			file:     "storage.js",
			positive: "function saveAuth(authToken) {\n  localStorage.setItem('auth_token', authToken);\n}\n",
			negative: "function saveTheme(theme) {\n  localStorage.setItem('theme-key', theme);\n  sessionStorage.setItem('sidebar_collapsed', 'true');\n}\n",
		},
		{
			rule:     "query-token-exposure",
			file:     "client.js",
			positive: "const ws = new WebSocket('wss://api.example.com/stream?token=synthetic_token_123456');\n",
			negative: "const ws = new WebSocket('wss://api.example.com/stream?ticket=single_use_ticket_nonce');\n",
		},
		{
			rule:     "plaintext-secret-storage",
			file:     "schema.sql",
			positive: "CREATE TABLE api_clients (\n  id INT PRIMARY KEY,\n  api_key VARCHAR(255) NOT NULL\n);\n",
			negative: "CREATE TABLE api_clients (\n  id INT PRIMARY KEY,\n  api_key_hash VARCHAR(64) NOT NULL,\n  salt VARCHAR(32) NOT NULL\n);\n",
		},
		{
			rule:     "actions-credential-url",
			file:     ".github/workflows/sync.yml",
			positive: "name: Sync\non: push\njobs:\n  run:\n    steps:\n      - run: git clone https://${{ secrets.PAT }}@github.com/org/repo.git\n",
			negative: "name: Sync\non: push\njobs:\n  run:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          token: ${{ secrets.PAT }}\n",
		},
		{
			rule:     "workflow-force-push",
			file:     ".github/workflows/deploy.yml",
			positive: "name: Deploy\non: push\njobs:\n  deploy:\n    steps:\n      - run: git push --force origin production\n",
			negative: "name: Deploy\non: push\njobs:\n  deploy:\n    steps:\n      - run: git push origin production\n",
		},
		{
			rule:     "privileged-service-execution",
			file:     "daemon.service",
			positive: "[Service]\nUser=root\nCapabilityBoundingSet=CAP_SYS_ADMIN\n",
			negative: "[Service]\nUser=appdaemon\nDynamicUser=yes\nProtectSystem=strict\nProtectHome=true\n",
		},
		{
			rule:     "shell-script-safety",
			file:     "deploy.sh",
			positive: "#!/bin/bash\nrm -rf $TARGET_DIR\neval $USER_INPUT\n",
			negative: "#!/bin/bash\nset -euo pipefail\nrm -rf \"${TARGET_DIR}\"\ntmpfile=$(mktemp)\n",
		},
	}

	for _, tc := range cases {
		t.Run("positive/"+tc.rule+"/"+tc.file, func(t *testing.T) {
			diff := extraDiff(tc.file, tc.positive)
			ruleList := rulesByName(t, tc.rule)
			if len(ruleList) == 0 {
				t.Fatalf("rule %q not found", tc.rule)
			}
			found := false
			for _, r := range ruleList {
				if hasFinding(r.Check(diff), tc.rule) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected rule %q to fire on positive fixture in %s", tc.rule, tc.file)
			}
		})

		t.Run("negative/"+tc.rule+"/"+tc.file, func(t *testing.T) {
			file := tc.file
			if tc.rule == "secret-file" {
				file = ".env.example" // safe template naming convention
			}
			diff := extraDiff(file, tc.negative)
			ruleList := rulesByName(t, tc.rule)
			if len(ruleList) == 0 {
				t.Fatalf("rule %q not found", tc.rule)
			}
			for _, r := range ruleList {
				if hasFinding(r.Check(diff), tc.rule) {
					t.Errorf("expected rule %q NOT to fire on negative fixture in %s", tc.rule, file)
				}
			}
		})
	}
}

func TestUnpinnedActionDistinctSignatures(t *testing.T) {
	r := rulesByName(t, "unpinned-action")[0]
	content := "name: ci\non: push\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5\n      - uses: softprops/action-gh-release@v2\n"
	findings := r.Check(extraDiff(".github/workflows/ci.yml", content))
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings for 3 unpinned uses, got %d: %+v", len(findings), findings)
	}
	sigs := map[string]bool{}
	for _, f := range findings {
		if f.Signature == "" {
			t.Fatalf("expected signature from match, got empty: %+v", f)
		}
		sigs[f.Signature] = true
	}
	if len(sigs) != 3 {
		t.Fatalf("expected 3 distinct signatures, got %v", sigs)
	}
}

func TestNewRulesDetections(t *testing.T) {
	t.Run("hardcoded-ip-address", func(t *testing.T) {
		r := rulesByName(t, "hardcoded-ip-address")[0]
		pos := "package main\nconst API = \"http://198.51.100.42:8080/v1\"\n"
		if !hasFinding(r.Check(extraDiff("main.go", pos)), "hardcoded-ip-address") {
			t.Errorf("expected hardcoded-ip-address to flag public IP")
		}
		neg := "package main\nconst Local = \"http://127.0.0.1:8080/v1\"\nconst Zero = \"0.0.0.0:8080\"\n"
		if hasFinding(r.Check(extraDiff("main.go", neg)), "hardcoded-ip-address") {
			t.Errorf("expected hardcoded-ip-address to ignore localhost / 0.0.0.0")
		}
	})

	t.Run("missing-error-wrap", func(t *testing.T) {
		r := rulesByName(t, "missing-error-wrap")[0]
		pos := "package main\nimport \"fmt\"\nfunc f(err error) error {\n\treturn fmt.Errorf(\"failed: %v\", err)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", pos)), "missing-error-wrap") {
			t.Errorf("expected missing-error-wrap to flag fmt.Errorf with %%v")
		}
		neg := "package main\nimport \"fmt\"\nfunc f(err error) error {\n\treturn fmt.Errorf(\"failed: %w\", err)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", neg)), "missing-error-wrap") {
			t.Errorf("expected missing-error-wrap to accept %%w")
		}
		negWithOtherFormats := "package main\nimport \"fmt\"\nfunc f(dir string, err error) error {\n\treturn fmt.Errorf(\"cannot create directory %s: %w\", dir, err)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", negWithOtherFormats)), "missing-error-wrap") {
			t.Errorf("expected missing-error-wrap to accept %%w even when %%s is present in format string")
		}
	})

	t.Run("missing-timeout-refinements", func(t *testing.T) {
		r := rulesByName(t, "missing-timeout")[0]
		pos := "import requests\ndef f(u):\n    return requests.get(u)\n"
		if !hasFinding(r.Check(extraDiff("app.py", pos)), "missing-timeout") {
			t.Errorf("expected missing-timeout to flag requests.get without timeout")
		}
		neg1 := "import requests\ndef f(u):\n    return requests.get(u, headers=h, timeout=6)\n"
		if hasFinding(r.Check(extraDiff("app.py", neg1)), "missing-timeout") {
			t.Errorf("expected missing-timeout to ignore requests.get with timeout=6")
		}
		neg2 := "import requests\ndef f(u):\n    return requests.get(\n        u,\n        headers=h,\n        timeout=10,\n    )\n"
		if hasFinding(r.Check(extraDiff("app.py", neg2)), "missing-timeout") {
			t.Errorf("expected missing-timeout to ignore multiline requests.get with timeout=10")
		}
		neg3 := "import requests\ndef f(u):\n    return requests.get(u, headers=get_headers(), timeout=5)\n"
		if hasFinding(r.Check(extraDiff("app.py", neg3)), "missing-timeout") {
			t.Errorf("expected missing-timeout to ignore nested call with timeout=5")
		}
	})

	t.Run("test-suite-exclusion", func(t *testing.T) {
		r := rulesByName(t, "xxe")[0]
		code := "import xml.etree.ElementTree as ET\nroot = ET.fromstring(data)\n"
		if !hasFinding(r.Check(extraDiff("parser.py", code)), "xxe") {
			t.Errorf("expected xxe to flag production file parser.py")
		}
		for _, testFile := range []string{"tests/test_fuzz.py", "test_parser.py", "parser_test.py", "tests/data/sample.py"} {
			if hasFinding(r.Check(extraDiff(testFile, code)), "xxe") {
				t.Errorf("expected xxe to ignore test file %s", testFile)
			}
		}
	})

	t.Run("goroutine-leak-candidate", func(t *testing.T) {
		r := rulesByName(t, "goroutine-leak-candidate")[0]
		pos := "package main\nfunc f() {\n\tgo func() {\n\t\tdoWork()\n\t}()\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", pos)), "goroutine-leak-candidate") {
			t.Errorf("expected goroutine-leak-candidate to flag uncoordinated goroutine")
		}
		neg := "package main\nfunc f(ctx context.Context) {\n\tgo func() {\n\t\tselect {\n\t\tcase <-ctx.Done():\n\t\t\treturn\n\t\t}\n\t}()\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", neg)), "goroutine-leak-candidate") {
			t.Errorf("expected goroutine-leak-candidate to ignore goroutine with context Done")
		}
	})

	t.Run("js-common-mistakes-async", func(t *testing.T) {
		r := rulesByName(t, "js-common-mistakes")[0]
		forEachCode := "items.forEach(async (item) => {\n  await process(item);\n});\n"
		if !hasFinding(r.Check(extraDiff("service.ts", forEachCode)), "js-common-mistakes") {
			t.Errorf("expected js-common-mistakes to flag forEach(async ...)")
		}

		useEffectCode := "useEffect(async () => {\n  const data = await fetchData();\n  setData(data);\n}, []);\n"
		if !hasFinding(r.Check(extraDiff("component.tsx", useEffectCode)), "js-common-mistakes") {
			t.Errorf("expected js-common-mistakes to flag useEffect(async ...)")
		}
	})

	t.Run("dns-rebinding-ssrf", func(t *testing.T) {
		r := rulesByName(t, "dns-rebinding-ssrf")[0]
		// Vulnerable: net.ParseIP hostname check where nil can bypass
		code := "package main\nfunc f(u *url.URL) {\n\tip := net.ParseIP(u.Hostname())\n\tif ip != nil && ip.IsLoopback() {\n\t\treturn\n\t}\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", code)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag naive net.ParseIP check on Hostname")
		}

		// Safe: ip == nil is explicitly checked and returns error
		safeCode := "package main\nfunc f(u *url.URL) error {\n\tip := net.ParseIP(u.Hostname())\n\tif ip == nil {\n\t\treturn errors.New(\"invalid ip\")\n\t}\n\tif ip.IsLoopback() {\n\t\treturn errors.New(\"loopback\")\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore safe ip == nil guard")
		}

		// Safe: comment mentioning net.ParseIP must not flag
		commentCode := "package main\n// net.ParseIP(u.Hostname()) and ip.IsLoopback() in comment\nfunc f() {}\n"
		if hasFinding(r.Check(extraDiff("main.go", commentCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore comment")
		}

		// Vulnerable: hostname stored in local variable before net.ParseIP
		hostVarCode := "package main\nfunc f(targetURL *url.URL) error {\n\thost := targetURL.Hostname()\n\tip := net.ParseIP(host)\n\tif ip.IsLoopback() || ip.IsPrivate() {\n\t\treturn errors.New(\"private\")\n\t}\n\treturn nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", hostVarCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag hostname stored in variable before net.ParseIP")
		}

		// Safe: hostname logged, but unrelated proxy IP parsed
		unrelatedCode := "package main\nfunc f(targetURL *url.URL, proxyIP string) error {\n\t_ = targetURL.Hostname()\n\tip := net.ParseIP(proxyIP)\n\tif ip.IsLoopback() || ip.IsPrivate() {\n\t\treturn errors.New(\"private\")\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", unrelatedCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore unrelated net.ParseIP on proxyIP")
		}

		// Vulnerable: inline net.ParseIP(targetURL.Hostname()).IsPrivate() without nil check
		inlineParseCode := "package main\nfunc f(targetURL *url.URL) error {\n\tif net.ParseIP(targetURL.Hostname()).IsPrivate() {\n\t\treturn errors.New(\"private\")\n\t}\n\treturn nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", inlineParseCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag inline net.ParseIP(targetURL.Hostname()) without nil check")
		}

		// Safe: allowlist predicate returning net.ParseIP(u.Hostname()).IsLoopback()
		returnLoopbackCode := "package main\nfunc isLocal(targetURL *url.URL) bool {\n\treturn net.ParseIP(targetURL.Hostname()).IsLoopback()\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", returnLoopbackCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore allowlist return predicate net.ParseIP(targetURL.Hostname()).IsLoopback()")
		}

		// Safe: negated allowlist check if !net.ParseIP(u.Hostname()).IsLoopback() { return errors.New("must be local") }
		negatedLoopbackCode := "package main\nfunc f(targetURL *url.URL) error {\n\tif !net.ParseIP(targetURL.Hostname()).IsLoopback() {\n\t\treturn errors.New(\"must be loopback\")\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", negatedLoopbackCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore negated allowlist check")
		}

		// Safe: allowlist check with positive if guard returning nil (accepts only on loopback)
		positiveAllowCode := "package main\nfunc f(targetURL *url.URL) error {\n\tif net.ParseIP(targetURL.Hostname()).IsLoopback() {\n\t\treturn nil\n\t}\n\treturn errors.New(\"must be loopback\")\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", positiveAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to ignore positive allowlist guard that returns nil on true")
		}

		// Vulnerable: error return inside private check is rejection, not allowlist
		errorReturnRejectionCode := "package main\nfunc f(targetURL *url.URL) (*url.URL, error) {\n\tif net.ParseIP(targetURL.Hostname()).IsPrivate() {\n\t\treturn nil, fmt.Errorf(\"private IP forbidden\")\n\t}\n\treturn targetURL, nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", errorReturnRejectionCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag private IP rejection that returns nil, error")
		}

		// Vulnerable: unrelated equality comparison in guard does not negate IP check
		unrelatedComparisonCode := "package main\nfunc f(targetURL *url.URL, allowPrivate bool) error {\n\tif net.ParseIP(targetURL.Hostname()).IsPrivate() && allowPrivate == false {\n\t\treturn errors.New(\"private\")\n\t}\n\treturn nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedComparisonCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag private check with unrelated == false comparison")
		}

		// Vulnerable: positive branch success does not protect unchecked fallthrough
		proxySuccessCode := "package main\nfunc f(targetURL *url.URL, proxyURL *url.URL) (*url.URL, error) {\n\tif net.ParseIP(targetURL.Hostname()).IsPrivate() {\n\t\treturn proxyURL, nil\n\t}\n\treturn targetURL, nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", proxySuccessCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag positive branch returning success with unchecked fallthrough")
		}

		// Safe: parenthesized IP predicate comparison to false
		parenthesizedAllowCode := "package main\nfunc f(targetURL *url.URL) error {\n\tif (net.ParseIP(targetURL.Hostname()).IsLoopback()) == false {\n\t\treturn errors.New(\"must be loopback\")\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", parenthesizedAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to recognize parenthesized IP comparison to false")
		}

		parenthesizedVarAllowCode := "package main\nfunc f(targetURL *url.URL) error {\n\tip := net.ParseIP(targetURL.Hostname())\n\tif (ip.IsLoopback()) == false {\n\t\treturn errors.New(\"must be loopback\")\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", parenthesizedVarAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to recognize parenthesized var IP comparison to false")
		}

		// Vulnerable: unrelated IP comparison to false does not protect target IP
		unrelatedIPNegationCode := "package main\nfunc f(targetURL *url.URL, proxyIP net.IP) error {\n\tip := net.ParseIP(targetURL.Hostname())\n\tif ip.IsPrivate() && (proxyIP.IsLoopback()) == false {\n\t\treturn errors.New(\"private\")\n\t}\n\treturn nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedIPNegationCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag hostname check when negation is on an unrelated IP variable")
		}

		// Safe: combined return IP allowlist
		combinedReturnAllowCode := "package main\nfunc isAllowed(targetURL *url.URL) bool {\n\tip := net.ParseIP(targetURL.Hostname())\n\treturn ip.IsLoopback() || ip.IsPrivate()\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", combinedReturnAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to recognize combined IP allowlist in return statement")
		}

		// Vulnerable: private-IP rejection returning sentinel error with unchecked fallthrough
		sentinelErrorAllowCode := "package main\nvar ErrInvalidHost = errors.New(\"invalid host\")\nfunc validate(targetURL *url.URL) (*url.URL, error) {\n\tif net.ParseIP(targetURL.Hostname()).IsPrivate() {\n\t\treturn nil, ErrInvalidHost\n\t}\n\treturn targetURL, nil\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", sentinelErrorAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to flag private-IP block when rejection returns ErrInvalidHost and fallthrough succeeds")
		}

		// Safe: sentinel error return in allowlist
		sentinelSafeAllowCode := "package main\nvar ErrInvalidHost = errors.New(\"invalid host\")\nfunc validate(targetURL *url.URL) (*url.URL, error) {\n\tif (net.ParseIP(targetURL.Hostname()).IsLoopback()) == false {\n\t\treturn nil, ErrInvalidHost\n\t}\n\treturn targetURL, nil\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", sentinelSafeAllowCode)), "dns-rebinding-ssrf") {
			t.Errorf("expected dns-rebinding-ssrf to recognize safe allowlist returning sentinel ErrInvalidHost")
		}
	})

	t.Run("negative-amount-bypass", func(t *testing.T) {
		r := rulesByName(t, "negative-amount-bypass")[0]
		// Vulnerable: upper bound without non-negative check
		code := "package main\nfunc f(req Request, acc *Account) {\n\tif req.AmountCents > 10000 {\n\t\treturn\n\t}\n\tacc.Balance -= req.AmountCents\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", code)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag upper bound check without non-negative check")
		}

		// Vulnerable: balance-based limit like amount > acc.Balance
		balanceLimitCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", balanceLimitCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag amount > acc.Balance check without non-negative check")
		}

		// Vulnerable: scaled debit acc.Balance -= req.Amount * rate
		scaledDebitCode := "package main\nfunc f(req Request, acc *Account, rate int64) {\n\tif req.Amount > 1000 {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * rate\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", scaledDebitCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag scaled debit with only upper bound check")
		}

		// Safe: lower bound validated on same line
		safeSameLine := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount <= 0 || req.Amount > 10000 {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeSameLine)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to ignore validated lower bound on same line")
		}

		// Safe: lower bound validated on preceding line
		safePreceding := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount <= 0 {\n\t\treturn\n\t}\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safePreceding)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to ignore validated lower bound on preceding line")
		}

		// Vulnerable: unrelated lower bound check (e.g. feeCents) does NOT protect amount debit
		unrelatedCheckCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.FeeCents < 0 {\n\t\treturn\n\t}\n\tif req.Amount > 1000 {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedCheckCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when lower bound check protects an unrelated variable")
		}

		// Vulnerable: debit operand wrapped in type conversion int64(req.Amount)
		typeCastCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount > 1000 {\n\t\treturn\n\t}\n\tacc.Balance -= int64(req.Amount)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", typeCastCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit wrapped in int64 type conversion")
		}

		// Safe: req.Amount < zero
		safeNamedZeroCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount < zero {\n\t\treturn\n\t}\n\tif req.Amount > 1000 {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeNamedZeroCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to recognize req.Amount < zero as safe lower bound")
		}

		// Vulnerable: scaled debit with inverted balance comparison acc.Balance < req.Amount * rate
		invertedScaledCode := "package main\nfunc f(req Request, acc *Account, rate int64) {\n\tif acc.Balance < req.Amount * rate {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * rate\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", invertedScaledCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag scaled debit with inverted upper bound check")
		}

		// Safe: scaled debit with valid lower bound on scaled expression
		safeScaledCode := "package main\nfunc f(req Request, acc *Account, rate int64) {\n\tif req.Amount * rate <= 0 {\n\t\treturn\n\t}\n\tif acc.Balance < req.Amount * rate {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * rate\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeScaledCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to ignore scaled debit when lower bound protects scaled amount")
		}

		// Vulnerable: wrong scale factor (estimateRate != finalRate) does not protect debited amount
		wrongScaleCode := "package main\nfunc f(req Request, acc *Account, finalRate, estimateRate int64) {\n\tif req.Amount * estimateRate <= 0 {\n\t\treturn\n\t}\n\tif acc.Balance < req.Amount * finalRate {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * finalRate\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", wrongScaleCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when lower bound protects wrong rate operand")
		}

		// Safe: positive-only debit if 0 < amount { acc.Balance -= amount }
		positiveOnlyCode := "package main\nfunc f(acc *Account, amount int64) {\n\tif 0 < amount {\n\t\tacc.Balance -= amount\n\t}\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", positiveOnlyCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to recognize 0 < amount as positive lower bound")
		}

		// Safe: validated scaled debit with struct selector operand
		safeStructSelectorCode := "package main\nfunc f(req Request, acc *Account, pricing Pricing) {\n\tif req.Amount * pricing.Rate <= 0 {\n\t\treturn\n\t}\n\tif acc.Balance < req.Amount * pricing.Rate {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * pricing.Rate\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeStructSelectorCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to recognize lower bound for scaled debit with struct selector")
		}

		// Vulnerable: literal-scaled debit with upper bound check
		literalScaledCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount * 100 > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount * 100\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", literalScaledCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag literal-scaled debit with only upper bound check")
		}

		// Vulnerable: positive-only check guarding logging does not protect subsequent debit outside block
		positiveLoggingCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount > 0 {\n\t\tlog.Println(\"positive\")\n\t}\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", positiveLoggingCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when preceding positive check is only for logging")
		}

		// Safe: decimal zero threshold amount <= 0.0 protects debit
		decimalZeroCode := "package main\nfunc f(req Request, acc *Account) {\n\tif req.Amount <= 0.0 {\n\t\treturn\n\t}\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", decimalZeroCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to recognize 0.0 as safe lower bound threshold")
		}

		// Safe: fixed fee debit like acc.Balance -= 100 with upper limit acc.Balance < 100
		fixedFeeCode := "package main\nfunc f(acc *Account) {\n\tif acc.Balance < 100 {\n\t\treturn\n\t}\n\tacc.Balance -= 100\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", fixedFeeCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to ignore fixed constant debits")
		}

		// Vulnerable: leading multiplier debit acc.Balance -= 100 * amount
		leadingMultiplierCode := "package main\nfunc f(acc *Account, amount int64) {\n\tif amount > acc.Balance / 100 {\n\t\treturn\n\t}\n\tacc.Balance -= 100 * amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", leadingMultiplierCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag leading multiplier debit with only upper bound check")
		}

		// Vulnerable: http.Error without return does not terminate execution
		httpErrorNoExitCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request, acc *Account, amount int64) {\n\tif amount <= 0 {\n\t\thttp.Error(w, \"invalid\", 400)\n\t}\n\tif amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", httpErrorNoExitCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when lower bound uses http.Error without return")
		}

		// Vulnerable: conditional lower bound conjoined with &&
		conditionalLowerBoundCode := "package main\nfunc f(acc *Account, amount int64, strict bool) {\n\tif amount <= 0 && strict {\n\t\treturn\n\t}\n\tif amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", conditionalLowerBoundCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when lower bound is conjoined with &&")
		}

		// Safe: lower bound in || branch where a separate branch contains &&
		disjunctWithAndCode := "package main\nfunc f(req Request, acc *Account, limit int64) {\n\tif req.Amount <= 0.0 || (limit > 0 && acc.Balance < req.Amount) {\n\t\treturn\n\t}\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", disjunctWithAndCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to not flag when valid lower bound is in separate || branch from &&")
		}

		// Vulnerable: lower bound inside nested disjunction conjoined with outer &&
		nestedDisjunctionWithAndCode := "package main\nfunc f(req Request, acc *Account, limited, expired bool) {\n\tif limited && (expired || req.Amount <= 0) {\n\t\treturn\n\t}\n\tif req.Amount > acc.Balance {\n\t\treturn\n\t}\n\tacc.Balance -= req.Amount\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", nestedDisjunctionWithAndCode)), "negative-amount-bypass") {
			t.Errorf("expected negative-amount-bypass to flag debit when lower bound is in nested || conjoined with outer &&")
		}
	})

	t.Run("idor-unverified-access", func(t *testing.T) {
		r := rulesByName(t, "idor-unverified-access")[0]
		code := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trec := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(rec)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", code)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to flag direct query retrieval and encode")
		}

		// Vulnerable: variable named owner does not supply ownership check
		ownerVarCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\towner := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(owner)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", ownerVarCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to flag lookup when variable is named owner without actual check")
		}

		// Vulnerable: unrelated feature gate returns StatusForbidden between lookup and encode, but entity lookup has no ownership check
		unrelatedGateCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trec := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\tif !featureEnabled {\n\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(rec)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedGateCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to flag lookup even if unrelated feature gate uses StatusForbidden")
		}

		// Vulnerable: missing record check (record == nil) does not supply authorization
		nilRecordCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trecord := store[id]\n\tif !ok || record == nil {\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(record)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", nilRecordCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to flag lookup when check is only missing-record (!ok || record == nil)")
		}

		// Safe: record owner check prevents IDOR
		safeOwnerCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trec := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\tif rec.OwnerID != callerID {\n\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(rec)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeOwnerCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to ignore handler with ownership check")
		}

		// Safe: permission check protects entity
		safePermCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trec := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\tif !permission.CanRead(principal, rec) {\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(rec)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safePermCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to ignore handler with permission.CanRead check")
		}

		// Safe: alias assigned from OwnerID and verified
		aliasOwnerCode := "package main\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trec := store[id]\n\tif !ok {\n\t\treturn\n\t}\n\trecordOwnerID := rec.OwnerID\n\tif recordOwnerID != session.ID {\n\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(rec)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", aliasOwnerCode)), "idor-unverified-access") {
			t.Errorf("expected idor-unverified-access to ignore handler with recordOwnerID alias check")
		}
	})

	t.Run("filepath-containment-bypass", func(t *testing.T) {
		r := rulesByName(t, "filepath-containment-bypass")[0]
		code := "package main\nfunc f(dir, keyID string) ([]byte, error) {\n\tp := filepath.Join(dir, keyID)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", code)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag unvalidated filepath.Join read")
		}

		// Safe: join with named string constant
		constJoinCode := "package main\nconst metadataFilename = \"metadata.json\"\nfunc f(dir, group string) ([]byte, error) {\n\tif !filepath.IsLocal(group) {\n\t\treturn nil, errors.New(\"bad group\")\n\t}\n\tp := filepath.Join(dir, group, metadataFilename)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", constJoinCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to ignore join with named string constant")
		}

		// Vulnerable: parameter shadows package constant
		shadowedConstCode := "package main\nconst filename = \"metadata.json\"\nfunc read(base, filename string) ([]byte, error) {\n\tp := filepath.Join(base, filename)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", shadowedConstCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when parameter shadows package constant")
		}

		// Vulnerable: constant declared in unrelated function does not protect parameter
		unrelatedFnConstCode := "package main\nfunc helper() {\n\tconst filename = \"metadata.json\"\n}\nfunc read(base, filename string) ([]byte, error) {\n\tp := filepath.Join(base, filename)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedFnConstCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when constant is declared in an unrelated function")
		}

		// Safe: fixed filename literal does not allow directory traversal
		fixedFileCode := "package main\nfunc f(dir string) ([]byte, error) {\n\tp := filepath.Join(dir, \"config.json\")\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", fixedFileCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to ignore join with fixed string literal")
		}

		// Vulnerable: literal subdirectory with dynamic key filepath.Join(dir, "uploads", key)
		literalSubdirCode := "package main\nfunc f(dir, key string) ([]byte, error) {\n\tp := filepath.Join(dir, \"uploads\", key)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", literalSubdirCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join with literal subdirectory and dynamic key")
		}

		// Vulnerable: multiple dynamic segments filepath.Join(dir, group, name) where only group is checked
		partialValidationCode := "package main\nfunc f(dir, group, name string) ([]byte, error) {\n\tif !filepath.IsLocal(group) {\n\t\treturn nil, errors.New(\"bad group\")\n\t}\n\tp := filepath.Join(dir, group, name)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", partialValidationCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when only one of multiple dynamic segments is validated")
		}

		// Safe: multiple dynamic segments where all dynamic segments are validated
		fullValidationCode := "package main\nfunc f(dir, group, name string) ([]byte, error) {\n\tif !filepath.IsLocal(group) || !filepath.IsLocal(name) {\n\t\treturn nil, errors.New(\"bad path\")\n\t}\n\tp := filepath.Join(dir, group, name)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", fullValidationCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to ignore join when all dynamic segments are validated")
		}

		// Vulnerable: selector argument req.KeyID
		reqFieldCode := "package main\nfunc f(dir string, req Request) ([]byte, error) {\n\tp := filepath.Join(dir, req.KeyID)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", reqFieldCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join with struct selector")
		}

		// Vulnerable: read wrapped in filepath.Clean(p)
		cleanWrapCode := "package main\nfunc f(dir, keyID string) ([]byte, error) {\n\tp := filepath.Join(dir, keyID)\n\treturn os.ReadFile(filepath.Clean(p))\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", cleanWrapCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag read through filepath.Clean")
		}

		// Safe: filepath.IsLocal validates key before join
		safeIsLocalCode := "package main\nfunc f(dir, keyID string) ([]byte, error) {\n\tif !filepath.IsLocal(keyID) {\n\t\treturn nil, errors.New(\"invalid path\")\n\t}\n\tp := filepath.Join(dir, keyID)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", safeIsLocalCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to ignore join guarded by filepath.IsLocal")
		}

		// Vulnerable: IsLocal checks an unrelated variable
		unrelatedKeyCheck := "package main\nfunc f(dir, keyID, otherKey string) ([]byte, error) {\n\tif !filepath.IsLocal(otherKey) {\n\t\treturn nil, errors.New(\"bad other key\")\n\t}\n\tp := filepath.Join(dir, keyID)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unrelatedKeyCheck)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when IsLocal checks unrelated variable")
		}

		// Vulnerable: check in neighboring helper function
		neighborFuncCheck := "package main\nfunc helper(k string) bool {\n\treturn filepath.IsLocal(k)\n}\nfunc f(dir, keyID string) ([]byte, error) {\n\tp := filepath.Join(dir, keyID)\n\treturn os.ReadFile(p)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", neighborFuncCheck)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when IsLocal is in neighboring function")
		}

		// Vulnerable: check occurs AFTER read
		afterReadCheck := "package main\nfunc f(dir, keyID string) ([]byte, error) {\n\tp := filepath.Join(dir, keyID)\n\tdata, err := os.ReadFile(p)\n\tif !filepath.IsLocal(keyID) {\n\t\treturn nil, errors.New(\"too late\")\n\t}\n\treturn data, err\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", afterReadCheck)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag when containment check runs after os.ReadFile")
		}

		// Safe: inner block declaration does not shadow package constant after block closes
		innerBlockScopedCode := "package main\nconst filename = \"metadata.json\"\nfunc read(base string) ([]byte, error) {\n\tif true {\n\t\tfilename := \"temp.txt\"\n\t\t_ = filename\n\t}\n\tp := filepath.Join(base, filename)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", innerBlockScopedCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to not treat inner-block variable as shadowing package constant outside block")
		}

		// Safe: package constant in separate diff hunk recognized for later function
		multiHunkDiff := "--- a/main.go\n+++ b/main.go\n@@ -1,4 +1,5 @@\n package main\n+const filename = \"metadata.json\"\n func other() {}\n@@ -20,4 +21,7 @@\n func read(base string) ([]byte, error) {\n+\tp := filepath.Join(base, filename)\n+\treturn os.ReadFile(p)\n }\n"
		if hasFinding(r.Check(multiHunkDiff), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to recognize package constant across diff hunks")
		}

		// Safe: if statement initializer does not shadow package constant after if statement
		ifInitScopeCode := "package main\nconst filename = \"metadata.json\"\nfunc read(base string) ([]byte, error) {\n\tif filename := getTemp(); filename != \"\" {\n\t\t_ = filename\n\t}\n\tp := filepath.Join(base, filename)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", ifInitScopeCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to not treat if initializer variable as shadowing package constant outside if statement")
		}

		// Vulnerable: if statement initializer shadows package constant inside else branch
		ifInitElseCode := "package main\nconst filename = \"metadata.json\"\nfunc read(r *http.Request, base string) ([]byte, error) {\n\tif filename := requestedName(r); filename == \"\" {\n\t\treturn nil, errors.New(\"empty\")\n\t} else {\n\t\tp := filepath.Join(base, filename)\n\t\treturn os.ReadFile(p)\n\t}\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", ifInitElseCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag join when if initializer shadows package constant inside else branch")
		}

		// Safe: compound segment name+".yaml" guarded by early-return validator
		validNameCompoundCode := "package main\nfunc save(root, name string) ([]byte, error) {\n\tif !validStackName(name) {\n\t\treturn nil, errors.New(\"invalid stack name\")\n\t}\n\tfilePath := filepath.Join(root, name+\".yaml\")\n\treturn os.ReadFile(filePath)\n}\n"
		if hasFinding(r.Check(extraDiff("main.go", validNameCompoundCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to recognize validStackName guard on compound segment")
		}

		// Vulnerable: compound segment name+".yaml" without validation
		unguardedCompoundCode := "package main\nfunc save(root, name string) ([]byte, error) {\n\tfilePath := filepath.Join(root, name+\".yaml\")\n\treturn os.ReadFile(filePath)\n}\n"
		if !hasFinding(r.Check(extraDiff("main.go", unguardedCompoundCode)), "filepath-containment-bypass") {
			t.Errorf("expected filepath-containment-bypass to flag unguarded compound segment")
		}
	})
}

func TestSelfAuditFalsePositiveRegressions(t *testing.T) {
	defaultRuleByName := func(t *testing.T, name string) Rule {
		t.Helper()
		for _, r := range DefaultRules("/tmp/nonexistent-root") {
			if r.Name() == name {
				return r
			}
		}
		t.Fatalf("missing default rule %q", name)
		return nil
	}

	t.Run("timing-unsafe-compare ignores go/token enum constants", func(t *testing.T) {
		r := defaultRuleByName(t, "timing-unsafe-compare")
		safe := "package main\nimport \"go/token\"\nfunc f(tok token.Token, op token.Token) bool {\n\treturn tok == token.EOF || op == token.EQL\n}\n"
		if hasFinding(r.Check(extraDiff("parser.go", safe)), "timing-unsafe-compare") {
			t.Fatal("expected timing-unsafe-compare not to flag go/token enum comparisons")
		}
		unsafe := "package main\nfunc check(secretToken, provided string) bool {\n\treturn secretToken == provided\n}\n"
		if !hasFinding(r.Check(extraDiff("auth.go", unsafe)), "timing-unsafe-compare") {
			t.Fatal("expected timing-unsafe-compare to still flag secretToken equality comparisons")
		}
	})

	t.Run("insecure-permissions ignores string doc examples", func(t *testing.T) {
		r := defaultRuleByName(t, "insecure-permissions")
		safe := "package main\nvar ex = `os.Chmod(\"config.json\", 0777)`\n"
		if hasFinding(r.Check(extraDiff("docs_rules.go", safe)), "insecure-permissions") {
			t.Fatal("expected insecure-permissions not to flag documentation string literals")
		}
		unsafe := "package main\nimport \"os\"\nfunc f(p string) error { return os.Chmod(p, 0777) }\n"
		if !hasFinding(r.Check(extraDiff("perm.go", unsafe)), "insecure-permissions") {
			t.Fatal("expected insecure-permissions to still flag os.Chmod(..., 0777)")
		}
	})

	t.Run("plugin-trust ignores masked regex and comments in rule definitions", func(t *testing.T) {
		r := defaultRuleByName(t, "plugin-trust")
		safe := "package security\nimport \"regexp\"\n// cmd.Env = append(baseEnv(), \"M3TAL_API_KEY=\"+key)\nvar re = regexp.MustCompile(`\\w+\\.Env\\s*=\\s*\"M3TAL_API_KEY\"`)\n"
		if hasFinding(r.Check(extraDiff("rules.go", safe)), "plugin-trust") {
			t.Fatal("expected plugin-trust not to flag comments or regex string literals")
		}
		unsafe := "package main\nimport \"os/exec\"\nfunc run(key string) {\n\tcmd := exec.Command(\"plugin\")\n\tcmd.Env = append(baseEnv(), \"M3TAL_API_KEY=\"+key)\n}\n"
		if !hasFinding(r.Check(extraDiff("runner.go", unsafe)), "plugin-trust") {
			t.Fatal("expected plugin-trust to still flag credential env assignment")
		}
	})

	t.Run("resolved-path-write scopes per function and honors revalidation", func(t *testing.T) {
		r := defaultRuleByName(t, "resolved-path-write")
		separateFuncs := "package main\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\nfunc isEscape(p, root string) bool {\n\t_, err := os.Readlink(p)\n\treturn err != nil\n}\nfunc save(p string) error {\n\treturn os.WriteFile(p, []byte(\"ok\"), 0o600)\n}\n"
		if hasFinding(r.Check(extraDiff("sandbox.go", separateFuncs)), "resolved-path-write") {
			t.Fatal("expected resolved-path-write not to correlate Readlink and WriteFile across separate functions")
		}
		revalidated := "package main\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\nfunc apply(root, rel string) error {\n\tp := filepath.Join(root, rel)\n\tres, err := filepath.EvalSymlinks(p)\n\tif err != nil { return err }\n\tr, err := filepath.Rel(root, res)\n\tif err != nil || !filepath.IsLocal(r) { return os.ErrPermission }\n\treturn os.WriteFile(res, []byte(\"ok\"), 0o600)\n}\n"
		if hasFinding(r.Check(extraDiff("patch.go", revalidated)), "resolved-path-write") {
			t.Fatal("expected resolved-path-write to accept EvalSymlinks followed by filepath.Rel/IsLocal containment check")
		}
	})

	t.Run("filepath-containment-bypass recognizes ValidateTargetFilePath, const slices, and symlink-checked ReadDir", func(t *testing.T) {
		r := defaultRuleByName(t, "filepath-containment-bypass")
		withValidator := "package main\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\nfunc apply(root, file string) ([]byte, error) {\n\tif err := ValidateTargetFilePath(root, file); err != nil {\n\t\treturn nil, err\n\t}\n\tp := filepath.Join(root, file)\n\treturn os.ReadFile(p)\n}\n"
		if hasFinding(r.Check(extraDiff("engine.go", withValidator)), "filepath-containment-bypass") {
			t.Fatal("expected filepath-containment-bypass to recognize ValidateTargetFilePath guard")
		}
		constSlice := "package main\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\nfunc findDocs(root string) []byte {\n\tcandidates := []string{\"design_system\", \"docs/design\"}\n\tfor _, dirName := range candidates {\n\t\tp := filepath.Join(root, dirName)\n\t\tif data, err := os.ReadFile(p); err == nil {\n\t\t\treturn data\n\t\t}\n\t}\n\treturn nil\n}\n"
		if hasFinding(r.Check(extraDiff("docs.go", constSlice)), "filepath-containment-bypass") {
			t.Fatal("expected filepath-containment-bypass to recognize constant string slice loops")
		}
		readDirLoop := "package main\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\nfunc walk(dir string) {\n\tentries, err := os.ReadDir(dir)\n\tif err != nil { return }\n\tfor _, e := range entries {\n\t\tname := e.Name()\n\t\tp := filepath.Join(dir, name)\n\t\tinfo, err := e.Info()\n\t\tif err != nil || info.Mode()&os.ModeSymlink != 0 { continue }\n\t\t_, _ = os.ReadFile(p)\n\t}\n}\n"
		if hasFinding(r.Check(extraDiff("scan.go", readDirLoop)), "filepath-containment-bypass") {
			t.Fatal("expected filepath-containment-bypass to recognize symlink-guarded os.ReadDir entry names")
		}
	})

	t.Run("todo-marker ignores go test -run XXX idiom", func(t *testing.T) {
		r := defaultRuleByName(t, "todo-marker")
		benchComment := "package bench\n// go test ./internal/benchmark/ -run XXX -bench BenchmarkAudit\nfunc BenchmarkAudit() {}\n"
		if hasFinding(r.Check(extraDiff("bench_test.go", benchComment)), "todo-marker") {
			t.Fatal("expected todo-marker not to flag -run XXX benchmark filter comment")
		}
		realTodo := "package bench\n// TODO: clean up benchmark\nfunc f() {}\n"
		if !hasFinding(r.Check(extraDiff("bench.go", realTodo)), "todo-marker") {
			t.Fatal("expected todo-marker to still flag TODO comments")
		}
	})

	t.Run("hardware and flutter rules ignore go unit test fixtures", func(t *testing.T) {
		for _, ruleName := range []string{"optimistic-actuation-safety", "asymmetric-storage-wrapper", "hardware-disconnect-safe-state", "transport-handle-identity-churn", "stale-state-invalidation"} {
			r := defaultRuleByName(t, ruleName)
			fixture := "package test\nconst s = `testWidgets('LessonScreen fetches rebuild', (t) async { await tester.pumpWidget(LessonScreen(id: '1')); }); _telemetry = _telemetry.copyWith(laser: false); _write('off'); if (_prefs != null) {} _handles.clear(); _nextId++; _closePort();`\n"
			if hasFinding(r.Check(extraDiff("internal/review/rules/hardware/hardware_rule_test.go", fixture)), ruleName) {
				t.Fatalf("expected %s not to fire on _test.go fixture file", ruleName)
			}
		}
	})

	t.Run("code-slop ignores long lines in markdown docs", func(t *testing.T) {
		r := defaultRuleByName(t, "code-slop")
		longLine := strings.Repeat("a", 150) + "\n"
		if hasFinding(r.Check(extraDiff("docs/guide.md", longLine)), "code-slop") {
			t.Fatal("expected code-slop not to flag >120 char lines in markdown files")
		}
		longGoLine := "package main\nvar msg = \"" + strings.Repeat("a", 130) + "\"\n"
		if !hasFinding(r.Check(extraDiff("main.go", longGoLine)), "code-slop") {
			t.Fatal("expected code-slop to still flag >120 char lines in Go files")
		}
	})
}
