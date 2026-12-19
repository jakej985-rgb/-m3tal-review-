package ts

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestTemplateExpressionsAndEscapedNewlines(t *testing.T) {
	src := "const a = \"line1\\\nline2\";\nconst b = `hello ${eval(input)} world`;\n"
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "index.ts",
			Status:  "added",
			Content: src,
		}},
	})
	var found bool
	for _, f := range out.Findings {
		if f.Rule == "ts/security/eval-call" && f.Line == 3 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ts/security/eval-call on line 3 inside template expression, got %+v", out.Findings)
	}
}

func TestRegexBraceInsideTemplateDoesNotHideLaterCode(t *testing.T) {
	src := "const text = `${/\\{/.test(value)}`;\neval(input);\n"
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "regex.ts",
			Status:  "added",
			Content: src,
		}},
	})
	var found bool
	for _, f := range out.Findings {
		if f.Rule == "ts/security/eval-call" && f.Line == 2 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ts/security/eval-call on line 2 after regex in template, got %+v", out.Findings)
	}
}

func TestPostfixDivisionDoesNotHideEvalCall(t *testing.T) {
	src := "let i = 1; i++ / eval(input);\n"
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "div.ts",
			Status:  "added",
			Content: src,
		}},
	})
	var found bool
	for _, f := range out.Findings {
		if f.Rule == "ts/security/eval-call" && f.Line == 1 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ts/security/eval-call on line 1 after postfix ++ /, got %+v", out.Findings)
	}
}

func TestDOMXSSStaticInnerHTMLIsNotFlagged(t *testing.T) {
	src := "export function render(target: HTMLElement, value: string): void {\n" +
		"  target.innerHTML = '';\n" +
		"  target.innerHTML = '<p class=\"empty\">Waiting.</p>';\n" +
		"  target.outerHTML = \"\";\n" +
		"  target.innerHTML = `<p>static</p>`;\n" +
		"  target.innerHTML = value.length ? '<p>a</p>' : '<p>b</p>';\n" +
		"  target.innerHTML = value;\n" +
		"  target.innerHTML = `<p>${value}</p>`;\n" +
		"  target.innerHTML = esc(value);\n" +
		"}\n"
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "static.ts",
			Status:  "added",
			Content: src,
		}},
	})

	got := make(map[int]bool)
	for _, f := range out.Findings {
		if f.Rule == "ts/security/dom-xss" {
			got[f.Line] = true
		}
	}
	for _, line := range []int{7, 8, 9} {
		if !got[line] {
			t.Fatalf("expected ts/security/dom-xss on dynamic line %d, got %v", line, got)
		}
	}
	for _, line := range []int{2, 3, 4, 5, 6} {
		if got[line] {
			t.Fatalf("static innerHTML on line %d must not produce a finding: %v", line, got)
		}
	}
}

func TestHTMLInlineScriptScanning(t *testing.T) {
	html := `<!doctype html>
<html>
<body>
  <div id="out">eval("not js")</div>
  <script type="application/json">{"html": "el.innerHTML = x"}</script>
  <script>
    try {
      el.innerHTML = userInput;
    } catch (e) {}
  </script>
</body>
</html>
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "ui/dist/index.html",
			Status:  "added",
			Content: html,
		}},
	})

	var sawDOMXSS, sawEmptyCatch bool
	for _, f := range out.Findings {
		if f.Line < 6 {
			t.Fatalf("unexpected finding outside JS <script> block: %+v", f)
		}
		if f.Rule == "ts/security/dom-xss" && f.Line == 8 {
			sawDOMXSS = true
		}
		if f.Rule == "ts/bug/empty-catch" && f.Line == 9 {
			sawEmptyCatch = true
		}
	}
	if !sawDOMXSS || !sawEmptyCatch {
		t.Fatalf("expected dom-xss on line 8 and empty-catch on line 9, got %+v", out.Findings)
	}
}
