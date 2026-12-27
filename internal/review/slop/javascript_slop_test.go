package slop_test

import (
	"testing"

	review "github.com/jakej985-rgb/m3tal-review/internal/review"
)

func TestJavaScriptSyntaxAnalyzerFindsDeepNestingInAddedContext(t *testing.T) {
	source := "if (a) {\n  if (b) {\n    if (c) {\n      if (d) {\n        run();\n      }\n    }\n  }\n}\n"
	repo := stageNonGoSlopSource(t, "main.js", source)
	diff := "diff --git a/main.js b/main.js\n--- a/main.js\n+++ b/main.js\n@@ -3,0 +4,2 @@\n+      if (d) {\n+        run();\n"
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(diff)
	if len(findings) != 1 || findings[0].Message != "Excessive syntax nesting depth (4+ levels)" || findings[0].Line != 4 {
		t.Fatalf("unexpected JavaScript nesting findings: %+v", findings)
	}
}

func TestJavaScriptSyntaxAnalyzerIgnoresRegularExpressionLiterals(t *testing.T) {
	source := "const pattern = /if\\s*\\(x\\)\\s*\\{\\}/;\n"
	repo := stageNonGoSlopSource(t, "main.js", source)
	diff := "diff --git a/main.js b/main.js\n--- a/main.js\n+++ b/main.js\n@@ -0,0 +1,1 @@\n+const pattern = /if\\s*\\(x\\)\\s*\\{\\}/;\n"
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(diff)
	if len(findings) != 0 {
		t.Fatalf("regular expression literal produced findings: %+v", findings)
	}
}

func TestJavaScriptSyntaxAnalyzerScansTemplateExpressionsButNotText(t *testing.T) {
	source := "const message = `text if (x) {} ${ready === true}`;\n"
	repo := stageNonGoSlopSource(t, "main.js", source)
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(fullSourceDiff("main.js", source))
	if len(findings) != 1 || findings[0].Line != 1 || findings[0].Message != "Redundant boolean comparison" {
		t.Fatalf("unexpected template expression findings: %+v", findings)
	}
}

func TestJavaScriptSyntaxAnalyzerFindsEmptyControlBlock(t *testing.T) {
	source := "function run(ok) {\n  if (ok) {}\n  Promise.resolve().catch((err) => {});\n}\n"
	repo := stageNonGoSlopSource(t, "main.js", source)
	diff := "diff --git a/main.js b/main.js\n--- a/main.js\n+++ b/main.js\n@@ -1,0 +2,1 @@\n+  if (ok) {}\n"
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(diff)
	if len(findings) != 1 || findings[0].Message != "Empty block" || findings[0].Line != 2 {
		t.Fatalf("unexpected JavaScript empty-block findings: %+v", findings)
	}
}

func TestJavaScriptSyntaxAnalyzerReportsUnbalancedStructure(t *testing.T) {
	source := "function broken() {\n  if (ready) {\n    run();\n}\n"
	repo := stageNonGoSlopSource(t, "main.js", source)
	diff := fullSourceDiff("main.js", source)
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(diff)
	if len(findings) != 1 || findings[0].Rule != "code-slop-analysis-error" || findings[0].Severity != "high" {
		t.Fatalf("unbalanced JavaScript should be marked unanalyzable: %+v", findings)
	}
}

func TestJSXSafeParsing(t *testing.T) {
	jsxSource := `import React from 'react';

export function Dashboard() {
  const handleClick = () => console.log('clicked');
  return (
    <div className="dashboard">
      <h1>Dashboard</h1>
      <input type="text" placeholder="search" />
      <button onClick={handleClick}>Submit</button>
      <>
        <span>Fragment Child</span>
      </>
    </div>
  );
}
`
	repo := stageNonGoSlopSource(t, "Dashboard.jsx", jsxSource)
	diff := fullSourceDiff("Dashboard.jsx", jsxSource)
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(diff)
	for _, f := range findings {
		if f.Rule == "code-slop-analysis-error" {
			t.Fatalf("valid JSX should not produce analysis error, got: %+v", f)
		}
	}

	brokenJSX := `export function Broken() {
  return (
    <div onClick={() => {
    </div>
  );
}
`
	repoBroken := stageNonGoSlopSource(t, "Broken.jsx", brokenJSX)
	diffBroken := fullSourceDiff("Broken.jsx", brokenJSX)
	brokenFindings := (review.SlopRule{RepositoryRoot: repoBroken}).Check(diffBroken)
	foundJSXError := false
	for _, f := range brokenFindings {
		if f.Rule == "code-slop-analysis-error" {
			foundJSXError = true
			break
		}
	}
	if !foundJSXError {
		t.Fatalf("expected code-slop-analysis-error on malformed JSX")
	}
}

func TestJSXChildTextSlashesApostrophesAndGenerics(t *testing.T) {
	jsxSource := `export function StorageCard({ metrics, diskVal }) {
  const getUsageColor = (v) => (v > 80 ? 'bg-rose-500' : 'bg-teal-400');
  return (
    <div>
      <span>System Storage (/)</span>
      <div>Primary Disk (/)</div>
      <p>Don't unmount {metrics.disk_used?.toFixed(1) || 0} / {metrics.disk_total?.toFixed(1) || 0} GB</p>
      <div className={` + "`bar ${getUsageColor(diskVal)}`" + `} />
    </div>
  );
}
`
	repo := stageNonGoSlopSource(t, "StatCardWidget.jsx", jsxSource)
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(fullSourceDiff("StatCardWidget.jsx", jsxSource))
	for _, f := range findings {
		if f.Rule == "code-slop-analysis-error" {
			t.Fatalf("valid JSX child text with (/) or apostrophes produced analysis error: %+v", f)
		}
	}

	tsxSource := `export const identity = <T,>(value: T): T => value;
export function Box<T extends { label: string }>({ item }: { item: T }) {
  return <span>{item.label} (/)</span>;
}
`
	repoTSX := stageNonGoSlopSource(t, "Box.tsx", tsxSource)
	findingsTSX := (review.SlopRule{RepositoryRoot: repoTSX}).Check(fullSourceDiff("Box.tsx", tsxSource))
	for _, f := range findingsTSX {
		if f.Rule == "code-slop-analysis-error" {
			t.Fatalf("valid TSX generics + JSX produced analysis error: %+v", f)
		}
	}

	strayBraceJSX := `export function Stray() {
  return <div>}</div>;
}
`
	repoStray := stageNonGoSlopSource(t, "Stray.jsx", strayBraceJSX)
	strayFindings := (review.SlopRule{RepositoryRoot: repoStray}).Check(fullSourceDiff("Stray.jsx", strayBraceJSX))
	foundStray := false
	for _, f := range strayFindings {
		if f.Rule == "code-slop-analysis-error" {
			foundStray = true
		}
	}
	if !foundStray {
		t.Fatalf("expected stray '}' in JSX text to still produce code-slop-analysis-error, got: %+v", strayFindings)
	}
}

func TestJavaScriptSlop_SkipsShebangLine(t *testing.T) {
	src := `#!/usr/bin/env node
import fs from "node:fs";
const re = /foo/i;
export function read(p) {
  return re.test(fs.readFileSync(p, "utf8"));
}
`
	repo := stageNonGoSlopSource(t, "preflight.mjs", src)
	findings := (review.SlopRule{RepositoryRoot: repo}).Check(fullSourceDiff("preflight.mjs", src))
	for _, f := range findings {
		if f.Rule == "code-slop-analysis-error" {
			t.Fatalf("shebang .mjs file produced code-slop-analysis-error: %+v", f)
		}
	}
}
