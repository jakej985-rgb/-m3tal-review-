package apps_test

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func runSingleFile(t *testing.T, appName, path, content string) []protocol.Finding {
	t.Helper()
	run, ok := ruleFixtureRunners()[appName]
	if !ok {
		t.Fatalf("unknown app %s", appName)
	}
	out := run(protocol.Input{
		Protocol: protocol.Version,
		Run:      protocol.RunInfo{Root: ".", Scope: "test", Mode: "audit"},
		Files: []protocol.File{
			{Path: path, Status: "modified", Content: content},
		},
	})
	return out.Findings
}

func TestLanguageAppsFalsePositiveRegressions(t *testing.T) {
	t.Run("TypeScriptTSXAndNestedParseIntAndRegexExec", func(t *testing.T) {
		src := `export function View({ raw }: { raw: string }) {
  const n = parseInt(raw.trim(), 10);
  const m = /^[0-9]+$/.exec(raw);
  return <div>{n}{m ? "ok" : "no"}</div>;
}
// eval(untrusted) should not fire inside a comment after JSX closing tag
`
		if findings := runSingleFile(t, "review-ts", "src/View.tsx", src); len(findings) != 0 {
			t.Fatalf("unexpected TS/TSX false positives: %+v", findings)
		}
	})

	t.Run("PythonMethodEvalExecAndDocstrings", func(t *testing.T) {
		src := `"""Example showing why eval(user_input) is dangerous."""

def run_inference(model, session, stmt):
    model.eval()
    return session.exec(stmt)
`
		if findings := runSingleFile(t, "review-python", "app/infer.py", src); len(findings) != 0 {
			t.Fatalf("unexpected Python false positives: %+v", findings)
		}
	})

	t.Run("RustCfgTestUnwrapAndDocSafetyComment", func(t *testing.T) {
		src := `/// # Safety
/// Caller guarantees ptr is valid and aligned.
#[inline]
pub unsafe fn read_val(ptr: *const u32) -> u32 {
    unsafe { *ptr }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_ok() {
        let v: i32 = "42".parse().unwrap();
        assert_eq!(v, 42);
    }
}
`
		if findings := runSingleFile(t, "review-rust", "src/lib.rs", src); len(findings) != 0 {
			t.Fatalf("unexpected Rust false positives: %+v", findings)
		}
	})

	t.Run("GoConstConcatCommentedBranchAndInitIfElse", func(t *testing.T) {
		src := `package store

import "database/sql"

func queryUsers(db *sql.DB, active bool) (*sql.Rows, error) {
	if !active {
		// Intentionally no-op preflight hook.
	}
	if rows, err := db.Query(
		"SELECT id, email " +
			"FROM users WHERE active = true",
	); err != nil {
		return nil, err
	} else {
		return rows, nil
	}
}
`
		if findings := runSingleFile(t, "review-go", "internal/store/users.go", src); len(findings) != 0 {
			t.Fatalf("unexpected Go app false positives: %+v", findings)
		}
	})

	t.Run("ShellSafeRmQuotedUsagePinnedUsesAndStrictE", func(t *testing.T) {
		shSrc := `#!/usr/bin/env bash
set -Eeuo pipefail
rm -f "/tmp/build.tar" && echo "$STATUS"
echo "Usage: cp $SRC $DST"
`
		if findings := runSingleFile(t, "review-shell", "scripts/release.sh", shSrc); len(findings) != 0 {
			t.Fatalf("unexpected Shell script false positives: %+v", findings)
		}

		wfSrc := `name: build
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
      - uses: ./.github/actions/setup
`
		if findings := runSingleFile(t, "review-shell", ".github/workflows/build.yml", wfSrc); len(findings) != 0 {
			t.Fatalf("unexpected GitHub workflow uses false positives: %+v", findings)
		}
	})

	t.Run("RepoEnvPlaceholdersPackageExportsHCLCommentsAndJobPermissions", func(t *testing.T) {
		if findings := runSingleFile(t, "review-repo", ".env", "API_KEY=your_api_key_here\n"); len(findings) != 0 {
			t.Fatalf("expected your_api_key_here placeholder to stay silent, got: %+v", findings)
		}
		pkgJSON := `{
  "name": "demo",
  "exports": {
    ".": "*"
  },
  "dependencies": {
    "react": "18.3.1"
  }
}
`
		if findings := runSingleFile(t, "review-repo", "package.json", pkgJSON); len(findings) != 0 {
			t.Fatalf("expected package.json exports '*' to stay silent, got: %+v", findings)
		}
		tfSrc := `// cidr_blocks = ["0.0.0.0/0"]
/*
cidr_blocks = ["0.0.0.0/0"]
*/
`
		if findings := runSingleFile(t, "review-repo", "infra/main.tf", tfSrc); len(findings) != 0 {
			t.Fatalf("expected commented HCL CIDR to stay silent, got: %+v", findings)
		}
		jobOnlyPerms := `name: ci
on: push
jobs:
  one:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`
		if findings := runSingleFile(t, "review-repo", ".github/workflows/ci.yml", jobOnlyPerms); len(findings) == 0 {
			t.Fatal("expected job-only permissions without top-level permissions to still report gha-missing-permissions")
		}
	})

	t.Run("DartNullableChainMultilineIconButtonAndW3CNamespace", func(t *testing.T) {
		src := `import 'package:flutter/material.dart';

const svgNs = 'http://www.w3.org/2000/svg';
const hint = 'Please await confirmation';

Widget buildSave(BuildContext context, String? label) {
  final ok = label?.isNotEmpty == true;
  final theme = Theme.of(context);
  return IconButton(
    key: const ValueKey('save'),
    padding: const EdgeInsets.all(8),
    color: theme.primaryColor,
    onPressed: ok ? () {} : null,
    icon: const Icon(Icons.save),
    tooltip: 'Save changes',
  );
}
`
		if findings := runSingleFile(t, "review-dart", "lib/save_button.dart", src); len(findings) != 0 {
			t.Fatalf("unexpected Dart/Flutter false positives: %+v", findings)
		}
	})

	t.Run("CppMethodSystemAndJVMCommentFilterBypass", func(t *testing.T) {
		cppSrc := `// strcpy(dst, src);
void run(Runner& r) {
    const char* msg = "system(cmd)";
    r.system("status");
}
`
		if findings := runSingleFile(t, "review-cpp", "src/runner.cpp", cppSrc); len(findings) != 0 {
			t.Fatalf("unexpected C++ false positives: %+v", findings)
		}

		javaSrc := `import java.io.*;
class Loader {
    // TODO: configure ObjectInputFilter
    Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}
`
		findings := runSingleFile(t, "review-jvm", "src/Loader.java", javaSrc)
		if len(findings) != 1 || findings[0].Rule != "jvm/security/insecure-deserialization" {
			t.Fatalf("expected comment mentioning ObjectInputFilter not to suppress finding, got: %+v", findings)
		}
	})
}
