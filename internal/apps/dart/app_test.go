package dart

import (
	"testing"

	"github.com/jakej985-rgb/m3tal-review/protocol"
)

func TestDartRules(t *testing.T) {
	code := `import 'package:flutter/material.dart';
Future<void> submit(BuildContext context) async {
  await Future.delayed(Duration(seconds: 1));
  Navigator.of(context).pop();
  final url = 'http://api.example.com/v1';
  if (url.isNotEmpty == true) {
    print(url);
  }
}
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "lib/main.dart",
			Status:  "modified",
			Content: code,
		}},
	})

	want := map[string]bool{
		"dart/bug/async-build-context":     false,
		"dart/security/insecure-http":      false,
		"dart/slop/print-in-prod":          false,
		"dart/slop/redundant-bool-compare": false,
	}
	for _, f := range out.Findings {
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, seen := range want {
		if !seen {
			t.Errorf("expected finding for %s, got %+v", rule, out.Findings)
		}
	}
}

func TestDartNullableBoolNotFlagged(t *testing.T) {
	code := `void check(bool? enabled, bool strict) {
  if (enabled == true) {
    return;
  }
  if (strict == true) {
    return;
  }
}
`
	out := (App{}).Run(protocol.Input{
		Protocol: protocol.Version,
		Files: []protocol.File{{
			Path:    "lib/check.dart",
			Status:  "modified",
			Content: code,
		}},
	})

	var boolLines []int
	for _, f := range out.Findings {
		if f.Rule == "dart/slop/redundant-bool-compare" {
			boolLines = append(boolLines, f.Line)
		}
	}
	if len(boolLines) != 1 || boolLines[0] != 5 {
		t.Fatalf("expected redundant-bool-compare only on non-nullable bool line 5, got lines %v", boolLines)
	}
}
