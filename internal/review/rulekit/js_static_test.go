package rulekit

import "testing"

func TestIsStaticStringExpression(t *testing.T) {
	tests := []struct {
		name string
		expr string
		want bool
	}{
		{name: "empty single quote", expr: "'';", want: true},
		{name: "empty double quote", expr: `""`, want: true},
		{name: "single quoted literal", expr: "'<p class=\"empty\">Waiting.</p>';", want: true},
		{name: "double quoted literal", expr: `"<p>ok</p>"`, want: true},
		{name: "template literal", expr: "`<p>ok</p>`;", want: true},
		{name: "static ternary", expr: "state.payload ? '<p>a</p>' : '<p>b</p>';", want: true},
		{name: "variable", expr: "value;", want: false},
		{name: "concatenation", expr: "'<p>' + value + '</p>';", want: false},
		{name: "template interpolation", expr: "`<p>${value}</p>`;", want: false},
		{name: "function call", expr: "esc(value);", want: false},
		{name: "join result", expr: "parts.join('');", want: false},
		{name: "dynamic ternary branch", expr: "ok ? '<p>a</p>' : value;", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsStaticStringExpression(tt.expr); got != tt.want {
				t.Fatalf("IsStaticStringExpression(%q) = %v, want %v", tt.expr, got, tt.want)
			}
		})
	}
}

func TestStaticStringRHSAtStopsAtLineEnd(t *testing.T) {
	source := "  container.innerHTML = '<p>Waiting</p>';\n  container.innerHTML = userInput;"
	if !StaticStringRHSAt(source, len("  container.innerHTML =")) {
		t.Fatal("static assignment should be detected")
	}
	dynamic := "  container.innerHTML = userInput;"
	if StaticStringRHSAt(dynamic, len("  container.innerHTML =")) {
		t.Fatal("dynamic assignment must not be detected as static")
	}
	multiline := "  container.innerHTML = state.payload\n    ? '<p>a</p>'\n    : '<p>b</p>';"
	if !StaticStringRHSAt(multiline, len("  container.innerHTML =")) {
		t.Fatal("multiline static ternary should be detected")
	}
}
