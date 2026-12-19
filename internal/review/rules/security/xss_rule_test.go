package security

import "testing"

func TestXSSRuleFindsDOMSinkInjection(t *testing.T) {
	diff := `diff --git a/app.jsx b/app.jsx
--- a/app.jsx
+++ b/app.jsx
@@ -0,0 +1,4 @@
+function render(user) {
+	el.innerHTML = user.bio
+	document.write(user.name)
+	return <div>{user.name}</div>
+}
`
	findings := (XSSRule{}).Check(diff)
	if len(findings) != 2 {
		t.Fatalf("findings = %+v; want 2", findings)
	}
}

func TestXSSRuleSkipsStaticInnerHTML(t *testing.T) {
	diff := "diff --git a/app.js b/app.js\n" +
		"--- a/app.js\n+++ b/app.js\n" +
		"@@ -0,0 +1,7 @@\n" +
		"+function render(user) {\n" +
		"+\tel.innerHTML = '';\n" +
		"+\tel.innerHTML = '<p>static</p>';\n" +
		"+\tel.outerHTML = `<p>static template</p>`;\n" +
		"+\tel.innerHTML = user ? '<p>a</p>' : '<p>b</p>';\n" +
		"+\tel.innerHTML = user.bio;\n" +
		"+}\n"
	findings := (XSSRule{}).Check(diff)
	if len(findings) != 1 || findings[0].Line != 6 {
		t.Fatalf("findings = %+v; want only dynamic line 6", findings)
	}
}

func TestXSSRuleFindsVueTemplateBinding(t *testing.T) {
	diff := `diff --git a/App.vue b/App.vue
--- a/App.vue
+++ b/App.vue
@@ -0,0 +1 @@
+<div v-html="user.content"></div>
`
	if got := (XSSRule{}).Check(diff); len(got) != 1 {
		t.Fatalf("findings = %+v; want 1", got)
	}
}
