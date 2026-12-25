package security

import (
	"strconv"
	"strings"
	"testing"
)

func TestSQLiRuleFindsFormattedQueries(t *testing.T) {
	diff := `diff --git a/db.go b/db.go
--- a/db.go
+++ b/db.go
@@ -0,0 +1,5 @@
+package main
+
+func lookup(db *sql.DB, name string) {
+	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
+	_ = fmt.Sprintf("SELECT %s", name)
+}
`
	findings := (SQLiRule{}).Check(diff)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v; want 1 (concat query only; Sprintf outside query call)", findings)
	}
}

func TestSQLiRuleFindsGoSprintfInQuery(t *testing.T) {
	diff := `diff --git a/db.go b/db.go
--- a/db.go
+++ b/db.go
@@ -0,0 +1,3 @@
+package main
+
+	_, err := db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %d", id))
`
	if got := (SQLiRule{}).Check(diff); len(got) != 1 {
		t.Fatalf("findings = %+v; want 1", got)
	}
}

func TestSQLiRuleSkipsIntegerOnlyPragma(t *testing.T) {
	diff := `diff --git a/history_test.go b/history_test.go
--- a/history_test.go
+++ b/history_test.go
@@ -0,0 +1,12 @@
+package main
+
+import (
+	"database/sql"
+	"fmt"
+)
+
+func cap(db *sql.DB) {
+	var pages int
+	_, err := db.Exec(fmt.Sprintf("PRAGMA max_page_count = %d", pages))
+	_ = err
+}
`
	if got := (SQLiRule{}).Check(diff); len(got) != 0 {
		t.Fatalf("findings = %+v; want none for integer-only PRAGMA", got)
	}
}

func TestSQLiRuleStillFlagsUnsafePragmaAndQueries(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "string variable",
			body: `func cap(db *sql.DB) {
	var pages string
	_, err := db.Exec(fmt.Sprintf("PRAGMA max_page_count = %d", pages))
	_ = err
}`,
		},
		{
			name: "string format verb",
			body: `func cap(db *sql.DB) {
	var pages int
	_, err := db.Exec(fmt.Sprintf("PRAGMA cache_size = %s", pages))
	_ = err
}`,
		},
		{
			name: "non pragma query",
			body: `func cap(db *sql.DB) {
	var pages int
	_, err := db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %d", pages))
	_ = err
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := "package main\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n)\n\n" + tc.body + "\n"
			lines := strings.Count(file, "\n")
			diff := "diff --git a/test.go b/test.go\n--- a/test.go\n+++ b/test.go\n@@ -0,0 +1," + strconv.Itoa(lines) + " @@\n"
			for _, line := range strings.Split(strings.TrimSuffix(file, "\n"), "\n") {
				diff += "+" + line + "\n"
			}
			if got := (SQLiRule{}).Check(diff); len(got) == 0 {
				t.Fatalf("findings = %+v; want a finding for %s", got, tc.name)
			}
		})
	}
}

func TestSQLiRuleFindsPythonAndJSTemplate(t *testing.T) {
	pyDiff := `diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -0,0 +1,2 @@
+cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
+cursor.execute("SELECT * FROM users WHERE name = %s" % name)
`
	if got := (SQLiRule{}).Check(pyDiff); len(got) != 2 {
		t.Fatalf("python findings = %+v; want 2", got)
	}
	jsDiff := "diff --git a/app.js b/app.js\n--- a/app.js\n+++ b/app.js\n@@ -0,0 +1 @@\n+db.query(`SELECT * FROM users WHERE id = ${uid}`)\n"
	if got := (SQLiRule{}).Check(jsDiff); len(got) != 1 {
		t.Fatalf("js findings = %+v; want 1", got)
	}
}

func TestSQLiRuleFindsCSharpJavaPHP(t *testing.T) {
	// C# EF Core raw SQL interpolation
	csDiff := "diff --git a/Repo.cs b/Repo.cs\n--- a/Repo.cs\n+++ b/Repo.cs\n@@ -0,0 +1 @@\n+ctx.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Name = '{name}'\");\n"
	if got := (SQLiRule{}).Check(csDiff); len(got) != 1 {
		t.Fatalf("csharp findings = %+v; want 1", got)
	}

	// Java JPA query concatenation
	javaDiff := "diff --git a/OrderRepo.java b/OrderRepo.java\n--- a/OrderRepo.java\n+++ b/OrderRepo.java\n@@ -0,0 +1 @@\n+em.createNativeQuery(\"SELECT * FROM orders WHERE id = \" + orderId);\n"
	if got := (SQLiRule{}).Check(javaDiff); len(got) != 1 {
		t.Fatalf("java findings = %+v; want 1", got)
	}

	// PHP Laravel raw query concatenation
	phpDiff := "diff --git a/User.php b/User.php\n--- a/User.php\n+++ b/User.php\n@@ -0,0 +1 @@\n+DB::raw(\"SELECT * FROM users WHERE email = '\" . $email . \"'\");\n"
	if got := (SQLiRule{}).Check(phpDiff); len(got) != 1 {
		t.Fatalf("php findings = %+v; want 1", got)
	}
}

func TestSQLiRule_JSTSSafeGuardsAndUnsafeQueries(t *testing.T) {
	safeCases := []struct {
		name string
		file string
		body string
	}{
		{
			name: "inline literal union parameter",
			file: "scripts/sql_suite.ts",
			body: "async function setRole(client: any, role: \"anon\" | \"authenticated\" | \"service_role\") {\n" +
				"  await client.query(`SET LOCAL ROLE ${role}`);\n" +
				"}\n",
		},
		{
			name: "type alias literal union",
			file: "scripts/edge_suite.ts",
			body: "type PgRole = \"anon\" | \"authenticated\" | \"service_role\";\n" +
				"async function setRole(client: any, role: PgRole) {\n" +
				"  await client.query(\"SET LOCAL ROLE \" + role);\n" +
				"}\n",
		},
		{
			name: "anchored regex guard with throw",
			file: "scripts/apply_migrations.ts",
			body: "async function dropSchema(client: any, schema: string) {\n" +
				"  if (!/^[a-z_][a-z0-9_]*$/.test(schema)) throw new Error(\"bad schema\");\n" +
				"  await client.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);\n" +
				"}\n",
		},
		{
			name: "const regex guard with process.exit",
			file: "scripts/apply_migrations.ts",
			body: "const IDENT_RE = /^[a-z_][a-z0-9_]*$/;\n" +
				"async function createDb(client: any, dbName: string) {\n" +
				"  if (!IDENT_RE.test(dbName)) process.exit(1);\n" +
				"  await client.query(`CREATE DATABASE ${dbName}`);\n" +
				"}\n",
		},
		{
			name: "static Set allowlist guard",
			file: "scripts/edge_suite.ts",
			body: "const ROLES = new Set([\"anon\", \"authenticated\"]);\n" +
				"async function run(client: any, role: string) {\n" +
				"  if (!ROLES.has(role)) throw new Error(\"invalid\");\n" +
				"  await client.query(`SET LOCAL ROLE ${role}`);\n" +
				"}\n",
		},
		{
			name: "for-of static literal array loop",
			file: "scripts/sql_suite.ts",
			body: "async function run(client: any) {\n" +
				"  for (const role of [\"anon\", \"authenticated\"] as const) {\n" +
				"    await client.query(`SET LOCAL ROLE ${role}`);\n" +
				"  }\n" +
				"}\n",
		},
		{
			name: "static literal ternary",
			file: "scripts/edge_suite.ts",
			body: "async function run(client: any, isAdmin: boolean) {\n" +
				"  await client.query(`SET LOCAL ROLE ${isAdmin ? \"service_role\" : \"authenticated\"}`);\n" +
				"}\n",
		},
		{
			name: "file-local assert validator helper",
			file: "scripts/apply_migrations.ts",
			body: "function assertSafeIdent(ident: string) {\n" +
				"  if (!/^[a-z_][a-z0-9_]*$/.test(ident)) throw new Error(\"bad\");\n" +
				"}\n" +
				"async function run(client: any, schema: string) {\n" +
				"  assertSafeIdent(schema);\n" +
				"  await client.query(`CREATE SCHEMA ${schema}`);\n" +
				"}\n",
		},
		{
			name: "file-local returning validator helper",
			file: "scripts/apply_migrations.ts",
			body: "function safeIdent(ident: string): string {\n" +
				"  if (!/^[a-z_][a-z0-9_]*$/.test(ident)) throw new Error(\"bad\");\n" +
				"  return ident;\n" +
				"}\n" +
				"async function run(client: any, schema: string) {\n" +
				"  await client.query(`CREATE SCHEMA ${safeIdent(schema)}`);\n" +
				"}\n",
		},
		{
			name: "try block regex guard with console.error and template error",
			file: "scripts/media-integration/apply_migrations.ts",
			body: "async function resetDb(admin: any, urlStr: string) {\n" +
				"  try {\n" +
				"    const dbName = new URL(urlStr).pathname.slice(1);\n" +
				"    if (!/^[a-zA-Z0-9_]+$/.test(dbName)) {\n" +
				"      console.error(`bad dbName=${dbName}`);\n" +
				"      throw new Error(`Invalid dbName=${dbName}`);\n" +
				"    }\n" +
				"    await admin.query(`DROP DATABASE IF EXISTS \"${dbName}\"`);\n" +
				"  } finally {\n" +
				"    await admin.end();\n" +
				"  }\n" +
				"}\n",
		},
		{
			name: "getLocalDbName returning validator helper",
			file: "scripts/media-integration/apply_migrations.ts",
			body: "function getLocalDbName(urlStr: string): string {\n" +
				"  const dbName = new URL(urlStr).pathname.slice(1);\n" +
				"  if (!/^[a-zA-Z0-9_]+$/.test(dbName)) {\n" +
				"    throw new Error(\"invalid db\");\n" +
				"  }\n" +
				"  return dbName;\n" +
				"}\n" +
				"async function run(admin: any, urlStr: string) {\n" +
				"  const dbName = getLocalDbName(urlStr);\n" +
				"  await admin.query(`CREATE DATABASE \"${dbName}\"`);\n" +
				"}\n",
		},
		{
			name: "generic withRole callback and nested withTx",
			file: "scripts/media-integration/sql_suite.ts",
			body: "async function withRole<T>(\n" +
				"  role: \"anon\" | \"authenticated\" | \"service_role\",\n" +
				"  claims: Record<string, unknown>,\n" +
				"  fn: (c: any) => Promise<T>,\n" +
				"): Promise<T> {\n" +
				"  try {\n" +
				"    await withTx(async (c: any) => {\n" +
				"      await c.query(`SET LOCAL ROLE ${role}`);\n" +
				"      return await fn(c);\n" +
				"    });\n" +
				"  } catch (e) {\n" +
				"    throw e;\n" +
				"  }\n" +
				"  return await fn(null);\n" +
				"}\n",
		},
		{
			name: "multi-line type alias and destructured param",
			file: "scripts/media-integration/edge_suite.ts",
			body: "type PgRole =\n" +
				"  | \"anon\"\n" +
				"  | \"authenticated\";\n" +
				"async function run({ client, role }: { client: any; role: PgRole }) {\n" +
				"  await client.query(`SET LOCAL ROLE ${role}`);\n" +
				"}\n",
		},
		{
			name: "file-private helper with all literal call sites",
			file: "scripts/media-integration/edge_suite.ts",
			body: "async function setRole(client: any, role: string) {\n" +
				"  await client.query(`SET LOCAL ROLE ${role}`);\n" +
				"}\n" +
				"async function main(client: any) {\n" +
				"  await setRole(client, \"anon\");\n" +
				"  await setRole(client, \"authenticated\");\n" +
				"}\n",
		},
		{
			name: "module top-level validated const used inside function",
			file: "scripts/media-integration/apply_migrations.ts",
			body: "const dbName = new URL(DB_URL).pathname.slice(1);\n" +
				"if (!/^[a-zA-Z0-9_]+$/.test(dbName)) throw new Error(\"invalid\");\n" +
				"async function resetDb(admin: any) {\n" +
				"  await admin.query(`DROP DATABASE IF EXISTS \"${dbName}\"`);\n" +
				"}\n",
		},
		{
			name: "randomUUID and Number.isInteger guard",
			file: "scripts/media-integration/edge_suite.ts",
			body: "async function run(client: any, count: number) {\n" +
				"  const id = crypto.randomUUID();\n" +
				"  if (!Number.isInteger(count)) throw new Error(\"bad count\");\n" +
				"  await client.query(`SELECT '${id}', ${count}`);\n" +
				"}\n",
		},
		{
			name: "multi-line if regex condition and 2-arg assertSafeIdent",
			file: "scripts/media-integration/apply_migrations.ts",
			body: "function assertSafeIdent(ident: string, label?: string) {\n" +
				"  if (!/^[a-zA-Z0-9_]+$/.test(ident)) throw new Error(label);\n" +
				"}\n" +
				"async function run(client: any, a: string, b: string) {\n" +
				"  if (\n" +
				"    !/^[a-zA-Z0-9_]+$/.test(a)\n" +
				"  ) {\n" +
				"    throw new Error(\"bad\");\n" +
				"  }\n" +
				"  assertSafeIdent(b, \"schema\");\n" +
				"  await client.query(`CREATE SCHEMA \"${a}\" AUTHORIZATION \"${b}\"`);\n" +
				"}\n",
		},
		{
			name: "compile-time numeric constant QUOTA_5G",
			file: "scripts/media-integration/edge_suite.ts",
			body: "const QUOTA_5G = 5368709120;\n" +
				"async function seed(db: any) {\n" +
				"  await db.query(`\n" +
				"    UPDATE public.shops\n" +
				"    SET initial_storage_quota_bytes = ${QUOTA_5G};\n" +
				"  `);\n" +
				"}\n",
		},
		{
			name: "compile-time numeric arithmetic and separators",
			file: "scripts/media-integration/sql_suite.ts",
			body: "const QUOTA_EXPR = 5 * 1024 * 1024 * 1024;\n" +
				"async function seed(db: any) {\n" +
				"  const localQuota = 5_368_709_120;\n" +
				"  await db.query(`UPDATE public.shops SET q1 = ${QUOTA_EXPR}, q2 = ${localQuota};`);\n" +
				"}\n",
		},
		{
			name: "pure safe-token builder via consts (sql_suite.ts pattern)",
			file: "scripts/media-integration/sql_suite.ts",
			body: "function mediaIdFor(tag: number): string {\n" +
				"  return `30000000-0000-4000-8000-${String(tag).padStart(12, \"0\")}`;\n" +
				"}\n" +
				"const rlsMediaA = mediaIdFor(1);\n" +
				"const rlsMediaB = mediaIdFor(2);\n" +
				"async function run(db: any) {\n" +
				"  await db.query(`\n" +
				"    INSERT INTO public.media (id, owner) VALUES ('${rlsMediaA}', $1), ('${rlsMediaB}', $2);\n" +
				"  `, [rlsMediaA, rlsMediaB]);\n" +
				"}\n",
		},
		{
			name: "pure safe-token builder inline and arrow expression",
			file: "scripts/media-integration/sql_suite.ts",
			body: "const mediaIdFor = (tag: number) => `30000000-0000-4000-8000-${String(tag).padStart(12, \"0\")}`;\n" +
				"async function run(db: any) {\n" +
				"  let id = mediaIdFor(2);\n" +
				"  await db.query(`SELECT * FROM public.media WHERE id IN ('${mediaIdFor(1)}', '${id}');`);\n" +
				"}\n",
		},
		{
			name: "forward-referenced pure safe-token builder",
			file: "scripts/media-integration/sql_suite.ts",
			body: "const rlsMediaA = mediaIdFor(1);\n" +
				"function mediaIdFor(tag: number): string {\n" +
				"  return `30000000-0000-4000-8000-${String(tag).padStart(12, \"0\")}`;\n" +
				"}\n" +
				"async function run(db: any) {\n" +
				"  await db.query(`SELECT * FROM public.media WHERE id = '${rlsMediaA}';`);\n" +
				"}\n",
		},
	}

	for _, tc := range safeCases {
		t.Run("safe/"+tc.name, func(t *testing.T) {
			diff := "diff --git a/" + tc.file + " b/" + tc.file + "\n--- a/" + tc.file + "\n+++ b/" + tc.file + "\n@@ -0,0 +1," + strconv.Itoa(strings.Count(tc.body, "\n")) + " @@\n"
			for _, l := range strings.Split(strings.TrimSuffix(tc.body, "\n"), "\n") {
				diff += "+" + l + "\n"
			}
			if got := (SQLiRule{}).Check(diff); len(got) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", tc.name, got)
			}
		})
	}

	unsafeCases := []struct {
		name string
		body string
	}{
		{
			name: "unvalidated interpolation",
			body: "async function q(db: any, uid: string) {\n  await db.query(`SELECT * FROM users WHERE id = ${uid}`);\n}\n",
		},
		{
			name: "unanchored regex",
			body: "async function q(db: any, name: string) {\n  if (!/[a-z]+/.test(name)) throw new Error();\n  await db.query(`SELECT * FROM ${name}`);\n}\n",
		},
		{
			name: "multiline regex flag",
			body: "async function q(db: any, name: string) {\n  if (!/^[a-z_]+$/m.test(name)) throw new Error();\n  await db.query(`SELECT * FROM ${name}`);\n}\n",
		},
		{
			name: "wildcard regex",
			body: "async function q(db: any, name: string) {\n  if (!/^.+$/.test(name)) throw new Error();\n  await db.query(`SELECT * FROM ${name}`);\n}\n",
		},
		{
			name: "negated char class regex",
			body: "async function q(db: any, name: string) {\n  if (!/^[^;]+$/.test(name)) throw new Error();\n  await db.query(`SELECT * FROM ${name}`);\n}\n",
		},
		{
			name: "guard logs instead of throwing",
			body: "async function q(db: any, name: string) {\n  if (!/^[a-z_]+$/.test(name)) console.log('bad');\n  await db.query(`SELECT * FROM ${name}`);\n}\n",
		},
		{
			name: "variable reassigned after guard",
			body: "async function q(db: any, schema: string, req: any) {\n  if (!/^[a-z_]+$/.test(schema)) throw new Error();\n  schema = req.query.s;\n  await db.query(`DROP SCHEMA ${schema}`);\n}\n",
		},
		{
			name: "mixed safe and unsafe interpolations",
			body: "async function q(db: any, role: \"anon\" | \"authenticated\", uid: string) {\n  await db.query(`SET LOCAL ROLE ${role}; SELECT * FROM t WHERE id = ${uid}`);\n}\n",
		},
		{
			name: "exported helper even when called with literals",
			body: "export async function setRole(client: any, role: string) {\n  await client.query(`SET LOCAL ROLE ${role}`);\n}\nasync function main(client: any) {\n  await setRole(client, \"anon\");\n}\n",
		},
		{
			name: "private helper with one non-literal call site",
			body: "async function setRole(client: any, role: string) {\n  await client.query(`SET LOCAL ROLE ${role}`);\n}\nasync function main(client: any, reqRole: string) {\n  await setRole(client, \"anon\");\n  await setRole(client, reqRole);\n}\n",
		},
		{
			name: "guard inside closed if block does not leak",
			body: "async function q(db: any, s: string, check: boolean) {\n  if (check) {\n    if (!/^[a-z_]+$/.test(s)) throw new Error();\n  }\n  await db.query(`DROP SCHEMA ${s}`);\n}\n",
		},
		{
			name: "conditional exit inside guard block",
			body: "async function q(db: any, s: string, strict: boolean) {\n  if (!/^[a-z_]+$/.test(s)) {\n    if (strict) throw new Error();\n  }\n  await db.query(`DROP SCHEMA ${s}`);\n}\n",
		},
		{
			name: "helper with unvalidated second return path",
			body: "function maybeIdent(ident: string, bypass: boolean): string {\n  if (bypass) return ident;\n  if (!/^[a-z_]+$/.test(ident)) throw new Error();\n  return ident;\n}\nasync function q(db: any, s: string, bypass: boolean) {\n  await db.query(`CREATE SCHEMA ${maybeIdent(s, bypass)}`);\n}\n",
		},
		{
			name: "numeric constant mixed with user input",
			body: "const QUOTA_5G = 5368709120;\nasync function q(db: any, userOffset: number) {\n  await db.query(`UPDATE public.shops SET q = ${QUOTA_5G + userOffset}`);\n}\n",
		},
		{
			name: "const derived from user input plus 1",
			body: "async function q(db: any, userInput: number) {\n  const bad = userInput + 1;\n  await db.query(`UPDATE public.shops SET q = ${bad}`);\n}\n",
		},
		{
			name: "safe-token builder called with unvalidated arg directly",
			body: "function mediaIdFor(tag: number): string {\n  return `30000000-0000-4000-8000-${String(tag).padStart(12, \"0\")}`;\n}\nasync function q(db: any, userTag: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(userTag)}'`);\n}\n",
		},
		{
			name: "safe-token builder called with unvalidated arg via const",
			body: "function mediaIdFor(tag: number): string {\n  return `30000000-0000-4000-8000-${String(tag).padStart(12, \"0\")}`;\n}\nasync function q(db: any, userTag: any) {\n  const id = mediaIdFor(userTag);\n  await db.query(`SELECT * FROM media WHERE id = '${id}'`);\n}\n",
		},
		{
			name: "builder with unsafe static SQL characters",
			body: "function mediaIdFor(tag: number): string {\n  return `${tag}; DROP TABLE x`;\n}\nasync function q(db: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(1)}'`);\n}\n",
		},
		{
			name: "builder using 1-arg padStart (default space fill)",
			body: "function mediaIdFor(tag: number): string {\n  return `30000000-0000-4000-8000-${String(tag).padStart(12)}`;\n}\nasync function q(db: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(1)}'`);\n}\n",
		},
		{
			name: "builder using padStart with quote fill char",
			body: "function mediaIdFor(tag: number): string {\n  return `30000000-0000-4000-8000-${String(tag).padStart(12, \"'\")}`;\n}\nasync function q(db: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(1)}'`);\n}\n",
		},
		{
			name: "builder referencing unvalidated global variable",
			body: "let rawGlobal = \"x\";\nfunction mediaIdFor(tag: number): string {\n  return `30000000-${tag}-${rawGlobal}`;\n}\nasync function q(db: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(1)}'`);\n}\n",
		},
		{
			name: "builder reassigning param before return",
			body: "function mediaIdFor(tag: any, req: any): string {\n  tag = req.query.tag;\n  return `30000000-${tag}`;\n}\nasync function q(db: any, req: any) {\n  await db.query(`SELECT * FROM media WHERE id = '${mediaIdFor(1, req)}'`);\n}\n",
		},
		{
			name: "returning validator with trailing unsafe concatenation",
			body: "function validId(s: string): string {\n  if (!/^[a-z_]+$/.test(s)) throw new Error();\n  return s;\n}\nasync function q(db: any, x: string, evil: string) {\n  await db.query(`SELECT * FROM ${validId(x) + evil}`);\n}\n",
		},
	}

	for _, tc := range unsafeCases {
		t.Run("unsafe/"+tc.name, func(t *testing.T) {
			diff := "diff --git a/app.ts b/app.ts\n--- a/app.ts\n+++ b/app.ts\n@@ -0,0 +1," + strconv.Itoa(strings.Count(tc.body, "\n")) + " @@\n"
			for _, l := range strings.Split(strings.TrimSuffix(tc.body, "\n"), "\n") {
				diff += "+" + l + "\n"
			}
			if got := (SQLiRule{}).Check(diff); len(got) == 0 {
				t.Fatalf("expected sql-injection finding for %s, got 0", tc.name)
			}
		})
	}
}
