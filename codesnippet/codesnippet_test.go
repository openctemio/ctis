package codesnippet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/codesnippet"
	"github.com/openctemio/ctis/v2/fingerprint"
	"github.com/openctemio/ctis/v2/importer"
)

// numbered is a synthetic source file of n lines: "line 1" .. "line n",
// with the given lines replaced.
func numbered(n int, set map[int]string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		if s, ok := set[i]; ok {
			b.WriteString(s)
		} else {
			fmt.Fprintf(&b, "line %d", i)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// result is one semgrep/opengrep result, the JSON both engines write.
type loc struct {
	Path    string
	Line    int
	Content string
}

func result(path string, start, end int, lines string, trace []loc) map[string]any {
	pos := func(l int) map[string]any { return map[string]any{"line": l, "col": 1, "offset": 0} }
	extra := map[string]any{
		"message":  "synthetic finding",
		"severity": "ERROR",
		"lines":    lines,
		"metadata": map[string]any{"cwe": []string{"CWE-89: SQL Injection"}},
	}
	if len(trace) >= 2 {
		cli := func(l loc) any {
			return []any{"CliLoc", []any{map[string]any{"path": l.Path, "start": pos(l.Line), "end": pos(l.Line)}, l.Content}}
		}
		var mids []any
		for _, m := range trace[1 : len(trace)-1] {
			mids = append(mids, map[string]any{"location": map[string]any{"path": m.Path, "start": pos(m.Line), "end": pos(m.Line)}, "content": m.Content})
		}
		extra["dataflow_trace"] = map[string]any{"taint_source": cli(trace[0]), "intermediate_vars": mids, "taint_sink": cli(trace[len(trace)-1])}
	}
	return map[string]any{"check_id": "example.sql-injection", "path": path, "start": pos(start), "end": pos(end), "extra": extra}
}

type engine struct {
	name   string
	format importer.Format
	// lines is what the engine writes in extra.lines for a match whose
	// real code is code.
	lines func(code string) string
}

var engines = []engine{
	// Semgrep without a login writes a placeholder.
	{"semgrep", importer.FormatSemgrep, func(string) string { return codesnippet.Placeholder }},
	// opengrep writes the matched lines.
	{"opengrep", importer.FormatOpengrep, func(code string) string { return code }},
}

func parse(t *testing.T, e engine, results ...map[string]any) *ctis.Report {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"version": "1.0.0", "results": results, "errors": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := importer.Parse(context.Background(), bytes.NewReader(doc), importer.Options{Format: e.format, Repository: "example.com/app"})
	if err != nil {
		t.Fatal(err)
	}
	return res.Report
}

func fill(t *testing.T, r *ctis.Report, root string, o codesnippet.Options) codesnippet.Stats {
	t.Helper()
	fsys, err := codesnippet.Dir(root)
	if err != nil {
		t.Fatal(err)
	}
	return codesnippet.Fill(r, fsys, o)
}

func lines(from, to int) string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("line %d", i))
	}
	return strings.Join(out, "\n")
}

func TestFill_BothEngines(t *testing.T) {
	for _, e := range engines {
		t.Run(e.name, func(t *testing.T) {
			t.Run("flagged line and five lines around it", func(t *testing.T) {
				root := tree(t, map[string]string{"src/Account.java": numbered(30, nil)})
				r := parse(t, e, result("src/Account.java", 12, 12, e.lines("line 12"), nil))
				st := fill(t, r, root, codesnippet.Options{})
				l := r.Findings[0].Location
				if l.Snippet != "line 12" {
					t.Fatalf("snippet = %q", l.Snippet)
				}
				if l.ContextStartLine != 7 || l.ContextSnippet != lines(7, 17) {
					t.Fatalf("context from %d = %q", l.ContextStartLine, l.ContextSnippet)
				}
				if st.Contexts != 1 || st.Unreadable != 0 || st.Mismatched != 0 {
					t.Fatalf("stats %+v", st)
				}
			})
			t.Run("near the top of the file", func(t *testing.T) {
				root := tree(t, map[string]string{"a.py": numbered(4, nil)})
				r := parse(t, e, result("a.py", 2, 2, e.lines("line 2"), nil))
				fill(t, r, root, codesnippet.Options{})
				l := r.Findings[0].Location
				if l.ContextStartLine != 1 || l.ContextSnippet != lines(1, 4) {
					t.Fatalf("context from %d = %q", l.ContextStartLine, l.ContextSnippet)
				}
			})
			t.Run("data flow steps in two files", func(t *testing.T) {
				root := tree(t, map[string]string{
					"web/Controller.java": numbered(20, map[int]string{4: `String id = req.getParameter("id");`}),
					"db/Repo.java":        numbered(40, map[int]string{30: `st.executeQuery("SELECT 1 WHERE id = '" + id + "'");`}),
				})
				sink := `st.executeQuery("SELECT 1 WHERE id = '" + id + "'");`
				r := parse(t, e, result("db/Repo.java", 30, 30, e.lines(sink), []loc{
					{"web/Controller.java", 4, `req.getParameter("id")`},
					{"web/Controller.java", 4, "id"},
					{"db/Repo.java", 30, "id"},
				}))
				fill(t, r, root, codesnippet.Options{})
				df := r.Findings[0].DataFlow
				if df == nil || len(df.Sources) != 1 || len(df.Sinks) != 1 {
					t.Fatalf("data flow %+v", df)
				}
				src, sink0 := df.Sources[0], df.Sinks[0]
				if src.ContextStartLine != 1 || !strings.Contains(src.ContextSnippet, `req.getParameter("id")`) || !strings.HasSuffix(src.ContextSnippet, "line 9") {
					t.Fatalf("source context from %d = %q", src.ContextStartLine, src.ContextSnippet)
				}
				if src.Content != `req.getParameter("id")` {
					t.Fatalf("the tool's step content was replaced: %q", src.Content)
				}
				if sink0.ContextStartLine != 25 || !strings.HasPrefix(sink0.ContextSnippet, "line 25") || !strings.HasSuffix(sink0.ContextSnippet, "line 35") {
					t.Fatalf("sink context from %d = %q", sink0.ContextStartLine, sink0.ContextSnippet)
				}
				for _, m := range df.Intermediates {
					if m.ContextSnippet == "" {
						t.Fatalf("intermediate step without context: %+v", m)
					}
				}
			})
			t.Run("missing file: no code, no error, finding kept", func(t *testing.T) {
				root := tree(t, map[string]string{"present.go": numbered(5, nil)})
				r := parse(t, e, result("gone.go", 3, 3, e.lines("line 3"), []loc{{"gone.go", 1, "x"}, {"gone.go", 3, "x"}}))
				st := fill(t, r, root, codesnippet.Options{})
				if len(r.Findings) != 1 {
					t.Fatal("finding dropped")
				}
				l := r.Findings[0].Location
				want := e.lines("line 3") // opengrep: the tool's code is kept
				if want == codesnippet.Placeholder {
					want = "" // semgrep: the placeholder is no code
				}
				if l.ContextSnippet != "" || l.Snippet != want {
					t.Fatalf("location %+v", l)
				}
				if l.Snippet == codesnippet.Placeholder {
					t.Fatal("placeholder kept")
				}
				if st.Unreadable == 0 {
					t.Fatalf("stats %+v", st)
				}
			})
			t.Run("path traversal reads nothing", func(t *testing.T) {
				outside := tree(t, map[string]string{"secret.txt": numbered(5, nil)})
				root := tree(t, map[string]string{"ok.txt": numbered(5, nil)})
				if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
					t.Skip("no symlinks:", err)
				}
				if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
					t.Fatal(err)
				}
				rel, _ := filepath.Rel(root, filepath.Join(outside, "secret.txt"))
				var rs []map[string]any
				for _, p := range []string{rel, "../secret.txt", filepath.Join(outside, "secret.txt"), "link.txt", "dir/secret.txt", "ok.txt/../../secret.txt"} {
					rs = append(rs, result(p, 2, 2, e.lines("line 2"), nil))
				}
				r := parse(t, e, rs...)
				st := fill(t, r, root, codesnippet.Options{})
				for _, f := range r.Findings {
					if f.Location != nil && f.Location.ContextSnippet != "" {
						t.Fatalf("read outside the tree: %s", f.Location.Path)
					}
				}
				if st.Contexts != 0 || st.Snippets != 0 {
					t.Fatalf("stats %+v", st)
				}
			})
			t.Run("credentials in the code are masked", func(t *testing.T) {
				const pw = "hunter2-very-long-value"
				root := tree(t, map[string]string{"cfg.py": numbered(12, map[int]string{
					5: `db_password = "` + pw + `"`,
					6: "connect(db_password)",
					8: "token_value = load()  # " + "Zq9-known-raw-secret-from-a-scan",
				})})
				r := parse(t, e, result("cfg.py", 6, 6, e.lines("connect(db_password)"), nil))
				r.Findings[0].Title = "repeats Zq9-known-raw-secret-from-a-scan"
				fill(t, r, root, codesnippet.Options{Known: []string{"Zq9-known-raw-secret-from-a-scan"}})
				out, _ := json.Marshal(r.Findings[0])
				if bytes.Contains(out, []byte(pw)) || bytes.Contains(out, []byte("Zq9-known-raw-secret-from-a-scan")) {
					t.Fatalf("secret in the finding: %s", out)
				}
				if !strings.Contains(r.Findings[0].Location.ContextSnippet, "connect(db_password)") {
					t.Fatalf("context %q", r.Findings[0].Location.ContextSnippet)
				}
			})
		})
	}
}

func TestFill_ToolCodeKeptWhenTheFileDiffers(t *testing.T) {
	root := tree(t, map[string]string{"a.go": numbered(20, nil)})
	r := parse(t, engines[1], result("a.go", 10, 10, "exec(userInput)", nil))
	st := fill(t, r, root, codesnippet.Options{})
	l := r.Findings[0].Location
	if l.Snippet != "exec(userInput)" || l.ContextSnippet != "" {
		t.Fatalf("location %+v", l)
	}
	if st.Mismatched != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestFill_SecretFindingIsNeverRead(t *testing.T) {
	root := tree(t, map[string]string{".env": "API_KEY=raw-secret-value-0123456789\n"})
	r := &ctis.Report{Findings: []ctis.Finding{{Type: ctis.FindingTypeSecret, Title: "key", Location: &ctis.FindingLocation{Path: ".env", StartLine: 1, EndLine: 1, Snippet: "API_****"}}}}
	st := fill(t, r, root, codesnippet.Options{})
	if r.Findings[0].Location.ContextSnippet != "" || r.Findings[0].Location.Snippet != "API_****" || st.Locations != 0 {
		t.Fatalf("secret finding read: %+v %+v", r.Findings[0].Location, st)
	}
}

func TestFill_Caps(t *testing.T) {
	long := strings.Repeat("x", 2000)
	root := tree(t, map[string]string{
		"big.go":  numbered(200, nil),
		"min.js":  numbered(20, map[int]string{10: long}),
		"near.js": numbered(20, map[int]string{14: long}),
		"bin.dat": "line 1\nline\x00 2\nline 3\n",
		"wide.go": numbered(40, map[int]string{
			15: strings.Repeat("a", 1020), 16: strings.Repeat("b", 1020), 17: strings.Repeat("c", 1020),
			18: "flagged", 19: strings.Repeat("d", 1020), 20: strings.Repeat("e", 1020), 21: strings.Repeat("f", 1020),
		}),
	})
	mk := func(p string, s, e int) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "t", Location: &ctis.FindingLocation{Path: p, StartLine: s, EndLine: e}}
	}
	r := &ctis.Report{Findings: []ctis.Finding{
		mk("big.go", 50, 120),  // a 71-line match
		mk("min.js", 10, 10),   // the flagged line is over-long
		mk("near.js", 12, 12),  // a context line is over-long
		mk("bin.dat", 2, 2),    // binary
		mk("big.go", 500, 500), // past the end
		mk("wide.go", 18, 18),  // the context is over its byte cap
	}}
	fill(t, r, root, codesnippet.Options{})
	l := r.Findings[0].Location
	if n := strings.Count(l.Snippet, "\n") + 1; n != codesnippet.DefaultMaxSnippetLines || !strings.HasPrefix(l.Snippet, "line 50\n") {
		t.Fatalf("snippet has %d lines", n)
	}
	if n := strings.Count(l.ContextSnippet, "\n") + 1; n > codesnippet.DefaultMaxContextLines || l.ContextStartLine != 45 {
		t.Fatalf("context has %d lines from %d", n, l.ContextStartLine)
	}
	if l := r.Findings[1].Location; l.Snippet != "" || l.ContextSnippet != "" {
		t.Fatalf("over-long line read: %d bytes", len(l.Snippet)+len(l.ContextSnippet))
	}
	if l := r.Findings[2].Location; l.Snippet != "line 12" || l.ContextStartLine != 7 || !strings.HasSuffix(l.ContextSnippet, "line 13") {
		t.Fatalf("context must stop before the over-long line: from %d %q", l.ContextStartLine, l.ContextSnippet)
	}
	if l := r.Findings[3].Location; l.Snippet != "" || l.ContextSnippet != "" {
		t.Fatalf("binary read: %+v", l)
	}
	if l := r.Findings[4].Location; l.Snippet != "" || l.ContextSnippet != "" {
		t.Fatalf("past the end: %+v", l)
	}
	l = r.Findings[5].Location
	if len(l.ContextSnippet) > codesnippet.DefaultMaxContextBytes || !strings.Contains(l.ContextSnippet, "flagged") {
		t.Fatalf("context %d bytes", len(l.ContextSnippet))
	}
	if first := strings.SplitN(l.ContextSnippet, "\n", 2)[0]; l.ContextStartLine != 15 || first != strings.Repeat("a", 1020) {
		t.Fatalf("context start %d first %.10q", l.ContextStartLine, first)
	}
}

func TestFill_MaxLocations(t *testing.T) {
	root := tree(t, map[string]string{"a.go": numbered(10, nil)})
	r := &ctis.Report{}
	for i := 0; i < 5; i++ {
		r.Findings = append(r.Findings, ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "t", Location: &ctis.FindingLocation{Path: "a.go", StartLine: 2}})
	}
	st := fill(t, r, root, codesnippet.Options{MaxLocations: 3})
	if st.Locations != 3 || r.Findings[4].Location.Snippet != "" {
		t.Fatalf("stats %+v", st)
	}
}

// The receiver keys a SAST finding on the hash of its code: a snippet read
// here carries the hash of the code as the file holds it (masking and the
// snippet cap change nothing), and a hash already set is kept.
func TestFill_SnippetHashKeepsTheKey(t *testing.T) {
	const pw = "hunter2-very-long-value"
	code := map[int]string{3: `db.connect(password = "` + pw + `")`}
	root := tree(t, map[string]string{"a.py": numbered(40, code), "b.py": numbered(40, nil)})
	r := &ctis.Report{Findings: []ctis.Finding{
		{Type: ctis.FindingTypeVulnerability, Title: "t", Location: &ctis.FindingLocation{Path: "a.py", StartLine: 3, EndLine: 3}},
		{Type: ctis.FindingTypeVulnerability, Title: "t", Location: &ctis.FindingLocation{Path: "b.py", StartLine: 1, EndLine: 30}},
		{Type: ctis.FindingTypeVulnerability, Title: "t", Location: &ctis.FindingLocation{Path: "b.py", StartLine: 5, EndLine: 5},
			PartialFingerprints: map[string]string{fingerprint.PartialSnippetHash: "0123456789abcdef0123456789abcdef"}},
	}}
	fill(t, r, root, codesnippet.Options{})
	if got, want := r.Findings[0].PartialFingerprints[fingerprint.PartialSnippetHash], fingerprint.SnippetHash(code[3]); got != want {
		t.Fatalf("hash %q, want the hash of the unmasked line %q", got, want)
	}
	if strings.Contains(r.Findings[0].Location.Snippet, pw) {
		t.Fatal("credential in the snippet")
	}
	if got, want := r.Findings[1].PartialFingerprints[fingerprint.PartialSnippetHash], fingerprint.SnippetHash(lines(1, fingerprint.MaxSnippetHashLines)); got != want {
		t.Fatalf("long match: hash %q, want the hash of its first %d lines", got, fingerprint.MaxSnippetHashLines)
	}
	if got := r.Findings[2].PartialFingerprints[fingerprint.PartialSnippetHash]; got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("producer hash replaced: %q", got)
	}
}
