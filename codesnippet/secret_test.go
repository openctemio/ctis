package codesnippet_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/codesnippet"
)

var secretValue = "Harbour-" + "Lantern-4471" // made up

func secretReport(path string, start, end int) *ctis.Report {
	return &ctis.Report{Findings: []ctis.Finding{{Type: ctis.FindingTypeSecret, RuleID: "generic-password",
		Location: &ctis.FindingLocation{Path: path, StartLine: start, EndLine: end, Snippet: "DB_PASSWORD=****"},
		Secret:   &ctis.SecretDetails{MaskedValue: ctis.MaskSecretMatch(secretValue)}}}}
}

// fillSecret runs Fill on one secret finding and checks that the value is
// nowhere in the report.
func fillSecret(t *testing.T, files map[string]string, r *ctis.Report, o codesnippet.Options) (*ctis.FindingLocation, string) {
	t.Helper()
	dir, err := codesnippet.Dir(tree(t, files))
	if err != nil {
		t.Fatal(err)
	}
	before := *r.Findings[0].Secret
	codesnippet.Fill(r, dir, o)
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secretValue) {
		t.Fatalf("the secret is in the report: %s", out)
	}
	f := &r.Findings[0]
	if f.Secret.MaskedValue != before.MaskedValue {
		t.Fatalf("the masked value moved to %q", f.Secret.MaskedValue)
	}
	facts, err := f.SecretFacts()
	if err != nil {
		t.Fatal(err)
	}
	if facts == nil {
		return f.Location, ""
	}
	return f.Location, facts.Lines
}

func secretOptions() codesnippet.Options {
	return codesnippet.Options{Secrets: true, Known: []string{secretValue}}
}

func TestFill_SecretLinesAround(t *testing.T) {
	body := numbered(30, map[int]string{12: "DB_PASSWORD=" + secretValue, 14: "MAIL_PASSWORD=Copper-Meadow-9"})
	l, state := fillSecret(t, map[string]string{"app.env": body}, secretReport("app.env", 12, 12), secretOptions())
	if state != ctis.SecretLinesAround || l.ContextStartLine != 7 {
		t.Fatalf("state %q, first line %d", state, l.ContextStartLine)
	}
	want := "line 7\nline 8\nline 9\nline 10\nline 11\nDB_PASSWORD=********\nline 13\nMAIL_PASSWORD=********\nline 15\nline 16\nline 17"
	if l.ContextSnippet != want {
		t.Fatalf("got %q", l.ContextSnippet)
	}
	if l.Snippet != "DB_PASSWORD=****" {
		t.Fatalf("the match moved to %q", l.Snippet)
	}
}

func TestFill_SecretWholeFileIsAKey(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("Q0ZHSktMTU5PUFFSU1RVVldYWVo=\n", 3) + "-----END PRIVATE KEY-----"
	r := secretReport("id.pem", 1, 5)
	r.Findings[0].Secret.MaskedValue = ctis.MaskSecretMatch(key)
	l, state := fillSecret(t, map[string]string{"id.pem": key + "\n"}, r,
		codesnippet.Options{Secrets: true, Known: []string{key}})
	if state != ctis.SecretLinesWholeFile || l.ContextSnippet != "-----BEGIN PRIVATE KEY-----\n[hidden, 3 lines]\n-----END PRIVATE KEY-----" {
		t.Fatalf("state %q, lines %q", state, l.ContextSnippet)
	}
}

// Lines are read only where the file holds the secret at the reported lines,
// and only when the caller asks and knows the secret.
func TestFill_SecretNotRead(t *testing.T) {
	good := numbered(30, map[int]string{12: "DB_PASSWORD=" + secretValue})
	for _, c := range []struct {
		name, file, body, path string
		o                      codesnippet.Options
		state                  string
	}{
		{"moved", "app.env", numbered(30, map[int]string{3: "DB_PASSWORD=" + secretValue}), "app.env", secretOptions(), ctis.SecretLinesNotInFiles},
		{"removed", "app.env", numbered(30, nil), "app.env", secretOptions(), ctis.SecretLinesNotInFiles},
		{"no such file", "app.env", good, "old.env", secretOptions(), ctis.SecretLinesNotInFiles},
		{"binary line", "app.env", numbered(30, map[int]string{12: "\x00" + secretValue}), "app.env", secretOptions(), ctis.SecretLinesUnreadable},
		{"outside the tree", "app.env", good, "../app.env", secretOptions(), ctis.SecretLinesUnreadable},
		{"switched off", "app.env", good, "app.env", codesnippet.Options{SecretsOff: true, Known: []string{secretValue}}, ctis.SecretLinesOff},
		{"not asked for", "app.env", good, "app.env", codesnippet.Options{Known: []string{secretValue}}, ""},
		{"secret not known", "app.env", good, "app.env", codesnippet.Options{Secrets: true}, ctis.SecretLinesUnreadable},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, state := fillSecret(t, map[string]string{c.file: c.body}, secretReport(c.path, 12, 12), c.o)
			if l.ContextSnippet != "" || l.ContextStartLine != 0 {
				t.Fatalf("lines were read: %q", l.ContextSnippet)
			}
			if state != c.state {
				t.Fatalf("state %q, want %q", state, c.state)
			}
		})
	}
}

// Another scanner's secret on the same line, which the caller does not know,
// is no reason to read the line.
func TestFill_SecretOfAnotherScanner(t *testing.T) {
	r := secretReport("app.env", 12, 12)
	r.Findings[0].Secret.MaskedValue = "Copp********"
	body := numbered(30, map[int]string{12: "DB_PASSWORD=" + secretValue})
	if l, state := fillSecret(t, map[string]string{"app.env": body}, r, secretOptions()); state != ctis.SecretLinesUnreadable || l.ContextSnippet != "" {
		t.Fatalf("state %q, lines %q", state, l.ContextSnippet)
	}
}

// A long key does not push the lines over their limit or out of step.
func TestFill_SecretLongKey(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("Q0ZHSktMTU5PUFFSU1RVVldYWVo=\n", 300) + "-----END PRIVATE KEY-----"
	r := secretReport("app.conf", 3, 304)
	r.Findings[0].Secret.MaskedValue = ctis.MaskSecretMatch(key)
	l, state := fillSecret(t, map[string]string{"app.conf": "a\nb\n" + key + "\nc\n"}, r, codesnippet.Options{Secrets: true, Known: []string{key}})
	want := "a\nb\n-----BEGIN PRIVATE KEY-----\n[hidden, 300 lines]\n-----END PRIVATE KEY-----\nc"
	if state != ctis.SecretLinesAround || l.ContextStartLine != 1 || l.ContextSnippet != want {
		t.Fatalf("state %q, from %d: %q", state, l.ContextStartLine, l.ContextSnippet)
	}
}

// A long or binary line beside the secret is hidden; the lines after it keep
// their numbers.
func TestFill_SecretBesideUnreadableLine(t *testing.T) {
	body := numbered(30, map[int]string{10: strings.Repeat("x", 5000), 12: "DB_PASSWORD=" + secretValue, 13: "a\x00b"})
	l, _ := fillSecret(t, map[string]string{"app.env": body}, secretReport("app.env", 12, 12), secretOptions())
	got := strings.Split(l.ContextSnippet, "\n")
	if l.ContextStartLine != 7 || len(got) != 11 || got[3] != "[line hidden]" || got[6] != "[line hidden]" || got[7] != "line 14" {
		t.Fatalf("from %d: %q", l.ContextStartLine, got)
	}
}
