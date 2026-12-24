package importer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

// Facts about a secret are sent only when known, and never give a short
// secret's exact length away.
func TestLeaks_Facts(t *testing.T) {
	yes, no := true, false
	pem := func(head string) string {
		return "-----BEGIN RSA PRIVATE KEY-----\n" + head + strings.Repeat("Q0ZHSktMTU5PUFFSU1RVVldYWVo=\n", 3) + "-----END RSA PRIVATE KEY-----"
	}
	for _, c := range []struct {
		name, secret string
		length       int
		want         ctis.SecretFacts
	}{
		{"token", leakToken, len(leakToken), ctis.SecretFacts{Placeholder: &no}},
		{"short", leakPass, 0, ctis.SecretFacts{ShortLength: true, Placeholder: &no}},
		{"default password", "changeme", 0, ctis.SecretFacts{ShortLength: true, Placeholder: &no}},
		{"placeholder", "<your-api-key-goes-here>", 24, ctis.SecretFacts{Placeholder: &yes}},
		{"one character", strings.Repeat("x", 20), 20, ctis.SecretFacts{Placeholder: &yes}},
		{"key", pem(""), len(pem("")), ctis.SecretFacts{KeyLines: 5, Passphrase: &no, Placeholder: &no}},
		{"key with a passphrase", pem("Proc-Type: 4,ENCRYPTED\n\n"), len(pem("Proc-Type: 4,ENCRYPTED\n\n")),
			ctis.SecretFacts{KeyLines: 7, Passphrase: &yes, Placeholder: &no}},
	} {
		t.Run(c.name, func(t *testing.T) {
			in, err := json.Marshal([]map[string]any{{"RuleID": "r", "File": "a.env", "StartLine": 1, "Match": c.secret, "Secret": c.secret}})
			if err != nil {
				t.Fatal(err)
			}
			res, err := parseString(t, string(in), Options{Format: FormatBetterleaks, Repository: "github.com/example/shop"})
			if err != nil {
				t.Fatal(err)
			}
			f := &res.Report.Findings[0]
			got, err := f.SecretFacts()
			if err != nil {
				t.Fatal(err)
			}
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(&c.want)
			if string(g) != string(w) || f.Secret.Length != c.length {
				t.Fatalf("facts %s, length %d; want %s, %d", g, f.Secret.Length, w, c.length)
			}
		})
	}
}
