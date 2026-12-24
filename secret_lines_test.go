package ctis

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// Made-up secrets, put together at run time so that no scanner flags this
// file.
var (
	linesToken = "ghp_" + "9fK2xLq7RzT4mWv8Np3Yb6HcQ1sD5gJ0"
	linesPass  = "Harbour-Lantern-4471"
)

// linesKey is a PEM block of n body lines that are no real key.
func linesKey(label string, n int) (text string, body []string) {
	for i := range n {
		raw := strings.Repeat(fmt.Sprintf("k%02dXq", i), 10)[:48]
		body = append(body, base64.StdEncoding.EncodeToString([]byte(raw)))
	}
	return "-----BEGIN " + label + "-----\n" + strings.Join(body, "\n") + "\n-----END " + label + "-----", body
}

// noPart fails when 8 characters in a row of a secret are in s.
func noPart(t *testing.T, s string, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		for i := 0; i+8 <= len(sec); i++ {
			if strings.Contains(s, sec[i:i+8]) {
				t.Fatalf("part %q of a secret is shown in:\n%s", sec[i:i+8], s)
			}
		}
	}
}

func TestSecretLines_ValueHiddenRestKept(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"env", "MODE=fast\nDB_PASSWORD=" + linesPass + "\nPORT=5432", "MODE=fast\nDB_PASSWORD=********\nPORT=5432"},
		{"quoted", `password = "` + linesPass + `" # main`, `password = "********" # main`},
		{"YAML", "  password: " + linesPass, "  password: ********"},
		{"JSON", `{"user": "app", "password": "` + linesPass + `"}`, `{"user": "app", "password": "********"}`},
		{"URL", "url: postgres://app:" + linesPass + "@db.example.com/x", "url: postgres://app:********@db.example.com/x"},
		{"header", `curl -H "Authorization: Bearer ` + linesToken + `" https://example.com`, `curl -H "Authorization: Bearer ghp_********" https://example.com`},
		{"option", "tool --token " + linesPass + " -v", "tool --token ******** -v"},
		{"two on one line", "A_TOKEN=" + linesToken + " B_PASSWORD=" + linesPass + " run", "A_TOKEN=ghp_******** B_PASSWORD=******** run"},
		{"in a comment above", "# was " + linesPass + "\nDB_PASSWORD=" + linesPass, "# was ********\nDB_PASSWORD=********"},
		{"CRLF", "MODE=fast\r\nDB_PASSWORD=" + linesPass + "\r\nPORT=1", "MODE=fast\r\nDB_PASSWORD=********\r\nPORT=1"},
		{"non-ASCII", "# mật khẩu\nDB_PASSWORD=" + linesPass, "# mật khẩu\nDB_PASSWORD=********"},
		{"nothing to hide", "password = getPassword()\nif token == nil {\nsecret: ${NAME}", "password = getPassword()\nif token == nil {\nsecret: ${NAME}"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := SecretLines(c.in, linesPass, linesToken)
			if got != c.want {
				t.Fatalf("got  %q\nwant %q", got, c.want)
			}
			if again := SecretLines(got, linesPass, linesToken); again != got {
				t.Fatalf("a second pass changed it: %q", again)
			}
		})
	}
}

// A secret beside the reported one is hidden although no scanner named it.
func TestSecretLines_UnreportedSecretBesideIt(t *testing.T) {
	got := SecretLines("DB_PASSWORD="+linesPass+"\nMAIL_PASSWORD=Copper-Meadow-9\nX="+linesToken, linesPass)
	noPart(t, got, linesPass, "Copper-Meadow-9", linesToken)
	if !strings.Contains(got, "MAIL_PASSWORD=********") {
		t.Fatalf("the name is lost: %q", got)
	}
}

func TestSecretLines_Key(t *testing.T) {
	key, body := linesKey("RSA PRIVATE KEY", 24)
	want := "-----BEGIN RSA PRIVATE KEY-----\n[hidden, 24 lines]\n-----END RSA PRIVATE KEY-----"
	if got := SecretLines("a: 1\n"+key+"\nb: 2", key); got != "a: 1\n"+want+"\nb: 2" {
		t.Fatalf("got %q", got)
	}
	if got := SecretLines(key); got != want {
		t.Fatalf("a key nobody reported: %q", got)
	}
	if got := SecretLines(want); got != want {
		t.Fatalf("a hidden key changed: %q", got)
	}
	headers := strings.Replace(key, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n", 1)
	got := SecretLines(headers, headers)
	noPart(t, got, append(body, "00112233445566778899AABBCCDDEEFF")...)
	if !strings.Contains(got, "[hidden, 27 lines]") {
		t.Fatalf("key headers count as hidden: %q", got)
	}
}

func TestSecretLines_KeyCutOrDressedUp(t *testing.T) {
	key, body := linesKey("RSA PRIVATE KEY", 24)
	lines := strings.Split(key, "\n")
	for name, in := range map[string]string{
		"no END":                  strings.Join(lines[:len(lines)-1], "\n") + "\nplain text after it",
		"window begins inside":    strings.Join(lines[5:], "\n"),
		"window is all body":      strings.Join(lines[5:12], "\n"),
		"indented":                "key: |\n  " + strings.Join(lines, "\n  "),
		"escaped line breaks":     `{"key": "` + strings.Join(lines, `\n`) + `"}`,
		"joined strings":          `"` + strings.Join(lines, "\\n\" +\n\"") + `"`,
		"base64 of the key":       "data: " + base64.StdEncoding.EncodeToString([]byte(key)),
		"marker beside a raw key": lines[0] + "\n[hidden, 24 lines]\n" + strings.Join(lines[1:], "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			got := SecretLines(in, key)
			noPart(t, got, append(body, base64.StdEncoding.EncodeToString([]byte(key)))...)
			if name != "base64 of the key" {
				noPart(t, SecretLines(in), body...) // nobody reported it
			}
		})
	}
	if got := SecretLines("-----BEGIN PRIVATE KEY " + linesToken + "-----\nx"); strings.Contains(got, linesToken) {
		t.Fatalf("the label carries a secret: %q", got)
	}
}

func TestSecretLines_KeyInAComment(t *testing.T) {
	in := "## key: |\n##   -----BEGIN RSA PRIVATE KEY-----\n##   ...\n##   -----END RSA PRIVATE KEY-----\n## b: 2"
	want := "## key: |\n##   -----BEGIN RSA PRIVATE KEY-----\n[hidden, 1 lines]\n##   -----END RSA PRIVATE KEY-----\n## b: 2"
	if got := SecretLines(in); got != want {
		t.Fatalf("got %q", got)
	}
}

// A label nobody knows is not shown, and a second pass finds the same.
func TestSecretLines_OddLabelIsStable(t *testing.T) {
	in := "a: 1\n-----BEGIN my PRIVATE KEY-----\n-----END PRIVATE KEY-----\nb: 2"
	got := SecretLines(in)
	if got != "a: 1\n-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\nb: 2" || SecretLines(got) != got {
		t.Fatalf("got %q, then %q", got, SecretLines(got))
	}
}

// Two inputs the fuzzing found: a second pass changed the text.
func TestSecretLines_FoundByFuzzing(t *testing.T) {
	for in, want := range map[string]string{
		"-----BEGIN PRIVATE KEY\n-----END PRIVATE KEY-----0":    "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----0",
		"-----BEGIN PRIVATE KEY\n-----END PRIVATE KEY-----\x00": "-----BEGIN PRIVATE KEY-----\n[hidden, 1 lines]",
	} {
		if got := SecretLines(in); got != want || SecretLines(got) != got {
			t.Errorf("%q gave %q, then %q", in, got, SecretLines(got))
		}
	}
}

// A marker split by a character nobody sees still starts a key.
func TestSecretLines_KeyBehindHiddenCharacter(t *testing.T) {
	in := "a: 1\n-----BEG\u200bIN PRIVATE KEY-----\nshort body\n-----END PRIVATE KEY-----\nb: 2"
	got := SecretLines(in)
	if strings.Contains(got, "short body") || !strings.HasSuffix(got, "\nb: 2") || SecretLines(got) != got {
		t.Fatalf("got %q, then %q", got, SecretLines(got))
	}
}

func TestSecretLines_ReferencesStay(t *testing.T) {
	for _, in := range []string{
		"Password: opts.Password,", "client_secret = var.client_secret", "oldPassword := person.password",
		"password: ${{ secrets.DEPLOY_TOKEN }}", "url: https://app:${DB_PASSWORD}@db.example.com/x",
	} {
		if got := SecretLines(in); got != in {
			t.Errorf("got %q for %q", got, in)
		}
	}
}

func TestSecretLines_SplitOverLines(t *testing.T) {
	secret := linesPass + "\n" + "Second-Part-88213"
	got := SecretLines("p = '''"+secret+"'''\nq = 1", secret)
	noPart(t, got, linesPass, "Second-Part-88213")
	if !strings.HasSuffix(got, "\nq = 1") {
		t.Fatalf("the line after it is lost: %q", got)
	}
}

func TestSecretLines_RefusesWhenInDoubt(t *testing.T) {
	const hidden = "[line hidden]"
	for name, line := range map[string]string{
		"long line":                     "x = " + strings.Repeat("ab ", 400),
		"no text":                       "x\x00y",
		"no UTF-8":                      "x \xff\xfe y",
		"a word that could be a secret": "foo(Zk3vQ9xLm2Rt7WbN4pYs8Hd1)",
	} {
		if got := SecretLines("a: 1\n" + line + "\nb: 2"); got != "a: 1\n"+hidden+"\nb: 2" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A marker or asterisks excuse nothing but themselves.
func TestSecretLines_FalseMarkers(t *testing.T) {
	for _, in := range []string{
		"DB_PASSWORD=******** " + linesToken,
		"[line hidden] " + linesToken,
		"[hidden, 24 lines] " + linesToken,
		"token: ****" + linesToken,
	} {
		noPart(t, SecretLines(in), linesToken[4:])
	}
}

func FuzzSecretLines(f *testing.F) {
	key, _ := linesKey("PRIVATE KEY", 3)
	for _, s := range []string{"DB_PASSWORD=%s", "a\n%s\r\nb", "-----BEGIN %s", "\"%s\\n%s\"", key + "%s", "a\n-----BEGIN my PRIVATE KEY\n-----END PRIVATE KEY-----%s"} {
		f.Add(strings.ReplaceAll(s, "%s", linesPass))
	}
	f.Fuzz(func(t *testing.T, in string) {
		got := SecretLines(in, linesPass)
		if strings.Contains(in, linesPass) {
			for i := 0; i+8 <= len(linesPass); i++ {
				if p := linesPass[i : i+8]; strings.Contains(got, p) && strings.Count(in, p) == strings.Count(in, linesPass) {
					t.Fatalf("%q is shown for %q: %q", p, in, got)
				}
			}
		}
		if again := SecretLines(got, linesPass); again != got {
			t.Fatalf("not stable: %q -> %q", got, again)
		}
	})
}

// Text that never comes to rest is not shown.
func TestSecretLines_LastPassHides(t *testing.T) {
	if out, ok := settle("a", func(s string) string { return s + "a" }); ok || out != "" {
		t.Fatalf("got %q, %v", out, ok)
	}
	if out, ok := settle("aaaa", func(s string) string { return strings.Replace(s, "a", "b", 1) }); !ok || out != "bbbb" {
		t.Fatalf("got %q, %v", out, ok)
	}
}

// Each form was shown before the measurement on the families.
func TestSecretLines_FormsOfTheFamilies(t *testing.T) {
	word := "Tr0ub4dor" // a password no rule knows by its look
	npm := "npm_" + "9fK2xLq7RzT4mWv8Np3Yb6HcQ1sD5gJ0aBcD"
	for _, c := range []struct{ name, in, want string }{
		{"SSH2 key in a YAML block", "port: 1\ntls_key: |\n  ---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n  P2/56wAAAUwAAAA3\n  ---- END SSH2 ENCRYPTED PRIVATE KEY ----\nmode: fast",
			"port: 1\ntls_key: |\n  ---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n[hidden, 1 lines]\n  ---- END SSH2 ENCRYPTED PRIVATE KEY ----\nmode: fast"},
		{"percent-encoded token", "https://api.example.com/items?id=endr%2Befmbuc7gk-hqbkvs&page=2", "https://api.example.com/items?id=********&page=2"},
		{"percent-encoded words", "https://api.example.com/items?id=first%20name%2Flast&page=2", "https://api.example.com/items?id=first%20name%2Flast&page=2"},
		{"prefix no other name has", "settings.value = \"$aact_prod_" + "hbuztfidqraikx-iqtq_\"", "settings.value = \"$aact_prod_********\""},
		{"YAML block", "password: |\n  " + word + "\nport: 1", "password: |\n  ********\nport: 1"},
		{"YAML list", "password:\n  - " + word + "\nport: 1", "password:\n  - ********\nport: 1"},
		{"YAML map below a name", "credentials:\n  user: app\n  port: 1", "credentials:\n  user: app\n  port: 1"},
		{"YAML name and value", "- name: DB_PASSWORD\n  value: " + word + "\n- name: MODE\n  value: fast", "- name: DB_PASSWORD\n  value: ********\n- name: MODE\n  value: fast"},
		{"JSON on the next line", "\"password\":\n  \"" + word + "\",\n\"port\": 1", "\"password\":\n  \"********\",\n\"port\": 1"},
		{"XML on its own line", "<password>\n  " + word + "\n</password>", "<password>\n  ********\n</password>"},
		{"XML property", "<name>db.password</name>\n<value>" + word + "</value>", "<name>db.password</name>\n<value>********</value>"},
		{"Terraform", "variable \"db_password\" {\n  type = string\n  default = \"" + word + "\"\n}", "variable \"db_password\" {\n  type = string\n  default = \"********\"\n}"},
		{"line continued", "PASSWORD=Tr0ub\\\n4dor\nPORT=1", "PASSWORD=********\\\n********\nPORT=1"},
		{"line continued, first part reads as a word", "PASSWORD=on\\\ns37\nPORT=1", "PASSWORD=********\\\n********\nPORT=1"},
		{"line continued, first part reads as a path", "API_KEY=2wo7OVe/51bASJvN/+q0bjb4gMbM/3l4vdkYMT4cpW\\\nSmBlaxc63x\nPORT=1", "API_KEY=********\\\n********\nPORT=1"},
		{"line continued, a key of a service", "ZOHO_ZAPI_KEY=1003.fdfe0f4cccebc\\\n5acaddb926de66d71ae\nPORT=1", "ZOHO_ZAPI_KEY=********\\\n********\nPORT=1"},
		{"value like an option", "tool --api-token -mrh_1patfnoayckzwjq --yes", "tool --api-token ******** --yes"},
		{"option after an option", "tool --token -v --yes", "tool --token -v --yes"},
		{"token in two parts", "tool --access-token 2016725214286992|bhioilbptd186rtx-krcj --yes", "tool --access-token ********|******** --yes"},
		{"value ends like a name", "api_key = apk_q6BbM169S6a/iynVOzJshCMZPrG0uAz6/PW=\nport = 1", "api_key = ********\nport = 1"},
		{"command continued", "tool --token " + word + " \\\n  --yes", "tool --token ******** \\\n  --yes"},
		{"two strings", `password = "Tr0ub" + "4dor" // main`, `password = "********" + "********" // main`},
		{"two strings, two lines", "password = \"Tr0ub\" +\n  \"4dor\"\nport = 1", "password = \"********\" +\n  \"********\"\nport = 1"},
		{"setter", `config.set("db_password", "` + word + `", 5)`, `config.set("db_password", "********", 5)`},
		{"default", `password = os.environ.get("PASSWORD", "` + word + `")`, `password = os.environ.get("PASSWORD", "********")`},
		{"compare", `if password == "` + word + `" {`, `if password == "********" {`},
		{"string in a string", `body: "{\"password\":\"` + word + `\",\"id\":1}"`, `body: "{\"password\":\"********\",\"id\":1}"`},
		{"SQL", "ALTER USER app IDENTIFIED BY '" + word + "';", "ALTER USER app IDENTIFIED BY '********';"},
		{"netrc", "machine git.example.com login app password " + word, "machine git.example.com login app password ********"},
		{"pgpass", "db.example.com:5432:app:app:" + word, "db.example.com:5432:app:app:********"},
		{"curl", "curl -u 'app:" + word + "' https://api.example.com", "curl -u 'app:********' https://api.example.com"},
		{"sshpass", "sshpass -p " + word + " ssh app@example.com", "sshpass -p ******** ssh app@example.com"},
		{"mysql", "mysql -u app -p" + word + " shop", "mysql -u app -p******** shop"},
		{"stdin", "echo " + word + " | docker login -u app --password-stdin", "echo ******** | docker login -u app --password-stdin"},
		{"tcp()", `dsn := "app:` + word + `@tcp(db.example.com:3306)/app"`, `dsn := "app:********@tcp(db.example.com:3306)/app"`},
		{"cookie", "Cookie: lang=en; sessionid=" + word + "; theme=dark", "Cookie: lang=en; sessionid=********; theme=dark"},
		{"name in one word", "SMTPPASS=" + word, "SMTPPASS=********"},
		{"password like a path", "DB_PASSWORD=/copper/forest/639", "DB_PASSWORD=********"},
		{"path of a password", "DB_PASSWORD=/run/secrets/db", "DB_PASSWORD=/run/secrets/db"},
		{"sentence", "# the password is " + word, "# the password is ********"},
		{"token without a name", `client = connect("` + npm + `")`, `client = connect("npm_********")`},
		{"token in base64", "data: " + base64.StdEncoding.EncodeToString([]byte(npm)), "data: ********"},
		{"names that look like tokens", "npm_config_cache = 1\nel = document.getMySqlBuilder()", "npm_config_cache = 1\nel = document.getMySqlBuilder()"},
		{"template", `name: {{ include "tpl" (dict "value" .Values.app.extraSecret "context" $) }}`, `name: {{ include "tpl" (dict "value" .Values.app.extraSecret "context" $) }}`},
		{"PuTTY key", "Private-Lines: 2\nAAAAB3NzaC1yc2E\nAAAADAQABAAAB\nPrivate-MAC: 00aa11bb", "Private-Lines: 2\n********\n********\nPrivate-MAC: ********"},
		{"Kubernetes Secret", "kind: Secret\nmetadata:\n  name: app\ndata:\n  uri: aGVsbG8\ntype: Opaque", "kind: Secret\nmetadata:\n  name: app\ndata:\n  uri: ********\ntype: Opaque"},
		{"Kubernetes ConfigMap", "kind: ConfigMap\ndata:\n  mode: fast", "kind: ConfigMap\ndata:\n  mode: fast"},
		{"base64 with an ending", "  motto: aGVsbG8xMg==", "  motto: ********"},
		{"any key", `encryptor_key = "QWERTYUIOP12ASDFGHJK"`, `encryptor_key = "********"`},
		{"login", `client.login("app", "sunshine")`, `client.login("app", "********")`},
		{"case label", "case token:\n  return next()", "case token:\n  return next()"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := SecretLines(c.in)
			if got != c.want {
				t.Fatalf("got  %q\nwant %q", got, c.want)
			}
			if again := SecretLines(got); again != got {
				t.Fatalf("a second pass changed it: %q", again)
			}
		})
	}
}

// A secret somebody reported is hidden also where a rule cannot know it.
func TestSecretLines_KnownInOtherForms(t *testing.T) {
	secret := "Harbour&Lantern<4471"
	for _, in := range []string{
		`x="Harbour&amp;Lantern&lt;4471"`,
		"x = \"Harbour&Lan\" + \"tern<4471\"",
		"x = \"Harbour&Lan\" +\n  \"tern<4471\"",
		"x=Harbour&Lan\\\ntern<4471",
		fmt.Sprintf("x: %x", secret),
	} {
		noPart(t, SecretLines(in, secret), "Harbour&", "Lantern<4471", "4c616e7465726e", "tern<4471", "amp;Lantern")
	}
}
