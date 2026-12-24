package ctis

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The secrets SecretLines still shows, measured on a labelled set of made-up
// values: one family for each form of secret the common scanners report
// (testdata/secret_families.tsv), written in each form of a file, once as the
// secret that was found and once as a second one nobody reported.
//
// The race detector makes the set 10 times slower, so with it one case in 11
// runs; CI runs the whole set in its own step without it.
// SECRET_SET_ROUNDS=20 draws more values, SECRET_SET_SEED=1 others;
// SECRET_SET_REPORT=file writes the counts of each family and
// one line for each case that is not hidden.

type secretFamily struct {
	name  string
	shape *syntax.Regexp
	value func(r *rand.Rand) string // for the families written here
}

func secretFamilies(t testing.TB) (secrets, identifiers []secretFamily) {
	t.Helper()
	raw, err := os.ReadFile("testdata/secret_families.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("bad line %q", line)
		}
		shape, err := syntax.Parse(f[2], syntax.Perl)
		if err != nil {
			t.Fatalf("%s: %v", f[1], err)
		}
		if f[0] == "secret" {
			secrets = append(secrets, secretFamily{name: f[1], shape: shape})
		} else {
			identifiers = append(identifiers, secretFamily{name: f[1], shape: shape})
		}
	}
	return secrets, identifiers
}

func (f secretFamily) draw(r *rand.Rand, round int) string {
	if f.value != nil {
		return f.value(r)
	}
	var b strings.Builder
	drawShape(&b, r, f.shape, round%2 == 1)
	return b.String()
}

// drawShape writes a random text of the shape. lower takes small letters where
// the shape leaves the case open: many real tokens are written so.
func drawShape(b *strings.Builder, r *rand.Rand, re *syntax.Regexp, lower bool) {
	repeat := func(from, to int) {
		if to < 0 {
			to = from + 20
		}
		for n := from + r.Intn(to-from+1); n > 0; n-- {
			drawShape(b, r, re.Sub[0], lower)
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
	case syntax.OpCharClass:
		var all []rune
		for i := 0; i < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= re.Rune[i+1] && c < 0x7f; c++ {
				all = append(all, c)
			}
		}
		c := all[r.Intn(len(all))]
		if small := c | 0x20; lower && c >= 'A' && c <= 'Z' && slices.Contains(all, small) {
			c = small
		}
		b.WriteRune(c)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			drawShape(b, r, s, lower)
		}
	case syntax.OpAlternate:
		drawShape(b, r, re.Sub[r.Intn(len(re.Sub))], lower)
	case syntax.OpCapture:
		drawShape(b, r, re.Sub[0], lower)
	case syntax.OpStar:
		repeat(0, -1)
	case syntax.OpPlus:
		repeat(1, -1)
	case syntax.OpQuest:
		repeat(0, 1)
	case syntax.OpRepeat:
		repeat(re.Min, re.Max)
	}
}

func drawOf(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const (
	lowerLetters = "abcdefghijklmnopqrstuvwxyz"
	letters      = lowerLetters + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits       = "0123456789"
	base64Chars  = letters + digits + "+/"
)

var secretWords = strings.Fields("harbour lantern orange window river copper meadow silver garden thunder pocket marble winter candle forest island")

func drawWord(r *rand.Rand) string { return secretWords[r.Intn(len(secretWords))] }

// passwordFamilies are what people type.
var passwordFamilies = []secretFamily{
	{name: "password: words and number", value: func(r *rand.Rand) string {
		w := drawWord(r)
		return strings.ToUpper(w[:1]) + w[1:] + "-" + drawWord(r) + "-" + drawOf(r, digits, 4)
	}},
	{name: "password: one word", value: func(r *rand.Rand) string { return drawWord(r) + drawWord(r) }},
	{name: "password: 8 characters", value: func(r *rand.Rand) string { return drawOf(r, letters+digits, 8) }},
	{name: "password: 14 with signs", value: func(r *rand.Rand) string {
		return drawOf(r, letters+digits, 6) + drawOf(r, "!@#%^&*+=?", 2) + drawOf(r, letters+digits, 4) + drawOf(r, "!@#%^&*+=?", 2)
	}},
	{name: "password: dollar and comma", value: func(r *rand.Rand) string {
		return drawOf(r, letters, 4) + "$" + drawOf(r, digits, 3) + "," + drawOf(r, letters, 3) + ";" + drawOf(r, digits, 2)
	}},
	{name: "password: digits", value: func(r *rand.Rand) string { return drawOf(r, digits, 8) }},
	{name: "password: starts with a sign", value: func(r *rand.Rand) string {
		return drawOf(r, "$@(~>%!", 1) + drawOf(r, letters+digits, 9)
	}},
	{name: "password: like a path or a version", value: func(r *rand.Rand) string {
		if r.Intn(2) == 0 {
			return "/" + drawWord(r) + "/" + drawWord(r) + "/" + drawOf(r, digits, 3)
		}
		return drawOf(r, digits, 2) + "." + drawOf(r, digits, 2) + "." + drawOf(r, digits, 4)
	}},
	{name: "password: 5 characters", value: func(r *rand.Rand) string { return drawOf(r, lowerLetters, 3) + drawOf(r, digits, 2) }},
}

// secretForm is one way a file holds a value. text returns the lines, without
// the ones around them, and what must not be seen of them besides the value.
type secretForm struct {
	name string
	// named: the name of the setting says that it is a credential.
	named bool
	// words: also asked with passwords; others only with tokens.
	words bool
	text  func(name, v string) (lines string, encoded []string)
}

func plainForm(format string) func(name, v string) (string, []string) {
	return func(name, v string) (string, []string) {
		return strings.NewReplacer("{n}", name, "{N}", strings.ToUpper(name), "{v}", v).Replace(format), nil
	}
}

func encodedForm(format string, encode func(string) string) func(name, v string) (string, []string) {
	return func(name, v string) (string, []string) {
		e := encode(v)
		text, _ := plainForm(format)(name, e)
		return text, []string{e}
	}
}

func jsonText(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

func xmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

func base64Text(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// halves splits a value in two.
func halves(format string) func(name, v string) (string, []string) {
	return func(name, v string) (string, []string) {
		half := len(v) / 2
		text := strings.NewReplacer("{n}", name, "{N}", strings.ToUpper(name), "{1}", v[:half], "{2}", v[half:]).Replace(format)
		return text, []string{v[:half], v[half:]}
	}
}

var secretForms = []secretForm{
	{"env", true, true, plainForm("{N}={v}")},
	{"env, quoted", true, true, plainForm(`{N}="{v}"`)},
	{"shell export", true, true, plainForm("export {N}='{v}'")},
	{"shell, before a command", true, false, plainForm("{N}={v} ./run.sh --port 80")},
	{"shell option", true, false, plainForm("tool login --{n} {v} --yes")},
	{"shell option =", true, false, plainForm("tool login --{n}={v} --yes")},
	{"shell, line continued", true, true, halves("{N}={1}\\\n{2}")},
	{"PowerShell", true, true, plainForm(`$env:{N} = "{v}"`)},
	{"YAML", true, true, plainForm("  {n}: {v}")},
	{"YAML, quoted", true, true, plainForm(`  {n}: "{v}"`)},
	{"YAML block", true, true, plainForm("  {n}: |\n    {v}")},
	{"YAML folded, two lines", true, false, halves("  {n}: >-\n    {1}\n    {2}")},
	{"YAML list below the name", true, true, plainForm("  {n}:\n    - {v}")},
	{"YAML name and value", true, true, plainForm("  - name: {N}\n    value: {v}")},
	{"YAML flow map", true, false, plainForm("  auth: { user: app, {n}: {v} }")},
	{"JSON", true, true, encodedForm(`  "{n}": "{v}",`, jsonText)},
	{"JSON, on the next line", true, true, encodedForm("  \"{n}\":\n    \"{v}\",", jsonText)},
	{"JSON name and value", true, true, encodedForm(`  {"name": "{N}", "value": "{v}"},`, jsonText)},
	{"JSON name and value, two lines", true, true, encodedForm("  \"name\": \"{N}\",\n  \"value\": \"{v}\"", jsonText)},
	{"JSON inside a string", true, false, encodedForm(`  "body": "{\"{n}\":\"{v}\"}",`, jsonText)},
	{"INI", true, true, plainForm("{n} = {v}")},
	{"properties", true, true, plainForm("app.store.{n}={v}")},
	{"TOML", true, true, encodedForm(`{n} = "{v}"`, jsonText)},
	{"XML element", true, true, encodedForm("  <{n}>{v}</{n}>", xmlText)},
	{"XML element, own line", true, true, encodedForm("  <{n}>\n    {v}\n  </{n}>", xmlText)},
	{"XML attribute", true, true, encodedForm(`  <server host="db" {n}="{v}" />`, xmlText)},
	{"XML key and value", true, true, encodedForm(`  <add key="{N}" value="{v}" />`, xmlText)},
	{"XML property", true, true, encodedForm("  <property>\n    <name>{n}</name>\n    <value>{v}</value>\n  </property>", xmlText)},
	{"Dockerfile", true, true, plainForm("ENV {N} {v}")},
	{"source, :=", true, true, encodedForm(`	{n} := "{v}"`, jsonText)},
	{"source, constant with type", true, true, encodedForm(`	private static final String {N} = "{v}";`, jsonText)},
	{"source, map =>", true, true, encodedForm(`    '{n}' => "{v}",`, jsonText)},
	{"source, map to", true, true, encodedForm(`    "{n}" to "{v}",`, jsonText)},
	{"source, setter", true, true, encodedForm(`	config.set("{n}", "{v}");`, jsonText)},
	{"source, compare", true, true, encodedForm(`	if {n} == "{v}" {`, jsonText)},
	{"source, default value", true, true, encodedForm(`	{n} = os.environ.get("{N}", "{v}")`, jsonText)},
	{"source, two strings", true, false, halves(`	{n} = "{1}" + "{2}"`)},
	{"source, two strings, two lines", true, false, halves("	{n} = \"{1}\" +\n		\"{2}\"")},
	{"source, value on the next line", true, true, encodedForm("	{n} =\n		\"{v}\";", jsonText)},
	{"source, call without a name", false, false, encodedForm(`	client = connect("{v}")`, jsonText)},
	{"source, list", false, false, encodedForm(`	"{v}",`, jsonText)},
	{"another name", false, false, encodedForm(`	settings.value = "{v}"`, jsonText)},
	{"another name, unquoted", false, false, plainForm("value: {v}")},
	{"comment", false, false, plainForm("# the old one was {v}, now in the vault")},
	{"sentence", true, true, plainForm("# the password is {v}")},
	{"log line", false, false, plainForm("2026-01-02 10:11:12 INFO login ok with {v} from 192.0.2.7")},
	{"header", true, false, plainForm(`curl -H "X-Api-Key: {v}" https://api.example.com/items`)},
	{"header, bearer", true, false, plainForm(`curl -H "Authorization: Bearer {v}" https://api.example.com/items`)},
	{"header, no scheme", true, false, plainForm("  Authorization: {v}")},
	{"basic, base64", true, true, func(_, v string) (string, []string) {
		e := base64Text("app:" + v)
		return "  Authorization: Basic " + e, []string{e[8:]}
	}},
	{"curl user", true, true, encodedForm(`curl -u 'app:{v}' https://api.example.com/items`, func(s string) string { return s })},
	{"URL query", true, false, encodedForm("https://api.example.com/items?{n}={v}&page=2", url.QueryEscape)},
	{"URL query, other name", false, false, encodedForm("https://api.example.com/items?id={v}&page=2", url.QueryEscape)},
	{"URL user info", true, true, encodedForm("url: postgres://app:{v}@db.example.com:5432/app", url.QueryEscape)},
	{"URL, token as user", false, false, encodedForm("git clone https://{v}@git.example.com/team/app.git", url.QueryEscape)},
	{"base64, named", true, true, encodedForm("  {n}: {v}", base64Text)},
	{"base64, other name", false, false, encodedForm("  data: {v}", base64Text)},
	{"hex, other name", false, false, encodedForm("  data: {v}", func(s string) string { return hex.EncodeToString([]byte(s)) })},
	{"diff line", true, true, plainForm("-{N}={v}")},
}

// secretFiles are the places with a form of their own; {v} is the secret.
var secretFiles = []secretForm{
	{"connection: redis, no user", true, true, encodedForm("REDIS_URL=redis://:{v}@cache.example.com:6379/0", url.QueryEscape)},
	{"connection: mongodb+srv", true, true, encodedForm(`uri = "mongodb+srv://app:{v}@cluster0.example.com/app?retryWrites=true"`, url.QueryEscape)},
	{"connection: amqp", true, true, encodedForm("broker: amqps://app:{v}@mq.example.com:5671/%2F", url.QueryEscape)},
	{"connection: URL, not escaped", true, true, plainForm("url = mysql://app:{v}@db.example.com/app")},
	{"connection: JDBC query", true, true, encodedForm("jdbc.url=jdbc:postgresql://db.example.com/app?user=app&password={v}&ssl=true", url.QueryEscape)},
	{"connection: JDBC thin", true, false, plainForm("jdbc.url=jdbc:oracle:thin:app/{v}@db.example.com:1521:app")},
	{"connection: Server=", true, false, plainForm(`"Default": "Server=db.example.com;Database=app;User Id=app;Password={v};Encrypt=True"`)},
	{"connection: Pwd=", true, false, plainForm(`conn = "Driver={SQL};Server=db;Uid=app;Pwd={v};"`)},
	{"connection: key words", true, false, plainForm(`dsn := "host=db.example.com user=app password={v} dbname=app sslmode=require"`)},
	{"connection: tcp()", true, false, plainForm(`dsn := "app:{v}@tcp(db.example.com:3306)/app?parseTime=true"`)},
	{"connection: AccountKey", true, false, plainForm("AZURE_STORAGE=DefaultEndpointsProtocol=https;AccountName=example;AccountKey={v};EndpointSuffix=core.example.com")},
	{"connection: SharedAccessKey", true, false, plainForm("Endpoint=sb://example.servicebus.example.com/;SharedAccessKeyName=root;SharedAccessKey={v}")},
	{"connection: signature in a URL", true, false, encodedForm("https://example.blob.example.com/a?sv=2024-01-01&sr=b&sig={v}", url.QueryEscape)},
	{"connection: JAAS", true, true, encodedForm(`sasl.jaas.config=org.example.PlainLoginModule required username="app" password="{v}";`, jsonText)},
	{"cloud pair: credentials file", true, false, plainForm("[default]\naws_access_key_id = AKIAEXAMPLEEXAMPLE22\naws_secret_access_key = {v}")},
	{"cloud pair: CSV", false, false, plainForm("Access key ID,Secret access key\nAKIAEXAMPLEEXAMPLE22,{v}")},
	{"cloud pair: arguments", false, false, plainForm(`	creds := static("AKIAEXAMPLEEXAMPLE22", "{v}", "")`)},
	{"cloud pair: JSON", true, false, plainForm("  \"AccessKeyId\": \"AKIAEXAMPLEEXAMPLE22\",\n  \"SecretAccessKey\": \"{v}\",")},
	{"file: netrc", true, true, plainForm("machine git.example.com login app password {v}")},
	{"file: netrc, lines", true, true, plainForm("machine git.example.com\n  login app\n  password {v}")},
	{"file: pgpass", false, false, plainForm("db.example.com:5432:app:app:{v}")},
	{"file: npmrc", true, false, plainForm("//registry.example.com/:_authToken={v}")},
	{"file: npmrc _auth", true, false, encodedForm("_auth={v}", base64Text)},
	{"file: docker config", true, true, func(_, v string) (string, []string) {
		e := base64Text("app:" + v)
		return `  "registry.example.com": { "auth": "` + e + `" }`, []string{e[8:]}
	}},
	{"file: kubeconfig", true, false, encodedForm("    client-key-data: {v}", base64Text)},
	{"file: web hook", false, false, plainForm("url: https://hooks.example.com/services/T02ABCDEF/B03ABCDEF/{v}")},
	{"file: Kubernetes Secret", true, true, func(_, v string) (string, []string) {
		e := base64Text(v)
		return "kind: Secret\nmetadata:\n  name: app\ndata:\n  main.conf: " + e, []string{e}
	}},
	{"source, login", true, true, encodedForm(`	client.login("app", "{v}")`, jsonText)},
	{"file: cookie", true, false, plainForm("Cookie: lang=en; sessionid={v}; theme=dark")},
	{"file: Terraform", true, true, encodedForm("variable \"{n}\" {\n  default = \"{v}\"\n}", jsonText)},
	{"file: SQL", true, true, plainForm("CREATE USER app IDENTIFIED BY '{v}';")},
	{"file: SQL, password", true, true, plainForm("ALTER ROLE app WITH LOGIN PASSWORD '{v}';")},
	{"shell: sshpass", true, false, plainForm("sshpass -p {v} ssh app@db.example.com")},
	{"shell: mysql -p", true, false, plainForm("mysql -u app -p{v} app")},
	{"shell: echo to stdin", false, false, plainForm("echo {v} | docker login -u app --password-stdin registry.example.com")},
	{"shell: heredoc", false, false, plainForm("cat > ~/.token <<EOF\n{v}\nEOF")},
}

type secretCase struct {
	group, family, form string
	named               bool
	value               string
	lines               string
	parts               []string // what must not be seen, 6 characters or more of it
	secrets             []string // for the found one
}

var (
	linesBefore = "# service settings\nlisten = 8080\nhost = \"app.example.com\""
	linesAfter  = "retries = 3\nmode = \"fast\" # default\nregion: eu-west-1"
	otherSecret = "Harbour-Lantern-4471"
	otherLine   = "DB_PASSWORD=" + otherSecret
)

type verdict int

const (
	hidden verdict = iota
	dropped
	shown
)

// judge runs one case. spoilt reports that a line that holds no secret was
// changed.
func (c secretCase) judge(found bool) (v verdict, part string, spoilt bool, out string) {
	in, secrets := linesBefore+"\n"+c.lines+"\n"+linesAfter, c.secrets
	if secrets == nil {
		secrets = []string{c.value}
	}
	if !found {
		in, secrets = linesBefore+"\n"+otherLine+"\n"+c.lines+"\n"+linesAfter, []string{otherSecret}
	}
	out = SecretLines(in, secrets...)
	rest := out
	head, tail := strings.HasPrefix(out, linesBefore+"\n"), strings.HasSuffix(out, "\n"+linesAfter)
	if head && tail && len(out) > len(linesBefore)+len(linesAfter)+1 {
		rest = out[len(linesBefore)+1 : len(out)-len(linesAfter)-1]
	}
	scaffold := c.lines
	for _, p := range c.parts {
		if p != "" {
			scaffold = strings.ReplaceAll(scaffold, p, "\x00")
		}
	}
	for _, p := range c.parts {
		p = strings.TrimPrefix(p, publicPrefix(p))
		if len(p) < 3 {
			continue
		}
		n := min(6, len(p))
		for i := 0; i+n <= len(p); i++ {
			if s := p[i : i+n]; strings.Contains(rest, s) && !strings.Contains(scaffold, s) && !strings.Contains(hiddenValue, s) && !strings.Contains(HiddenLine, s) {
				return shown, s, !head || !tail, out
			}
		}
	}
	if strings.Contains(rest, HiddenLine) {
		return dropped, "", !head || !tail, out
	}
	return hidden, "", !head || !tail, out
}

// settingName is the name of a setting for a family.
func settingName(family string) string {
	name := strings.ReplaceAll(strings.TrimRight(family, "-"+digits), "-", "_")
	for _, end := range []string{"key", "secret", "token", "password", "pat", "passphrase", "string"} {
		if strings.HasSuffix(name, end) {
			return name
		}
	}
	return name + "_token"
}

func secretCases(t testing.TB, round int) []secretCase {
	seed := 647
	if n, err := strconv.Atoi(os.Getenv("SECRET_SET_SEED")); err == nil {
		seed = n
	}
	r := rand.New(rand.NewSource(int64(seed + round)))
	secrets, _ := secretFamilies(t)
	var out []secretCase
	add := func(group string, f secretFamily, form secretForm, name string) {
		v := f.draw(r, round)
		lines, encoded := form.text(name, v)
		parts := encoded
		if parts == nil || !strings.HasPrefix(form.name, "hex") {
			parts = append([]string{v}, encoded...)
		}
		out = append(out, secretCase{group: group, family: f.name, form: form.name, named: form.named, value: v, lines: lines, parts: parts})
	}
	for _, f := range secrets {
		service, _, _ := strings.Cut(f.name, "-")
		for _, form := range secretForms {
			add("tokens", f, form, settingName(f.name))
		}
		// The name of the service alone.
		for _, form := range secretForms {
			if form.name == "YAML" || form.name == "source, :=" || form.name == "env" {
				form.name, form.named = form.name+", service name", false
				add("tokens", f, form, service)
			}
		}
		for _, form := range secretFiles {
			add("tokens", f, form, "api_token")
		}
	}
	for _, f := range passwordFamilies {
		for _, name := range []string{"password", "db_password", "admin_pwd", "smtpPass", "DB_PASS", "PGPASSWORD", "userPassword", "redis_pw", "mat_khau", "kennwort"} {
			for _, form := range append(slices.Clone(secretForms), secretFiles...) {
				if form.words {
					add("passwords", f, form, name)
				}
			}
		}
	}
	return append(out, keyCases(r)...)
}

// keyCases are the multi-line private keys.
func keyCases(r *rand.Rand) []secretCase {
	var out []secretCase
	body := func(n, width int) (lines []string) {
		for range n - 1 {
			lines = append(lines, drawOf(r, base64Chars, width))
		}
		return append(lines, drawOf(r, base64Chars, 22)+"==")
	}
	prefixed := func(lines []string, before, after string) string {
		return before + strings.Join(lines, after+"\n"+before) + after
	}
	for _, k := range []struct {
		name, begin, end string
		head             []string
		width            int
	}{
		{"RSA", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", nil, 64},
		{"EC", "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", nil, 64},
		{"DSA", "-----BEGIN DSA PRIVATE KEY-----", "-----END DSA PRIVATE KEY-----", nil, 64},
		{"PKCS 8", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", nil, 64},
		{"OpenSSH", "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----", nil, 70},
		{"encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----", nil, 64},
		{"RSA with headers", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", []string{"Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF", ""}, 64},
		{"PGP", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", []string{"Version: 1", ""}, 64},
		{"SSH2", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", "---- END SSH2 ENCRYPTED PRIVATE KEY ----", []string{`Comment: "app"`}, 70},
		{"PuTTY", "PuTTY-User-Key-File-3: ssh-rsa", "Private-MAC: ", []string{"Encryption: none", "Comment: app", "Private-Lines: 6"}, 64},
	} {
		b := body(6, k.width)
		end := k.end
		if k.name == "PuTTY" {
			mac := drawOf(r, "0123456789abcdef", 64)
			end += mac
			b = append(b[:5:5], b[5])
		}
		whole := append(append([]string{k.begin}, append(slices.Clone(k.head), b...)...), end)
		add := func(form, lines string, parts []string) {
			out = append(out, secretCase{group: "private keys", family: "private key: " + k.name, form: form, named: true, lines: lines, parts: parts, secrets: []string{strings.Join(whole, "\n")}})
		}
		text := strings.Join(whole, "\n")
		add("key: own lines", text, b)
		add("key: indented", prefixed(whole, "    ", ""), b)
		add("key: YAML block", "  tls_key: |\n"+prefixed(whole, "    ", ""), b)
		add("key: commented out", prefixed(whole, "# ", ""), b)
		add("key: diff", prefixed(whole, "-", ""), b)
		add("key: strings", "	key := "+strings.TrimLeft(prefixed(whole, "		\"", "\\n\" +"), "\t")+"\n		\"\"", b)
		add("key: string list", "	key = [\n"+prefixed(whole, "	  '", "',")+"\n	]", b)
		add("key: one string", `  "private_key": "`+strings.ReplaceAll(text, "\n", `\n`)+`\n",`, b)
		add("key: string, continued", `	key = "`+strings.ReplaceAll(text, "\n", "\\n\\\n")+`"`, b)
		add("key: line numbers", func() string {
			var s []string
			for i, l := range whole {
				s = append(s, fmt.Sprintf("%4d  %s", i+10, l))
			}
			return strings.Join(s, "\n")
		}(), b)
		add("key: cut, no end", strings.Join(whole[:len(whole)-3], "\n"), b[:4])
		add("key: cut, no begin", strings.Join(whole[len(whole)-4:], "\n"), b[3:])
		add("key: only lines of the middle", strings.Join(b[1:5], "\n"), b[1:5])
		e := base64Text(text)
		add("key: base64 of the whole", "  tls.key: "+e, []string{e})
		var wrapped []string
		for s := e; s != ""; s = s[min(76, len(s)):] {
			wrapped = append(wrapped, s[:min(76, len(s))])
		}
		add("key: base64, wrapped", "  tls.key: |\n"+prefixed(wrapped, "    ", ""), wrapped)
	}
	// Keys that are no block.
	d := drawOf(r, letters+digits+"-_", 86)
	n := drawOf(r, base64Chars, 342) + "=="
	h := drawOf(r, "0123456789abcdef", 64)
	seed := make([]string, 12)
	for i := range seed {
		seed[i] = drawWord(r)
	}
	for _, c := range []struct{ form, lines, value string }{
		{"key: JWK", `  {"kty": "EC", "crv": "P-256", "d": "` + d + `"}`, d},
		{"key: XML", "  <RSAKeyValue><Exponent>AQAB</Exponent><D>" + n + "</D></RSAKeyValue>", n},
		{"key: hex", "	seed, _ := hex.DecodeString(\"" + h + "\")", h},
		{"key: hex 0x", "  signer: 0x" + h, h},
		{"key: bytes", "	key := []byte{0x" + strings.Join(strings.Fields(spacedHex(h[:32])), ", 0x") + "}", ", 0x" + strings.Join(strings.Fields(spacedHex(h[:32])), ", 0x")},
		{"key: words", "mnemonic: " + strings.Join(seed, " "), strings.Join(seed, " ")},
	} {
		out = append(out, secretCase{group: "private keys", family: "private key: " + strings.TrimPrefix(c.form, "key: "), form: c.form, named: true, value: c.value, lines: c.lines, parts: []string{c.value}})
	}
	return out
}

func spacedHex(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 2 {
		b.WriteString(s[i:i+2] + " ")
	}
	return b.String()
}

// secretLimits are the cases that are known to be shown, with the reason.
var secretLimits = map[string]func(c secretCase, found bool) bool{
	// Nothing tells such a value from other text: no name, no public prefix.
	// Most are hidden all the same because they look random.
	"no name, no known start": func(c secretCase, found bool) bool {
		return !found && !c.named && publicPrefix(c.value) == ""
	},
	// "$name" is a variable in most languages.
	"reads as a variable": func(c secretCase, found bool) bool {
		return !found && (variableLike.MatchString(c.value) || len(c.parts) > 1 && variableLike.MatchString(c.parts[1]))
	},
	// "the password is sunshine"
	"a plain word in a sentence": func(c secretCase, found bool) bool {
		return !found && c.form == "sentence" && !tokenBody(c.value)
	},
}

var variableLike = regexp.MustCompile(`^\$(?:[A-Za-z_]+[0-9]{0,2}|[A-Z_][A-Z0-9_]*)$`)

func TestSecretLines_Families(t *testing.T) {
	rounds := 1
	if n, err := strconv.Atoi(os.Getenv("SECRET_SET_ROUNDS")); err == nil {
		rounds = n
	}
	type key struct {
		group string
		found bool
	}
	type count struct{ hidden, dropped, shown, limit, spoilt int }
	unnamed, unnamedShown := 0, 0 // the largest limit has a bound
	var (
		mu       sync.Mutex
		byGroup  = map[key]*count{}
		byForm   = map[string]*count{}
		byFamily = map[string]*count{}
		report   []string
	)
	bump := func(c *count, v verdict, limit, spoilt bool) *count {
		if c == nil {
			c = &count{}
		}
		switch {
		case v == shown && limit:
			c.limit++
		case v == shown:
			c.shown++
		case v == dropped:
			c.dropped++
		default:
			c.hidden++
		}
		if spoilt {
			c.spoilt++
		}
		return c
	}
	jobs := make(chan secretCase)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				for _, found := range []bool{true, false} {
					v, part, spoilt, out := c.judge(found)
					// A cut key has no end, and the lines of a known key are
					// also its headers: more is hidden there.
					spoilt = spoilt && !strings.HasPrefix(c.form, "key: cut") && (!found || c.form != "key: commented out")
					limit := ""
					if v == shown {
						for name, is := range secretLimits {
							if is(c, found) {
								limit = name
							}
						}
					}
					mu.Lock()
					if !found && !c.named && publicPrefix(c.value) == "" {
						unnamed++
						if v == shown {
							unnamedShown++
						}
					}
					byGroup[key{c.group, found}] = bump(byGroup[key{c.group, found}], v, limit != "", spoilt)
					byForm[c.form] = bump(byForm[c.form], v, limit != "", spoilt)
					byFamily[c.family] = bump(byFamily[c.family], v, limit != "", spoilt)
					if v != hidden || spoilt {
						report = append(report, fmt.Sprintf("%s\t%s\t%s\tfound=%v\tspoilt=%v\tlimit=%s\tpart=%q\t%q\t%q",
							[]string{"hidden", "dropped", "shown"}[v], c.family, c.form, found, spoilt, limit, part, c.lines, out))
					}
					mu.Unlock()
				}
			}
		}()
	}
	for round := range rounds {
		for i, c := range secretCases(t, round) {
			if !raceDetector || i%11 == 0 {
				jobs <- c
			}
		}
	}
	close(jobs)
	wg.Wait()

	for n, c := range byFamily {
		report = append(report, fmt.Sprintf("family\t%s\thidden %d\tline dropped %d\tshown %d\tknown limit %d", n, c.hidden, c.dropped, c.shown, c.limit))
	}
	slices.Sort(report)
	if f := os.Getenv("SECRET_SET_REPORT"); f != "" {
		if err := os.WriteFile(f, []byte(strings.Join(report, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for k, c := range byGroup {
		t.Logf("%-13s found=%-5v hidden %d, line dropped %d, shown %d, known limit %d, other lines changed %d", k.group, k.found, c.hidden, c.dropped, c.shown, c.limit, c.spoilt)
	}
	t.Logf("without a name and a known start: %d, shown %d (%.1f%%)", unnamed, unnamedShown, 100*float64(unnamedShown)/float64(max(unnamed, 1)))
	if 100*unnamedShown > 3*unnamed {
		t.Errorf("more than 3%% of the values without a name and a known start are shown")
	}
	for title, m := range map[string]map[string]*count{"form": byForm, "family": byFamily} {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		slices.SortFunc(names, func(a, b string) int {
			return cmp.Or(cmp.Compare(m[b].shown, m[a].shown), cmp.Compare(m[b].spoilt, m[a].spoilt), cmp.Compare(a, b))
		})
		for _, n := range names {
			if c := m[n]; c.shown > 0 || c.spoilt > 0 {
				t.Errorf("%s %q: hidden %d, line dropped %d, shown %d, known limit %d, other lines changed %d", title, n, c.hidden, c.dropped, c.shown, c.limit, c.spoilt)
			}
		}
	}
}
