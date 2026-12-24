package ctis

import (
	"encoding/base64"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Forms of secrets that a single line with a name and a value does not show:
// tokens with a public prefix, a value on the line after its name, a value in
// several strings, and the places with a form of their own (a command's
// options, SQL, connection strings, cookies).

// tokenPrefixes only name the kind of a token; what follows them is secret.
var tokenPrefixes = strings.Fields(`
$aact_hmlg_ $aact_prod_ ABSK AGE-SECRET-KEY-1 AIK_CI_ AIK_SECRET_ AIza AKCp AQ.Ab8RN6 AQVN ATAT ApiKey-v1gcntfy- AstraCS: BBDC-
CAIS CCDB1_ CCIPAT_ CLOJARS_ EAAA EAAC EAAM EZAK EZTK FLWSECK_TEST FlyV1 GR1348941 HRKU- NRAK- NRII- NRJS- PMAK- PRD- SG. SWMKEY-1- SWMTKN-1-
access-development- access-production- access-sandbox- api_live. api_live_ca. api_live_us. api_org_ apify_api_ apikey_ apk_user_ authress_
bkaa_ bkaj_ bkar_ bkct_ bkpat_ bkps_ bkpt_ bkua_ cmVmd cnvca cog_ configcat-sdk-1/ csa_ csk- dapi dckr_oat_ dckr_pat_ ddp_ dnkey-
doo_v1_ dop_v1_ dor_v1_ dp.pt. dt0c01. duffel_live_ duffel_test_ dvc_server_ endr+ essu_ figd_ fio-u- fm1_ fm2_ gho_ ghp_ ghr_ ghs_ ghu_ github_pat_
glagent- glc_ glcbt- gldt- glffct- glft- glimt- gloas- glpat- glptt- glrt- glsa_ glsoat- gsk_ hf_ hvb. hvs. ico- ion_ lin_api_ lip_ llx-
lsv2_pt_ lsv2_sk_ m0- mdb_sa_sk_ mercury_production_ mergify_application_key_ mlsn. napi_ npm_ ntn_ nvapi- nyk_ ops_ os_v2_app_ os_v2_org_ p8e-
packagist_ort_ packagist_out_ packagist_uut_ pcsk_ pdl_live_apikey_ persona_production_ phc_ phx_ pina_ pnu_ polar_at_ polar_oat_ polar_pat_
pplx- prf_ pscale_oauth_ pscale_pw_ pscale_tkn_ pul- pypi- r8_ ramp_sec_ rdme_ rk_live_ rk_prod_ rk_test_ rnd_ rootly_ rpa_ rubygems_
s-s4t2af- s-s4t2ud- samsara_api_ sb_secret_ sbp_ sgp_ sha256~ shippo_live_ shippo_test_ shpat_ shpca_ shppa_ shpss_ sk- sk_car_ sk_live_ sk_prod_
sk_test_ sm_aat_ sm_pat_ sm_sat_ sntrys_ sntryu_ sq0atp- sqa_ sqp_ squ_ tfp_ tgp_v1_ tk-us- tskey-api- tss_ ucat_ unkey_ vca_ vci_ vck_ vcp_
vcr_ vtwn_ waka_ wandb_v1_ xai- xapp- xkeysib- xnd_production_ xoxa- xoxb- xoxc- xoxd- xoxe- xoxe. xoxo- xoxp- xoxr- xoxs- zpka_`)

// ownPrefix are the prefixes no other name starts with: any 8 characters after
// them are a token.
var ownPrefix = regexp.MustCompile(`^(?:gl[a-z]+-|gh[opsur]_|github_pat_|[sr]k_(?:live|test|prod)_|dckr_|xox[a-z][-.]|shp[a-z]{2}_|dvc_server_|endr\+|` +
	`lin_api_|do[opr]_v1_|sq0atp-|lsv2_|pscale_|nvapi-|tskey-|figd_|FlyV1|fm[12]_|GR1348941|\$aact_[a-z]+_|AstraCS:|configcat-sdk-1/|` +
	`api_live(?:_us|_ca)?\.|vtwn_|vc[aikpr]_|dt0c01\.|dp\.pt\.|sk_car_|sgp_|sbp_|sb_secret_|sntry[su]_|sm_[a-z]at_|sq[apu]_|tgp_v1_|zpka_|wandb_v1_|` +
	`xkeysib-|xnd_production_|(?:shippo|duffel)_(?:live|test)_|pdl_live_apikey_|mdb_sa_sk_|mlsn\.|pcsk_|bk[a-z]+_|` +
	`CCIPAT_|CLOJARS_|FLWSECK_TEST|HRKU-|NR[A-Z]{2}-|PMAK-|SWMKEY-1-|SWMTKN-1-|AGE-SECRET-KEY-1|AIK_[A-Z]+_)$`)

// prefixesByStart are the prefixes by their first byte, the longest first.
var prefixesByStart = func() (m [256][]string) {
	for _, p := range tokenPrefixes {
		m[p[0]] = append(m[p[0]], p)
	}
	for _, list := range m {
		slices.SortFunc(list, func(a, b string) int { return len(b) - len(a) })
	}
	return m
}()

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func isTokenByte(c byte) bool { return isAlnum(c) || strings.IndexByte("_-.=+/~%", c) >= 0 }

// hideTokens hides what follows a public prefix.
func hideTokens(line string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(line); i++ {
		if len(prefixesByStart[line[i]]) == 0 || i > 0 && (isAlnum(line[i-1]) || line[i-1] == '_') {
			continue
		}
		for _, p := range prefixesByStart[line[i]] {
			if !strings.HasPrefix(line[i:], p) {
				continue
			}
			from := i + len(p)
			to := from
			for to < len(line) && (isTokenByte(line[to]) || line[to] == ',' && (p == "FlyV1" || p[0] == 'f')) {
				to++
			}
			for to > from && (line[to-1] == '.' || line[to-1] == ',') {
				to--
			}
			if to-from < 8 || !tokenBody(line[from:to]) && !unreadable(line[from:to]) && !ownPrefix.MatchString(p) {
				continue
			}
			b.WriteString(line[last:i])
			b.WriteString(hideValue(line[i:to]))
			last, i = to, to-1
			break
		}
	}
	if last == 0 {
		return line
	}
	return b.String() + line[last:]
}

// tokenBody tells the rest of a token from the rest of a name such as
// "npm_config_cache": digits, both cases in a word, or one long word.
func tokenBody(s string) bool {
	if len(s) < 8 {
		return false
	}
	digit, run, mixed := false, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digit = true
			run++
		case isAlnum(c):
			run++
			if i > 0 && s[i-1] >= 'a' && s[i-1] <= 'z' && c <= 'Z' {
				mixed = true
			}
		default:
			run = 0
		}
		if run >= 16 {
			return true
		}
	}
	return digit || mixed
}

// unreadable reports letters nobody can speak: five consonants in a row.
func unreadable(s string) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c >= 'a' && c <= 'z' && strings.IndexByte("aeiouy", c) < 0 {
			if run++; run >= 5 {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// percentWord is one part of a URL with a percent-encoded character in it.
var percentWord = regexp.MustCompile(`[^\s"'` + "`" + `<>()/?&;,:]*%[0-9A-Fa-f]{2}[^\s"'` + "`" + `<>()/?&;,:]*`)

// hideEncoded hides a token or a private key written in base64: the public
// prefix shows in the first characters.
func hideEncoded(line string) string {
	if strings.IndexByte(line, '%') >= 0 {
		line = percentWord.ReplaceAllStringFunc(line, func(w string) string {
			from := strings.LastIndexByte(w, '=') + 1 // name=value
			raw, err := url.PathUnescape(w[from:])
			if err != nil || hideTokens(raw) == raw {
				return w
			}
			return w[:from] + hiddenValue
		})
	}
	return lookWord.ReplaceAllStringFunc(line, func(w string) string {
		from := strings.LastIndexByte(strings.TrimRight(w, "="), '=') + 1 // name=value
		if len(w)-from < 16 {
			return w
		}
		start := strings.NewReplacer("-", "+", "_", "/").Replace(w[from : from+16])
		raw, err := base64.StdEncoding.DecodeString(start)
		if err != nil || len(publicPrefix(string(raw))) < 4 && !strings.HasPrefix(string(raw), "-----BEGIN") {
			return w
		}
		return w[:from] + hiddenValue
	})
}

// A quote, also one escaped inside a string.
const quoteRE = "\\\\*[\"'`]"

// lineForm is a place in one line that holds a secret: group value of re.
// With name > 0 that group must be the name of a credential.
type lineForm struct {
	hints       []string // one of them is in the line, in small letters
	re          *regexp.Regexp
	name, value int
}

var lineForms = []lineForm{
	// "password": "x" inside a string, ("password", "x"), 'password' => 'x', "password" to "x"
	{credentialHints, regexp.MustCompile(`(` + quoteRE + `(` + codeNameRE + `)` + quoteRE + `[\])]?\s*(?:,|:|=>|->|=|\bto\b)\s*` + quoteRE + `)((?:[^"'` + "`" + `\\]|\\[^"'` + "`" + `])+)`), 2, 3},
	// password == "x", password.equals("x")
	{credentialHints, regexp.MustCompile(`((` + codeNameRE + `?)["'\])]*\s*(?:={1,3}|!={1,2}|-eq|-ne|\beq|\bne|\.equals\(|<>)\s*` + quoteRE + `)((?:[^"'` + "`" + `\\]|\\[^"'` + "`" + `])+)`), 2, 3},
	// PASSWORD 'x', "X-Api-Key: x"
	{credentialHints, regexp.MustCompile(`((?:^|[^\w.\-$])([A-Za-z_][\w\-]*)\s+["'` + "`" + `])([^"'` + "`" + `]+)`), 2, 3},
	{credentialHints, regexp.MustCompile(`(["'](` + codeNameRE + `):\s*)([^"']+)`), 2, 3},
	// the password is x
	{[]string{"pass", "pwd", "khẩu"}, regexp.MustCompile(`(?i)((?:\b(?:password|passwd|passcode|pass|pwd)|mật khẩu)\s*(?:\bis|\bwas|là|=|:)\s*["']?)([^\s"'<]+)`), -1, 2},
	{[]string{"identified"}, regexp.MustCompile(`(?i)(identified\s+(?:with\s+\S+\s+)?(?:by|as)\s+(?:password\s+)?["'])([^"']+)`), 0, 2},
	// machine example.com login app password x
	{[]string{"passw"}, regexp.MustCompile(`(?i)^(\s*(?:(?:machine|default|login|account)\s(?:.*\s)?)?password\s+)([^\s"'=:]\S*)(?:\s*$|\s+(?:macdef|machine|login|account)\b)`), 0, 2},
	// encryptor_key = "AB12...": any name of a key, when the value is a token
	{[]string{"key"}, regexp.MustCompile(`(?i)(\w[\w.\-]*key["']?\s*(?::=|=>|[:=,])\s*["']?)([A-Za-z0-9+/_\-]{16,}={0,2})(?:["',;\s]|$)`), -1, 2},
	// SERVICES_KEY=1003.fdfe0f\ and the rest on the next line
	{[]string{"key"}, regexp.MustCompile(`(?i)^(\s*(?:(?:export|set|env|arg)\s+)?[\w.\-]*key\s*[:=]\s*)([^\s"'` + "`" + `$\\]{8,})\\$`), -1, 2},
	// --token -mrh_1...: a value that starts like an option
	{credentialHints, regexp.MustCompile(`((?:^|\s)--?(` + codeNameRE + `)\s+)(-[^\s"'` + "`" + `;&|<>=:\-][^\s"'` + "`" + `;&|<>=:]{14,})`), 2, 3},
	// 2016725|bhioil...: the second part of a token
	{[]string{"|"}, regexp.MustCompile(`(\*{8}\|)([^\s"'` + "`" + `;&|<>]{16,})`), -1, 2},
	// name: d29yZA==
	{[]string{"=="}, regexp.MustCompile(`^(\s*[\w.\-]+:\s+["']?)([A-Za-z0-9+/]{6,}==)["']?\s*$`), 0, 2},
	// login("app", "x")
	{[]string{"login", "basicauth", "credential", "authenticat"}, regexp.MustCompile("(?i)(\\w*(?:login|basicauth|credentials?|authenticate)\\(\\s*[\"'`][^\"'`]*[\"'`]\\s*,\\s*[\"'`])([^\"'`]+)"), 0, 2},
	{[]string{"private-mac"}, regexp.MustCompile(`(\bPrivate-MAC:\s*)([0-9a-f]+)`), 0, 2},
	{[]string{"curl", "wget"}, regexp.MustCompile(`(\s(?:-u|-U|--user|--proxy-user)[\s=]*["']?[^\s:"']*:)([^\s"']+)`), 0, 2},
	{[]string{"sshpass"}, regexp.MustCompile(`(\bsshpass\s+(?:-[a-z]\s+)*-p\s*["']?)([^\s"']+)`), 0, 2},
	{[]string{"mysql", "mariadb"}, regexp.MustCompile(`(\b(?:mysql|mariadb)[\w\-]*\s(?:.*\s)?-p["']?)([^\s"']+)`), 0, 2},
	{[]string{"stdin", "passw", "login", "sudo"}, regexp.MustCompile(`(\b(?:echo|printf)\s+(?:-\w+\s+)*["']?)([^\s"'|]+)["']?\s*\|.*(?:stdin|passw|login|sudo)`), 0, 2},
	// host:port:database:user:password
	{[]string{":"}, regexp.MustCompile(`^([\w.\-*]+:(?:[0-9]{2,5}|\*):[^\s:/]+:[^\s:/]+:)(\S+)$`), 0, 2},
	{[]string{"@tcp(", "@unix(", "@udp("}, regexp.MustCompile(`([\w.\-]+:)([^\s"']+)@(?:tcp|unix|udp)\(`), 0, 2},
	{[]string{"jdbc:"}, regexp.MustCompile(`(jdbc:\w+:\w+:[^\s/@"']+/)([^\s"']+)@`), 0, 2},
	{[]string{"cookie"}, regexp.MustCompile(`(?i)([;:\s"'][\w.\-]*(?:sess|sid|auth|token|jwt|remember)[\w.\-]*=)([^;\s"']+)`), 0, 2},
	{[]string{"sig=", "signature="}, regexp.MustCompile(`(?i)([?&;][\w\-]*(?:sig|signature)=)([^&;\s"']+)`), 0, 2},
	{[]string{"authorization"}, regexp.MustCompile(`(?i)(\bauthorization["']?\s*:\s*["']?)([^\s"'` + "`" + `,;{}$]{8,})\s*["']?\s*[,;]?\s*$`), 0, 2},
	{[]string{"hook"}, regexp.MustCompile(`(?i)(https?://(?:[\w.\-]*\bhooks?\.[\w.\-]+(?:/services|/workflows|/triggers)?|[\w.\-]*webhook[\w.\-]*|[\w.\-]+(?:/[\w.\-]+)*/webhooks?)/)([^\s"'<>]{16,})`), 0, 2},
	{[]string{`"auth"`}, regexp.MustCompile(`("auth"\s*:\s*")([A-Za-z0-9+/]{8,}={0,2})"`), 0, 2},
	// A token in the place of the user: https://token@host
	{[]string{"://"}, regexp.MustCompile(`(://)([A-Za-z0-9_\-.=%+~]{12,})@`), -1, 2},
	{[]string{"q~"}, regexp.MustCompile(`(^|[^\w.~\-])([\w.~\-]{3}[0-9]Q~[\w.~\-]{31,34})`), 0, 2},
	{[]string{"a3t", "abia", "acca", "aroa", "agpa", "aida", "anpa", "anva", "aipa"}, regexp.MustCompile(`(\b)((?:A3T[A-Z0-9]|ABIA|ACCA|AROA|AGPA|AIDA|ANPA|ANVA|AIPA)[A-Z0-9]{16})\b`), 0, 2},
}

// hideLineForms hides the values of the forms above.
func hideLineForms(line, lower string) string {
	for _, f := range lineForms {
		if !containsAny(lower, f.hints) {
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range f.re.FindAllStringSubmatchIndex(line, -1) {
			from, to := m[2*f.value], m[2*f.value+1]
			v := line[from:to]
			name := "password"
			if f.name > 0 {
				name = line[m[2*f.name]:m[2*f.name+1]]
			}
			if from < last || harmlessFor(name, v) || !isCredentialName(name) || f.name < 0 && !tokenBody(v) {
				continue
			}
			b.WriteString(line[last:from])
			b.WriteString(hideValue(v))
			last = to
		}
		if last > 0 {
			line = b.String() + line[last:]
		}
	}
	return line
}

// Values that stand on the lines after their name.

var (
	// openName: the line ends after the name of a credential.
	openName = regexp.MustCompile(`(` + codeNameRE + `)["'\])]*\s*(:=|=>|[:=])\s*([|>][+\-0-9]*|\\|\()?\s*(?:(?:#|//).*)?$`)
	openTag  = regexp.MustCompile(`<(` + codeNameRE + `)(?:\s[^<>]*)?>\s*$`)
	// A line `case token:` or `if not token:` holds no name of a value.
	openCode = regexp.MustCompile(`^\s*(?:\}?\s*(?:case|if|elif|else|while|for|with|def|func|class|switch|default|try|except|catch|when)\b)`)
	// ownPair is a name with its own value or list below the name.
	ownPair = regexp.MustCompile(`^\s*(?:-\s+)?["']?[\w.\-/]+["']?\s*:(?:\s|$)`)
	// nameOnly names a setting whose value follows: "name": "DB_PASSWORD",
	// <name>db.password</name>, variable "db_password" {
	nameOnly   = regexp.MustCompile(`(?i)(?:^|[\s{,<"'\-])(?:(?:name|key|id)["']?\s*[:=>]|(?:variable|output)\s)\s*["']?(` + codeNameRE + `)["']?`)
	valueAlone = regexp.MustCompile(`(?i)^(\s*[\-{,]?\s*["'<]?(?:value|default|val)["']?\s*[:=>]\s*)(\S.*)$`)

	valueStart = regexp.MustCompile("^(\\s*(?:[-+]\\s+)?(?:[LfFbBrRuU@$]{0,2}(\\\\*[\"'`]))?)(.*)$")
	// goesOn: a hidden value, and a sign that more of it follows.
	goesOn = regexp.MustCompile("\\*{8}(?:\\\\n)?[\"'`]\\s*(?:\\\\|\\+|\\.{1,2}|&|~|\\|\\||<>|_)\\s*$")
	// keyName is any key but a public one: a block of text below it is no name.
	keyName  = regexp.MustCompile(`(?i)^(?:[^p]|p[^u]|pu[^b])*key$`)
	dataPair = regexp.MustCompile(`^(\s*["']?[\w.\-]+["']?\s*:\s+)(\S.*)$`)
	// puttyLines says how many lines a PuTTY key has.
	puttyLines = regexp.MustCompile(`\bPrivate-Lines:\s*([0-9]{1,4})$`)
	// touchesEnd: the sign right after a value goes on with it; after a space
	// it goes on with the command.
	touchesEnd = regexp.MustCompile(`[^\s\\]\\$`)
	// joined: a hidden string, and another one added to it.
	joined = regexp.MustCompile("(\\*{8}([\"'`])\\s*(?:\\+|\\.{1,2}|&|~|\\|\\||<>)?\\s*[\"'`])([^\"'`*]+)([\"'`])")
)

// nextLines is what a line says about the ones after it.
type nextLines struct {
	value  bool // the next line is a value
	list   bool // it was one of a list
	name   string
	block  bool // and so is each deeper line after it
	indent int  // of the name
	named  int  // so many lines may still hold the value of a name
	lines  int  // so many lines are a key
	object bool // a Kubernetes Secret was seen
	data   bool // and the lines are its values
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// read hides the value the lines before promised.
func (n *nextLines) read(line string) string {
	t := strings.TrimSpace(line)
	if t == "" {
		return line
	}
	if n.lines > 0 {
		n.lines--
		return hiddenValue
	}
	if n.data {
		if m := dataPair.FindStringSubmatch(line); m != nil && indentOf(line) > n.indent {
			return m[1] + hideWhole("password", m[2])
		}
		if n.data = indentOf(line) > n.indent; n.data {
			return line
		}
	}
	if n.block {
		if indentOf(line) > n.indent {
			return hideWhole(n.name, line)
		}
		*n = nextLines{object: n.object}
		return line
	}
	if n.value {
		if strings.HasPrefix(t, "- ") && !ownPair.MatchString(line) && indentOf(line) >= n.indent {
			n.list = true
			return hideWhole(n.name, line) // the next line may hold more
		}
		n.value = false
		if n.list {
			n.list = false
			return line
		}
		if ownPair.MatchString(line) || strings.ContainsAny(t[:1], "{}[]<)") {
			return line
		}
		return hideWhole(n.name, line)
	}
	if n.named > 0 {
		n.named--
		if m := valueAlone.FindStringSubmatch(line); m != nil {
			n.named = 0
			if strings.HasPrefix(strings.TrimLeft(m[1], " \t"), "<") {
				v, rest, _ := strings.Cut(m[2], "<")
				if harmlessFor(n.name, v) {
					return line
				}
				if rest != "" {
					rest = "<" + rest
				}
				return m[1] + hiddenValue + rest
			}
			return m[1] + hideWhole(n.name, m[2])
		}
	}
	return line
}

// see reads a line for what it says about the next ones. shown is the line
// with its values hidden.
func (n *nextLines) see(line, shown string) {
	if n.block || n.value || n.lines > 0 {
		return
	}
	t := strings.TrimRight(line, " \t")
	if t == "---" {
		*n = nextLines{}
	}
	switch strings.TrimLeft(t, " \t-") {
	case "kind: Secret":
		n.object = true
	case "data:", "stringData:":
		if n.object {
			n.data, n.indent = true, indentOf(line)
			return
		}
	}
	if n.data {
		return
	}
	if m := puttyLines.FindStringSubmatch(t); m != nil {
		n.lines, _ = strconv.Atoi(m[1])
		return
	}
	if t == "" {
		n.named = 0
		return
	}
	if goesOn.MatchString(shown) || (shown == HiddenLine || strings.HasSuffix(strings.TrimRight(shown, "\\"), hiddenValue)) && touchesEnd.MatchString(t) {
		*n = nextLines{object: n.object, value: true, name: "password"}
		return
	}
	if !containsAny(strings.ToLower(t), credentialHints) {
		return
	}
	// In a hidden value a name and a sign are chance: "aB3/PW=".
	if s := strings.TrimRight(shown, " \t"); s != HiddenLine {
		t = s
	}
	if m := openName.FindStringSubmatch(t); m != nil && !openCode.MatchString(t) && (isCredentialName(m[1]) || m[3] != "" && keyName.MatchString(m[1])) {
		*n = nextLines{object: n.object, value: true, name: m[1], indent: indentOf(line)}
		n.block = m[3] != "" && (m[3][0] == '|' || m[3][0] == '>')
		return
	}
	if m := openTag.FindStringSubmatch(t); m != nil && isCredentialName(m[1]) {
		*n = nextLines{object: n.object, value: true, name: m[1]}
		return
	}
	if m := nameOnly.FindStringSubmatch(t); m != nil {
		n.named = 0
		if isCredentialName(m[1]) {
			n.named, n.name = 4, m[1]
		}
	}
}

// hideWhole hides a line that is a value: its indent, list sign and quotes
// stay, and so does what follows a closing quote.
func hideWhole(name, line string) string {
	m := valueStart.FindStringSubmatch(line)
	if m == nil || harmlessFor(name, m[3]) {
		return line
	}
	value, rest := m[3], ""
	if q := m[2]; q != "" {
		if i := strings.LastIndex(value, q); i >= 0 {
			value, rest = value[:i], value[i:]
		}
	} else {
		value = strings.TrimRight(value, " \t,;)\\")
		rest = m[3][len(value):]
	}
	if harmlessFor(name, value) {
		return line
	}
	return m[1] + hiddenValue + rest
}

// hideJoined hides the strings added to a hidden one.
func hideJoined(line string) string {
	for range maxLinePasses {
		next := joined.ReplaceAllString(line, "${1}"+hiddenValue+"${4}")
		if next == line {
			break
		}
		line = next
	}
	return line
}

// splitSigns may stand between the parts of a value written in several
// strings or lines.
const splitSigns = " \t\r\n\"'`+\\.&,"

// hideSplit hides a known secret that is written in parts.
func hideSplit(text string, secrets []string) string {
	var compact []byte
	var at []int
	hide := map[int]int{} // from, to
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		c := strings.Map(func(r rune) rune {
			if strings.ContainsRune(splitSigns, r) {
				return -1
			}
			return r
		}, s)
		if len(c) < 8 || strings.Contains(s, "-----") {
			continue
		}
		if compact == nil {
			for i := 0; i < len(text); i++ {
				if strings.IndexByte(splitSigns, text[i]) < 0 {
					compact, at = append(compact, text[i]), append(at, i)
				}
			}
		}
		for from := 0; ; {
			i := strings.Index(string(compact[from:]), c)
			if i < 0 {
				break
			}
			i += from
			part := at[i]
			for k := i + 1; k <= i+len(c); k++ {
				if k == i+len(c) || strings.ContainsAny(text[at[k-1]+1:at[k]], "\"'`\n") {
					hide[part] = max(hide[part], at[k-1]+1)
					if k < i+len(c) {
						part = at[k]
					}
				}
			}
			from = i + len(c)
		}
	}
	if len(hide) == 0 {
		return text
	}
	starts := make([]int, 0, len(hide))
	for from := range hide {
		starts = append(starts, from)
	}
	slices.Sort(starts)
	var b strings.Builder
	last := 0
	for _, from := range starts {
		to := hide[from]
		if from < last {
			continue
		}
		b.WriteString(text[last:from])
		b.WriteString(hideValue(text[from:to]))
		last = to
	}
	return b.String() + text[last:]
}

// escapedForms are a value as XML and HTML write it.
func escapedForms(s string) []string {
	e := html.EscapeString(s)
	return []string{e, strings.NewReplacer("&#34;", "&quot;", "&#39;", "&apos;").Replace(e), strings.NewReplacer("&", "&amp;", "<", "&lt;").Replace(s)}
}
