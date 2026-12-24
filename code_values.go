package ctis

import (
	"regexp"
	"strings"
)

// Credential values that stand in a line without quotes: .env, shell, YAML,
// properties, INI, a command's options, XML. RedactCodeSecrets knows only the
// quoted ones. The value goes; the name, the separator, the quotes and a
// comment after it stay.

const codeNameRE = `[A-Za-z0-9_][A-Za-z0-9_.\-]*`

var (
	// credentialName: the name ends in a word for a credential, so
	// "password_min_length" and "secretName" are none.
	credentialName = regexp.MustCompile(`(?i)(?:(?:^|[._\-])(?:pass|pwd|pw|passcode|secret|token|pat|senha|mat[._\-]?khau|mot[._\-]?de[._\-]?passe|credentials?|mnemonic|connection[._\-]?string|seed[._\-]?phrase|recovery[._\-]?phrase|secret[._\-]?key[._\-]?base|` +
		`(?:api|access|secret|private|auth|account|shared|master|signing|encryption|encrypt|app|jwt|hmac|service|admin|session|deploy|license|consumer|webhook|application|enc|sdk|unlock|insert|root|admin[._\-]?api|write)[._\-]?(?:v[0-9][._\-]?)?key|(?:client|private|tls)[._\-]?key[._\-]?data)|^_auth|` +
		`(?:passwd|password|passphrase|passwort|kennwort|contrasen[ay]a?|apikey|secretkey|accesskey)|[a-z0-9](?:pwd|secret|token))(?:[_\-]?[0-9]{1,2})?$`)
	// gluedPass is a name in capitals without a sign before PASS.
	gluedPass = regexp.MustCompile(`^[A-Z0-9_]*(?:DB|SMTP|SQL|PG|FTP|SSH|USER|ADMIN|ROOT|MAIL|REDIS|MONGO|RABBIT|LDAP|APP|API|MQ|SVC|PROXY|BASIC|DOCKER)PASS$`)
	// existingSecret names a secret object, not its value.
	existingSecret = regexp.MustCompile(`(?i)existing[_\-.]?secret`)
	camelBorder    = regexp.MustCompile(`([a-z0-9])([A-Z])`)

	// valueAssignment is a line `name = value` or `name: value`, with what may
	// stand before the name (comment sign, list dash, export).
	valueAssignment = regexp.MustCompile(`^(\s*(?:[-+]?(?:[#;]+|//+)?)\s*(?:-\s+)?(?:(?:export|set|setx|ENV|ARG|declare\s+-x|local|readonly)\s+)?["']?(?:\$env:)?)(` +
		codeNameRE + `)(["']?\s*(?::=|[:=])\s*)(\S.*)$`)
	// valueInline is `name=value` inside a line, valueOption a command's
	// `--name value`, valueFlow a pair of a YAML flow map, valueElement an XML
	// element, valueBeside a name and its value side by side, valueDocker the
	// old form of ENV.
	valueInline  = regexp.MustCompile("(^|[\\s;&?\"'`(,{|:])((?:--?)?" + codeNameRE + ")=([^\\s\"'`;&,)}<>]+)")
	valueOption  = regexp.MustCompile("(^|\\s)(--?" + codeNameRE + ")(\\s+)([^\\s\"'`;&|<>\\-][^\\s\"'`;&|<>]*)")
	valueFlow    = regexp.MustCompile("([{,]\\s*[\"']?)(" + codeNameRE + ")([\"']?\\s*:\\s+)([^\\s\"',{}\\[\\]]+)")
	valueElement = regexp.MustCompile("(<)(" + codeNameRE + ")((?:\\s[^<>]*)?>)([^<>]+)</")
	valueBeside  = regexp.MustCompile("(?i)(\\b(?:name|key)[\"']?\\s*[:=]\\s*[\"']?)(" + codeNameRE + ")([\"']?\\s*,?\\s*[\"']?value[\"']?\\s*[:=]\\s*)(\"[^\"]+|'[^']+|[^\\s\"',{}<>]+)")
	valueDocker  = regexp.MustCompile(`^(\s*(?:ENV|ARG)\s+)(` + codeNameRE + `)(\s+)([^\s=].*)$`)

	codeCommentLine  = regexp.MustCompile(`^\s*(?:#|;|//|\*|<!--|--\s)`)
	codeCommentStart = regexp.MustCompile(`\s+(?:#|//)`)
	severalWords     = regexp.MustCompile(`^\S+\s+\S`)
	colonAndSpace    = regexp.MustCompile(`:\s`)
	blockScalar      = regexp.MustCompile(`^[|>][+\-0-9]*(?:\s*#.*)?$`)

	// valueMember is a member of something, such as opts.Password.
	valueMember = regexp.MustCompile(`^&?\*?[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->|::|\?\.)[A-Za-z_][A-Za-z0-9_]*)+$`)
	// What stands for a value kept elsewhere.
	valueReference = regexp.MustCompile(`^(?:\$\{[^{}]*\}$|\$\{\{[^{}]*\}\}$|\$\([^()]*\)$|\$[0-9]$|\$[A-Z_][A-Z0-9_]*$|\{\{[^{}]*\}\}$|\{%[^{}]*%\}$|%[sdv]$|<[^<>]*>$|@[A-Za-z_]+@$|` +
		`!(?:Ref|Sub|GetAtt|ImportValue|Join|secret|vault|env|reference|If|Select|FindInMap)\b|(?i:env|vault|ssm|secretref):|(?i:op)://|arn:aws|` +
		`process\.env\b|os\.(?:environ|getenv)\b|System\.getenv\b|import\.meta\.env\b|\.\.\.$)`)
	valueFilePath = regexp.MustCompile(`^(?:\.{0,2}/|~/|[A-Za-z]:\\)[a-z0-9._\-]*[a-z][a-z0-9._\-]*(?:[/\\][a-z0-9._\-]+)+/?$`)
	valueFileName = regexp.MustCompile(`^[A-Za-z0-9_.\-/~]*[A-Za-z0-9_\-]\.(?i:ya?ml|json|toml|pem|key|crt|cer|jks|p12|pfx|txt|env|conf)$`)
	valueVersion  = regexp.MustCompile(`^[\^~]?[0-9]{1,4}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	valueDigits   = regexp.MustCompile(`^[0-9]{1,3}$`)
	valueScheme   = regexp.MustCompile(`^(?i:bearer|basic|token)\s+`)
	valueCall     = regexp.MustCompile(`^(?:new\s+|await\s+)?[A-Za-z_$][A-Za-z0-9_$.:>\-]*\(`)
	valueCode     = regexp.MustCompile("^(?:\\$[A-Za-z_]+[0-9]{0,2}(?:$|[^A-Za-z0-9_])|@[A-Za-z_]+(?:$|[.(\\s])|\\((?:$|\\s|[^)]*\\))|>(?:$|[\\s=])|~(?:$|/)|`)")
	// A password may look like a path or an annotation. Only these are read
	// as one.
	atWord       = regexp.MustCompile(`^@[A-Za-z]+$`)
	passwordName = regexp.MustCompile(`(?i)(?:pass|passwd|password|passphrase|passcode|passwort|kennwort|senha|khau|pwd|pw)[0-9_\-]*$`)
	usualPath    = regexp.MustCompile(`^(?:\.{1,2}/|~/|[A-Za-z]:\\|/(?:run|etc|var|opt|home|usr|tmp|srv|mnt|root|app|data|secrets?|vault|config|certs?|keys?)/)`)
)

// noValue are the words that say "a value goes here" or "none".
var noValue = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("true false yes no on off null nil none undefined string str text int integer number bool boolean object " +
		"array any bytes required optional read write inherit disabled enabled void char varchar same-origin omit") {
		m[w] = true
	}
	return m
}()

func isCredentialName(name string) bool {
	name = strings.TrimLeft(name, "-")
	if len(name) > 128 || existingSecret.MatchString(name) {
		return false
	}
	return gluedPass.MatchString(name) || credentialName.MatchString(camelBorder.ReplaceAllString(name, "${1}_${2}"))
}

// maskNamedValues hides the values of credential names in one line.
func maskNamedValues(line string) string {
	if m := valueAssignment.FindStringSubmatch(line); m != nil && isCredentialName(m[2]) {
		if masked, ok := maskAssigned(line, m[2], m[3], m[4]); ok {
			return m[1] + m[2] + m[3] + masked
		}
	}
	if d := valueDocker.FindStringSubmatch(line); d != nil && isCredentialName(d[2]) && !harmlessFor(d[2], d[4]) {
		return d[1] + d[2] + d[3] + hiddenValue
	}
	for _, f := range []struct {
		re    *regexp.Regexp
		value int
	}{{valueInline, 3}, {valueOption, 4}, {valueFlow, 4}, {valueElement, 4}, {valueBeside, 4}} {
		line = replaceNamedValue(f.re, line, f.value)
	}
	return line
}

// maskAssigned masks the value of a line that assigns a credential. ok is
// false when the line is not such an assignment after all, and the forms
// inside a line are tried.
func maskAssigned(line, name, sep, value string) (masked string, ok bool) {
	if value[0] == '{' || value[0] == '[' || blockScalar.MatchString(value) {
		return "", false
	}
	quoted := value[0] == '"' || value[0] == '\''
	colon := !strings.Contains(sep, "=")
	if colon && !colonAndSpace.MatchString(sep) && sep[0] != '"' && sep[0] != '\'' {
		return "", false // "a:b" is no YAML pair
	}
	if codeCommentLine.MatchString(line) {
		if !quoted && severalWords.MatchString(value) || colon && !strings.ContainsAny(value, "0123456789") {
			return "", false // a sentence
		}
	}
	if w := strings.Fields(value); !quoted && len(w) > 1 && isHiddenValue(w[0]) {
		return "", false // hidden before; the rest of the line has its own names
	}
	if !quoted && !strings.ContainsAny(value, " \t$") && touchesEnd.MatchString(value) && !isHiddenValue(strings.TrimSuffix(value, "\\")) {
		return hiddenValue + "\\", true // cut in two, so its look says nothing
	}
	value, rest := cutValue(value)
	if quoted {
		q := value[:1]
		inner, closed := strings.CutSuffix(value[1:], q)
		if harmlessFor(name, inner) {
			return value + rest, true
		}
		if closed {
			return q + hiddenValue + q + rest, true
		}
		return q + hiddenValue + rest, true
	}
	bare := strings.TrimRight(value, `,;"'`)
	if harmlessFor(name, bare) {
		return value + rest, true
	}
	return hiddenValue + value[len(bare):] + rest, true
}

// cutValue splits a value from what follows it: the rest of a quoted value's
// line, or a comment.
func cutValue(v string) (value, rest string) {
	if q := v[0]; q == '"' || q == '\'' {
		for i := 1; i < len(v); i++ {
			switch {
			case v[i] == '\\' && q == '"':
				i++
			case v[i] == q:
				return v[:i+1], v[i+1:]
			}
		}
		return v, ""
	}
	end := len(strings.TrimRight(v, " \t"))
	if c := codeCommentStart.FindStringIndex(v); c != nil {
		end = c[0]
	}
	return v[:end], v[end:]
}

// replaceNamedValue hides group value of each match whose second group is a
// credential's name.
func replaceNamedValue(re *regexp.Regexp, line string, value int) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(line, -1) {
		from, to := m[2*value], m[2*value+1]
		if line[from] == '"' || line[from] == '\'' {
			from++ // the quote stays
		}
		if !isCredentialName(line[m[4]:m[5]]) || harmlessFor(line[m[4]:m[5]], line[from:to]) {
			continue
		}
		b.WriteString(line[last:from])
		b.WriteString(hiddenValue)
		last = to
	}
	return b.String() + line[last:]
}

// harmlessFor is harmlessValue for the value of a name.
func harmlessFor(name, v string) bool {
	c := strings.Trim(strings.TrimSpace(v), "\\\"'`,;")
	if !harmlessValue(v) || strings.HasPrefix(c, "$") && publicPrefix(c) != "" {
		return false
	}
	if !passwordName.MatchString(name) {
		return true
	}
	return !valueVersion.MatchString(c) && !atWord.MatchString(c) && (!valueFilePath.MatchString(c) || usualPath.MatchString(c) || valueFileName.MatchString(c))
}

// harmlessValue reports a value that holds no secret: none at all, one hidden
// before, a type, a reference to where the secret is kept, or an expression.
func harmlessValue(v string) bool {
	c := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(v), ",;"))
	c = strings.TrimSpace(strings.Trim(strings.TrimLeft(c, ":"), "\\\"'`"))
	switch {
	case c == "", c[0] == '{' && !strings.HasPrefix(c, "{{"), c[0] == '[', isHiddenValue(c):
		return true
	case strings.HasPrefix(c, "=="), strings.HasPrefix(c, "!="), strings.HasPrefix(c, "=>"):
		return true
	case strings.HasPrefix(c, "-----BEGIN "), strings.HasPrefix(c, "-----END "),
		strings.HasPrefix(c, "---- BEGIN SSH2 "), strings.HasPrefix(c, "---- END SSH2 "):
		return true // the reader of keys has seen it
	case noValue[strings.TrimRight(strings.ToLower(c), ".")], blockScalar.MatchString(c), valueVersion.MatchString(c), valueDigits.MatchString(c):
		return true
	case valueReference.MatchString(valueScheme.ReplaceAllString(c, "")), valueFilePath.MatchString(c) && !unreadable(c), valueFileName.MatchString(c):
		return true
	}
	return valueCall.MatchString(c) || valueCode.MatchString(c) || valueMember.MatchString(c) && isCredentialName(c)
}
