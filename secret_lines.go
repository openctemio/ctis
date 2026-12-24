package ctis

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The lines around a leaked secret, with every secret hidden.
//
// Masking a whole match as one value loses what a reader needs: the name of
// the setting, the kind of the key, what stands beside it. SecretLines hides
// the values only, line by line, and hides a whole line when in doubt.

const (
	// hiddenValue stands in place of a value.
	hiddenValue = "********"
	// HiddenLine stands in place of a line SecretLines cannot judge.
	HiddenLine = "[line hidden]"
	// maxSecretLine is the longest line shown, in bytes.
	maxSecretLine = 1 << 10
	// maxLinePasses bounds the passes over a line and over the text. What
	// still changes after them is hidden.
	maxLinePasses = 4
	// maxHiddenLines is the largest number a hidden block names.
	maxHiddenLines = 999999
)

// publicPrefix is the start of a value that only names its kind, or "".
func publicPrefix(v string) string {
	if v == "" {
		return ""
	}
	for _, p := range prefixesByStart[v[0]] {
		if strings.HasPrefix(v, p) {
			return p
		}
	}
	for _, p := range []string{"AKIA", "ASIA"} {
		if strings.HasPrefix(v, p) {
			return p
		}
	}
	return ""
}

var (
	keyLabel  = `(?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY|PGP PRIVATE KEY BLOCK`
	ssh2Label = `SSH2 (?:ENCRYPTED )?PRIVATE KEY ----`
	keyBegin  = regexp.MustCompile(`-----BEGIN (?:` + keyLabel + `)-----|---- BEGIN ` + ssh2Label)
	keyEnd    = regexp.MustCompile(`-----END (?:` + keyLabel + `)-----|---- END ` + ssh2Label)
	oddBegin  = regexp.MustCompile(`(?i)-----BEGIN .*PRIVATE KEY`)
	keyHidden = regexp.MustCompile(`^\[hidden, ([0-9]{1,6}) lines\]$`)
	// keyTrim is what may stand beside a marker or a line of a key in a string
	// literal or a comment.
	keyTrim = " \t\\nr\"'`+,;#*|>"

	hiddenForm = regexp.MustCompile(`^(?:[*•]{3,}|(?i:\[?redacted\]?)|[^\s*•]{4}\*{3,})$`)
	urlPass    = regexp.MustCompile("([a-zA-Z][a-zA-Z0-9+.\\-]*://[^\\s:/@\"'`]*:)([^\\s\"'`]+)(@)")
	urlPort    = regexp.MustCompile(`^[0-9]{1,5}/`)
	authHeader = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|digest)\s+)([^\s"'` + "`" + `,;]+)`)
	bearer     = regexp.MustCompile(`(\b[Bb]earer\s+)([A-Za-z0-9_\-.=+/~]{16,})`)

	lookWord   = regexp.MustCompile(`[A-Za-z0-9+/=_\-]{14,}`)
	base64Line = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// isHiddenValue reports a value that is a mask and nothing else.
func isHiddenValue(v string) bool {
	return hiddenForm.MatchString(v) || strings.HasSuffix(v, "***") && hiddenForm.MatchString(strings.TrimPrefix(v, publicPrefix(v)))
}

// hideValue is the mask of one value: only a public prefix stays.
func hideValue(v string) string {
	if p := publicPrefix(v); len(v) >= len(p)+12 {
		return p + hiddenValue
	}
	return hiddenValue
}

// SecretLines returns lines of a file with every secret hidden: the values
// passed in (raw, as a scanner matched them), also when they are split over
// lines, escaped or encoded in base64, and whatever has the form of a
// credential, reported or not. Names, separators, quotes and comments stay.
//
//   - A value becomes "********"; a public prefix such as "ghp_" stays.
//   - A private key keeps its BEGIN and END lines; "[hidden, 24 lines]" takes
//     the place of the lines between them. A key without its END is hidden to
//     the end of the text, one without its BEGIN from the start of it.
//   - A line that is no text, is over 1 KiB or still holds a word that could
//     be a secret becomes HiddenLine.
//
// Applying it again changes nothing, and what looks like a mask protects
// nothing but itself, so a receiver can call it on what a producer sent.
//
// A secret passed in is never shown. One that nobody reported may stay
// visible when nothing tells it from text: a random value without a name and
// without a public prefix, a plain word in a sentence, or something that
// reads as a variable ("$summer").
//
// The work is bounded by the size of the text and by a number of passes, not
// by a clock: text that still changes after the last pass is hidden, every
// line of it.
func SecretLines(text string, secrets ...string) string {
	if text == "" {
		return ""
	}
	needles := secretNeedles(secrets)
	// Taking a hidden character out can show a marker of a key, so the text is
	// read until nothing changes.
	if out, ok := settle(text, func(t string) string { return secretLinesOnce(hideSplit(t, secrets), needles) }); ok {
		return out
	}
	return strings.Repeat(HiddenLine+"\n", strings.Count(text, "\n")) + HiddenLine
}

// settle applies hide until nothing changes. ok is false when it still
// changes after the last pass: nothing of the text may be shown then.
func settle(text string, hide func(string) string) (out string, ok bool) {
	for range maxLinePasses + 1 {
		next := hide(text)
		if next == text {
			return text, true
		}
		text = next
	}
	return "", false
}

func secretLinesOnce(text string, needles []needle) string {
	in := strings.Split(hideKeys(text), "\n")
	afterBase64 := false
	var before nextLines
	for i, raw := range in {
		line, cr := strings.CutSuffix(raw, "\r")
		bare := strings.Trim(line, keyTrim)
		encoded := base64Line.MatchString(bare)
		tail := afterBase64 && encoded // the short last line of a block
		afterBase64 = encoded && (len(bare) >= 40 || tail)
		if tail && before.lines == 0 {
			line = HiddenLine
		} else {
			was := line
			line = secretLine(before.read(line), needles)
			before.see(was, line)
		}
		if cr {
			line += "\r"
		}
		in[i] = line
	}
	return strings.Join(in, "\n")
}

// hideKeys hides the bodies of private keys.
func hideKeys(text string) string {
	if !strings.Contains(text, "----") {
		return text
	}
	in := strings.Split(text, "\n")
	out := make([]string, 0, len(in))
	flush := func(body []string) {
		if n := len(body); n == 1 && keyHidden.MatchString(strings.TrimSpace(body[0])) {
			out = append(out, body[0])
		} else if n > 0 {
			cr := ""
			if strings.HasSuffix(body[0], "\r") {
				cr = "\r"
			}
			// A hidden block in the body counts for its lines.
			for _, line := range body {
				if m := keyHidden.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					k, _ := strconv.Atoi(m[1])
					n += max(k, 1) - 1
				}
			}
			out = append(out, fmt.Sprintf("[hidden, %d lines]%s", min(n, maxHiddenLines), cr))
		}
	}
	inKey, seen := false, false // seen: a BEGIN stood above
	var body []string
	for _, line := range in {
		if !inKey {
			if end := keyEnd.FindStringIndex(line); end != nil && !seen {
				if begin := keyBegin.FindStringIndex(line); begin == nil || begin[0] > end[0] {
					// The text starts inside a key.
					body, out = slices.Clone(out), out[:0]
					flush(body)
					body = nil
					line = beforeEnd(line[:end[0]]) + line[end[0]:]
					seen = true
				}
			}
			line, inKey = keyStarts(line)
			if inKey {
				seen = true
			}
			out = append(out, line)
			continue
		}
		end := keyEnd.FindStringIndex(line)
		if end == nil {
			body = append(body, line)
			continue
		}
		flush(body)
		body = nil
		var rest string
		rest, inKey = keyStarts(line[end[1]:])
		out = append(out, beforeEnd(line[:end[0]])+line[end[0]:end[1]]+rest)
	}
	if n := len(body); n > 0 && body[n-1] == "" { // the last line break
		flush(body[:n-1])
		out = append(out, "")
	} else {
		flush(body)
	}
	return strings.Join(out, "\n")
}

// keyStarts hides the keys that begin in a line. open reports that the last
// one does not end in it.
func keyStarts(line string) (shown string, open bool) {
	var b strings.Builder
	for {
		begin := keyBegin.FindStringIndex(line)
		if begin == nil {
			if oddBegin.MatchString(line) { // no known label: nothing of it is shown
				return "-----BEGIN PRIVATE KEY-----", true
			}
			return b.String() + line, false
		}
		b.WriteString(line[:begin[1]])
		line = line[begin[1]:]
		end := keyEnd.FindStringIndex(line)
		if end == nil {
			if strings.Trim(line, keyTrim+"\r") != "" {
				cr := strings.HasSuffix(line, "\r")
				if line = hiddenValue; cr {
					line += "\r"
				}
			}
			return b.String() + line, true
		}
		if end[0] > 0 {
			b.WriteString(hiddenValue)
		}
		b.WriteString(line[end[0]:end[1]])
		line = line[end[1]:]
	}
}

// beforeEnd is what may be shown of the text before an END marker.
func beforeEnd(s string) string {
	if strings.Trim(s, keyTrim) == "" {
		return s
	}
	return hiddenValue
}

// secretLine hides what one line holds.
func secretLine(line string, needles []needle) string {
	if t := strings.TrimSpace(line); t == HiddenLine || keyHidden.MatchString(t) {
		return line
	}
	if len(line) > maxSecretLine || !utf8.ValidString(line) || strings.ContainsFunc(line, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) {
		return HiddenLine
	}
	seen := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || strings.ContainsRune("\u034f\u115f\u1160\u3164\uffa0", r) {
			return -1
		}
		return r
	}, line)
	out, ok := settle(seen, func(t string) string { return hideOnce(t, needles) })
	if !ok {
		return HiddenLine
	}
	switch {
	case couldHoldSecret(out):
		return HiddenLine
	case seen == line:
		return out
	case out == seen:
		return line // characters nobody sees, but they hide nothing
	}
	return HiddenLine
}

func hideOnce(line string, needles []needle) string {
	for _, n := range needles {
		line = strings.ReplaceAll(line, n.raw, n.mask)
	}
	// A look at the words first: most lines hold none of them, and the
	// patterns are slow. "ſ" counts as an s where case is ignored.
	line = hideEncoded(hideTokens(line))
	lower := strings.ReplaceAll(strings.ToLower(line), "ſ", "s")
	named, address := containsAny(lower, credentialHints), strings.Contains(lower, "://")
	if address {
		line = replaceSecond(urlPass, line, func(string) string { return hiddenValue })
	}
	if strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer") {
		line = replaceSecond(authHeader, line, hideValue)
		line = replaceSecond(bearer, line, hideValue)
	}
	if named || address || containsAny(lower, tokenHints) {
		line = redactCodeValues(line, hideValue, func(v string) bool { return isHiddenValue(v) || strings.HasPrefix(v, "$(") })
	}
	if named {
		line = maskNamedValues(line)
	}
	line = hideLineForms(line, lower)
	if strings.Contains(line, hiddenValue) {
		line = hideJoined(line)
	}
	return line
}

var (
	credentialHints = []string{"pass", "pwd", "secret", "token", "credential", "key", "mnemonic", "phrase", "_pat", "-pat", "_auth", "connection", "pw", "kennwort", "contrase", "senha", "khau"}
	tokenHints      = []string{"akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk_live_", "rk_live_", "aiza", "eyj"}
)

func containsAny(s string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

// replaceSecond masks the second group of each match, unless it is hidden or
// a reference.
func replaceSecond(re *regexp.Regexp, line string, mask func(string) string) string {
	return re.ReplaceAllStringFunc(line, func(m string) string {
		g := re.FindStringSubmatch(m)
		if isHiddenValue(g[2]) || valueReference.MatchString(g[2]) || re == urlPass && urlPort.MatchString(g[2]) {
			return m
		}
		return g[1] + mask(g[2]) + strings.TrimPrefix(m, g[1]+g[2])
	})
}

// couldHoldSecret reports a word that looks random.
func couldHoldSecret(line string) bool {
	for _, w := range lookWord.FindAllString(line, -1) {
		if strings.HasPrefix(w, "-----") && strings.Trim(w, "-") == "BEGIN" || strings.Trim(w, w[:1]) == "" {
			continue
		}
		if len(w) >= 40 && !strings.ContainsAny(w, "_-") && !readable(w) {
			return true
		}
		for _, part := range strings.Split(w, "/") {
			if len(part) >= 14 && random(part) {
				return true
			}
		}
	}
	return false
}

// readable reports a long word that is a path, or a name in camel case.
func readable(w string) bool {
	if strings.ContainsAny(w, "+=") {
		return false
	}
	for _, p := range strings.Split(w, "/") {
		upper, digits := 0, 0
		for i := 0; i < len(p); i++ {
			switch c := p[i]; {
			case c >= 'A' && c <= 'Z':
				upper++
			case c >= '0' && c <= '9':
				digits++
			}
		}
		if len(p) >= 40 && upper == 0 || 4*upper > len(p)+3 || 4*digits > len(p)+3 {
			return false
		}
	}
	return true
}

// random reports letters and digits, or upper and lower case, that change
// more often than in a name.
func random(w string) bool {
	digitChanges, caseChanges, upper, letters, pairs := 0, 0, 0, 0, 0
	kind := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 1
		case c >= 'A' && c <= 'Z':
			return 2
		case c >= 'a' && c <= 'z':
			return 3
		}
		return 0
	}
	for i := 0; i < len(w); i++ {
		k := kind(w[i])
		if k >= 2 {
			letters++
		}
		if k == 2 {
			upper++
		}
		if i == 0 {
			continue
		}
		p := kind(w[i-1])
		if p != 0 && k != 0 {
			pairs++
		}
		switch {
		case p == 0 || k == 0 || p == k:
		case p == 1 || k == 1:
			digitChanges++
		default:
			caseChanges++
		}
	}
	return digitChanges >= 4 && len(w) >= 16 || pairs >= 13 && 10*(digitChanges+caseChanges) >= 3*pairs && !words(w) || letters >= 20 && 10*caseChanges >= 4*letters && 10*upper >= 3*letters
}

// words reports a word made of parts that can be read, as names are:
// "getMySqlBuilder" is get, My, Sql and Builder. Random letters give parts of
// one or two letters, and longer ones without a vowel.
func words(w string) bool {
	parts, odd := 0, 0
	for i := 0; i < len(w); {
		if !isAlnum(w[i]) {
			i++
			continue
		}
		from := i
		vowel := false
		is := func(lo, hi byte) bool { return i < len(w) && w[i] >= lo && w[i] <= hi }
		next := func() {
			vowel = vowel || strings.IndexByte("aeiouyAEIOUY", w[i]) >= 0
			i++
		}
		if is('0', '9') {
			for is('0', '9') {
				next()
			}
		} else {
			for is('A', 'Z') {
				next()
			}
			for is('a', 'z') {
				next()
			}
		}
		parts++
		if i-from <= 2 || !vowel {
			odd++
		}
	}
	return odd < 3 || 2*odd < parts
}

// needle is one form of a known secret and what is shown in its place.
type needle struct{ raw, mask string }

// secretNeedles are the forms a known secret can have in a line, the longest
// first.
func secretNeedles(secrets []string) []needle {
	forms := map[string]string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) < minRedactLen || isHiddenValue(s) || strings.Contains(hiddenValue, s) {
			return
		}
		if _, ok := forms[s]; !ok {
			forms[s] = hideValue(s)
		}
	}
	for _, s := range secrets {
		s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
		if utf8.RuneCountInString(s) < minRedactLen {
			continue
		}
		for _, line := range strings.Split(strings.ReplaceAll(s, `\n`, "\n"), "\n") {
			if strings.Contains(line, "----") && (keyBegin.MatchString(line) || keyEnd.MatchString(line)) {
				continue // the reader of keys keeps these
			}
			add(line)
			if raw, err := json.Marshal(strings.TrimSpace(line)); err == nil {
				add(strings.Trim(string(raw), `"`))
			}
			for _, form := range escapedForms(strings.TrimSpace(line)) {
				add(form)
			}
			add(url.QueryEscape(strings.TrimSpace(line)))
			add(url.PathEscape(strings.TrimSpace(line)))
		}
		if !strings.Contains(s, "\n") {
			add(s)
		}
		if len(s) >= minSecretTokenLen {
			for _, form := range base64Forms(s) {
				add(form)
			}
			add(hex.EncodeToString([]byte(s)))
			add(strings.ToUpper(hex.EncodeToString([]byte(s))))
		}
	}
	out := make([]needle, 0, len(forms))
	for raw, mask := range forms {
		out = append(out, needle{raw, mask})
	}
	slices.SortFunc(out, func(a, b needle) int {
		if d := len(b.raw) - len(a.raw); d != 0 {
			return d
		}
		return strings.Compare(a.raw, b.raw)
	})
	return out
}

// base64Forms are the characters that s always gives in base64: as a whole,
// and inside a longer text at each of the three offsets ("user:password").
func base64Forms(s string) []string {
	out := []string{base64.StdEncoding.EncodeToString([]byte(s)), base64.URLEncoding.EncodeToString([]byte(s))}
	for pad := 0; pad < 3; pad++ {
		raw := append(make([]byte, pad), s...)
		from, to := (8*pad+5)/6, 8*len(raw)/6
		out = append(out, base64.RawStdEncoding.EncodeToString(raw)[from:to], base64.RawURLEncoding.EncodeToString(raw)[from:to])
	}
	return out
}
