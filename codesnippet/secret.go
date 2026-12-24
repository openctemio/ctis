package codesnippet

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/openctemio/ctis/v2"
)

const (
	// maxSecretLines is the longest match read around.
	maxSecretLines = 2000
	// maxKeyFile is the largest file compared with a key as a whole.
	maxKeyFile = 256 << 10
)

// secretFinding gives a secret finding the lines around it and says in the
// finding what was read.
func (rd *reader) secretFinding(f *ctis.Finding) {
	state := ""
	switch {
	case rd.o.SecretsOff:
		state = ctis.SecretLinesOff
	case rd.o.Secrets:
		var text string
		var first int
		state, text, first = rd.secretLines(f)
		if text != "" {
			f.Location.ContextSnippet, f.Location.ContextStartLine = text, first
			rd.st.SecretContexts++
			rd.st.HiddenLines += strings.Count(text, ctis.HiddenLine)
		} else {
			rd.st.SecretsUnread++
		}
	default:
		return
	}
	facts, err := f.SecretFacts()
	if err != nil || facts == nil {
		facts = &ctis.SecretFacts{}
	}
	facts.Lines = state
	_ = f.SetSecretFacts(*facts) // the states above are within the schema
}

// secretLines reads the lines around the secret of f. The text is empty
// unless the file holds the secret at the reported lines.
func (rd *reader) secretLines(f *ctis.Finding) (state, text string, first int) {
	l := f.Location
	if l == nil || l.StartLine <= 0 || f.Secret == nil || rd.st.Locations >= rd.o.MaxLocations {
		return ctis.SecretLinesUnreadable, "", 0
	}
	var own []string // the known secrets that can be the one of this finding
	for _, k := range rd.o.Known {
		if k = unixLines(strings.TrimSpace(k)); k != "" && ctis.MaskSecretMatch(k) == f.Secret.MaskedValue {
			own = append(own, k)
		}
	}
	name, ok := cleanPath(l.Path)
	start, end := l.StartLine, max(l.EndLine, l.StartLine)
	if !ok || len(own) == 0 || end-start >= maxSecretLines {
		return ctis.SecretLinesUnreadable, "", 0
	}
	rd.st.Locations++
	from := max(start-rd.o.ContextLines, 1)
	lines, err := readLines(rd.fsys, name, from, end+rd.o.ContextLines, rd.o)
	if errors.Is(err, fs.ErrNotExist) {
		return ctis.SecretLinesNotInFiles, "", 0
	}
	if err != nil {
		return ctis.SecretLinesUnreadable, "", 0
	}
	if len(lines) <= start-from {
		return ctis.SecretLinesNotInFiles, "", 0
	}
	at, last := start-from, min(end-from, len(lines)-1)
	flagged := make([]string, 0, last-at+1)
	for _, s := range lines[at : last+1] {
		if !s.ok {
			return ctis.SecretLinesUnreadable, "", 0
		}
		flagged = append(flagged, s.text)
	}
	held := ""
	for _, k := range own {
		if strings.Contains(strings.Join(flagged, "\n"), k) {
			held = k
		}
	}
	if held == "" {
		return ctis.SecretLinesNotInFiles, "", 0
	}
	// The widest window that fits, once the secrets are hidden.
	for around := rd.o.ContextLines; around >= 0; around-- {
		lo, hi := max(at-around, 0), min(last+around, len(lines)-1)
		window := make([]string, 0, hi-lo+1)
		for _, s := range lines[lo : hi+1] {
			if !s.ok {
				s.text = "\x00" // no text: SecretLines hides the line
			}
			window = append(window, s.text)
		}
		text = ctis.SecretLines(strings.Join(window, "\n"), rd.o.Known...)
		if len(text) > rd.o.MaxContextBytes {
			continue
		}
		if holdsLine(text, rd.o.Known) {
			break
		}
		if rd.wholeFile(name, held) {
			return ctis.SecretLinesWholeFile, text, from + lo
		}
		return ctis.SecretLinesAround, text, from + lo
	}
	return ctis.SecretLinesUnreadable, "", 0
}

// holdsLine is the last check of the text: no line of a known secret is in it.
func holdsLine(text string, known []string) bool {
	for _, k := range known {
		for _, line := range strings.Split(k, "\n") {
			if line = strings.TrimSpace(line); len(line) >= 8 && !strings.Contains(line, "-----") && strings.Contains(text, line) {
				return true
			}
		}
	}
	return false
}

// wholeFile reports a file that is this private key and nothing else.
func (rd *reader) wholeFile(name, key string) bool {
	if !strings.HasPrefix(key, "-----BEGIN ") {
		return false
	}
	fi, err := fs.Stat(rd.fsys, name)
	if err != nil || fi.Size() > maxKeyFile {
		return false
	}
	raw, err := fs.ReadFile(rd.fsys, name)
	return err == nil && strings.TrimSpace(unixLines(string(raw))) == key
}

func unixLines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
