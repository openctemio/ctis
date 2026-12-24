package ctis

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// SecretFactsKey is the key under extensions["io.openctem"] of a secret
// finding with what the producer knows about the secret and how it read the
// lines around it. The facts help a reader; a receiver decides nothing by
// them, because whoever writes the scanned file controls them.
const SecretFactsKey = "secret_facts"

// States of SecretFacts.Lines.
const (
	// SecretLinesAround: the location's context is the lines around the
	// secret, with every secret hidden.
	SecretLinesAround = "around"
	// SecretLinesWholeFile: the file is a private key and nothing else.
	SecretLinesWholeFile = "whole_file"
	// SecretLinesOff: reading code is switched off for the scan.
	SecretLinesOff = "off"
	// SecretLinesNotInFiles: the scanned files do not hold the secret at the
	// reported lines (it is only in the history).
	SecretLinesNotInFiles = "not_in_files"
	// SecretLinesUnreadable: the lines could not be read.
	SecretLinesUnreadable = "unreadable"
)

var secretLinesStates = []string{SecretLinesAround, SecretLinesWholeFile, SecretLinesOff, SecretLinesNotInFiles, SecretLinesUnreadable}

// maxKeyLines bounds SecretFacts.KeyLines.
const maxKeyLines = 100000

// SecretFacts is what a producer knows about a secret without giving any of
// it away. A member is absent when it is not known.
type SecretFacts struct {
	// ShortLength: the secret has fewer than 16 characters. Its exact length
	// is not sent then.
	ShortLength bool `json:"short_length,omitempty"`
	// KeyLines is the number of lines of a private key, markers included.
	KeyLines int `json:"key_lines,omitempty"`
	// Passphrase: a private key is protected by a passphrase.
	Passphrase *bool `json:"passphrase,omitempty"`
	// Placeholder: the value cannot be a secret ("<your-key>", "${NAME}", one
	// repeated character) or is a published documentation example.
	Placeholder *bool `json:"placeholder,omitempty"`
	// Lines is how the lines around the secret were read (SecretLines*).
	Lines string `json:"lines,omitempty"`
}

// ErrInvalidSecretFacts is returned for facts outside the schema.
var ErrInvalidSecretFacts = errors.New("ctis: invalid secret facts")

// Validate checks s against the namespace schema.
func (s SecretFacts) Validate() error {
	if s.KeyLines < 0 || s.KeyLines > maxKeyLines {
		return fmt.Errorf("%w: %d key lines", ErrInvalidSecretFacts, s.KeyLines)
	}
	if s.Lines != "" && !slices.Contains(secretLinesStates, s.Lines) {
		return fmt.Errorf("%w: unknown state of the lines", ErrInvalidSecretFacts)
	}
	return nil
}

// SetSecretFacts stores s under extensions["io.openctem"] of the finding,
// after checking it.
func (f *Finding) SetSecretFacts(s SecretFacts) error {
	if err := s.Validate(); err != nil {
		return err
	}
	f.Extensions.Set(OpenCTEMNamespace, SecretFactsKey, s)
	return nil
}

// SecretFacts returns the finding's facts, or nil when it has none. A value
// outside the schema (a decoded document is producer input) is an error.
func (f *Finding) SecretFacts() (*SecretFacts, error) {
	v, found := f.Extensions.Get(OpenCTEMNamespace, SecretFactsKey)
	if !found || v == nil {
		return nil, nil
	}
	var s SecretFacts
	switch t := v.(type) {
	case SecretFacts:
		s = t
	case *SecretFacts:
		s = *t
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSecretFacts, err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&s) != nil {
			return nil, ErrInvalidSecretFacts // the decoder's text can quote the value
		}
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

var (
	standIn = regexp.MustCompile(`^(?:<[^<>]*>|\$\{[^{}]*\}|\$\([^()]*\)|\{\{[^{}]*\}\}|%[A-Za-z_]+%|%[sdv])$`)
	// Published in the documentation of the service.
	documented = []string{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
)

// FactsOfSecret returns the facts of a raw secret, or nil when raw is empty
// or masked. No character of it is in the result. A common password is not
// called a placeholder: it can be in use.
func FactsOfSecret(raw string) *SecretFacts {
	raw = strings.TrimSpace(raw)
	if raw == "" || isMasked(raw) {
		return nil
	}
	s := &SecretFacts{ShortLength: utf8.RuneCountInString(raw) < minMaskedPrefixLen}
	if !strings.Contains(raw, "\n") {
		raw = strings.ReplaceAll(raw, `\n`, "\n")
	}
	placeholder := standIn.MatchString(raw) || slices.Contains(documented, raw) ||
		strings.Trim(raw, string([]rune(raw)[:1])) == ""
	s.Placeholder = &placeholder
	if keyBegin.MatchString(raw) {
		s.KeyLines = min(strings.Count(raw, "\n")+1, maxKeyLines)
		s.Passphrase = keyPassphrase(raw)
	}
	return s
}

// keyPassphrase reports whether a private key is protected by a passphrase;
// nil when the text does not say.
func keyPassphrase(key string) *bool {
	yes, no := true, false
	switch {
	case strings.Contains(key, "PGP PRIVATE KEY"):
		return nil
	case strings.Contains(key, "BEGIN ENCRYPTED PRIVATE KEY"), strings.Contains(key, "Proc-Type: 4,ENCRYPTED"):
		return &yes
	case !strings.Contains(key, "BEGIN OPENSSH PRIVATE KEY"):
		return &no
	}
	var b strings.Builder
	for _, line := range strings.Split(key, "\n") {
		if !strings.Contains(line, "-----") {
			b.WriteString(strings.TrimSpace(line))
		}
	}
	// The format starts with its name and the cipher ("none" without one).
	text := b.String()
	text = text[:min(len(text), 64)/4*4]
	head, err := base64.StdEncoding.DecodeString(text)
	const magic = "openssh-key-v1\x00\x00\x00\x00"
	if err != nil || len(head) < len(magic)+5 || !strings.HasPrefix(string(head), magic) {
		return nil
	}
	if strings.HasPrefix(string(head[len(magic):]), "\x04none") {
		return &no
	}
	return &yes
}
