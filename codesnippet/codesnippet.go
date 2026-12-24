// Package codesnippet fills the code of a report's locations from the
// scanned source, for a producer that has the source in front of it (a CI
// job, a sensor). A receiver never has the source and never calls it.
//
// A code scanner does not always give the code it flags: Semgrep without a
// login writes the placeholder "requires login" where the matched lines
// belong (the importer drops it), trivy names the lines of a
// misconfiguration and not their text, a taint trace gives one line per
// step. Fill reads, for every location a finding names (its location, its
// related locations, its stack frames and every step of its data flow), the
// flagged lines and a few lines around them, so a reader sees the code in
// its place.
//
// What is read is bounded and cleaned:
//   - only files inside the scanned tree: a path is relative, has no "..",
//     and the file system confines symbolic links (Dir, or an os.Root's FS);
//   - only regular files up to Options.MaxFileBytes;
//   - at most Options.MaxSnippetLines flagged lines and
//     Options.MaxContextLines lines of context, each within a byte cap;
//   - a window with a binary line (NUL, invalid UTF-8) or a line longer
//     than Options.MaxLineBytes (minified code) is not read at all;
//   - credentials in the code are masked (ctis.RedactCodeSecrets), and so is
//     every raw secret the caller knows (Options.Known) everywhere in the
//     finding;
//   - a secret finding is read only when the caller asks (Options.Secrets)
//     and knows the raw secret, and only where the file holds that secret at
//     the reported lines. Its snippet stays the scanner's masked match; the
//     context gets the lines around it with every secret hidden
//     (ctis.SecretLines), and the finding says what was read
//     (ctis.SecretFacts.Lines).
//
// A receiver keys a SAST finding on the hash of its code. When Fill gives a
// finding its snippet, it also sets the partial fingerprint snippetHash/v1
// to the hash of the code as the file holds it (unless the producer set
// one): masking a credential in the shown code then changes no key.
//
// Code the tool gave is kept as it is. The context around it is read only
// when the file holds that code at those lines; otherwise the location keeps
// the tool's code without context (Stats.Mismatched).
//
// Nothing is dropped: a location whose code cannot be read keeps what it
// had, without code.
package codesnippet

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/fingerprint"
)

// Placeholder is what Semgrep without a login writes in place of the
// matched lines. It is no code: Fill replaces it, or clears it when the
// file cannot be read.
const Placeholder = "requires login"

// Defaults of Options.
const (
	DefaultContextLines    = 5
	DefaultMaxSnippetLines = 20
	DefaultMaxSnippetBytes = 4 << 10
	DefaultMaxContextLines = 40
	DefaultMaxContextBytes = 6 << 10
	DefaultMaxLineBytes    = 1 << 10
	DefaultMaxFileBytes    = 16 << 20
	DefaultMaxLocations    = 10000
)

// Options bound what Fill reads. A zero value takes the default.
type Options struct {
	// ContextLines is how many lines before and after the flagged lines the
	// context holds (DefaultContextLines).
	ContextLines int
	// MaxSnippetLines and MaxSnippetBytes bound the flagged lines kept as
	// the snippet; a longer match keeps its first lines.
	MaxSnippetLines int
	MaxSnippetBytes int
	// MaxContextLines and MaxContextBytes bound the context, flagged lines
	// included; the lines farthest from the flagged ones go first.
	MaxContextLines int
	MaxContextBytes int
	// MaxLineBytes is the longest line read; a window with a longer line
	// gets no code.
	MaxLineBytes int
	// MaxFileBytes is the largest file read.
	MaxFileBytes int64
	// MaxLocations bounds the locations read in one report.
	MaxLocations int
	// Known are raw secret values found in the same scan (a secret
	// scanner's matches): masked everywhere in a finding Fill touched.
	Known []string
	// Secrets reads the lines around the secrets of Known too. A caller that
	// scans a change it does not trust leaves it off.
	Secrets bool
	// SecretsOff says in each secret finding that reading code is switched
	// off; no file is opened for it.
	SecretsOff bool
}

func (o Options) withDefaults() Options {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.ContextLines, DefaultContextLines)
	def(&o.MaxSnippetLines, DefaultMaxSnippetLines)
	def(&o.MaxSnippetBytes, DefaultMaxSnippetBytes)
	def(&o.MaxContextLines, DefaultMaxContextLines)
	def(&o.MaxContextBytes, DefaultMaxContextBytes)
	def(&o.MaxLineBytes, DefaultMaxLineBytes)
	def(&o.MaxLocations, DefaultMaxLocations)
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	// The context always has room for the flagged line and its
	// surroundings on both sides.
	if o.MaxContextLines < 2*o.ContextLines+1 {
		o.MaxContextLines = 2*o.ContextLines + 1
	}
	return o
}

// Stats counts what Fill did.
type Stats struct {
	// Locations is how many locations Fill tried to read.
	Locations int
	// Snippets is how many got their flagged lines.
	Snippets int
	// Contexts is how many got surrounding code.
	Contexts int
	// Unreadable is how many could not be read (missing file, outside the
	// tree, binary, too large, past the end).
	Unreadable int
	// Mismatched is how many had code from the tool that the file does not
	// hold at those lines: the tool's code is kept, without context. A
	// caller logs the count.
	Mismatched int
	// SecretContexts is how many secrets got the lines around them,
	// SecretsUnread how many did not, HiddenLines how many of those lines are
	// hidden as a whole.
	SecretContexts, SecretsUnread, HiddenLines int
}

// Fill reads the code of every location of r's findings from fsys, the
// scanned tree, whose root is the directory the report's relative paths
// start at. A location that already has its snippet keeps it; one without
// context gets it. Paths must be relative to fsys (see the package
// documentation); an absolute path is not read.
func Fill(r *ctis.Report, fsys fs.FS, o Options) Stats {
	var st Stats
	if r == nil || fsys == nil {
		return st
	}
	o = o.withDefaults()
	rd := &reader{fsys: fsys, o: o, st: &st}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Type == ctis.FindingTypeSecret {
			rd.secretFinding(f)
			continue
		}
		touched := false
		for k, l := range locations(f) {
			filled, hash := rd.findingLocation(l)
			if filled {
				touched = true
			}
			if k == 0 && l == f.Location && hash != "" && f.PartialFingerprints[fingerprint.PartialSnippetHash] == "" {
				// The receiver keys a SAST finding on the hash of its
				// code. The code read here is masked; the hash of the code
				// as the file holds it (the value a producer without the
				// snippet sends) keeps the finding's key.
				if f.PartialFingerprints == nil {
					f.PartialFingerprints = map[string]string{}
				}
				f.PartialFingerprints[fingerprint.PartialSnippetHash] = hash
				touched = true
			}
		}
		if df := f.DataFlow; df != nil {
			for _, list := range [][]ctis.DataFlowLocation{df.Sources, df.Intermediates, df.Sanitizers, df.Sinks} {
				for k := range list {
					if rd.flowLocation(&list[k]) {
						touched = true
					}
				}
			}
		}
		if touched && len(o.Known) > 0 {
			ctis.RedactSecretFinding(f, o.Known...)
		}
	}
	return st
}

// locations are the code locations of f other than its data flow.
func locations(f *ctis.Finding) []*ctis.FindingLocation {
	var out []*ctis.FindingLocation
	if f.Location != nil {
		out = append(out, f.Location)
	}
	for _, l := range f.RelatedLocations {
		if l != nil {
			out = append(out, l)
		}
	}
	for _, s := range f.Stacks {
		if s == nil {
			continue
		}
		for _, fr := range s.Frames {
			if fr != nil && fr.Location != nil {
				out = append(out, fr.Location)
			}
		}
	}
	return out
}

type reader struct {
	fsys fs.FS
	o    Options
	st   *Stats
}

// findingLocation fills l; it reports whether l changed and, when it
// filled the snippet, the hash of the code read.
func (rd *reader) findingLocation(l *ctis.FindingLocation) (bool, string) {
	placeholder := strings.TrimSpace(l.Snippet) == Placeholder
	needSnippet := placeholder || strings.TrimSpace(l.Snippet) == ""
	needContext := strings.TrimSpace(l.ContextSnippet) == ""
	if !needSnippet && !needContext {
		return false, ""
	}
	if placeholder {
		l.Snippet = ""
	}
	w, ok := rd.read(l.Path, l.StartLine, l.EndLine)
	if !ok {
		return placeholder, ""
	}
	if !needSnippet && !agrees(l.Snippet, w.snippet) {
		// The tool's code is not what the file holds at those lines (a
		// different checkout, a path the tool reported elsewhere): the
		// tool's code is kept and no context is guessed around it.
		rd.st.Mismatched++
		return false, ""
	}
	changed := placeholder
	hash := ""
	if needSnippet && w.snippet != "" {
		l.Snippet = w.snippet
		hash = w.hash
		rd.st.Snippets++
		changed = true
	}
	if needContext && w.context != "" {
		l.ContextSnippet, l.ContextStartLine = w.context, w.contextStart
		rd.st.Contexts++
		changed = true
	}
	return changed, hash
}

// flowLocation fills a data-flow step; it reports whether l changed.
func (rd *reader) flowLocation(l *ctis.DataFlowLocation) bool {
	needContent := strings.TrimSpace(l.Content) == ""
	needContext := strings.TrimSpace(l.ContextSnippet) == ""
	if !needContent && !needContext {
		return false
	}
	w, ok := rd.read(l.Path, l.Line, l.EndLine)
	if !ok {
		return false
	}
	if !needContent && !agrees(l.Content, w.snippet) {
		rd.st.Mismatched++
		return false
	}
	changed := false
	if needContent && w.snippet != "" {
		l.Content = w.snippet
		rd.st.Snippets++
		changed = true
	}
	if needContext && w.context != "" {
		l.ContextSnippet, l.ContextStartLine = w.context, w.contextStart
		rd.st.Contexts++
		changed = true
	}
	return changed
}

type window struct {
	// hash is the SnippetHash of the flagged lines as the file holds them
	// (at most fingerprint.MaxSnippetHashLines), before any masking.
	hash         string
	snippet      string
	context      string
	contextStart int
}

// read reads the flagged lines start..end of p and their context.
func (rd *reader) read(p string, start, end int) (window, bool) {
	if start <= 0 || p == "" {
		return window{}, false
	}
	if rd.st.Locations >= rd.o.MaxLocations {
		return window{}, false
	}
	rd.st.Locations++
	name, ok := cleanPath(p)
	if !ok {
		rd.st.Unreadable++
		return window{}, false
	}
	o := rd.o
	if end < start {
		end = start
	}
	snipEnd := end
	if snipEnd-start+1 > o.MaxSnippetLines {
		snipEnd = start + o.MaxSnippetLines - 1
	}
	ctxStart := start - o.ContextLines
	if ctxStart < 1 {
		ctxStart = 1
	}
	ctxEnd := end + o.ContextLines
	if ctxEnd-ctxStart+1 > o.MaxContextLines {
		ctxEnd = ctxStart + o.MaxContextLines - 1
	}
	last := ctxEnd
	if snipEnd > last {
		last = snipEnd
	}
	lines, err := readLines(rd.fsys, name, ctxStart, last, o)
	if err != nil || len(lines) < start-ctxStart+1 {
		// Missing, outside the tree, not text, or past the end.
		rd.st.Unreadable++
		return window{}, false
	}
	at := func(n int) (string, bool) { // line n of the file
		i := n - ctxStart
		if i < 0 || i >= len(lines) {
			return "", false
		}
		return lines[i].text, lines[i].ok
	}
	var w window
	// The flagged lines: all of them must be text.
	var snip []string
	good := true
	for n := start; n <= snipEnd; n++ {
		s, ok := at(n)
		if !ok {
			if n-ctxStart >= len(lines) {
				break // the file ends inside the match
			}
			good = false
			break
		}
		snip = append(snip, s)
	}
	if !good {
		rd.st.Unreadable++
		return window{}, false
	}
	hashed := snip
	if len(hashed) > fingerprint.MaxSnippetHashLines {
		hashed = hashed[:fingerprint.MaxSnippetHashLines]
	}
	w.hash = fingerprint.SnippetHash(strings.Join(hashed, "\n"))
	snip = capBytes(snip, o.MaxSnippetBytes)
	w.snippet = ctis.RedactCodeSecrets(strings.Join(snip, "\n"))
	if strings.TrimSpace(w.snippet) == "" {
		w.snippet = ""
	}
	// The context: the readable lines around the flagged ones. A bad
	// line ends the context on its side.
	lo, hi := start, start+len(snip)-1
	if hi < lo {
		hi = lo
	}
	for lo > ctxStart {
		if _, ok := at(lo - 1); !ok {
			break
		}
		lo--
	}
	for hi < ctxEnd {
		if _, ok := at(hi + 1); !ok {
			break
		}
		hi++
	}
	ctx := make([]string, 0, hi-lo+1)
	for n := lo; n <= hi; n++ {
		s, _ := at(n)
		ctx = append(ctx, s)
	}
	ctx, first := trimContext(ctx, lo, start, start+len(snip)-1, o.MaxContextBytes)
	if len(ctx) > len(snip) || w.snippet == "" {
		if c := ctis.RedactCodeSecrets(strings.Join(ctx, "\n")); strings.TrimSpace(c) != "" {
			w.context, w.contextStart = c, first
		}
	}
	return w, w.snippet != "" || w.context != ""
}

// agrees reports whether the tool's code and the file's flagged lines are
// the same code: one holds the other once whitespace is ignored (a taint
// step's content is an expression of its line; a long match is cut).
func agrees(tool, file string) bool {
	t, f := squash(ctis.RedactCodeSecrets(tool)), squash(file)
	if t == "" || f == "" {
		return false
	}
	return strings.Contains(f, t) || strings.Contains(t, f)
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// cleanPath makes p a path of the scanned tree: slashes, no "..", not
// absolute.
func cleanPath(p string) (string, bool) {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	p = strings.TrimPrefix(p, "file://")
	if p == "" || strings.HasPrefix(p, "/") || filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':') {
		return "", false
	}
	p = path.Clean(p)
	if !fs.ValidPath(p) || p == "." {
		return "", false
	}
	return p, true
}

type srcLine struct {
	text string
	ok   bool // text: no NUL, valid UTF-8, not over-long
}

var errNotText = errors.New("codesnippet: not a readable text file")

// readLines returns lines from..to of name (fewer when the file ends).
func readLines(fsys fs.FS, name string, from, to int, o Options) ([]srcLine, error) {
	fh, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	fi, err := fh.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > o.MaxFileBytes {
		return nil, errNotText
	}
	br := bufio.NewReaderSize(io.LimitReader(fh, o.MaxFileBytes), 4096)
	var out []srcLine
	var cur bytes.Buffer
	for n := 1; n <= to; n++ {
		cur.Reset()
		long := false
		for {
			chunk, isPrefix, err := br.ReadLine()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return out, nil
				}
				return nil, err
			}
			if n >= from && !long {
				if cur.Len()+len(chunk) > o.MaxLineBytes {
					long = true
				} else {
					cur.Write(chunk)
				}
			}
			if !isPrefix {
				break
			}
		}
		if n < from {
			continue
		}
		b := cur.Bytes()
		ok := !long && bytes.IndexByte(b, 0) < 0 && utf8.Valid(b)
		s := ""
		if ok {
			s = strings.TrimRight(string(b), "\r")
		}
		out = append(out, srcLine{text: s, ok: ok})
	}
	return out, nil
}

// capBytes keeps the first lines of ls that fit in limit bytes (joined with
// line breaks).
func capBytes(ls []string, limit int) []string {
	size := 0
	for i, s := range ls {
		add := len(s)
		if i > 0 {
			add++
		}
		if size+add > limit {
			return ls[:i]
		}
		size += add
	}
	return ls
}

// trimContext drops the context lines farthest from the flagged lines
// (first..last, file line numbers) until the context fits limit bytes; if
// the flagged lines alone do not fit, their first lines are kept. ls starts
// at file line lo. It returns the lines and the file line they start at.
func trimContext(ls []string, lo, first, last, limit int) ([]string, int) {
	size := func(xs []string) int {
		n := 0
		for i, s := range xs {
			n += len(s)
			if i > 0 {
				n++
			}
		}
		return n
	}
	for size(ls) > limit {
		before := first - lo             // lines above the flagged ones
		after := lo + len(ls) - 1 - last // lines below
		switch {
		case before <= 0 && after <= 0:
			return capBytes(ls, limit), lo
		case before >= after:
			ls, lo = ls[1:], lo+1
		default:
			ls = ls[:len(ls)-1]
		}
	}
	return ls, lo
}

// Dir is the scanned tree at root as a file system Fill reads: a name that
// resolves (through symbolic links) outside root is refused. Go 1.24 and
// later callers may pass an os.Root's FS instead, which confines every
// path component atomically.
func Dir(root string) (fs.FS, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: root, Err: fs.ErrInvalid}
	}
	return confined{root: real}, nil
}

type confined struct{ root string }

func (c confined) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	full := filepath.Join(c.root, filepath.FromSlash(name))
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if !inside(c.root, real) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	// The file opened is the one resolved: a link swapped in after the
	// check is refused.
	got, err1 := f.Stat()
	want, err2 := os.Lstat(real)
	if err1 != nil || err2 != nil || !os.SameFile(got, want) {
		_ = f.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f, nil
}

func inside(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
