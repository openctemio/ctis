package ctis

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// SourceScopeKey is the key under extensions["io.openctem"] of a report that
// carries what a scanner is configured to scan: its scan definitions, asset
// lists, repositories and scan zones, as the producer read them
// (schemas/extensions/io.openctem/2.json, docs/profiles/openctem.md). It
// describes the source's configuration: it is never an authorization to scan
// and never proof that an address was scanned.
const SourceScopeKey = "source_scope"

// SourceScopeVersion is the version of the value.
const SourceScopeVersion = 1

// Kinds of a SourceScopeObject.
const (
	// SourceScopeScan: a scan definition; its ranges and names are targets.
	SourceScopeScan = "scan"
	// SourceScopeAssetList: a list of addresses or names scans refer to.
	SourceScopeAssetList = "asset_list"
	// SourceScopeRepository: where results are stored; its ranges say which
	// addresses it accepts, not which are scanned.
	SourceScopeRepository = "repository"
	// SourceScopeZone: which addresses a scanner may reach.
	SourceScopeZone = "scan_zone"
)

// SourceScopeKinds are the kinds, in order.
var SourceScopeKinds = []string{SourceScopeScan, SourceScopeAssetList, SourceScopeRepository, SourceScopeZone}

// Reasons of a SourceScopeGap.
const (
	// SourceScopeForbidden: the source refused the producer's credentials
	// for this kind.
	SourceScopeForbidden = "forbidden"
	// SourceScopeFailed: reading this kind failed.
	SourceScopeFailed = "failed"
	// SourceScopeUnsupported: the source's version does not offer it.
	SourceScopeUnsupported = "unsupported"
	// SourceScopeTruncated: more than the producer reports; Count is how
	// many were left out.
	SourceScopeTruncated = "truncated"
)

// SourceScopeReasons are the gap reasons, in order.
var SourceScopeReasons = []string{SourceScopeForbidden, SourceScopeFailed, SourceScopeUnsupported, SourceScopeTruncated}

// Limits of one part. A larger scope is split: an object whose ranges or
// names do not fit is repeated, with the same kind and id, in later parts.
const (
	MaxSourceScopeParts       = 1000
	MaxSourceScopeObjects     = 2000
	MaxSourceScopeEntries     = 5000
	MaxSourceScopeRefs        = 1000
	MaxSourceScopeIDLen       = 64
	MaxSourceScopeNameLen     = 255
	MaxSourceScopeDefinition  = 4096
	maxSourceScopeSchedule    = 512
	maxSourceScopeHostNameLen = 253
)

var (
	sourceScopeIDRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	sourceScopeHostRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
)

// SourceScope is one part of a scanner's configured scope.
type SourceScope struct {
	V int `json:"v"`
	// Part of Parts, from 1. A receiver applies the scope only when it holds
	// every part: a missing part says nothing about what it would have held.
	Part  int `json:"part"`
	Parts int `json:"parts"`
	// Objects of the source.
	Objects []SourceScopeObject `json:"objects,omitempty"`
	// Gaps name the kinds the producer could not read completely. An object
	// of such a kind that is absent is unknown, not gone.
	Gaps []SourceScopeGap `json:"gaps,omitempty"`
}

// SourceScopeObject is one configured object of the source.
type SourceScopeObject struct {
	Kind string `json:"kind"`
	// ID in the source, unique within the kind.
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Type in the source's own words ("static", "dynamic").
	Type string `json:"type,omitempty"`
	// Ranges: an address, a CIDR block or "first-last".
	Ranges []string `json:"ranges,omitempty"`
	// Names: DNS names, lowercase.
	Names []string `json:"names,omitempty"`
	// Definition: the rule text of a computed list.
	Definition string `json:"definition,omitempty"`

	// What a scan definition refers to (ids in the source).
	AssetListIDs []string   `json:"asset_list_ids,omitempty"`
	PolicyID     string     `json:"policy_id,omitempty"`
	RepositoryID string     `json:"repository_id,omitempty"`
	ZoneID       string     `json:"zone_id,omitempty"`
	Schedule     string     `json:"schedule,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`

	// Incomplete: entries of this object are missing (not readable, or left
	// out). An absent entry is then unknown, not gone.
	Incomplete bool `json:"incomplete,omitempty"`
}

// SourceScopeGap is a kind the producer could not read completely.
type SourceScopeGap struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
	Count  int    `json:"count,omitempty"`
}

// ErrInvalidSourceScope is returned for a scope outside the schema.
var ErrInvalidSourceScope = errors.New("ctis: invalid source scope")

func sourceScopeError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidSourceScope}, args...)...)
}

// Validate checks s against the namespace schema.
func (s SourceScope) Validate() error {
	switch {
	case s.V != SourceScopeVersion:
		return sourceScopeError("version %d", s.V)
	case s.Parts < 1 || s.Parts > MaxSourceScopeParts || s.Part < 1 || s.Part > s.Parts:
		return sourceScopeError("part %d of %d", s.Part, s.Parts)
	case len(s.Objects) > MaxSourceScopeObjects:
		return sourceScopeError("%d objects, at most %d", len(s.Objects), MaxSourceScopeObjects)
	case len(s.Gaps) > len(SourceScopeKinds)*len(SourceScopeReasons):
		return sourceScopeError("%d gaps", len(s.Gaps))
	}
	for i := range s.Objects {
		if err := s.Objects[i].validate(); err != nil {
			return fmt.Errorf("objects[%d]: %w", i, err)
		}
	}
	for i, g := range s.Gaps {
		if !slices.Contains(SourceScopeKinds, g.Kind) || !slices.Contains(SourceScopeReasons, g.Reason) || g.Count < 0 {
			return sourceScopeError("gaps[%d]", i)
		}
	}
	return nil
}

func (o *SourceScopeObject) validate() error {
	if !slices.Contains(SourceScopeKinds, o.Kind) {
		return sourceScopeError("kind %q", truncateForError(o.Kind))
	}
	if !isSourceScopeID(o.ID) {
		return sourceScopeError("id %q", truncateForError(o.ID))
	}
	for _, t := range []struct {
		what, v string
		max     int
	}{{"name", o.Name, MaxSourceScopeNameLen}, {"type", o.Type, MaxSourceScopeIDLen},
		{"definition", o.Definition, MaxSourceScopeDefinition}, {"schedule", o.Schedule, maxSourceScopeSchedule}} {
		if utf8.RuneCountInString(t.v) > t.max || !utf8.ValidString(t.v) {
			return sourceScopeError("%s is longer than %d characters or not UTF-8", t.what, t.max)
		}
	}
	if len(o.Ranges)+len(o.Names) > MaxSourceScopeEntries {
		return sourceScopeError("%d entries, at most %d", len(o.Ranges)+len(o.Names), MaxSourceScopeEntries)
	}
	for _, r := range o.Ranges {
		if _, _, err := ParseSourceRange(r); err != nil {
			return err
		}
	}
	for _, n := range o.Names {
		if len(n) > maxSourceScopeHostNameLen || !sourceScopeHostRE.MatchString(n) {
			return sourceScopeError("name %q", truncateForError(n))
		}
	}
	if len(o.AssetListIDs) > MaxSourceScopeRefs {
		return sourceScopeError("%d asset lists, at most %d", len(o.AssetListIDs), MaxSourceScopeRefs)
	}
	for _, id := range o.AssetListIDs {
		if !isSourceScopeID(id) {
			return sourceScopeError("asset list id %q", truncateForError(id))
		}
	}
	for _, id := range []string{o.PolicyID, o.RepositoryID, o.ZoneID} {
		if id != "" && !isSourceScopeID(id) {
			return sourceScopeError("reference id %q", truncateForError(id))
		}
	}
	return nil
}

func isSourceScopeID(s string) bool {
	return len(s) <= MaxSourceScopeIDLen && sourceScopeIDRE.MatchString(s)
}

// ParseSourceRange reads an address, a CIDR block or a "first-last" range
// and returns its first and last address. IPv4-mapped IPv6 is read as IPv4;
// a zone is refused.
func ParseSourceRange(s string) (first, last netip.Addr, err error) {
	bad := sourceScopeError("range %q", truncateForError(s))
	if a, b, ok := strings.Cut(s, "-"); ok {
		first, err1 := netip.ParseAddr(a)
		last, err2 := netip.ParseAddr(b)
		if err1 != nil || err2 != nil || first.Zone() != "" || last.Zone() != "" {
			return netip.Addr{}, netip.Addr{}, bad
		}
		first, last = first.Unmap(), last.Unmap()
		if first.Is4() != last.Is4() || last.Less(first) {
			return netip.Addr{}, netip.Addr{}, bad
		}
		return first, last, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Addr{}, netip.Addr{}, bad
		}
		return a.Unmap(), a.Unmap(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return netip.Addr{}, netip.Addr{}, bad
	}
	p = p.Masked()
	raw := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	end, _ := netip.AddrFromSlice(raw)
	return p.Addr(), end, nil
}

// SetSourceScope stores one part under extensions["io.openctem"] of the
// report, after checking it.
func (r *Report) SetSourceScope(s SourceScope) error {
	if err := s.Validate(); err != nil {
		return err
	}
	r.Extensions.Set(OpenCTEMNamespace, SourceScopeKey, s)
	return nil
}

// SourceScope returns the report's part: ok is false when it has none. A
// value outside the schema (a decoded document is producer input) is an
// error, never an empty scope.
func (r *Report) SourceScope() (s SourceScope, ok bool, err error) {
	v, found := r.Extensions.Get(OpenCTEMNamespace, SourceScopeKey)
	if !found || v == nil {
		return SourceScope{}, false, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return SourceScope{}, false, sourceScopeError("%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return SourceScope{}, false, sourceScopeError("%v", err)
	}
	if err := s.Validate(); err != nil {
		return SourceScope{}, false, err
	}
	return s, true, nil
}
