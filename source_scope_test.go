package ctis

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func scopePart(mut func(*SourceScope)) SourceScope {
	at := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	s := SourceScope{V: 1, Part: 1, Parts: 1,
		Objects: []SourceScopeObject{
			{Kind: SourceScopeScan, ID: "12", Name: "Weekly servers", Ranges: []string{"192.0.2.0/24", "198.51.100.5-198.51.100.9", "2001:db8::/64"},
				Names: []string{"app.example.com"}, AssetListIDs: []string{"3"}, PolicyID: "7", RepositoryID: "4", ZoneID: "1",
				Schedule: "FREQ=WEEKLY;INTERVAL=1", LastRunAt: &at},
			{Kind: SourceScopeAssetList, ID: "3", Type: "dynamic", Definition: "operating system contains Linux", Incomplete: true},
		},
		Gaps: []SourceScopeGap{{Kind: SourceScopeZone, Reason: SourceScopeForbidden}},
	}
	if mut != nil {
		mut(&s)
	}
	return s
}

func TestSourceScopeValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		mut func(*SourceScope)
		ok  bool
	}{
		"complete":            {nil, true},
		"only a gap":          {func(s *SourceScope) { s.Objects = nil }, true},
		"another version":     {func(s *SourceScope) { s.V = 2 }, false},
		"part zero":           {func(s *SourceScope) { s.Part = 0 }, false},
		"part after the last": {func(s *SourceScope) { s.Part = 2 }, false},
		"too many parts":      {func(s *SourceScope) { s.Parts = MaxSourceScopeParts + 1 }, false},
		"unknown kind":        {func(s *SourceScope) { s.Objects[0].Kind = "tenant" }, false},
		"no id":               {func(s *SourceScope) { s.Objects[0].ID = "" }, false},
		"id with markup":      {func(s *SourceScope) { s.Objects[0].ID = "<b>" }, false},
		"name too long":       {func(s *SourceScope) { s.Objects[0].Name = strings.Repeat("a", 256) }, false},
		"not an address":      {func(s *SourceScope) { s.Objects[0].Ranges = []string{"everything"} }, false},
		"reversed range":      {func(s *SourceScope) { s.Objects[0].Ranges = []string{"192.0.2.9-192.0.2.1"} }, false},
		"mixed families":      {func(s *SourceScope) { s.Objects[0].Ranges = []string{"192.0.2.1-2001:db8::1"} }, false},
		"zoned address":       {func(s *SourceScope) { s.Objects[0].Ranges = []string{"fe80::1%eth0"} }, false},
		"wildcard name":       {func(s *SourceScope) { s.Objects[0].Names = []string{"*.example.com"} }, false},
		"name with a space":   {func(s *SourceScope) { s.Objects[0].Names = []string{"a b"} }, false},
		"too many entries": {func(s *SourceScope) {
			s.Objects[0].Ranges = strings.Split(strings.Repeat("192.0.2.1,", MaxSourceScopeEntries)+"192.0.2.1", ",")
		}, false},
		"bad list reference": {func(s *SourceScope) { s.Objects[0].AssetListIDs = []string{"a/b"} }, false},
		"unknown gap reason": {func(s *SourceScope) { s.Gaps[0].Reason = "tired" }, false},
		"negative gap count": {func(s *SourceScope) { s.Gaps[0].Count = -1 }, false},
	} {
		err := scopePart(tc.mut).Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrInvalidSourceScope) {
			t.Errorf("%s: %v is not ErrInvalidSourceScope", name, err)
		}
	}
}

func TestParseSourceRange(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":               "192.0.2.7 192.0.2.7",
		"192.0.2.7/24":            "192.0.2.0 192.0.2.255",
		"10.0.0.0/8":              "10.0.0.0 10.255.255.255",
		"192.0.2.0/31":            "192.0.2.0 192.0.2.1",
		"192.0.2.1-192.0.2.9":     "192.0.2.1 192.0.2.9",
		"::ffff:192.0.2.1":        "192.0.2.1 192.0.2.1",
		"2001:db8::/126":          "2001:db8:: 2001:db8::3",
		"0.0.0.0/0":               "0.0.0.0 255.255.255.255",
		"2001:db8::1-2001:db8::f": "2001:db8::1 2001:db8::f",
	} {
		a, b, err := ParseSourceRange(in)
		if err != nil || a.String()+" "+b.String() != want {
			t.Errorf("%s: %v-%v %v, want %s", in, a, b, err, want)
		}
	}
	for _, in := range []string{"", "-", "192.0.2.1-", "192.0.2.0/33", "::ffff:192.0.2.0/120", " 192.0.2.1", "192.0.2.1 - 192.0.2.2"} {
		if _, _, err := ParseSourceRange(in); !errors.Is(err, ErrInvalidSourceScope) {
			t.Errorf("%q accepted: %v", in, err)
		}
	}
}

// A part survives the JSON round trip of the report; a value outside the
// schema is an error, never an empty scope.
func TestSourceScopeRoundTrip(t *testing.T) {
	r := &Report{Version: SchemaVersion, Metadata: ReportMetadata{ID: NewReportID(), GeneratedAt: time.Now().UTC()}, Tool: &Tool{Name: "scanner"}}
	if _, ok, err := r.SourceScope(); ok || err != nil {
		t.Fatalf("empty report: %v %v", ok, err)
	}
	if err := r.SetSourceScope(scopePart(func(s *SourceScope) { s.V = 9 })); err == nil {
		t.Fatal("an invalid part was stored")
	}
	if err := r.SetSourceScope(scopePart(nil)); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("report: %v", err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	got, ok, err := back.SourceScope()
	if err != nil || !ok || len(got.Objects) != 2 || !got.Objects[1].Incomplete || got.Objects[0].LastRunAt == nil || got.Gaps[0].Reason != SourceScopeForbidden {
		t.Fatalf("read back: %v %v %+v", ok, err, got)
	}
	back.Extensions.Set(OpenCTEMNamespace, SourceScopeKey, map[string]any{"v": 1, "part": 1, "parts": 1, "grant": "all"})
	if _, _, err := back.SourceScope(); !errors.Is(err, ErrInvalidSourceScope) {
		t.Fatalf("an unknown member was ignored: %v", err)
	}
}

// The schema's closed sets and limits are the Go ones.
func TestSourceScopeSchemaParity(t *testing.T) {
	raw, err := os.ReadFile("schemas/extensions/io.openctem/2.json")
	if err != nil {
		t.Fatal(err)
	}
	type node struct {
		Enum       []string        `json:"enum"`
		MaxItems   int             `json:"maxItems"`
		Maximum    int             `json:"maximum"`
		MaxLength  int             `json:"maxLength"`
		Properties map[string]node `json:"properties"`
		Items      *node           `json:"items"`
	}
	var doc node
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	s, ok := doc.Properties[SourceScopeKey]
	if !ok {
		t.Fatal("the schema has no source_scope")
	}
	obj, gap := s.Properties["objects"], s.Properties["gaps"]
	if !slices.Equal(obj.Items.Properties["kind"].Enum, SourceScopeKinds) || !slices.Equal(gap.Items.Properties["kind"].Enum, SourceScopeKinds) ||
		!slices.Equal(gap.Items.Properties["reason"].Enum, SourceScopeReasons) {
		t.Fatal("the closed sets differ")
	}
	if s.Properties["parts"].Maximum != MaxSourceScopeParts || obj.MaxItems != MaxSourceScopeObjects ||
		obj.Items.Properties["ranges"].MaxItems != MaxSourceScopeEntries || obj.Items.Properties["definition"].MaxLength != MaxSourceScopeDefinition ||
		obj.Items.Properties["asset_list_ids"].MaxItems != MaxSourceScopeRefs {
		t.Fatal("the limits differ")
	}
}
