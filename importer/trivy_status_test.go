package importer

import (
	"context"
	"strings"
	"testing"
)

// The status trivy gives a vulnerability says what its advisory source knows
// of the package ("fixed": a version with the fix exists). It is no
// assessment of this product: it stays in native.status.
func TestTrivy_StatusIsNotAnAssessment(t *testing.T) {
	for _, status := range []string{"fixed", "affected", "will_not_fix", "fix_deferred", "end_of_life", "under_investigation"} {
		in := `{"SchemaVersion":2,"ArtifactName":"app","ArtifactType":"filesystem","Results":[{"Target":"package-lock.json",
			"Class":"lang-pkgs","Type":"npm","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash",
			"InstalledVersion":"4.17.20","FixedVersion":"4.17.21","Status":"` + status + `","Severity":"HIGH"}]}]}`
		res, err := Parse(context.Background(), strings.NewReader(in), Options{Format: FormatTrivy})
		if err != nil || len(res.Report.Findings) != 1 {
			t.Fatalf("%s: %+v, %v", status, res, err)
		}
		f := res.Report.Findings[0]
		if f.VEX != nil {
			t.Errorf("%s: assessment %+v, want none", status, f.VEX)
		}
		if f.Native == nil || f.Native.Status != status {
			t.Errorf("%s: the scanner's own status is lost: %+v", status, f.Native)
		}
		if v := f.Vulnerability; v == nil || len(v.FixedVersions) != 1 || v.FixedVersions[0] != "4.17.21" {
			t.Errorf("%s: the fixed version is lost: %+v", status, v)
		}
	}
}
