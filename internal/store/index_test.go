package store

import (
	"testing"

	"trivy-dashboard/internal/trivy"
)

func finding(id, pkg, inst, fixed, sev string) trivy.Finding {
	return trivy.Finding{VulnerabilityID: id, PkgName: pkg, InstalledVersion: inst, FixedVersion: fixed, Severity: sev, Key: "os-pkgs", Class: "os-pkgs"}
}

func TestCrossVersions(t *testing.T) {
	idx := NewIndex()
	a, b, c := "sha256:"+strings64('a'), "sha256:"+strings64('b'), "sha256:"+strings64('c')
	idx.Replace(a, []trivy.Finding{finding("CVE-1", "curl", "1", "2", "HIGH")})
	idx.Replace(b, []trivy.Finding{finding("CVE-1", "curl", "1", "2", "HIGH")})
	idx.Replace(c, []trivy.Finding{finding("CVE-1", "curl", "1", "2", "HIGH")})
	inUse := map[string]bool{a: true, b: true, c: true}
	rows := idx.Cross(inUse)
	if len(rows) != 1 || rows[0].Installed != "1" || rows[0].Fixed != "2" || rows[0].Images != 3 {
		t.Fatalf("%+v", rows)
	}
	idx.Replace(b, []trivy.Finding{finding("CVE-1", "curl", "9", "2", "HIGH")})
	idx.Replace(c, []trivy.Finding{finding("CVE-1", "curl", "1", "", "CRITICAL")})
	rows = idx.Cross(inUse)
	if len(rows) != 1 || rows[0].Installed != "Various" || rows[0].Fixed != "Fixed in 2 of 3" || rows[0].Severity != "CRITICAL" {
		t.Fatalf("%+v", rows)
	}
	counts, fix := idx.Totals([]string{a})
	if counts.High != 1 || fix.High != 1 {
		t.Fatalf("%+v %+v", counts, fix)
	}
}

func strings64(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}
