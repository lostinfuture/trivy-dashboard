package store

import (
	"testing"

	"trivy-dashboard/internal/trivy"
)

func f(id, pkg, inst, key, class, target string) trivy.Finding {
	return trivy.Finding{
		VulnerabilityID: id, PkgName: pkg, InstalledVersion: inst,
		FixedVersion: "1", Severity: "HIGH", Key: trivy.ResultKey(class, target),
		Class: class, Target: target,
	}
}

func TestDiffIdentity(t *testing.T) {
	a := []trivy.Finding{f("CVE-1", "openssl", "1", "", "os-pkgs", "idA (debian 12.8)")}
	b := []trivy.Finding{f("CVE-1", "openssl", "1", "", "os-pkgs", "idB (debian 12.9)")}
	n, x := DiffFindings(a, b)
	if len(n) != 0 || len(x) != 0 {
		t.Fatalf("os target change new %d fixed %d", len(n), len(x))
	}
	same, _ := DiffFindings(a, a)
	if len(same) != 0 {
		t.Fatal("identical")
	}
	up := []trivy.Finding{f("CVE-1", "openssl", "2", "", "os-pkgs", "idA (debian 12.8)")}
	n, x = DiffFindings(a, up)
	if len(n) != 1 || len(x) != 1 || n[0].InstalledVersion != "2" || x[0].InstalledVersion != "1" {
		t.Fatalf("upgrade new %+v fixed %+v", n, x)
	}
	oldLang := []trivy.Finding{f("CVE-9", "requests", "1", "", "lang-pkgs", "old/path")}
	newLang := []trivy.Finding{f("CVE-9", "requests", "1", "", "lang-pkgs", "new/path")}
	n, x = DiffFindings(oldLang, newLang)
	if len(n) != 1 || len(x) != 1 {
		t.Fatalf("rename new %d fixed %d", len(n), len(x))
	}
}
