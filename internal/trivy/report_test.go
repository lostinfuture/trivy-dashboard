package trivy

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, name string) *Report {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestReports(t *testing.T) {
	deb := load(t, "debian.json")
	c, f := deb.Counts()
	if c["CRITICAL"] != 1 || c["HIGH"] != 1 || f["CRITICAL"] != 1 || f["HIGH"] != 0 {
		t.Fatalf("counts %+v fix %+v", c, f)
	}
	if OSGroupName(deb.OSFamily, deb.OSName) != "Debian 12.8 (OS packages)" {
		t.Fatal(OSGroupName(deb.OSFamily, deb.OSName))
	}
	if deb.Results[0].Vulnerabilities[0].Key != "os-pkgs" {
		t.Fatal("os key")
	}
	if deb.Results[0].Vulnerabilities[0].Link() == "" {
		t.Fatal("https link dropped")
	}
	if deb.Results[0].Vulnerabilities[1].Link() != "" {
		t.Fatal("http link kept")
	}
	alp := load(t, "alpine.json")
	if alp.OSFamily != "alpine" || OSGroupName(alp.OSFamily, alp.OSName) != "Alpine 3.24.0 (OS packages)" {
		t.Fatal(alp)
	}
	py := load(t, "python.json")
	if py.Results[0].Vulnerabilities[0].Key != py.Results[0].Target {
		t.Fatal("python key")
	}
	if py.Results[0].Vulnerabilities[0].Link() != "" {
		t.Fatal("javascript url linked")
	}
	jv := load(t, "java.json")
	if jv.Results[0].Class != "lang-pkgs" || jv.Results[0].Vulnerabilities[0].PkgName != "log4j-core" {
		t.Fatal(jv)
	}
	empty := load(t, "empty.json")
	c, f = empty.Counts()
	if c["CRITICAL"]+c["HIGH"]+c["MEDIUM"]+c["LOW"]+c["UNKNOWN"] != 0 || f["LOW"] != 0 {
		t.Fatal(c, f)
	}
	nullv := load(t, "nullvuln.json")
	if len(nullv.Findings()) != 0 {
		t.Fatal("null vulns")
	}
	if _, err := Parse([]byte(`{"SchemaVersion":1}`)); err == nil || err.Error() != "unsupported report schema" {
		t.Fatal(err)
	}
}
