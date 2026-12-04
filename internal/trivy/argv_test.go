package trivy

import (
	"strings"
	"testing"
)

func TestArgvGolden(t *testing.T) {
	id := strings.Repeat("ab", 32)
	vuln := VulnArgs(id, "20m", "", "", true)
	want := []string{
		"image", "--format", "json", "--cache-dir", "/cache", "--image-src", "docker",
		"--scanners", "vuln",
		"--skip-db-update", "--skip-java-db-update",
		"--skip-version-check", "--disable-telemetry",
		"--timeout", "20m", "--parallel", "2", "--no-progress",
		"--output", "/data/tmp/" + id + ".json",
		id,
	}
	assertArgs(t, vuln, want)
	sbom := SBOMArgs(id, "20m", "", "", true)
	if contains(sbom, "--scanners") || contains(sbom, "--quiet") {
		t.Fatalf("sbom %v", sbom)
	}
	if !contains(sbom, "--parallel") || !contains(sbom, "cyclonedx") {
		t.Fatalf("sbom %v", sbom)
	}
	db := DownloadDBArgs("")
	java := DownloadJavaDBArgs("")
	if contains(db, "--parallel") || contains(java, "--parallel") {
		t.Fatal("parallel on download")
	}
	if contains(db, "--skip-db-update") || contains(java, "--skip-java-db-update") {
		t.Fatal("conflicting skip")
	}
	if !contains(db, "--skip-java-db-update") || !contains(java, "--skip-db-update") {
		t.Fatal("missing sibling skip")
	}
	for _, args := range [][]string{vuln, sbom, db, java} {
		if !contains(args, "--skip-version-check") || !contains(args, "--disable-telemetry") || !contains(args, "--no-progress") {
			t.Fatalf("common flags %v", args)
		}
		if contains(args, "--quiet") {
			t.Fatalf("quiet %v", args)
		}
	}
	skipped := VulnArgs(id, "20m", "", "", false)
	if !contains(skipped, skipJars) {
		t.Fatal(skipped)
	}
	if contains(vuln, "--skip-files") {
		t.Fatal(vuln)
	}
	if vuln[len(vuln)-1] != id || strings.HasPrefix(id, "sha256:") {
		t.Fatal(vuln)
	}
}

func assertArgs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("at %d got %v\nwant %v", i, got, want)
		}
	}
}

func contains(args []string, s string) bool {
	for _, a := range args {
		if a == s {
			return true
		}
	}
	return false
}

func TestFormatTimeout(t *testing.T) {
	if FormatTimeout(20*60*1000000000) != "20m" {
		t.Fatal(FormatTimeout(20 * 60 * 1000000000))
	}
}
