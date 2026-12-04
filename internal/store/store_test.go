package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/logx"
	"trivy-dashboard/internal/trivy"
)

func TestReportRoundTripAndMode(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 11, 19, 15, 15, 0, 0, time.UTC)
	raw := []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12.8"}},"Results":[]}`)
	path, err := s.WriteReport(strings.Repeat("a", 64), when, raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(filepath.Base(path), ":") {
		t.Fatal(path)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	got, err := s.ReadReport(strings.Repeat("a", 64))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("%v %s", err, got)
	}
	if _, err := s.ReadReportLimit(strings.Repeat("a", 64), 8); err != ErrTooLarge {
		t.Fatal(err)
	}
	if _, err := s.ReadSBOMLimit(strings.Repeat("b", 64), 8); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := s.AppendHistory(HistoryLine{Date: "2026-11-19", ID: "sha256:" + strings.Repeat("a", 64), InUse: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendHistory(HistoryLine{Date: "2026-11-19", ID: "sha256:" + strings.Repeat("a", 64), InUse: false}); err != nil {
		t.Fatal(err)
	}
	hist, err := s.History()
	if err != nil || len(hist) != 2 || hist[1].InUse {
		t.Fatalf("%v %+v", err, hist)
	}
	empty, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hist, err = empty.History()
	if err != nil || hist != nil {
		t.Fatalf("missing history %v %v", err, hist)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", info.Mode().Perm())
	}
}

func TestRebuildLeavesTagsEmpty(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	hex := strings.Repeat("b", 64)
	raw := []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.24.0"}},"Results":[{"Target":"x","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"musl","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}`)
	if _, err := s.WriteReport(hex, time.Date(2026, 11, 18, 5, 0, 0, 0, time.UTC), raw); err != nil {
		t.Fatal(err)
	}
	raw2 := []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.24.1"}},"Results":[{"Target":"y","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"musl","InstalledVersion":"2","FixedVersion":"3","Severity":"HIGH"}]}]}`)
	if _, err := s.WriteReport(hex, time.Date(2026, 11, 19, 5, 0, 0, 0, time.UTC), raw2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	var again *Store
	logx.Capture(&logs, func() {
		var err error
		again, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(logs.String(), "state.json rebuilt") {
		t.Fatal(logs.String())
	}
	img := again.State().Images["sha256:"+hex]
	if img == nil || img.Counts.High != 1 || img.OS != "alpine 3.24.1" {
		t.Fatalf("%+v", img)
	}
	if len(img.Tags) != 0 || len(img.Containers) != 0 {
		t.Fatalf("tags %+v containers %+v", img.Tags, img.Containers)
	}
	if img.Delta.New != 1 || img.Delta.Fixed != 1 || img.Delta.Against == nil {
		t.Fatalf("delta %+v", img.Delta)
	}
	if !img.Scan.At.Equal(time.Date(2026, 11, 19, 5, 0, 0, 0, time.UTC)) {
		t.Fatal(img.Scan.At)
	}
}

func TestComparisonRules(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	oldHex := strings.Repeat("a", 64)
	newHex := strings.Repeat("c", 64)
	body := func(inst string) []byte {
		return []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[{"Target":"t","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"openssl","InstalledVersion":"` + inst + `","FixedVersion":"9","Severity":"HIGH"}]}]}`)
	}
	if _, err := s.WriteReport(oldHex, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), body("1")); err != nil {
		t.Fatal(err)
	}
	prev := map[string]string{"b:tag": "sha256:" + strings.Repeat("d", 64), "a:tag": "sha256:" + oldHex}
	against, _, ok := s.Comparison(newHex, []string{"b:tag", "a:tag"}, prev)
	if !ok || against != "sha256:"+oldHex {
		t.Fatalf("first scan against %s ok %v", against, ok)
	}
	if _, _, ok := s.Comparison(newHex, nil, nil); ok {
		t.Fatal("first scan with no prior should have no delta")
	}
	if _, err := s.WriteReport(newHex, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), body("1")); err != nil {
		t.Fatal(err)
	}
	against, _, ok = s.Comparison(newHex, []string{"a:tag"}, prev)
	if !ok || against != "sha256:"+newHex {
		t.Fatalf("second scan against %s", against)
	}
}

func TestRetentionAndGone(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	hex := strings.Repeat("e", 64)
	raw := []byte(`{"SchemaVersion":2,"Results":[]}`)
	for i := 0; i < 4; i++ {
		if _, err := s.WriteReport(hex, time.Date(2026, 11, i+1, 0, 0, 0, 0, time.UTC), raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WriteSBOM(hex, []byte(`{"bomFormat":"CycloneDX"}`)); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.AppendHistory(HistoryLine{Date: "2026-01-01", ID: "sha256:" + hex}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendHistory(HistoryLine{Date: "2026-11-19", ID: "sha256:" + hex}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendChange(ChangeLine{At: old, ID: "sha256:" + hex, New: []ChangeItem{{Vuln: "CVE-1"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC), 90, 2); err != nil {
		t.Fatal(err)
	}
	if n := len(s.reportFiles(hex)); n != 2 {
		t.Fatal(n)
	}
	changes, err := s.Changes()
	if err != nil || len(changes) != 0 {
		t.Fatal(err, changes)
	}
	gone := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	s.Image("sha256:" + hex).GoneAt = &gone
	s.ForgetGone(time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC))
	if _, err := os.Stat(filepath.Join(dir, "sbom", hex+".cdx.json.gz")); !os.IsNotExist(err) {
		t.Fatal("sbom remains", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", hex)); !os.IsNotExist(err) {
		t.Fatal("reports remain", err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "history.jsonl"))
	if !bytes.Contains(b, []byte("2026-11-19")) {
		t.Fatal(string(b))
	}
}

func TestIndexLoad(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	hex := strings.Repeat("f", 64)
	raw := []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[{"Target":"t","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-7","PkgName":"curl","InstalledVersion":"1","FixedVersion":"2","Severity":"CRITICAL"}]}]}`)
	_, _ = s.WriteReport(hex, time.Now().UTC(), raw)
	idx := NewIndex()
	if err := s.LoadIndex(idx); err != nil {
		t.Fatal(err)
	}
	fs := idx.Get("sha256:" + hex)
	if len(fs) != 1 || fs[0].VulnerabilityID != "CVE-7" {
		t.Fatal(fs)
	}
	_ = trivy.ErrSchema
}
