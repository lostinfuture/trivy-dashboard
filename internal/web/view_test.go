package web

import (
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

func loc() *time.Location { return time.UTC }

func snapBase() Snapshot {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	return Snapshot{
		Token: "tok", HostLabel: "192.0.2.10", Now: now, Loc: loc(), Trivy: "0.76.2",
		DBUpdated: now.Add(-3 * time.Hour), DBMaxAge: 72 * time.Hour, DockerOK: true,
		LastScan: now.Add(-time.Hour), LastScanCount: 2, LastDuration: 4 * time.Minute,
		NextScan: now.Add(17 * time.Hour),
	}
}

func TestLeadAndSort(t *testing.T) {
	s := snapBase()
	s.Images = []ImageSnap{
		{Hex: strings.Repeat("a", 64), Tags: []string{"low:1"}, InUse: true, Scanned: true, Counts: store.Counts{Low: 1}, Used: "low"},
		{Hex: strings.Repeat("b", 64), Tags: []string{"plex:latest", "plex:1", "plex:2"}, InUse: true, Scanned: true, OSFamily: "debian", OSName: "12.8", Used: "plex", Counts: store.Counts{Critical: 1, High: 7}, Fixable: store.Counts{Critical: 1, High: 5}},
		{Hex: strings.Repeat("c", 64), Tags: []string{"quiet:1"}, InUse: false, Scanned: true, Counts: store.Counts{High: 9}},
		{Hex: strings.Repeat("d", 64), Tags: []string{"wait:1"}, InUse: true, ScanState: "failed", ScanAt: s.Now},
	}
	s.Busy = map[string]string{strings.Repeat("e", 64): "queued"}
	s.Images = append(s.Images, ImageSnap{Hex: strings.Repeat("e", 64), Tags: []string{"q:1"}, InUse: true})
	s.Images = append(s.Images, ImageSnap{Hex: strings.Repeat("f", 64), Tags: []string{"run:1"}, InUse: true})
	s.Busy[strings.Repeat("f", 64)] = "scanning"
	s.Cross = []CrossSnap{{ID: "CVE-1", Severity: "HIGH", Pkg: "libcurl", Installed: "Various", Fixed: "Fixed in 2 of 3", Images: 3}}
	s.HostUpdate = &HostUpdate{At: s.Now.Add(-10 * 24 * time.Hour), Result: "updated", To: "sha256:" + strings.Repeat("1", 64)}
	s.Changes = []store.ChangeLine{{At: s.Now.Add(-time.Hour), New: []store.ChangeItem{{}, {}, {}, {}}, Fixed: make([]store.ChangeItem, 9)}}
	html, err := RenderHTML(s, "overview", nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(html)
	if !strings.Contains(body, `class="exit sev-critical"`) || !strings.Contains(body, ">1<") {
		t.Fatal("critical lead")
	}
	if !strings.Contains(body, `In use <span class="tab-count">5</span>`) || !strings.Contains(body, `All <span class="tab-count">6</span>`) {
		t.Fatal("tabs", body)
	}
	if !strings.Contains(body, "+2 tags") && !strings.Contains(body, "&#43;2 tags") {
		i := strings.Index(body, `class="sub"`)
		snippet := "no sub"
		if i >= 0 && i+220 <= len(body) {
			snippet = body[i : i+220]
		} else if i >= 0 {
			snippet = body[i:]
		}
		t.Fatalf("tags %s", snippet)
	}
	if !strings.Contains(body, "Queued") || !strings.Contains(body, "Scanning…") || !strings.Contains(body, "Scan failed "+s.Now.Format("15:04")) {
		t.Fatal("states")
	}
	plex := strings.Index(body, "plex:latest")
	low := strings.Index(body, "low:1")
	if plex < 0 || low < 0 || plex > low {
		t.Fatal("sort", plex, low)
	}
	if !strings.Contains(body, "Various") || !strings.Contains(body, "Fixed in 2 of 3") {
		t.Fatal("cross")
	}
	if !strings.Contains(body, "Updated 3") || !strings.Contains(body, "Today 11:00") {
		t.Fatal("times", body)
	}
	if !strings.Contains(body, "sev-high") || !strings.Contains(body, "Updated to 1111111") {
		t.Fatal("host update")
	}
	if !strings.Contains(body, "Since yesterday: 4 new, 9 fixed") {
		t.Fatal("since")
	}
	withGone := snapBase()
	withGone.Images = []ImageSnap{
		{Hex: strings.Repeat("a", 64), Tags: []string{"live:1"}, InUse: true, Scanned: true},
		{Hex: strings.Repeat("b", 64), Gone: true, Scanned: true},
	}
	body = mustRender(t, withGone, "overview", "tab", "all")
	if strings.Contains(body, "&lt;none&gt;") || !strings.Contains(body, `All <span class="tab-count">1</span>`) {
		t.Fatal("gone image listed", body)
	}
	zero := snapBase()
	zero.Images = []ImageSnap{{Hex: strings.Repeat("a", 64), Tags: []string{"ok:1"}, InUse: true, Scanned: true}}
	body = mustRender(t, zero, "overview")
	if !strings.Contains(body, "sev-ok") || !strings.Contains(body, "No image in use has a fix waiting") {
		t.Fatal(body)
	}
	high := snapBase()
	high.Images = []ImageSnap{{Hex: strings.Repeat("a", 64), Tags: []string{"h:1"}, InUse: true, Scanned: true, Fixable: store.Counts{High: 2}}}
	body = mustRender(t, high, "overview")
	if !strings.Contains(body, `class="exit sev-high"`) {
		t.Fatal("high only")
	}
	none := snapBase()
	none.Images = []ImageSnap{{Hex: strings.Repeat("a", 64), Tags: []string{"n:1"}, InUse: true}}
	body = mustRender(t, none, "overview")
	if !strings.Contains(body, "—") || !strings.Contains(body, "No scan has finished yet.") {
		t.Fatal("no scan")
	}
	old := snapBase()
	old.DBUpdated = old.Now.Add(-80 * time.Hour)
	old.RefreshError = "timeout"
	old.DockerOK = false
	body = mustRender(t, old, "overview")
	if !strings.Contains(body, "could not be updated") || !strings.Contains(body, "may miss vulnerabilities") || !strings.Contains(body, "Docker is not reachable") {
		t.Fatal("banners")
	}
	busy := snapBase()
	busy.CycleBusy = true
	busy.RefreshBusy = false
	body = mustRender(t, busy, "overview")
	if !strings.Contains(body, "Scan all images") || !strings.Contains(body, "disabled") {
		t.Fatal("scan disabled")
	}
	if strings.Count(body, "disabled") != 1 {
		t.Fatal("both disabled")
	}
}

func TestImagePage(t *testing.T) {
	s := snapBase()
	hex := strings.Repeat("a", 64)
	s.Images = []ImageSnap{{
		Hex: hex, Tags: []string{"alpine:3"}, OSFamily: "debian", OSName: "12.8", InUse: true, Used: "plex",
		JavaSkipped: true, JavaReason: "Java database not downloaded yet", HasSBOM: true,
	}}
	s.Findings = map[string][]trivy.Finding{
		hex: {{
			VulnerabilityID: "CVE-9", PkgName: "openssl", InstalledVersion: "1", FixedVersion: "2",
			Severity: "CRITICAL", Title: "Buffer <script>", PrimaryURL: "javascript:alert(1)",
			Class: "os-pkgs", Target: "should-not-be-the-head (debian 12.8)",
		}},
	}
	body := mustRender(t, s, "image", "id", hex)
	if !strings.Contains(body, `class="note since">First scan`) || strings.Contains(body, "<summary>First scan") {
		t.Fatal("first")
	}
	if !strings.Contains(body, `aria-label="Breadcrumb"`) || !strings.Contains(body, "Images on 192.0.2.10") {
		t.Fatal("subnav")
	}
	if !strings.Contains(body, "Debian 12.8 (OS packages)") || strings.Contains(body, "should-not-be-the-head") {
		t.Fatal("os head")
	}
	if !strings.Contains(body, "Java packages were not scanned.") || !strings.Contains(body, "Java database not downloaded yet") {
		t.Fatal("java")
	}
	if !strings.Contains(body, "Fixable only") || !strings.Contains(body, `aria-current="page"`) {
		t.Fatal("segment")
	}
	if strings.Contains(body, "href=\"javascript:") || !strings.Contains(body, "javascript:alert(1)") {
		t.Fatal("url")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("escape")
	}
	s.Findings[hex][0].PrimaryURL = "https://example.com/advisory"
	s.Images[0].HasDelta = true
	s.Images[0].DeltaNew = 2
	s.Images[0].DeltaItems = []string{"new CVE-9 openssl"}
	s.Images[0].JavaReason = "TVD_JAVA_DB=false"
	body = mustRender(t, s, "image", "id", hex)
	if !strings.Contains(body, "<summary>Since last scan: 2 new, 0 fixed</summary>") || !strings.Contains(body, "new CVE-9 openssl") || !strings.Contains(body, "TVD_JAVA_DB=false") {
		t.Fatal(body)
	}
	if !strings.Contains(body, `class="advisory"`) {
		t.Fatal("advisory class")
	}
	title := strings.Index(body, `class="finding-title"`)
	adv := strings.Index(body, ">advisory</a>")
	if title < 0 || (adv >= 0 && adv > title) {
		t.Fatal("advisory sits inside the clamped title")
	}
	s.Busy = map[string]string{hex: "scanning"}
	body = mustRender(t, s, "image", "id", hex)
	if !strings.Contains(body, "disabled") {
		t.Fatal("image button")
	}
}

func TestVulnAndChanges(t *testing.T) {
	s := snapBase()
	hex := strings.Repeat("a", 64)
	s.Images = []ImageSnap{{Hex: hex, Tags: []string{"alpine:3"}, InUse: true}}
	none := strings.Repeat("b", 64)
	s.Images = []ImageSnap{
		{Hex: none, InUse: false},
		{Hex: hex, Tags: []string{"alpine:3"}, InUse: true},
	}
	s.Findings = map[string][]trivy.Finding{
		hex: {{
			VulnerabilityID: "CVE-1", PkgName: "musl", InstalledVersion: "1", FixedVersion: "2",
			Severity: "HIGH", Description: "a bug", PrimaryURL: "https://example.com/cve", PublishedDate: "2026-11-11T05:19:58.943Z",
		}},
		none: {{
			VulnerabilityID: "CVE-1", PkgName: "zlib", InstalledVersion: "1", Severity: "HIGH",
		}},
	}
	body := mustRender(t, s, "vuln", "id", "CVE-1")
	if !strings.Contains(body, "a bug") || !strings.Contains(body, `rel="noopener noreferrer"`) || !strings.Contains(body, "In use") || !strings.Contains(body, "Published 2026-11-11") {
		t.Fatal(body)
	}
	if strings.Index(body, "alpine:3") < 0 || strings.Index(body, "alpine:3") > strings.Index(body, "&lt;none&gt;") {
		t.Fatal("in-use order", body)
	}
	if !strings.Contains(body, "&lt;none&gt; "+none[:7]) {
		t.Fatal("none hex", body)
	}
	s.Changes = []store.ChangeLine{{
		At: s.Now, ID: "sha256:" + hex,
		New: []store.ChangeItem{{Vuln: "CVE-1", Pkg: "musl", Installed: "1", Fixed: ""}},
	}}
	body = mustRender(t, s, "changes", "days", "7")
	if !strings.Contains(body, `href="/vuln/CVE-1"`) || !strings.Contains(body, `class="pill pill-new"`) || !strings.Contains(body, "—") {
		t.Fatal(body)
	}
}

func mustRender(t *testing.T, s Snapshot, kind string, kv ...string) string {
	t.Helper()
	q := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		q[kv[i]] = []string{kv[i+1]}
	}
	b, err := RenderHTML(s, kind, q)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
