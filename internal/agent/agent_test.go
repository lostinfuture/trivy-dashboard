package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

func TestResolvePrecedence(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	a := ImageView{Hex: strings.Repeat("a", 64), Tags: []string{"tvd:dev"}, Containers: []store.ContainerRef{{Name: "trivy-dashboard", State: "running"}}}
	b := ImageView{Hex: strings.Repeat("b", 64), Tags: []string{"plexinc/pms-docker:latest"}, Containers: []store.ContainerRef{{Name: "plex", State: "running"}}}
	gone := now.Add(-time.Hour)
	c := ImageView{Hex: strings.Repeat("c", 64), Tags: []string{"tvd:dev"}, Gone: true, GoneAt: &gone}
	old := now.Add(-8 * 24 * time.Hour)
	d := ImageView{Hex: strings.Repeat("d", 64), Tags: []string{"old:1"}, Gone: true, GoneAt: &old}
	images := []ImageView{a, b, c, d}
	img, err := Resolve(images, "container:plex", now)
	if err != nil || img.Hex != b.Hex {
		t.Fatal(err, img.Hex)
	}
	img, err = Resolve(images, "plex", now)
	if err != nil || img.Hex != b.Hex {
		t.Fatal("bare", err)
	}
	img, err = Resolve(images, "plexinc/pms-docker:latest", now)
	if err != nil || img.Hex != b.Hex {
		t.Fatal("tag", err)
	}
	img, err = Resolve(images, a.Hex[:12], now)
	if err != nil || img.Hex != a.Hex {
		t.Fatal("prefix", err)
	}
	if _, err = Resolve(images, "missing", now); err == nil || err.API.Code != "not_found" {
		t.Fatal(err)
	}
	_, err = Resolve(images, "tvd:dev", now)
	if err == nil || err.Status != 409 || err.API.Code != "ambiguous_target" || len(err.API.Candidates) != 2 {
		t.Fatalf("%+v", err)
	}
	if _, err = Resolve(images, "old:1", now); err == nil || err.API.Code != "not_found" {
		t.Fatal("old gone", err)
	}
}

func TestSanitize(t *testing.T) {
	if got := CleanTitle("a\nb\t<script>"); got != "a b <script>" {
		t.Fatal(got)
	}
	long := strings.Repeat("x", 250)
	if utf := CleanTitle(long); !strings.HasSuffix(utf, "…") || len([]rune(utf)) != 201 {
		t.Fatal(len([]rune(utf)))
	}
	if CleanURL("javascript:alert(1)") != "" || CleanURL("http://example.com/a") != "" {
		t.Fatal("url")
	}
	if CleanURL("https://avd.aquasec.com/nvd/cve") == "" {
		t.Fatal("https")
	}
	tail := CleanTail(strings.Repeat("e", 2000))
	if len(tail) > 1500 {
		t.Fatal(len(tail))
	}
}

func TestSBOMParseJoinAndCap(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
		{"type":"operating-system","name":"alpine","version":"3.24.2"},
		{"type":"library","name":"openssl","version":"3.3.2-r0","purl":"pkg:apk/alpine/openssl@3.3.2-r0","properties":[
			{"name":"aquasecurity:trivy:PkgType","value":"alpine"},
			{"name":"aquasecurity:trivy:SrcName","value":"openssl"},
			{"name":"aquasecurity:trivy:FilePath","value":""}
		]}
	]}`)
	at := time.Date(2026, 11, 20, 1, 0, 0, 0, time.UTC)
	b := &fakeBack{sbom: map[string][]byte{strings.Repeat("a", 64): raw}, find: map[string][]trivy.Finding{
		strings.Repeat("a", 64): {{VulnerabilityID: "CVE-1", PkgName: "openssl", InstalledVersion: "3.3.2-r0", Severity: "HIGH", FixedVersion: "3.3.3"}},
	}}
	b.view.Images = []ImageView{{Hex: strings.Repeat("a", 64), InUse: true, SBOM: &store.SBOMState{At: at}, Tags: []string{"tvd:dev"}}}
	s := &Service{B: b}
	body, err := s.Packages(PackageQuery{Q: "openssl"})
	if err != nil {
		t.Fatal(err)
	}
	items := body.(map[string]any)["items"].([]any)
	if len(items) != 1 {
		t.Fatal(len(items))
	}
	vulns := items[0].(map[string]any)["vulns"].(map[string]any)
	if vulns["total"].(int) != 1 || vulns["highest_severity"].(string) != "HIGH" {
		t.Fatal(vulns)
	}
	b.sbomErr = store.ErrTooLarge
	s.sbom.m = nil
	empty, err := s.Packages(PackageQuery{Q: "zzznotfound"})
	if err != nil {
		t.Fatal(err)
	}
	emptyItems, ok := empty.(map[string]any)["items"].([]any)
	if !ok || emptyItems == nil || len(emptyItems) != 0 {
		t.Fatal(empty)
	}
	body, err = s.Packages(PackageQuery{Name: "openssl"})
	if err != nil {
		t.Fatal(err)
	}
	meta := body.(map[string]any)["meta"].(Meta)
	if !contains(meta.Warnings, "sbom_limit_exceeded") {
		t.Fatal(meta.Warnings)
	}
	at2 := at.Add(time.Minute)
	b.view.Images[0].SBOM.At = at2
	b.sbomErr = nil
	if _, err = s.Packages(PackageQuery{Q: "openssl"}); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryDedupAndChangeFilter(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	id := "sha256:" + strings.Repeat("a", 64)
	b := &fakeBack{history: []store.HistoryLine{
		{Date: "2026-11-20", ID: id, InUse: true, Counts: store.Counts{High: 1}},
		{Date: "2026-11-20", ID: id, InUse: true, Counts: store.Counts{High: 4}},
	}, changes: []store.ChangeLine{{
		At: now.Add(-time.Hour), ID: id,
		New:   []store.ChangeItem{{Vuln: "CVE-1", Severity: "LOW"}, {Vuln: "CVE-2", Severity: "HIGH"}},
		Fixed: []store.ChangeItem{{Vuln: "CVE-3", Severity: "LOW"}},
	}}}
	b.view.Images = []ImageView{{Hex: strings.Repeat("a", 64), InUse: true}}
	s := &Service{B: b, Now: func() time.Time { return now }}
	body, err := s.History(HistoryQuery{})
	if err != nil {
		t.Fatal(err)
	}
	pts := body.(map[string]any)["points"].([]any)
	if len(pts) != 1 || pts[0].(map[string]any)["counts"].(Counts).High != 4 {
		t.Fatal(pts)
	}
	days := 7
	body, err = s.Changes(ChangesQuery{Days: &days, MinSeverity: "HIGH"})
	if err != nil {
		t.Fatal(err)
	}
	items := body.(map[string]any)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["new_count"].(int) != 1 {
		t.Fatal(items)
	}
}

func TestActionsGate(t *testing.T) {
	b := &fakeBack{}
	b.view.Booting = true
	s := &Service{B: b, Actions: false}
	if _, err := s.Scan(""); err == nil || err.API.Code != "actions_disabled" {
		t.Fatal(err)
	}
	s.Actions = true
	if _, err := s.Scan("plex"); err == nil || err.API.Code != "booting" {
		t.Fatal(err)
	}
	s.B.(*fakeBack).view.Booting = false
	gone := time.Now()
	s.B.(*fakeBack).view.Images = []ImageView{{Hex: strings.Repeat("a", 64), Tags: []string{"old:1"}, Gone: true, GoneAt: &gone}}
	if _, err := s.Scan("old:1"); err == nil || err.API.Code != "image_gone" {
		t.Fatal(err)
	}
}

func TestHTTPAndMCP(t *testing.T) {
	b := &fakeBack{}
	b.view = StateView{Host: "127.0.0.1", TrivyVersion: "0.76.2", DockerOK: true, Images: []ImageView{{
		Hex: strings.Repeat("a", 64), Tags: []string{"repo/name:tag"}, InUse: true, Containers: []store.ContainerRef{{Name: "web", State: "running"}},
	}}}
	h := NewHandler(b, false, "testver")
	srv := httptest.NewServer(Route(h, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/scan" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	})))
	defer srv.Close()
	res := get(t, srv.URL+"/llms.txt", "127.0.0.1")
	if res.StatusCode != 200 || !strings.Contains(body(res), "/api/v1/summary") {
		t.Fatal(res.StatusCode)
	}
	res = get(t, srv.URL+"/api/v1/summary", "127.0.0.1")
	if res.StatusCode != 200 || !strings.Contains(body(res), `"schema_version":"v1"`) {
		t.Fatal(body(res))
	}
	res = get(t, srv.URL+"/api/v1/image?target=repo/name:tag", "127.0.0.1")
	if res.StatusCode != 200 || !strings.Contains(body(res), "repo/name:tag") {
		t.Fatal(body(res))
	}
	res = post(t, srv.URL+"/api/v1/scans", "127.0.0.1", "application/json", `{}`, "")
	if res.StatusCode != 403 {
		t.Fatal(res.StatusCode, body(res))
	}
	res = post(t, srv.URL+"/mcp", "example.com", "application/json", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, "")
	if res.StatusCode != 421 {
		t.Fatal("host", res.StatusCode)
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "text/plain", `{}`, "")
	if res.StatusCode != 415 {
		t.Fatal("type", res.StatusCode)
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{}`, "http://evil.example")
	if res.StatusCode != 403 {
		t.Fatal("origin", res.StatusCode)
	}
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("cors")
	}
	big := bytes.Repeat([]byte("a"), 70*1024)
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", string(big), "")
	if res.StatusCode != 413 || !strings.Contains(body(res), "-32600") {
		t.Fatal("size", res.StatusCode, body(res))
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{}`, "")
	if res.StatusCode != 400 || !strings.Contains(body(res), "-32600") {
		t.Fatal("empty rpc", res.StatusCode, body(res))
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", init, "")
	initBody := body(res)
	if !strings.Contains(initBody, "2024-11-05") || !strings.Contains(initBody, `"version":"testver"`) {
		t.Fatal(initBody)
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "")
	if res.StatusCode != 202 || body(res) != "" {
		t.Fatal("note", res.StatusCode, body(res))
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req.Host = "127.0.0.1"
	res, err := srv.Client().Do(req)
	if err != nil || res.StatusCode != 405 || !strings.Contains(res.Header.Get("Allow"), "POST") {
		t.Fatal(res.StatusCode, err)
	}
	res.Body.Close()
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, "")
	if !strings.Contains(body(res), "-32600") {
		t.Fatal(body(res))
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "")
	got := body(res)
	if strings.Contains(got, "trigger_scan") || !strings.Contains(got, "get_host_summary") || !strings.Contains(got, "version_match") || !strings.Contains(got, `"severity"`) {
		t.Fatal(got)
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"missing","arguments":{}}}`, "")
	if !strings.Contains(body(res), "-32602") {
		t.Fatal(body(res))
	}
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_vulnerability","arguments":{"cve":"CVE-404"}}}`, "")
	got = body(res)
	if res.StatusCode != 200 || (!strings.Contains(got, `"isError": true`) && !strings.Contains(got, `"isError":true`)) {
		t.Fatalf("status %d body %q", res.StatusCode, got)
	}
	res = post(t, srv.URL+"/scan", "127.0.0.1", "application/x-www-form-urlencoded", "token=x", "")
	if res.StatusCode != 403 {
		t.Fatal("html", res.StatusCode)
	}
	var stdout, stderr bytes.Buffer
	err = RunStdio(context.Background(), strings.NewReader(init+"\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"), &stdout, &stderr, srv.URL)
	if err != nil || strings.Count(stdout.String(), "\n") != 1 || !strings.Contains(stdout.String(), "2024-11-05") {
		t.Fatal(err, stdout.String(), stderr.String())
	}
	err = RunStdio(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`+"\n"), &stdout, &stderr, "http://127.0.0.1:1")
	if err != nil || !strings.Contains(stdout.String(), "-32000") {
		t.Fatal(err, stdout.String())
	}
	var bare bytes.Buffer
	err = RunStdio(context.Background(), strings.NewReader("{}\n"), &bare, &stderr, srv.URL)
	if err != nil || !strings.Contains(bare.String(), "-32600") {
		t.Fatal(err, bare.String())
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/v1/summary", nil)
	req.Host = "127.0.0.1"
	res, err = srv.Client().Do(req)
	if err != nil || res.StatusCode != 405 || res.Header.Get("Allow") != "GET, HEAD" {
		t.Fatal("summary method", res.StatusCode, res.Header.Get("Allow"), err)
	}
	res.Body.Close()
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/llms.txt", nil)
	req.Host = "127.0.0.1"
	res, err = srv.Client().Do(req)
	if err != nil || res.StatusCode != 405 || res.Header.Get("Allow") != "GET, HEAD" {
		t.Fatal("llms method", res.StatusCode, err)
	}
	res.Body.Close()
	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/doesnotexist", nil)
	req.Host = "127.0.0.1"
	res, err = srv.Client().Do(req)
	if err != nil || res.StatusCode != 404 {
		t.Fatal("missing", res.StatusCode, err)
	}
	res.Body.Close()
	res = post(t, srv.URL+"/mcp", "127.0.0.1", "application/json", `{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"trivy://image/repo%2Fname%3Atag/summary"}}`, "")
	if res.StatusCode != 200 || !strings.Contains(body(res), "repo/name:tag") {
		t.Fatal("unescape", res.StatusCode, body(res))
	}
}

func TestRound6Filters(t *testing.T) {
	hexA := strings.Repeat("a", 64)
	hexB := strings.Repeat("b", 64)
	hexC := strings.Repeat("c", 64)
	hexD := strings.Repeat("d", 64)
	b := &fakeBack{view: StateView{JavaDBConfigured: true, Images: []ImageView{
		{Hex: hexA, InUse: true, Counts: store.Counts{High: 3}, Fixable: store.Counts{High: 3}},
		{Hex: hexB, InUse: true, Counts: store.Counts{High: 2}, Fixable: store.Counts{High: 1}},
		{Hex: hexC, InUse: true},
		{Hex: hexD, InUse: true, Counts: store.Counts{Low: 2}},
	}}}
	s := &Service{B: b}
	no := false
	yes := true
	if got := imageHexes(t, mustImages(t, s, ImageQuery{Fixable: &no, MinSeverity: "HIGH"})); len(got) != 1 || got[0] != hexB {
		t.Fatal("unfixable high", got)
	}
	if got := imageHexes(t, mustImages(t, s, ImageQuery{Fixable: &yes, MinSeverity: "HIGH"})); len(got) != 2 || got[0] != hexA || got[1] != hexB {
		t.Fatal("fixable high", got)
	}
	if got := imageHexes(t, mustImages(t, s, ImageQuery{Fixable: &no})); len(got) != 2 || got[0] != hexB || got[1] != hexD {
		t.Fatal("unfixable any", got)
	}
	if got := imageHexes(t, mustImages(t, s, ImageQuery{Sort: "tag"})); len(got) != 4 || got[0] != hexA || got[3] != hexD {
		t.Fatal("tag tie", got)
	}
	b.view.Images[0].Scan.JavaSkipped = true
	body, err := s.ImageFindings(hexA, FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	scan := body.(map[string]any)["image"].(map[string]any)["scan"].(map[string]any)
	if scan["java_reason"] != "Java database not downloaded yet" {
		t.Fatal(scan["java_reason"])
	}
	b.view.JavaDBConfigured = false
	body, err = s.ImageFindings(hexA, FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	scan = body.(map[string]any)["image"].(map[string]any)["scan"].(map[string]any)
	if scan["java_reason"] != "TVD_JAVA_DB=false" {
		t.Fatal(scan["java_reason"])
	}
	if _, err = s.ImageFindings(hexA, FindingQuery{Sort: "bogus"}); err == nil || err.API.Code != "invalid_parameter" {
		t.Fatal(err)
	}
	if _, err = s.SearchFindings(FindingQuery{Severity: "BOGUS", Scope: "all"}); err == nil || err.API.Code != "invalid_parameter" {
		t.Fatal("empty search", err)
	}
	b.find = map[string][]trivy.Finding{
		hexA: {
			{VulnerabilityID: "CVE-1", PkgName: "openssl", InstalledVersion: "1", FixedVersion: "2", Severity: "HIGH", PkgPath: "one"},
			{VulnerabilityID: "CVE-1", PkgName: "openssl", InstalledVersion: "1", FixedVersion: "2", Severity: "HIGH", PkgPath: "two"},
		},
		hexB: {{VulnerabilityID: "CVE-1", PkgName: "libssl", InstalledVersion: "9", Severity: "HIGH"}},
	}
	body, err = s.SearchFindings(FindingQuery{Scope: "all", CVE: "CVE-1"})
	if err != nil {
		t.Fatal(err)
	}
	items := body.(map[string]any)["items"].([]any)
	if len(items) != 2 {
		t.Fatal(len(items))
	}
	aff := items[0].(map[string]any)["affected_images"].([]map[string]any)
	if items[0].(map[string]any)["pkg_name"] != "openssl" || len(aff) != 1 {
		t.Fatal(items[0])
	}
	rows := s.topVulns(b.view, 5)
	if len(rows) != 2 {
		t.Fatal(len(rows), rows)
	}
	names := map[string]bool{}
	for _, row := range rows {
		names[row.(map[string]any)["pkg_name"].(string)] = true
	}
	if !names["openssl"] || !names["libssl"] {
		t.Fatal(rows)
	}
}

func TestHistoryTargetAndTrend(t *testing.T) {
	now := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	hex := strings.Repeat("a", 64)
	id := "sha256:" + hex
	loc := time.FixedZone("EST", -5*3600)
	days := 1
	b := &fakeBack{
		view:    StateView{Loc: loc, Images: []ImageView{{Hex: hex, InUse: false, Tags: []string{"old:1"}, Scan: store.ScanState{At: now}}}},
		history: []store.HistoryLine{{Date: "2026-11-18", ID: id, InUse: false, Counts: store.Counts{High: 2}}},
		changes: []store.ChangeLine{
			{At: now.Add(time.Hour), ID: id, Against: "far", New: []store.ChangeItem{{Vuln: "CVE-FAR", Severity: "LOW"}}},
			{At: now.Add(2 * time.Second), ID: id, Against: "near", New: []store.ChangeItem{{Vuln: "CVE-NEAR", Severity: "LOW"}}},
		},
	}
	b.view.Images[0].Delta.New = 1
	s := &Service{B: b, Now: func() time.Time { return now }}
	body, err := s.History(HistoryQuery{Days: &days, Target: hex})
	if err != nil {
		t.Fatal(err)
	}
	if len(body.(map[string]any)["points"].([]any)) != 1 || body.(map[string]any)["scope"] != "all" {
		t.Fatal(body)
	}
	body, err = s.History(HistoryQuery{Days: &days})
	if err != nil || len(body.(map[string]any)["points"].([]any)) != 0 || body.(map[string]any)["scope"] != "in_use" {
		t.Fatal(body, err)
	}
	body, err = s.Changes(ChangesQuery{Days: &days, Scope: "in_use", Target: hex, IncludeTrend: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(body.(map[string]any)["items"].([]any)) != 2 {
		t.Fatal(body)
	}
	trend := body.(map[string]any)["trend"].(map[string]any)
	if _, ok := trend["meta"]; ok || trend["days"].(int) != 1 || trend["scope"] != "all" || len(trend["points"].([]any)) != 1 {
		t.Fatal(trend)
	}
	delta := s.latestDelta(b.view.Images[0])
	newer := delta["new_items"].([]any)
	if len(newer) != 1 || newer[0].(map[string]any)["cve"] != "CVE-NEAR" {
		t.Fatal(delta)
	}
}

func TestOccurrenceOrder(t *testing.T) {
	hex := strings.Repeat("b", 64)
	b := &fakeBack{view: StateView{Images: []ImageView{{Hex: hex, InUse: true}}}, find: map[string][]trivy.Finding{
		hex: {
			{VulnerabilityID: "CVE-1", PkgName: "zlib", PkgPath: "b", Severity: "HIGH", InstalledVersion: "2"},
			{VulnerabilityID: "CVE-1", PkgName: "zlib", PkgPath: "a", Severity: "HIGH", InstalledVersion: "1"},
			{VulnerabilityID: "CVE-1", PkgName: "aaa", PkgPath: "z", Severity: "HIGH"},
		},
	}}
	s := &Service{B: b}
	body, err := s.Vulnerability("CVE-1", "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range body.(map[string]any)["occurrences"].([]any) {
		m := row.(map[string]any)
		got = append(got, m["pkg_name"].(string)+"/"+m["pkg_path"].(string))
	}
	if strings.Join(got, ",") != "aaa/z,zlib/a,zlib/b" {
		t.Fatal(got)
	}
	flat, err := s.SearchFindings(FindingQuery{Scope: "all", Group: "none", CVE: "CVE-1"})
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	for _, row := range flat.(map[string]any)["items"].([]any) {
		m := row.(map[string]any)
		got = append(got, m["pkg_name"].(string)+"/"+m["pkg_path"].(string))
	}
	if strings.Join(got, ",") != "aaa/z,zlib/a,zlib/b" {
		t.Fatal(got)
	}
}

func TestStdioResponseCap(t *testing.T) {
	text := strings.Repeat("a", (1<<20)+128)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"text":"`+text+`"}}`)
	}))
	defer srv.Close()
	var out, errOut bytes.Buffer
	line := "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"resources/read\"}\n"
	if err := RunStdio(context.Background(), strings.NewReader(line), &out, &errOut, srv.URL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"message":"OK"`) || !strings.Contains(out.String(), `"id":7`) {
		t.Fatalf("len %d", out.Len())
	}
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":8,"result":"x"}`)
		_, _ = w.Write(bytes.Repeat([]byte(" "), stdioRespCap))
	}))
	defer huge.Close()
	out.Reset()
	if err := RunStdio(context.Background(), strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"ping\"}\n"), &out, &errOut, huge.URL); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "response exceeds 8 MiB") {
		t.Fatal(out.String())
	}
}

func TestToolArgs(t *testing.T) {
	b := &fakeBack{}
	h := NewHandler(b, true, "dev")
	if _, err := h.toolBody("trigger_scan", []byte(`{"image":"plex"}`)); err == nil || err.API.Code != "invalid_parameter" || b.full {
		t.Fatal(err, b.full)
	}
	if _, err := h.toolBody("trigger_scan", []byte(`{"target":123}`)); err == nil || err.API.Code != "invalid_parameter" || b.full {
		t.Fatal(err, b.full)
	}
	if _, err := h.toolBody("trigger_scan", []byte(`{"target":"plex"}{"extra":1}`)); err == nil || err.API.Code != "invalid_parameter" || b.full {
		t.Fatal(err, b.full)
	}
	if _, err := h.toolBody("refresh_database", []byte(`{"x":1}`)); err == nil || err.API.Code != "invalid_parameter" || b.refreshed {
		t.Fatal(err, b.refreshed)
	}
	if _, err := h.toolBody("trigger_scan", []byte(`{}`)); err != nil || !b.full {
		t.Fatal(err, b.full)
	}
}

func TestAmbiguousOrder(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	var images []ImageView
	for i := 0; i < 12; i++ {
		images = append(images, ImageView{
			Hex: fmt.Sprintf("%02x%s", i, strings.Repeat("0", 62)), Tags: []string{"same:1"},
			InUse: i < 6, Gone: i%2 == 1,
		})
	}
	_, err := Resolve(images, "same:1", now)
	if err == nil || err.Status != 409 || len(err.API.Candidates) != 10 || !strings.Contains(err.API.Message, "12") {
		t.Fatal(err)
	}
	want := []int{0, 2, 4, 1, 3, 5, 6, 8, 10, 7}
	for i, n := range want {
		hex := fmt.Sprintf("%02x%s", n, strings.Repeat("0", 62))
		if err.API.Candidates[i].Hex != hex {
			t.Fatalf("cand %d got %s want %s", i, err.API.Candidates[i].Hex, hex)
		}
	}
}

func mustImages(t *testing.T, s *Service, q ImageQuery) any {
	t.Helper()
	body, err := s.Images(q)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func imageHexes(t *testing.T, body any) []string {
	t.Helper()
	items := body.(map[string]any)["items"].([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.(map[string]any)["hex"].(string))
	}
	return out
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func get(t *testing.T, raw, host string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, raw, nil)
	req.Host = host
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func post(t *testing.T, raw, host, ctype, payload, origin string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, raw, strings.NewReader(payload))
	req.Host = host
	req.Header.Set("Content-Type", ctype)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func body(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return string(b)
}

type fakeBack struct {
	view      StateView
	find      map[string][]trivy.Finding
	changes   []store.ChangeLine
	history   []store.HistoryLine
	sbom      map[string][]byte
	sbomErr   error
	queued    bool
	full      bool
	refreshed bool
}

func (f *fakeBack) StateView() StateView                { return f.view }
func (f *fakeBack) Findings(hex string) []trivy.Finding { return f.find[hex] }
func (f *fakeBack) FindingsFor(hexes []string) map[string][]trivy.Finding {
	out := map[string][]trivy.Finding{}
	for _, h := range hexes {
		out[h] = f.find[h]
	}
	return out
}
func (f *fakeBack) Changes() ([]store.ChangeLine, error)  { return f.changes, nil }
func (f *fakeBack) History() ([]store.HistoryLine, error) { return f.history, nil }
func (f *fakeBack) Report(string, int64) ([]byte, error)  { return nil, osErr() }
func (f *fakeBack) SBOM(hex string, _ int64) ([]byte, error) {
	if f.sbomErr != nil {
		return nil, f.sbomErr
	}
	if b, ok := f.sbom[hex]; ok {
		return b, nil
	}
	return nil, osErr()
}
func (f *fakeBack) Progress() QueueStatus               { return f.view.Queue }
func (f *fakeBack) TriggerFullScan() bool               { f.full = true; f.queued = true; return true }
func (f *fakeBack) TriggerImageScan(string) (int, bool) { return 1, false }
func (f *fakeBack) TriggerRefresh() bool                { f.refreshed = true; return true }

func osErr() error { return errNotFound{} }

type errNotFound struct{}

func (errNotFound) Error() string { return "missing" }
