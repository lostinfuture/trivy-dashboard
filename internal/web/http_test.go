package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/store"
)

type fakeBack struct {
	snap     Snapshot
	scans    int
	images   []string
	refresh  int
	known    map[string]bool
	report   []byte
	sbom     []byte
	sbomMiss bool
}

func (f *fakeBack) Snapshot() Snapshot { return f.snap }
func (f *fakeBack) Progress() Prog {
	return Prog{Busy: f.snap.CycleBusy, Line: f.snap.ProgressLine, Refresh: f.snap.RefreshBusy}
}
func (f *fakeBack) EnqueueScan() bool      { f.scans++; return f.scans == 1 }
func (f *fakeBack) EnqueueImage(id string) { f.images = append(f.images, id) }
func (f *fakeBack) EnqueueRefresh()        { f.refresh++ }
func (f *fakeBack) Report(id string) ([]byte, error) {
	if f.report == nil {
		return nil, io.EOF
	}
	return f.report, nil
}
func (f *fakeBack) SBOM(id string) ([]byte, error) {
	if f.sbomMiss {
		return nil, io.EOF
	}
	return f.sbom, nil
}
func (f *fakeBack) Known(id string) bool { return f.known[id] }
func (f *fakeBack) Match(prefix string) (string, int) {
	var hit string
	n := 0
	for id := range f.known {
		if strings.HasPrefix(id, prefix) {
			hit = id
			n++
		}
	}
	return hit, n
}

func TestRequestRules(t *testing.T) {
	id := strings.Repeat("a", 64)
	other := strings.Repeat("a", 8) + strings.Repeat("b", 56)
	back := &fakeBack{
		known:  map[string]bool{id: true, other: true},
		report: []byte(`{"SchemaVersion":2}`),
		sbom:   []byte(`{"bomFormat":"CycloneDX"}`),
		snap: Snapshot{
			Now: time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC), Loc: time.UTC,
			HostLabel: "192.0.2.10", Trivy: "0.76.2", DockerOK: true,
			Images: []ImageSnap{{Hex: id, Tags: []string{"alpine:3.24"}, InUse: true, Scanned: true, Counts: store.Counts{High: 1}}},
		},
	}
	s := NewServer("127.0.0.1:0", "tok", back)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	get := func(path, host string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := get("/", "example.com")
	if res.StatusCode != 421 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	for _, host := range []string{"192.0.2.10", "192.0.2.10:9093", "localhost", "localhost:9093", "[::1]", "[::1]:9093"} {
		res = get("/", host)
		if res.StatusCode != 200 {
			t.Fatalf("%s %d", host, res.StatusCode)
		}
		body := ReadBody(res.Body)
		res.Body.Close()
		if !strings.Contains(body, "script-src") && !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatal(res.Header.Get("Content-Security-Policy"))
		}
		if strings.Contains(body, "http-equiv=\"refresh\"") {
			t.Fatal("refresh on overview")
		}
	}
	post := func(path, origin, referer, token string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader("token="+token))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = "192.0.2.10:9093"
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res = post("/scan", "", "", "")
	if res.StatusCode != 403 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = post("/scan", "http://192.0.2.10:9093", "", "")
	if res.StatusCode != 303 || res.Header.Get("Location") != "/" {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	res = post("/scan", "http://evil.example", "http://192.0.2.10:9093/", "")
	if res.StatusCode != 403 {
		t.Fatal("origin fallback", res.StatusCode)
	}
	res.Body.Close()
	res = post("/scan", "", "http://192.0.2.10:9093/", "")
	if res.StatusCode != 303 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = post("/scan", "", "", "nope")
	if res.StatusCode != 403 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = post("/db/refresh", "", "", "tok")
	if res.StatusCode != 303 || res.Header.Get("Location") != "/" {
		t.Fatal(res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	res = post("/scan/"+id, "", "", "tok")
	if res.StatusCode != 303 || res.Header.Get("Location") != "/image/"+id {
		t.Fatal(res.Header.Get("Location"))
	}
	res.Body.Close()
	res = get("/image/zzzz", "")
	if res.StatusCode != 404 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = get("/image/"+id[:8], "")
	if res.StatusCode != 404 {
		t.Fatal("ambiguous or missing", res.StatusCode)
	}
	res.Body.Close()
	only := strings.Repeat("c", 64)
	back.known[only] = true
	res = get("/image/"+only[:8], "")
	if res.StatusCode != 302 || res.Header.Get("Location") != "/image/"+only {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	back.scans = 0
	res = post("/scan", "", "", "tok")
	res.Body.Close()
	res = post("/scan", "", "", "tok")
	if res.StatusCode != 303 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = get("/image/"+id+"/report.json", "")
	body := ReadBody(res.Body)
	res.Body.Close()
	if !strings.Contains(body, "SchemaVersion") || !strings.Contains(res.Header.Get("Content-Disposition"), "attachment") {
		t.Fatal(body, res.Header)
	}
	back.sbomMiss = true
	res = get("/image/"+id+"/sbom.cdx.json", "")
	if res.StatusCode != 404 {
		t.Fatal(res.StatusCode)
	}
	res.Body.Close()
	res = get("/", "")
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal(res.Header.Get("Content-Security-Policy"))
	}
	res.Body.Close()
}

func TestGateRefresh(t *testing.T) {
	back := &fakeBack{snap: Snapshot{Booting: true, Now: time.Now(), Loc: time.UTC}}
	s := NewServer(":0", "tok", back)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "127.0.0.1"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `http-equiv="refresh"`) {
		t.Fatal(rec.Body.String())
	}
}
