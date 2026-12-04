package proxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/logx"
)

func fakeDocker(t *testing.T) (string, *[]string, *bool) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	upgradeHit := false
	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		w.Write([]byte("OK"))
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		fl, _ := w.(http.Flusher)
		io.WriteString(w, "{\"ok\":1}\n")
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(50 * time.Millisecond)
		io.WriteString(w, "{\"ok\":2}\n")
	})
	mux.HandleFunc("/images/get", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		w.Write(bytes.Repeat([]byte("a"), 50<<20))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		upgradeHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() {
		srv.Close()
		ln.Close()
	})
	return sock, &seen, &upgradeHit
}

func TestProxyStreamsAndDenies(t *testing.T) {
	sock, seen, upgradeHit := fakeDocker(t)
	logx.SetLevel("info")
	s := New("127.0.0.1:0", sock, "info")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.srv.Serve(ln)
	t.Cleanup(func() { s.srv.Close() })
	base := "http://" + ln.Addr().String()

	res, err := http.Get(base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := res.Body.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if !strings.Contains(string(buf[:n]), `"ok":1`) {
		t.Fatalf("stream %q", buf[:n])
	}
	res.Body.Close()

	res, err = http.Get(base + "/images/get?names=abc")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 50<<20 {
		t.Fatalf("body %d", len(body))
	}

	var logs bytes.Buffer
	logx.Capture(&logs, func() {
		res, err = http.Get(base + "/containers/abc/logs")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden || string(b) != "denied by trivy-dashboard-proxy" {
			t.Fatalf("%d %q", res.StatusCode, b)
		}
	})
	if !strings.Contains(logs.String(), "proxy denied") || !strings.Contains(logs.String(), "path=/containers/abc/logs") {
		t.Fatal(logs.String())
	}

	req, _ := http.NewRequest(http.MethodGet, base+"/_ping", nil)
	req.Header.Set("Upgrade", "websocket")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatal(res.StatusCode)
	}
	if *upgradeHit {
		t.Fatal("upgrade reached docker")
	}
	joined := strings.Join(*seen, " ")
	if !strings.Contains(joined, "/events") || !strings.Contains(joined, "/images/get") {
		t.Fatal(joined)
	}
	for _, p := range *seen {
		if strings.Contains(p, "%") {
			t.Fatalf("raw path forwarded %s", p)
		}
	}

	res, err = http.Get(base + "/_ping")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "OK" {
		t.Fatalf("ping %q", b)
	}
	if err := Healthcheck(ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
}

func TestDebugLogsAllowed(t *testing.T) {
	sock, _, _ := fakeDocker(t)
	s := New("127.0.0.1:0", sock, "debug")
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	rec := httptest.NewRecorder()
	var logs bytes.Buffer
	logx.Capture(&logs, func() { s.ServeHTTP(rec, req) })
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "level=debug") {
		t.Fatal(logs.String())
	}
	logx.SetLevel("info")
	_ = os.Stderr
}
