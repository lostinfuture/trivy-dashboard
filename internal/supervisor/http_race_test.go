package supervisor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trivy-dashboard/internal/agent"
	"trivy-dashboard/internal/docker"
	"trivy-dashboard/internal/web"
)

func TestHTTPAlongsideRun(t *testing.T) {
	id1, id2 := hex('a'), hex('b')
	d := &fakeDocker{images: []docker.Image{
		{ID: "sha256:" + id1, RepoTags: []string{"a:1"}},
		{ID: "sha256:" + id2, RepoTags: []string{"b:1"}},
	}}
	block := make(chan struct{})
	tr := &fakeTrivy{db: true, java: true, updated: time.Now(), block: block}
	e := newEng(t, d, tr)
	e.CatchUpDelay = -time.Second
	e.StatusPath = filepath.Join(t.TempDir(), "status.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(strings.Join(tr.list(), ","), "scan:") {
		if time.Now().After(deadline) {
			close(block)
			cancel()
			t.Fatal("scan did not start", tr.list())
		}
		time.Sleep(20 * time.Millisecond)
	}
	srv := httptest.NewServer(agent.Route(agent.NewHandler(NewAdapter(e), true, "dev"), web.NewServer("127.0.0.1:9", "tok", e)))
	defer srv.Close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := srv.Client()
			for j := 0; j < 12; j++ {
				raceGet(client, srv.URL+"/")
				raceGet(client, srv.URL+"/progress")
				raceGet(client, srv.URL+"/changes")
				raceGet(client, srv.URL+"/vuln/CVE-1")
				raceGet(client, srv.URL+"/llms.txt")
				raceGet(client, srv.URL+"/api/v1/summary")
				raceGet(client, srv.URL+"/api/v1/images")
				raceGet(client, srv.URL+"/api/v1/findings")
				raceGet(client, srv.URL+"/api/v1/changes")
				raceGet(client, srv.URL+"/api/v1/history")
				raceGet(client, srv.URL+"/api/v1/status")
				raceGet(client, srv.URL+"/api/v1/packages?q=a&scope=all")
				racePost(client, srv.URL+"/scan")
				racePost(client, srv.URL+"/db/refresh")
				racePost(client, srv.URL+"/scan/"+id1)
				raceJSON(client, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
				raceJSON(client, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_sbom_packages","arguments":{"q":"a","scope":"all"}}}`)
				raceJSON(client, srv.URL+"/api/v1/scans", `{}`)
				raceJSON(client, srv.URL+"/api/v1/scans", `{"target":"a:1"}`)
				raceJSON(client, srv.URL+"/api/v1/db/refresh", `{}`)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(block)
	wg.Wait()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not return")
	}
}

func raceGet(client *http.Client, raw string) {
	resp, err := client.Get(raw)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func raceJSON(client *http.Client, raw, payload string) {
	req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func racePost(client *http.Client, raw string) {
	resp, err := client.PostForm(raw, url.Values{"token": {"tok"}})
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}
