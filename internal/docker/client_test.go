package docker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trivy-dashboard/internal/proxy"
)

func TestClientPathsAllowedAndCapped(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.RequestURI())
		switch {
		case strings.HasSuffix(r.URL.Path, "/version") || r.URL.Path == "/version":
			io.WriteString(w, `{"ApiVersion":"1.99"}`)
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			io.WriteString(w, "OK")
		case strings.HasSuffix(r.URL.Path, "/images/json"):
			io.WriteString(w, "[]")
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			if r.URL.Query().Get("all") != "1" {
				t.Errorf("containers query %s", r.URL.RawQuery)
			}
			io.WriteString(w, "[]")
		case strings.HasSuffix(r.URL.Path, "/events"):
			q := r.URL.Query().Get("filters")
			for _, ev := range []string{"pull", "load", "import", "tag", "untag", "delete", "create", "start", "die", "destroy"} {
				if !strings.Contains(q, ev) {
					t.Errorf("filters missing %s in %s", ev, q)
				}
			}
			io.WriteString(w, "")
		default:
			t.Errorf("unexpected %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	c.EnablePathLog()
	ctx := context.Background()
	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Images(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Containers(ctx); err != nil {
		t.Fatal(err)
	}
	rc, err := c.Events(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	c.mu.Lock()
	api := c.api
	c.mu.Unlock()
	if api != "1.57" {
		t.Fatal(api)
	}
	for _, p := range append(c.Paths(), got...) {
		path := p
		if i := strings.Index(path, "?"); i >= 0 {
			path = path[:i]
		}
		r, err := http.NewRequest(http.MethodGet, "http://example"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		checked, ok := proxy.Canonical(r)
		if !ok || !proxy.Allowed(http.MethodGet, checked) {
			t.Fatalf("client path rejected %s", p)
		}
	}
	for _, p := range c.Paths() {
		if p != "/version" && !strings.HasPrefix(p, "/v1.57/") {
			t.Fatalf("path %s", p)
		}
	}
}

func TestCapVersion(t *testing.T) {
	if capVersion("1.44") != "1.44" || capVersion("1.57") != "1.57" || capVersion("1.99") != "1.57" || capVersion("2.0") != "1.57" {
		t.Fatal(capVersion("1.44"), capVersion("1.99"), capVersion("2.0"))
	}
}
