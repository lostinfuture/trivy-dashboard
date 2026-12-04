package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func req(method, rawPath, rawQuery string, hdr map[string]string) *http.Request {
	u := &url.URL{Path: rawPath, RawQuery: rawQuery}
	if strings.Contains(rawPath, "%") {
		u.RawPath = rawPath
		if p, err := url.PathUnescape(rawPath); err == nil {
			u.Path = p
		}
	}
	r := &http.Request{Method: method, URL: u, Header: http.Header{}}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestAllowedRows(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	rows := []string{
		"/_ping",
		"/version",
		"/images/json",
		"/images/get",
		"/containers/json",
		"/events",
		"/images/repo/name:tag/json",
		"/images/registry:5000/a/b:tag/json",
		"/images/index.docker.io/library/" + hex + ":latest/json",
		"/images/" + hex + "/json",
		"/images/sha256:" + hex + "/json",
		"/images/" + hex + "/history",
		"/images/repo/name:tag/history",
		"/images/" + hex + "/get",
		"/images/library/alpine:3.24/get",
	}
	prefixes := []string{"", "/v1.57", "/v1.4", "/v2.0"}
	for _, pre := range prefixes {
		for _, row := range rows {
			p := pre + row
			r := req(http.MethodGet, p, "", nil)
			got, ok := Canonical(r)
			if !ok || got != p {
				t.Fatalf("canonical %s -> %q %v", p, got, ok)
			}
			if !Allowed(http.MethodGet, got) || !Allowed(http.MethodHead, got) {
				t.Fatalf("not allowed %s", p)
			}
			if Allowed(http.MethodPost, got) || Allowed(http.MethodPut, got) || Allowed(http.MethodDelete, got) {
				t.Fatalf("write allowed %s", p)
			}
		}
	}
	r := req(http.MethodGet, "/images/get", "names="+hex, nil)
	if _, ok := Canonical(r); !ok || !Allowed(http.MethodGet, "/images/get") {
		t.Fatal("names query")
	}
}

func TestDenied(t *testing.T) {
	hex := strings.Repeat("a", 64)
	deniedPaths := []string{
		"/info",
		"/containers/" + hex + "/json",
		"/containers/" + hex + "/archive",
		"/containers/" + hex + "/export",
		"/containers/" + hex + "/logs",
		"/containers/" + hex + "/attach",
		"/containers/" + hex + "/exec",
		"/exec/" + hex + "/start",
		"/images/create",
		"/images/alpine/push",
		"/build",
		"/secrets",
		"/configs",
		"/volumes",
		"/networks",
		"/system/df",
		"/plugins",
		"/swarm",
		"/session",
		"/grpc",
	}
	for _, p := range deniedPaths {
		r := req(http.MethodGet, p, "", nil)
		got, ok := Canonical(r)
		if !ok {
			t.Fatalf("canonical rejected a plain denied path %s", p)
		}
		if Allowed(http.MethodGet, got) {
			t.Fatalf("allowed %s", p)
		}
	}
	bad := []struct {
		name string
		r    *http.Request
	}{
		{"dotdot", req(http.MethodGet, "/images/../containers/json", "", nil)},
		{"encoded", func() *http.Request {
			r := req(http.MethodGet, "/images/%2e%2e/containers/json", "", nil)
			r.URL.RawPath = "/images/%2e%2e/containers/json"
			return r
		}()},
		{"encoded slash", func() *http.Request {
			r := req(http.MethodGet, "/images/foo%2Fbar/json", "", nil)
			r.URL.RawPath = "/images/foo%2Fbar/json"
			return r
		}()},
		{"double slash", req(http.MethodGet, "/images//json", "", nil)},
		{"backslash", req(http.MethodGet, `/images/foo\bar/json`, "", nil)},
		{"query smuggle", req(http.MethodGet, "/images/json", "path=/containers/x/logs&x=%2e%2e", nil)},
		{"upgrade", req(http.MethodGet, "/_ping", "", map[string]string{"Upgrade": "websocket"})},
		{"connection", req(http.MethodGet, "/events", "", map[string]string{"Connection": "keep-alive, Upgrade"})},
	}
	for _, tc := range bad {
		if _, ok := Canonical(tc.r); ok {
			t.Fatalf("%s was canonical", tc.name)
		}
	}
}
