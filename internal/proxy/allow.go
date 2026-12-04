package proxy

import (
	"net/http"
	"path"
	"regexp"
	"strings"
)

var versionPrefix = regexp.MustCompile(`^/v[0-9]+\.[0-9]+`)

// Canonical reports the path to match, or false when the request must be rejected
// without rewriting. Rejection covers non-clean paths, dot segments, double slashes,
// backslashes, encoded dots, slashes, and backslashes, and connection upgrades.
func Canonical(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	p := r.URL.Path
	if p == "" || p != path.Clean(p) {
		return "", false
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "//") {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	raw := strings.ToLower(r.URL.RawPath)
	if strings.Contains(raw, "%2e") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return "", false
	}
	q := strings.ToLower(r.URL.RawQuery)
	if strings.Contains(q, "..") || strings.Contains(q, "%2e") || strings.Contains(q, "%5c") || strings.Contains(q, "\\") {
		return "", false
	}
	if r.Header.Get("Upgrade") != "" {
		return "", false
	}
	for _, v := range r.Header.Values("Connection") {
		if headerHasToken(v, "upgrade") {
			return "", false
		}
	}
	return p, true
}

// Allowed reports whether method and path are on the GET/HEAD allow-list.
// path is the canonical path, including an optional /vMAJOR.MINOR prefix.
func Allowed(method, p string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	p, ok := stripVersion(p)
	if !ok {
		return false
	}
	switch p {
	case "/_ping", "/version", "/images/json", "/images/get", "/containers/json", "/events":
		return true
	}
	if !strings.HasPrefix(p, "/images/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/images/")
	var name, suf string
	switch {
	case strings.HasSuffix(rest, "/json"):
		name, suf = strings.TrimSuffix(rest, "/json"), "/json"
	case strings.HasSuffix(rest, "/history"):
		name, suf = strings.TrimSuffix(rest, "/history"), "/history"
	case strings.HasSuffix(rest, "/get"):
		name, suf = strings.TrimSuffix(rest, "/get"), "/get"
	default:
		return false
	}
	if suf == "" || name == "" {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func stripVersion(p string) (string, bool) {
	loc := versionPrefix.FindStringIndex(p)
	if loc == nil {
		return p, true
	}
	if loc[0] != 0 {
		return "", false
	}
	rest := p[loc[1]:]
	if rest == "" {
		return "/", true
	}
	if !strings.HasPrefix(rest, "/") {
		return "", false
	}
	return rest, true
}

func headerHasToken(v, token string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}
