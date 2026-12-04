package web

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const csp = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"

// Prog is the small payload for /progress.
type Prog struct {
	Busy    bool   `json:"busy"`
	Line    string `json:"line"`
	Refresh bool   `json:"refresh"`
}

// Backend supplies page data and actions.
type Backend interface {
	Snapshot() Snapshot
	Progress() Prog
	EnqueueScan() bool
	EnqueueImage(id string)
	EnqueueRefresh()
	Report(id string) ([]byte, error)
	SBOM(id string) ([]byte, error)
	Known(id string) bool
	Match(prefix string) (string, int)
}

// Server is the dashboard HTTP server.
type Server struct {
	Addr    string
	Token   string
	Backend Backend
	mux     *http.ServeMux
}

// NewServer builds the dashboard server.
func NewServer(addr, token string, b Backend) *Server {
	s := &Server{Addr: addr, Token: token, Backend: b}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /page.css", s.css)
	mux.HandleFunc("GET /script.js", s.script)
	mux.HandleFunc("GET /progress", s.progress)
	mux.HandleFunc("GET /{$}", s.overview)
	mux.HandleFunc("GET /changes", s.changes)
	mux.HandleFunc("GET /image/{id}", s.image)
	mux.HandleFunc("GET /image/{id}/report.json", s.report)
	mux.HandleFunc("GET /image/{id}/sbom.cdx.json", s.sbom)
	mux.HandleFunc("GET /vuln/{id}", s.vuln)
	mux.HandleFunc("POST /scan", s.postScan)
	mux.HandleFunc("POST /scan/{id}", s.postImage)
	mux.HandleFunc("POST /db/refresh", s.postRefresh)
	s.mux = mux
	return s
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler { return s }

// ListenAndServe serves until the process exits.
func (s *Server) ListenAndServe() error {
	srv := &http.Server{Addr: s.Addr, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	if !hostAllowed(r.Host) {
		http.Error(w, "misdirected", http.StatusMisdirectedRequest)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if !postAllowed(r, s.Token) {
			http.Error(w, "rejected", http.StatusForbidden)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) css(w http.ResponseWriter, r *http.Request) {
	b, _ := assets.ReadFile("page.css")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(b)
}

func (s *Server) script(w http.ResponseWriter, r *http.Request) {
	b, _ := assets.ReadFile("script.js")
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(b)
}

func (s *Server) progress(w http.ResponseWriter, r *http.Request) {
	p := s.Backend.Progress()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(p)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	s.render(w, "overview", r)
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	s.render(w, "changes", r)
}

func (s *Server) image(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	full, code := resolve(s.Backend, id)
	if code == http.StatusNotFound {
		http.NotFound(w, r)
		return
	}
	if code == http.StatusFound {
		http.Redirect(w, r, "/image/"+full, http.StatusFound)
		return
	}
	q := r.URL.Query()
	q.Set("id", full)
	s.renderQuery(w, "image", q)
}

func (s *Server) vuln(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	q.Set("id", r.PathValue("id"))
	snap := s.Backend.Snapshot()
	snap.Token = s.Token
	page := build(snap, "vuln", q)
	if page.Description == "" && len(page.Hits) == 0 {
		http.NotFound(w, r)
		return
	}
	b, err := execute(page)
	if err != nil {
		http.Error(w, "page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	id, code := resolve(s.Backend, r.PathValue("id"))
	if code != http.StatusOK {
		http.NotFound(w, r)
		return
	}
	b, err := s.Backend.Report(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="report.json"`)
	w.Write(b)
}

func (s *Server) sbom(w http.ResponseWriter, r *http.Request) {
	id, code := resolve(s.Backend, r.PathValue("id"))
	if code != http.StatusOK {
		http.NotFound(w, r)
		return
	}
	b, err := s.Backend.SBOM(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="sbom.cdx.json"`)
	w.Write(b)
}

func (s *Server) postScan(w http.ResponseWriter, r *http.Request) {
	s.Backend.EnqueueScan()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) postImage(w http.ResponseWriter, r *http.Request) {
	id, code := resolve(s.Backend, r.PathValue("id"))
	if code != http.StatusOK {
		http.NotFound(w, r)
		return
	}
	s.Backend.EnqueueImage(id)
	http.Redirect(w, r, "/image/"+id, http.StatusSeeOther)
}

func (s *Server) postRefresh(w http.ResponseWriter, r *http.Request) {
	s.Backend.EnqueueRefresh()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, kind string, r *http.Request) {
	s.renderQuery(w, kind, r.URL.Query())
}

func (s *Server) renderQuery(w http.ResponseWriter, kind string, q url.Values) {
	snap := s.Backend.Snapshot()
	snap.Token = s.Token
	b, err := RenderHTML(snap, kind, q)
	if err != nil {
		http.Error(w, "page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

func resolve(b Backend, id string) (string, int) {
	if isHex(id, 64) {
		if b.Known(id) {
			return id, http.StatusOK
		}
		return "", http.StatusNotFound
	}
	if n := len(id); n >= 7 && n <= 63 && isHex(id, n) {
		full, nmatch := b.Match(id)
		if nmatch == 1 {
			return full, http.StatusFound
		}
	}
	return "", http.StatusNotFound
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func hostAllowed(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if name, _, err := net.SplitHostPort(host); err == nil {
		h = name
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	return net.ParseIP(h) != nil
}

func postAllowed(r *http.Request, token string) bool {
	form := r.PostForm.Get("token")
	if token != "" && len(form) == len(token) && subtle.ConstantTimeCompare([]byte(form), []byte(token)) == 1 {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		return originMatches(origin, r.Host)
	}
	return originMatches(r.Header.Get("Referer"), r.Host)
}

func originMatches(raw, host string) bool {
	if raw == "" || host == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

// ReadBody is used by tests that want the response body.
func ReadBody(r io.Reader) string {
	b, _ := io.ReadAll(r)
	return string(b)
}
