// Package proxy is a GET-only Docker Engine API allow-list.
package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	"trivy-dashboard/internal/logx"
)

// Server forwards allow-listed Docker API calls to a unix socket.
type Server struct {
	Listen    string
	Socket    string
	srv       *http.Server
	transport *http.Transport
}

// New builds a proxy. level is info or debug.
func New(listen, socket, level string) *Server {
	logx.SetLevel(level)
	s := &Server{Listen: listen, Socket: socket}
	s.transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	s.srv = &http.Server{
		Addr:              listen,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// ServeHTTP allow-lists the request and streams the upstream response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := Canonical(r)
	if !ok || !Allowed(r.Method, path) {
		logx.Info("proxy", "proxy denied", "method", r.Method, "path", r.URL.Path)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "denied by trivy-dashboard-proxy")
		return
	}
	if logx.DebugEnabled() {
		logx.Debug("proxy", "allowed", "method", r.Method, "path", path)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "docker"
			pr.Out.URL.Path = path
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = r.URL.RawQuery
			pr.Out.Host = "docker"
		},
		Transport:     s.transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			logx.Error("proxy", "upstream", "err", err.Error())
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// ListenAndServe blocks until the context is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	errc := make(chan error, 1)
	go func() { errc <- s.srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shut)
		return nil
	case err := <-errc:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

// Healthcheck GETs /_ping on 127.0.0.1 at the listen port and requires body OK.
func Healthcheck(listen string) error {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/_ping", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != "OK" {
		return fmt.Errorf("proxy health %s %q", resp.Status, body)
	}
	return nil
}
