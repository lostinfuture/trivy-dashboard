// Package docker is a small Docker Engine API client.
// It calls only the paths the proxy allow-list accepts.
package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxAPI = "1.57"

// Image is one row of GET /images/json.
type Image struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Size        int64    `json:"Size"`
	Created     int64    `json:"Created"`
}

// Container is one row of GET /containers/json.
type Container struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
}

// Client talks to a tcp Docker host, usually the allow-list proxy.
type Client struct {
	mu     sync.Mutex
	base   string
	api    string
	http   *http.Client
	record bool
	paths  []string
}

// New parses a tcp://host:port Docker host.
func New(dockerHost string) (*Client, error) {
	if !strings.HasPrefix(strings.ToLower(dockerHost), "tcp://") {
		return nil, fmt.Errorf("docker host %s", dockerHost)
	}
	rest := dockerHost[len("tcp://"):]
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return nil, err
	}
	return &Client{
		base: "http://" + rest,
		http: &http.Client{Timeout: 0},
	}, nil
}

// EnablePathLog records request paths for tests. Production leaves this off.
func (c *Client) EnablePathLog() {
	c.mu.Lock()
	c.record = true
	c.mu.Unlock()
}

// Paths returns the request paths issued so far, including queries.
func (c *Client) Paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.paths))
	copy(out, c.paths)
	return out
}

func (c *Client) note(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.record {
		c.paths = append(c.paths, path)
	}
}

// Ping calls GET /_ping.
func (c *Client) Ping(ctx context.Context) error {
	if err := c.negotiate(ctx); err != nil {
		return err
	}
	body, err := c.get(ctx, c.apiPath("/_ping"), 64)
	if err != nil {
		return err
	}
	if string(body) != "OK" {
		return fmt.Errorf("ping %q", body)
	}
	return nil
}

// Images calls GET /images/json.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	if err := c.negotiate(ctx); err != nil {
		return nil, err
	}
	body, err := c.get(ctx, c.apiPath("/images/json"), 32<<20)
	if err != nil {
		return nil, err
	}
	var out []Image
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Containers calls GET /containers/json?all=1.
func (c *Client) Containers(ctx context.Context) ([]Container, error) {
	if err := c.negotiate(ctx); err != nil {
		return nil, err
	}
	body, err := c.get(ctx, c.apiPath("/containers/json?all=1"), 32<<20)
	if err != nil {
		return nil, err
	}
	var out []Container
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Events opens GET /events with the inventory filter set.
func (c *Client) Events(ctx context.Context) (io.ReadCloser, error) {
	if err := c.negotiate(ctx); err != nil {
		return nil, err
	}
	filters := `{"type":["image","container"],"event":["pull","load","import","tag","untag","delete","create","start","die","destroy"]}`
	path := c.apiPath("/events?filters=" + url.QueryEscape(filters))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	c.note(path)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("events %s", resp.Status)
	}
	return resp.Body, nil
}

func (c *Client) negotiate(ctx context.Context) error {
	c.mu.Lock()
	ready := c.api != ""
	c.mu.Unlock()
	if ready {
		return nil
	}
	body, err := c.get(ctx, "/version", 1<<20)
	if err != nil {
		return err
	}
	var v struct {
		ApiVersion string `json:"ApiVersion"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return err
	}
	c.mu.Lock()
	if c.api == "" {
		c.api = capVersion(v.ApiVersion)
	}
	c.mu.Unlock()
	return nil
}

func capVersion(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return maxAPI
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return maxAPI
	}
	if maj > 1 || (maj == 1 && min > 57) {
		return maxAPI
	}
	return strconv.Itoa(maj) + "." + strconv.Itoa(min)
}

func (c *Client) apiPath(p string) string {
	c.mu.Lock()
	api := c.api
	c.mu.Unlock()
	if api == "" {
		return p
	}
	if strings.Contains(p, "?") {
		path, query, _ := strings.Cut(p, "?")
		return "/v" + api + path + "?" + query
	}
	return "/v" + api + p
}

func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	c.note(path)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s", path, resp.Status)
	}
	return body, nil
}
