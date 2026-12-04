// Package config loads the tvd environment contract.
package config

import (
	"errors"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	msgUnixSocket = "mount the Docker socket in the proxy container, not here"
	msgDockerHost = "use TVD_DOCKER_HOST"
)

// Run is the dashboard process configuration.
type Run struct {
	TZ                    string
	Location              *time.Location
	Listen                string
	HostLabel             string
	DockerHost            string
	ScanAt                string
	ScanTimeout           time.Duration
	EventDebounce         time.Duration
	JavaDB                bool
	DBMaxAge              time.Duration
	Exclude               []string
	IncludeUntagged       bool
	RetentionDays         int
	KeepReports           int
	ScanCacheMaxGB        int
	LogLevel              string
	AgentActions          bool
	TrivyDBRepository     string
	TrivyJavaDBRepository string
}

// Proxy is the allow-list proxy configuration.
type Proxy struct {
	Listen   string
	Socket   string
	LogLevel string
}

var runKeys = map[string]bool{
	"TVD_LISTEN": true, "TVD_HOST_LABEL": true, "TVD_DOCKER_HOST": true,
	"TVD_SCAN_AT": true, "TVD_SCAN_TIMEOUT": true, "TVD_EVENT_DEBOUNCE": true,
	"TVD_JAVA_DB": true, "TVD_DB_MAX_AGE": true, "TVD_EXCLUDE": true,
	"TVD_INCLUDE_UNTAGGED": true, "TVD_RETENTION_DAYS": true, "TVD_KEEP_REPORTS": true,
	"TVD_SCAN_CACHE_MAX_GB": true, "TVD_LOG_LEVEL": true, "TVD_AGENT_ACTIONS": true,
}

var proxyKeys = map[string]bool{
	"TVD_PROXY_LISTEN": true, "TVD_PROXY_SOCKET": true, "TVD_LOG_LEVEL": true,
}

// LoadRun reads the dashboard environment. Unknown TVD_* names are returned as the name.
func LoadRun(environ []string) (Run, error) {
	m, err := parseEnv(environ)
	if err != nil {
		return Run{}, err
	}
	if err := unknownTVD(m, runKeys); err != nil {
		return Run{}, err
	}
	cfg := Run{
		TZ:             "UTC",
		Listen:         "0.0.0.0:9093",
		HostLabel:      "this host",
		DockerHost:     "tcp://trivy-dashboard-proxy:2375",
		ScanAt:         "05:15",
		ScanTimeout:    20 * time.Minute,
		EventDebounce:  60 * time.Second,
		JavaDB:         true,
		DBMaxAge:       72 * time.Hour,
		RetentionDays:  90,
		KeepReports:    14,
		ScanCacheMaxGB: 5,
		LogLevel:       "info",
	}
	if v, ok := m["TZ"]; ok && v != "" {
		cfg.TZ = v
	}
	loc, err := time.LoadLocation(cfg.TZ)
	if err != nil {
		return Run{}, errors.New("TZ")
	}
	cfg.Location = loc
	if v, ok := m["TVD_LISTEN"]; ok {
		if _, _, err := net.SplitHostPort(v); err != nil {
			return Run{}, errors.New("TVD_LISTEN")
		}
		cfg.Listen = v
	}
	if v, ok := m["TVD_HOST_LABEL"]; ok {
		if !labelOK(v) {
			return Run{}, errors.New("TVD_HOST_LABEL")
		}
		cfg.HostLabel = v
	}
	if v, ok := m["TVD_DOCKER_HOST"]; ok {
		host, err := dockerHost(v)
		if err != nil {
			return Run{}, err
		}
		cfg.DockerHost = host
	}
	if v, ok := m["TVD_SCAN_AT"]; ok {
		if !clockOK(v) {
			return Run{}, errors.New("TVD_SCAN_AT")
		}
		cfg.ScanAt = v
	}
	if v, ok := m["TVD_SCAN_TIMEOUT"]; ok {
		d, err := durationBetween(v, time.Minute, 60*time.Minute)
		if err != nil {
			return Run{}, errors.New("TVD_SCAN_TIMEOUT")
		}
		cfg.ScanTimeout = d
	}
	if v, ok := m["TVD_EVENT_DEBOUNCE"]; ok {
		d, err := durationBetween(v, 10*time.Second, 600*time.Second)
		if err != nil {
			return Run{}, errors.New("TVD_EVENT_DEBOUNCE")
		}
		cfg.EventDebounce = d
	}
	if v, ok := m["TVD_JAVA_DB"]; ok {
		b, err := parseBool(v)
		if err != nil {
			return Run{}, errors.New("TVD_JAVA_DB")
		}
		cfg.JavaDB = b
	}
	if v, ok := m["TVD_AGENT_ACTIONS"]; ok {
		b, err := parseBool(v)
		if err != nil {
			return Run{}, errors.New("TVD_AGENT_ACTIONS")
		}
		cfg.AgentActions = b
	}
	if v, ok := m["TVD_DB_MAX_AGE"]; ok {
		d, err := durationBetween(v, 24*time.Hour, 336*time.Hour)
		if err != nil {
			return Run{}, errors.New("TVD_DB_MAX_AGE")
		}
		cfg.DBMaxAge = d
	}
	if v, ok := m["TVD_EXCLUDE"]; ok {
		pats, err := exclude(v)
		if err != nil {
			return Run{}, errors.New("TVD_EXCLUDE")
		}
		cfg.Exclude = pats
	}
	if v, ok := m["TVD_INCLUDE_UNTAGGED"]; ok {
		b, err := parseBool(v)
		if err != nil {
			return Run{}, errors.New("TVD_INCLUDE_UNTAGGED")
		}
		cfg.IncludeUntagged = b
	}
	if v, ok := m["TVD_RETENTION_DAYS"]; ok {
		n, err := intBetween(v, 7, 730)
		if err != nil {
			return Run{}, errors.New("TVD_RETENTION_DAYS")
		}
		cfg.RetentionDays = n
	}
	if v, ok := m["TVD_KEEP_REPORTS"]; ok {
		n, err := intBetween(v, 1, 100)
		if err != nil {
			return Run{}, errors.New("TVD_KEEP_REPORTS")
		}
		cfg.KeepReports = n
	}
	if v, ok := m["TVD_SCAN_CACHE_MAX_GB"]; ok {
		n, err := intBetween(v, 1, 100)
		if err != nil {
			return Run{}, errors.New("TVD_SCAN_CACHE_MAX_GB")
		}
		cfg.ScanCacheMaxGB = n
	}
	if v, ok := m["TVD_LOG_LEVEL"]; ok {
		if v != "info" && v != "debug" {
			return Run{}, errors.New("TVD_LOG_LEVEL")
		}
		cfg.LogLevel = v
	}
	cfg.TrivyDBRepository = m["TRIVY_DB_REPOSITORY"]
	cfg.TrivyJavaDBRepository = m["TRIVY_JAVA_DB_REPOSITORY"]
	return cfg, nil
}

// LoadProxy reads the proxy environment.
func LoadProxy(environ []string) (Proxy, error) {
	m, err := parseEnv(environ)
	if err != nil {
		return Proxy{}, err
	}
	if err := unknownTVD(m, proxyKeys); err != nil {
		return Proxy{}, err
	}
	cfg := Proxy{
		Listen:   "0.0.0.0:2375",
		Socket:   "/var/run/docker.sock",
		LogLevel: "info",
	}
	if v, ok := m["TVD_PROXY_LISTEN"]; ok {
		if _, _, err := net.SplitHostPort(v); err != nil {
			return Proxy{}, errors.New("TVD_PROXY_LISTEN")
		}
		cfg.Listen = v
	}
	if v, ok := m["TVD_PROXY_SOCKET"]; ok {
		if v == "" || strings.Contains(v, "\x00") {
			return Proxy{}, errors.New("TVD_PROXY_SOCKET")
		}
		cfg.Socket = v
	}
	if v, ok := m["TVD_LOG_LEVEL"]; ok {
		if v != "info" && v != "debug" {
			return Proxy{}, errors.New("TVD_LOG_LEVEL")
		}
		cfg.LogLevel = v
	}
	return cfg, nil
}

func parseEnv(environ []string) (map[string]string, error) {
	m := make(map[string]string, len(environ))
	for _, e := range environ {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			continue
		}
		if k == "DOCKER_HOST" {
			return nil, errors.New(msgDockerHost)
		}
		m[k] = v
	}
	return m, nil
}

func unknownTVD(m map[string]string, allow map[string]bool) error {
	var bad []string
	for k := range m {
		if strings.HasPrefix(k, "TVD_") && !allow[k] {
			bad = append(bad, k)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return errors.New(bad[0])
	}
	return nil
}

func dockerHost(v string) (string, error) {
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "unix://") {
		return "", errors.New(msgUnixSocket)
	}
	if !strings.HasPrefix(low, "tcp://") {
		return "", errors.New("TVD_DOCKER_HOST")
	}
	rest := v[len("tcp://"):]
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return "", errors.New("TVD_DOCKER_HOST")
	}
	return "tcp://" + rest, nil
}

func labelOK(v string) bool {
	n := 0
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return false
		}
		n++
	}
	return n >= 1 && n <= 64
}

func clockOK(v string) bool {
	if len(v) != 5 || v[2] != ':' {
		return false
	}
	h, err1 := strconv.Atoi(v[:2])
	m, err2 := strconv.Atoi(v[3:])
	if err1 != nil || err2 != nil {
		return false
	}
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

func durationBetween(v string, min, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d < min || d > max {
		return 0, fmt.Errorf("range")
	}
	return d, nil
}

func intBetween(v string, min, max int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("range")
	}
	return n, nil
}

func parseBool(v string) (bool, error) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("bool")
	}
}

func exclude(v string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, err := path.Match(part, "a"); err != nil {
			return nil, err
		}
		out = append(out, part)
	}
	return out, nil
}
