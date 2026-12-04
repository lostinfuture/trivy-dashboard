package config

import (
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	cfg, err := LoadRun(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TZ != "UTC" || cfg.Location.String() != "UTC" {
		t.Fatalf("tz %+v", cfg.Location)
	}
	if cfg.Listen != "0.0.0.0:9093" || cfg.HostLabel != "this host" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.DockerHost != "tcp://trivy-dashboard-proxy:2375" {
		t.Fatal(cfg.DockerHost)
	}
	if cfg.ScanAt != "05:15" || cfg.ScanTimeout != 20*time.Minute || cfg.EventDebounce != 60*time.Second {
		t.Fatalf("%+v", cfg)
	}
	if !cfg.JavaDB || cfg.DBMaxAge != 72*time.Hour || cfg.IncludeUntagged {
		t.Fatalf("%+v", cfg)
	}
	if cfg.RetentionDays != 90 || cfg.KeepReports != 14 || cfg.ScanCacheMaxGB != 5 || cfg.LogLevel != "info" {
		t.Fatalf("%+v", cfg)
	}
	if len(cfg.Exclude) != 0 || cfg.TrivyDBRepository != "" || cfg.TrivyJavaDBRepository != "" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.AgentActions {
		t.Fatal("actions default")
	}
	p, err := LoadProxy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Listen != "0.0.0.0:2375" || p.Socket != "/var/run/docker.sock" || p.LogLevel != "info" {
		t.Fatalf("%+v", p)
	}
}

func TestAgentActions(t *testing.T) {
	cfg, err := LoadRun([]string{"TVD_AGENT_ACTIONS=true"})
	if err != nil || !cfg.AgentActions {
		t.Fatal(err, cfg.AgentActions)
	}
	cfg, err = LoadRun([]string{"TVD_AGENT_ACTIONS=false"})
	if err != nil || cfg.AgentActions {
		t.Fatal(err, cfg.AgentActions)
	}
	if _, err := LoadRun([]string{"TVD_AGENT_ACTIONS=yes"}); err == nil || err.Error() != "TVD_AGENT_ACTIONS" {
		t.Fatal(err)
	}
}

func TestPassthroughTrivyRepo(t *testing.T) {
	cfg, err := LoadRun([]string{
		"TRIVY_DB_REPOSITORY=mirror.example/trivy-db",
		"TRIVY_JAVA_DB_REPOSITORY=mirror.example/trivy-java-db",
		"PATH=/usr/bin",
		"HOME=/tmp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrivyDBRepository != "mirror.example/trivy-db" || cfg.TrivyJavaDBRepository != "mirror.example/trivy-java-db" {
		t.Fatalf("%+v", cfg)
	}
}

func TestFatalMessages(t *testing.T) {
	cases := []struct {
		env  []string
		want string
		fn   string
	}{
		{[]string{"DOCKER_HOST=tcp://x:1"}, msgDockerHost, "run"},
		{[]string{"DOCKER_HOST=unix:///var/run/docker.sock"}, msgDockerHost, "proxy"},
		{[]string{"TVD_DOCKER_HOST=unix:///var/run/docker.sock"}, msgUnixSocket, "run"},
		{[]string{"TVD_DOCKER_HOST=UNIX:///var/run/docker.sock"}, msgUnixSocket, "run"},
		{[]string{"TVD_DOCKER_HOST=http://proxy:2375"}, "TVD_DOCKER_HOST", "run"},
		{[]string{"TVD_DOCKER_HOST=tcp://"}, "TVD_DOCKER_HOST", "run"},
		{[]string{"TVD_RESCAN_MODE=image"}, "TVD_RESCAN_MODE", "run"},
		{[]string{"TVD_SBOM_MAX_AGE_DAYS=7"}, "TVD_SBOM_MAX_AGE_DAYS", "run"},
		{[]string{"TVD_NOPE=1"}, "TVD_NOPE", "run"},
		{[]string{"TVD_SCAN_AT=1"}, "TVD_SCAN_AT", "proxy"},
		{[]string{"TVD_LISTEN=9093"}, "TVD_LISTEN", "run"},
		{[]string{"TVD_HOST_LABEL="}, "TVD_HOST_LABEL", "run"},
		{[]string{"TVD_HOST_LABEL=" + strings.Repeat("a", 65)}, "TVD_HOST_LABEL", "run"},
		{[]string{"TVD_HOST_LABEL=bad\nlabel"}, "TVD_HOST_LABEL", "run"},
		{[]string{"TVD_SCAN_AT=24:00"}, "TVD_SCAN_AT", "run"},
		{[]string{"TVD_SCAN_AT=5:15"}, "TVD_SCAN_AT", "run"},
		{[]string{"TVD_SCAN_TIMEOUT=59s"}, "TVD_SCAN_TIMEOUT", "run"},
		{[]string{"TVD_SCAN_TIMEOUT=61m"}, "TVD_SCAN_TIMEOUT", "run"},
		{[]string{"TVD_SCAN_TIMEOUT=nope"}, "TVD_SCAN_TIMEOUT", "run"},
		{[]string{"TVD_EVENT_DEBOUNCE=9s"}, "TVD_EVENT_DEBOUNCE", "run"},
		{[]string{"TVD_EVENT_DEBOUNCE=601s"}, "TVD_EVENT_DEBOUNCE", "run"},
		{[]string{"TVD_JAVA_DB=yes"}, "TVD_JAVA_DB", "run"},
		{[]string{"TVD_DB_MAX_AGE=23h"}, "TVD_DB_MAX_AGE", "run"},
		{[]string{"TVD_DB_MAX_AGE=337h"}, "TVD_DB_MAX_AGE", "run"},
		{[]string{"TVD_EXCLUDE=["}, "TVD_EXCLUDE", "run"},
		{[]string{"TVD_INCLUDE_UNTAGGED=1"}, "TVD_INCLUDE_UNTAGGED", "run"},
		{[]string{"TVD_RETENTION_DAYS=6"}, "TVD_RETENTION_DAYS", "run"},
		{[]string{"TVD_RETENTION_DAYS=731"}, "TVD_RETENTION_DAYS", "run"},
		{[]string{"TVD_KEEP_REPORTS=0"}, "TVD_KEEP_REPORTS", "run"},
		{[]string{"TVD_KEEP_REPORTS=101"}, "TVD_KEEP_REPORTS", "run"},
		{[]string{"TVD_SCAN_CACHE_MAX_GB=0"}, "TVD_SCAN_CACHE_MAX_GB", "run"},
		{[]string{"TVD_SCAN_CACHE_MAX_GB=101"}, "TVD_SCAN_CACHE_MAX_GB", "run"},
		{[]string{"TVD_LOG_LEVEL=warn"}, "TVD_LOG_LEVEL", "run"},
		{[]string{"TVD_LOG_LEVEL=trace"}, "TVD_LOG_LEVEL", "proxy"},
		{[]string{"TZ=Not/A_Zone"}, "TZ", "run"},
	}
	for _, tc := range cases {
		var err error
		if tc.fn == "proxy" {
			_, err = LoadProxy(tc.env)
		} else {
			_, err = LoadRun(tc.env)
		}
		if err == nil || err.Error() != tc.want {
			t.Fatalf("env %v fn %s: got %v want %s", tc.env, tc.fn, err, tc.want)
		}
	}
}

func TestBoundsAccepted(t *testing.T) {
	env := []string{
		"TZ=America/New_York",
		"TVD_LISTEN=127.0.0.1:9093",
		"TVD_HOST_LABEL=a",
		"TVD_DOCKER_HOST=tcp://proxy:2375",
		"TVD_SCAN_AT=00:00",
		"TVD_SCAN_TIMEOUT=1m",
		"TVD_EVENT_DEBOUNCE=10s",
		"TVD_JAVA_DB=false",
		"TVD_DB_MAX_AGE=24h",
		"TVD_EXCLUDE=golang:*, , alpine:*",
		"TVD_INCLUDE_UNTAGGED=true",
		"TVD_RETENTION_DAYS=7",
		"TVD_KEEP_REPORTS=1",
		"TVD_SCAN_CACHE_MAX_GB=1",
		"TVD_LOG_LEVEL=debug",
	}
	cfg, err := LoadRun(env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Location.String() != "America/New_York" || !cfg.IncludeUntagged || cfg.JavaDB {
		t.Fatalf("%+v", cfg)
	}
	if cfg.ScanTimeout != time.Minute || cfg.EventDebounce != 10*time.Second || cfg.DBMaxAge != 24*time.Hour {
		t.Fatalf("%+v", cfg)
	}
	if strings.Join(cfg.Exclude, ",") != "golang:*,alpine:*" {
		t.Fatalf("%q", cfg.Exclude)
	}
	env = []string{
		"TVD_HOST_LABEL=" + strings.Repeat("b", 64),
		"TVD_SCAN_AT=23:59",
		"TVD_SCAN_TIMEOUT=60m",
		"TVD_EVENT_DEBOUNCE=600s",
		"TVD_DB_MAX_AGE=336h",
		"TVD_RETENTION_DAYS=730",
		"TVD_KEEP_REPORTS=100",
		"TVD_SCAN_CACHE_MAX_GB=100",
		"TVD_LOG_LEVEL=info",
	}
	if _, err := LoadRun(env); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProxy([]string{"TVD_PROXY_LISTEN=127.0.0.1:2375", "TVD_PROXY_SOCKET=/tmp/docker.sock", "TVD_LOG_LEVEL=debug"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Listen != "127.0.0.1:2375" || p.Socket != "/tmp/docker.sock" || p.LogLevel != "debug" {
		t.Fatalf("%+v", p)
	}
}
