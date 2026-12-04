package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"trivy-dashboard/internal/agent"
	"trivy-dashboard/internal/config"
	"trivy-dashboard/internal/docker"
	"trivy-dashboard/internal/logx"
	"trivy-dashboard/internal/proxy"
	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/supervisor"
	"trivy-dashboard/internal/trivy"
	"trivy-dashboard/internal/web"
)

var (
	version  = "dev"
	trivyPin = ""
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tvd version|run|proxy|healthcheck|proxy-healthcheck|scan-now|self-test|mcp")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		os.Exit(cmdVersion())
	case "run":
		os.Exit(cmdRun())
	case "proxy":
		os.Exit(cmdProxy())
	case "healthcheck":
		os.Exit(cmdHealth())
	case "proxy-healthcheck":
		os.Exit(cmdProxyHealth())
	case "scan-now":
		os.Exit(cmdScanNow(os.Args[2:]))
	case "self-test":
		os.Exit(cmdSelfTest(os.Args[2:]))
	case "mcp":
		os.Exit(cmdMCP(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "not implemented")
		os.Exit(1)
	}
}

func cmdVersion() int {
	fmt.Printf("tvd %s\n", version)
	fmt.Printf("go %s\n", runtime.Version())
	out, err := exec.Command("/usr/bin/trivy", "--version").CombinedOutput()
	if err != nil {
		fmt.Println("trivy absent")
		return 1
	}
	fmt.Print(string(out))
	if trivyPin != "" && !strings.Contains(string(out), "Version: "+trivyPin) {
		fmt.Fprintf(os.Stderr, "trivy version does not match %s\n", trivyPin)
		return 1
	}
	return 0
}

func cmdRun() int {
	cfg, err := config.LoadRun(os.Environ())
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	logx.SetLevel(cfg.LogLevel)
	st, err := store.Open("/data")
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	_ = st.EmptyTmp()
	cli, err := docker.New(cfg.DockerHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	runner := &trivy.Runner{
		DockerHost: cfg.DockerHost, TZ: cfg.TZ, DBRepository: cfg.TrivyDBRepository,
		JavaDBRepository: cfg.TrivyJavaDBRepository, DataDir: "/data", CacheDir: "/cache",
	}
	if trivyPin != "" {
		runner.VersionString = trivyPin
	}
	eng := &supervisor.Engine{
		Cfg: cfg, Docker: cli, Trivy: runner, Store: st, Index: store.NewIndex(),
		StatusPath: "/run/tvd/status.json", UpdaterPath: "/updater/host-update.json",
	}
	token, err := newToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	page := web.NewServer(cfg.Listen, token, eng)
	api := agent.NewHandler(supervisor.NewAdapter(eng), cfg.AgentActions, version)
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: agent.Route(api, page), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed && ctx.Err() == nil {
			logx.Error("tvd", "http", "err", err.Error())
		}
	}()
	go func() {
		_ = supervisor.ServeCtl(ctx, "/run/tvd/ctl.sock", eng.ScanNow)
	}()
	runErr := eng.Run(ctx)
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shut)
	if runErr != nil {
		fmt.Fprintln(os.Stderr, runErr.Error())
		return 1
	}
	return 0
}

func cmdMCP(args []string) int {
	raw := agent.DefaultMCPURL(os.Getenv("TVD_LISTEN"))
	for i := 0; i < len(args); i++ {
		if args[i] == "--url" && i+1 < len(args) {
			i++
			raw = args[i]
			continue
		}
		fmt.Fprintln(os.Stderr, "usage: tvd mcp [--url http://127.0.0.1:9093]")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := agent.RunStdio(ctx, os.Stdin, os.Stdout, os.Stderr, raw); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

func cmdProxy() int {
	cfg, err := config.LoadProxy(os.Environ())
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	logx.SetLevel(cfg.LogLevel)
	s := proxy.New(cfg.Listen, cfg.Socket, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := s.ListenAndServe(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

func cmdHealth() int {
	cfg, err := config.LoadRun(os.Environ())
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	st, err := supervisor.ReadStatus("/run/tvd/status.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if err := supervisor.Evaluate(st, time.Now(), cfg.DBMaxAge); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

func cmdProxyHealth() int {
	cfg, err := config.LoadProxy(os.Environ())
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if err := proxy.Healthcheck(cfg.Listen); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

func cmdScanNow(args []string) int {
	wait := false
	for _, a := range args {
		if a == "--wait" {
			wait = true
		}
	}
	conn, err := net.Dial("unix", "/run/tvd/ctl.sock")
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	defer conn.Close()
	verb := "scan\n"
	if wait {
		verb = "scan-wait\n"
	}
	if _, err := conn.Write([]byte(verb)); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	fmt.Print(line)
	if !wait {
		return 0
	}
	line, err = r.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	fmt.Print(line)
	var failed, total int
	fmt.Sscanf(line, "failed=%d total=%d", &failed, &total)
	// failed=1 total=0 is an aborted cycle. failed==total with total>0 is a
	// cycle in which every scheduled image failed. An empty host is 0 0.
	if failed > 0 && (total == 0 || failed == total) {
		return 1
	}
	return 0
}

func cmdSelfTest(args []string) int {
	host := ""
	id := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--docker-host" && i+1 < len(args) {
			i++
			host = args[i]
			continue
		}
		id = args[i]
	}
	id = strings.TrimPrefix(id, "sha256:")
	if host == "" || len(id) != 64 {
		fmt.Fprintln(os.Stderr, "usage: tvd self-test --docker-host <url> <image ID>")
		return 1
	}
	dir, err := os.MkdirTemp("", "tvd-selftest-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	defer os.RemoveAll(dir)
	data := filepath.Join(dir, "data")
	cache := filepath.Join(dir, "cache")
	runner := &trivy.Runner{DockerHost: host, TZ: "UTC", DataDir: data, CacheDir: cache}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := runner.DownloadDB(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	raw, tail, err := runner.Scan(ctx, id, 20*time.Minute, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, tail)
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	rep, err := trivy.Parse(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	sbom, _, err := runner.SBOM(ctx, id, 20*time.Minute, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if err := supervisor.SelfTestOK(rep, sbom); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	fmt.Println("self-test ok")
	return 0
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
