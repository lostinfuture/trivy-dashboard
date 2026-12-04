package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrOverlap is returned when a second Trivy child is started.
var ErrOverlap = errors.New("trivy already running")

// ErrDeadline is returned when the child is killed at the exec deadline.
var ErrDeadline = errors.New("trivy deadline")

// ExitError is a non-zero Trivy exit. The stored result must not change.
type ExitError struct {
	Code int
	Tail string
}

func (e *ExitError) Error() string { return fmt.Sprintf("trivy exit %d", e.Code) }

// Runner executes the pinned Trivy binary.
type Runner struct {
	Bin              string
	DockerHost       string
	TZ               string
	DBRepository     string
	JavaDBRepository string
	DataDir          string
	CacheDir         string
	VersionString    string
	Grace            time.Duration
	mu               sync.Mutex
	cmd              *exec.Cmd
	exited           chan struct{}
	busy             bool
}

func (r *Runner) bin() string {
	if r.Bin != "" {
		return r.Bin
	}
	return "/usr/bin/trivy"
}

func (r *Runner) grace() time.Duration {
	if r.Grace > 0 {
		return r.Grace
	}
	return 5 * time.Second
}

func (r *Runner) env() []string {
	env := []string{
		"HOME=" + filepath.Join(r.DataDir, "home"),
		"TMPDIR=" + filepath.Join(r.DataDir, "tmp"),
		"DOCKER_HOST=" + r.DockerHost,
		"TZ=" + r.TZ,
		"PATH=/usr/bin:/bin",
	}
	if r.DBRepository != "" {
		env = append(env, "TRIVY_DB_REPOSITORY="+r.DBRepository)
	}
	if r.JavaDBRepository != "" {
		env = append(env, "TRIVY_JAVA_DB_REPOSITORY="+r.JavaDBRepository)
	}
	return env
}

// Scan runs a vulnerability scan and returns the report bytes on success.
func (r *Runner) Scan(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error) {
	args := VulnArgs(id, FormatTimeout(timeout), r.CacheDir, r.DataDir, java)
	tail, err := r.exec(ctx, args, timeout)
	defer r.cleanTmp()
	if err != nil {
		return nil, tail, err
	}
	b, err := os.ReadFile(filepath.Join(r.DataDir, "tmp", id+".json"))
	if err != nil {
		return nil, tail, err
	}
	return b, tail, nil
}

// SBOM runs a CycloneDX inventory and returns the document bytes.
func (r *Runner) SBOM(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error) {
	args := SBOMArgs(id, FormatTimeout(timeout), r.CacheDir, r.DataDir, java)
	tail, err := r.exec(ctx, args, timeout)
	defer r.cleanTmp()
	if err != nil {
		return nil, tail, err
	}
	b, err := os.ReadFile(filepath.Join(r.DataDir, "tmp", id+".cdx.json"))
	if err != nil {
		return nil, tail, err
	}
	return b, tail, nil
}

// DownloadDB downloads the vulnerability database.
func (r *Runner) DownloadDB(ctx context.Context) error {
	_, err := r.exec(ctx, DownloadDBArgs(r.CacheDir), 10*time.Minute)
	r.cleanTmp()
	return err
}

// DownloadJavaDB downloads the Java database.
func (r *Runner) DownloadJavaDB(ctx context.Context) error {
	_, err := r.exec(ctx, DownloadJavaDBArgs(r.CacheDir), 10*time.Minute)
	r.cleanTmp()
	return err
}

// CleanScanCache runs trivy clean --scan-cache.
func (r *Runner) CleanScanCache(ctx context.Context) error {
	_, err := r.exec(ctx, CleanArgs(r.CacheDir), time.Minute)
	r.cleanTmp()
	return err
}

// DBMeta reads /cache/db/metadata.json.
func (r *Runner) DBMeta() (updated, next, downloaded time.Time, ok bool) {
	var meta struct {
		UpdatedAt    time.Time `json:"UpdatedAt"`
		NextUpdate   time.Time `json:"NextUpdate"`
		DownloadedAt time.Time `json:"DownloadedAt"`
	}
	b, err := os.ReadFile(filepath.Join(r.CacheDir, "db", "metadata.json"))
	if err != nil {
		return time.Time{}, time.Time{}, time.Time{}, false
	}
	if json.Unmarshal(b, &meta) != nil {
		return time.Time{}, time.Time{}, time.Time{}, false
	}
	return meta.UpdatedAt, meta.NextUpdate, meta.DownloadedAt, true
}

// JavaPresent reports whether the Java DB metadata file exists.
func (r *Runner) JavaPresent() bool {
	_, err := os.Stat(filepath.Join(r.CacheDir, "java-db", "metadata.json"))
	return err == nil
}

// CacheBytes is the size of /cache/fanal.
func (r *Runner) CacheBytes() int64 {
	return dirSize(filepath.Join(r.CacheDir, "fanal"))
}

// Version returns the running Trivy version.
func (r *Runner) Version() string {
	if r.VersionString != "" {
		return r.VersionString
	}
	out, err := exec.Command(r.bin(), "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Version:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Version:"))
		}
	}
	return ""
}

// Stop signals the child process group, waits, then kills it.
func (r *Runner) Stop() {
	r.mu.Lock()
	cmd := r.cmd
	exited := r.exited
	r.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	if exited == nil {
		time.Sleep(r.grace())
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return
	}
	select {
	case <-exited:
	case <-time.After(r.grace()):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	}
}

func (r *Runner) exec(ctx context.Context, args []string, timeout time.Duration) (string, error) {
	r.mu.Lock()
	if r.busy {
		r.mu.Unlock()
		return "", ErrOverlap
	}
	r.busy = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.busy = false
		r.cmd = nil
		r.exited = nil
		r.mu.Unlock()
	}()
	if err := r.prepareDirs(); err != nil {
		return "", err
	}
	r.cleanTmp()
	if err := r.prepareDirs(); err != nil {
		return "", err
	}
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	tctx, cancel := context.WithTimeout(ctx, timeout+time.Minute)
	defer cancel()
	cmd := exec.Command(r.bin(), args...)
	cmd.Env = r.env()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr tailBuf
	cmd.Stderr = &stderr
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		return "", err
	}
	exited := make(chan struct{})
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- cmd.Wait()
		close(exited)
	}()
	r.mu.Lock()
	r.cmd = cmd
	r.exited = exited
	r.mu.Unlock()
	select {
	case err := <-waitErr:
		tail := stderr.String()
		if err == nil {
			return tail, nil
		}
		if tctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			return tail, ErrDeadline
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return tail, &ExitError{Code: ee.ExitCode(), Tail: tail}
		}
		return tail, err
	case <-tctx.Done():
		r.Stop()
		<-waitErr
		if ctx.Err() != nil {
			return stderr.String(), ctx.Err()
		}
		return stderr.String(), ErrDeadline
	}
}

func (r *Runner) prepareDirs() error {
	for _, d := range []string{filepath.Join(r.DataDir, "tmp"), filepath.Join(r.DataDir, "home")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) cleanTmp() {
	tmp := filepath.Join(r.DataDir, "tmp")
	_ = os.RemoveAll(tmp)
	_ = os.MkdirAll(tmp, 0o700)
}

type tailBuf struct {
	mu      sync.Mutex
	partial string
	lines   []string
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.partial + string(p)
	parts := strings.Split(s, "\n")
	t.partial = parts[len(parts)-1]
	for _, line := range parts[:len(parts)-1] {
		t.lines = append(t.lines, line)
		if len(t.lines) > 20 {
			t.lines = t.lines[len(t.lines)-20:]
		}
	}
	return len(p), nil
}

func (t *tailBuf) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := append([]string{}, t.lines...)
	if t.partial != "" {
		lines = append(lines, t.partial)
	}
	if len(lines) > 20 {
		lines = lines[len(lines)-20:]
	}
	return strings.Join(lines, "\n")
}

func dirSize(root string) int64 {
	var n int64
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		n += info.Size()
		return nil
	})
	return n
}
