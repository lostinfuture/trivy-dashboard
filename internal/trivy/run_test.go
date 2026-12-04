package trivy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBin(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "trivy")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestChildEnv(t *testing.T) {
	bin := writeBin(t, "#!/bin/sh\nenv\n")
	data := t.TempDir()
	r := &Runner{
		Bin: bin, DockerHost: "tcp://proxy:2375", TZ: "America/New_York",
		DBRepository: "mirror.example/db", DataDir: data, CacheDir: t.TempDir(),
	}
	os.Setenv("SECRET_LEAK", "nope")
	t.Cleanup(func() { os.Unsetenv("SECRET_LEAK") })
	_, err := r.exec(context.Background(), []string{"image", "--download-db-only"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// The script printed env to stdout, which exec discards. Re-run capturing via a file.
	script := "#!/bin/sh\nenv > \"$1\"\n"
	bin = writeBin(t, script)
	out := filepath.Join(data, "env.out")
	r.Bin = bin
	if _, err := r.exec(context.Background(), []string{out}, time.Minute); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, "SECRET_LEAK") || strings.Contains(text, "nope") {
		t.Fatal(text)
	}
	for _, key := range []string{"HOME=", "TMPDIR=", "DOCKER_HOST=tcp://proxy:2375", "TZ=America/New_York", "PATH=/usr/bin:/bin", "TRIVY_DB_REPOSITORY=mirror.example/db"} {
		if !strings.Contains(text, key) {
			t.Fatalf("missing %s in %s", key, text)
		}
	}
	if strings.Contains(text, "TRIVY_JAVA_DB_REPOSITORY") {
		t.Fatal(text)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line == "" || strings.HasPrefix(line, "PWD=") {
			continue
		}
		n++
	}
	if n != 6 {
		t.Fatalf("env keys %d\n%s", n, text)
	}
}

func TestScanReadsReportBeforeCleanup(t *testing.T) {
	bin := writeBin(t, "#!/bin/sh\nprev=\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--output\" ]; then printf '%s\\n' '{\"SchemaVersion\":2}' > \"$a\"; exit 0; fi\n  prev=$a\ndone\nexit 1\n")
	data := t.TempDir()
	r := &Runner{Bin: bin, DataDir: data, CacheDir: t.TempDir(), TZ: "UTC", DockerHost: "tcp://p:1"}
	b, _, err := r.Scan(context.Background(), strings.Repeat("ab", 32), time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "SchemaVersion") {
		t.Fatalf("%s", b)
	}
}

func TestFailureDoesNotRequireStore(t *testing.T) {
	bin := writeBin(t, "#!/bin/sh\necho boom >&2\nexit 2\n")
	data := t.TempDir()
	r := &Runner{Bin: bin, DataDir: data, CacheDir: t.TempDir(), TZ: "UTC", DockerHost: "tcp://p:1"}
	_, tail, err := r.Scan(context.Background(), strings.Repeat("a", 64), time.Minute, true)
	var ee *ExitError
	if !errorsAs(err, &ee) || ee.Code != 2 {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(tail, "boom") {
		t.Fatal(tail)
	}
}

func TestDeadlineAndStop(t *testing.T) {
	bin := writeBin(t, "#!/bin/sh\ntrap '' TERM\nsleep 30\n")
	data := t.TempDir()
	r := &Runner{Bin: bin, DataDir: data, CacheDir: t.TempDir(), TZ: "UTC", DockerHost: "tcp://p:1", Grace: 200 * time.Millisecond}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := r.exec(ctx, []string{"sleep"}, time.Second)
	if !errorsIs(err, context.DeadlineExceeded) && !errorsIs(err, ErrDeadline) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("stop took too long")
	}
}

func TestOverlap(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	bin := writeBin(t, "#!/bin/sh\necho go\nsleep 30\n")
	data := t.TempDir()
	r := &Runner{Bin: bin, DataDir: data, CacheDir: t.TempDir(), TZ: "UTC", DockerHost: "tcp://p:1", Grace: 200 * time.Millisecond}
	go func() {
		close(started)
		_, _ = r.exec(context.Background(), nil, time.Minute)
		close(release)
	}()
	<-started
	time.Sleep(100 * time.Millisecond)
	_, err := r.exec(context.Background(), nil, time.Minute)
	if !errorsIs(err, ErrOverlap) {
		t.Fatalf("%v", err)
	}
	r.Stop()
	<-release
}

func TestTailLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	for i := 0; i < 30; i++ {
		b.WriteString("echo line" + itoa(i) + " >&2\n")
	}
	b.WriteString("exit 1\n")
	bin := writeBin(t, b.String())
	r := &Runner{Bin: bin, DataDir: t.TempDir(), CacheDir: t.TempDir(), TZ: "UTC", DockerHost: "tcp://p:1"}
	tail, err := r.exec(context.Background(), nil, time.Minute)
	if err == nil {
		t.Fatal("expected exit")
	}
	lines := strings.Split(tail, "\n")
	if len(lines) != 20 {
		t.Fatalf("lines %d %q", len(lines), tail)
	}
	if !strings.Contains(lines[0], "line10") || !strings.Contains(lines[19], "line29") {
		t.Fatal(tail)
	}
}

func errorsIs(err, target error) bool {
	return err == target || (err != nil && target != nil && strings.Contains(err.Error(), target.Error()) && target == ErrOverlap) || (err != nil && target == ErrDeadline && err == ErrDeadline) || (err != nil && target == context.DeadlineExceeded && err == context.DeadlineExceeded)
}

func errorsAs(err error, target **ExitError) bool {
	ee, ok := err.(*ExitError)
	if ok {
		*target = ee
	}
	return ok
}
