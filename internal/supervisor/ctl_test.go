package supervisor

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCtl(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ctl.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- ServeCtl(ctx, path, func(wait bool) (int, func() (int, int)) {
			if !wait {
				return 2, nil
			}
			return 1, func() (int, int) { return 0, 3 }
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	fmtStr(t, conn, "scan\n", "position=2\n")
	conn.Close()
	conn, err = net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	fmtStr(t, conn, "scan-wait\n", "position=1\nfailed=0 total=3\n")
	conn.Close()
	cancel()
}

func fmtStr(t *testing.T, conn net.Conn, send, want string) {
	t.Helper()
	if _, err := conn.Write([]byte(send)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReader(conn)
	got := ""
	for len(got) < len(want) {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err, got)
		}
		got += line
	}
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
