package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
)

// ScanFunc queues a cycle. When wait is set it returns a function that blocks
// until that cycle ends.
type ScanFunc func(wait bool) (pos int, done func() (failed, total int))

// ServeCtl listens on a unix socket for scan and scan-wait.
func ServeCtl(ctx context.Context, path string, scan ScanFunc) error {
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go serveConn(conn, scan)
	}
}

func serveConn(conn net.Conn, scan ScanFunc) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return
	}
	verb := strings.TrimSpace(line)
	wait := verb == "scan-wait"
	if verb != "scan" && !wait {
		fmt.Fprintf(conn, "error=unknown\n")
		return
	}
	pos, done := scan(wait)
	fmt.Fprintf(conn, "position=%d\n", pos)
	if wait && done != nil {
		failed, total := done()
		fmt.Fprintf(conn, "failed=%d total=%d\n", failed, total)
	}
}

func dirOf(path string) string {
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "."
	}
	return path[:i]
}
