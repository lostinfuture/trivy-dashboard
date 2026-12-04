package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const stdioRespCap = 8 << 20

// DefaultMCPURL turns a listen address into a loopback MCP URL.
func DefaultMCPURL(listen string) string {
	if listen == "" {
		return "http://127.0.0.1:9093"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://127.0.0.1:9093"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// RunStdio copies JSON-RPC lines from in to POST url/mcp and writes responses to out.
func RunStdio(ctx context.Context, in io.Reader, out, errOut io.Writer, baseURL string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	client := &http.Client{Timeout: 30 * time.Second}
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/mcp", bytes.NewReader(line))
		if err != nil {
			writeBridgeErr(out, line, err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			writeBridgeErr(out, line, err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, stdioRespCap+1))
		resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted {
			continue
		}
		if len(body) > stdioRespCap {
			writeBridgeErr(out, line, errors.New("response exceeds 8 MiB"))
			continue
		}
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge {
			wrote, werr := forwardRPC(out, body)
			if werr != nil {
				return werr
			}
			if wrote {
				continue
			}
			writeBridgeErr(out, line, statusErr(resp.StatusCode))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			writeBridgeErr(out, line, statusErr(resp.StatusCode))
			continue
		}
		var buf bytes.Buffer
		if json.Compact(&buf, body) != nil {
			buf.Write(bytes.TrimSpace(body))
		}
		buf.WriteByte('\n')
		if _, err := out.Write(buf.Bytes()); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		_, _ = io.WriteString(errOut, err.Error()+"\n")
	}
	return nil
}

type statusErr int

func (s statusErr) Error() string { return http.StatusText(int(s)) }

func forwardRPC(out io.Writer, body []byte) (bool, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || !json.Valid(body) {
		return false, nil
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(body, &probe) != nil {
		return false, nil
	}
	if _, ok := probe["jsonrpc"]; !ok {
		return false, nil
	}
	var buf bytes.Buffer
	if json.Compact(&buf, body) != nil {
		return false, nil
	}
	buf.WriteByte('\n')
	_, err := out.Write(buf.Bytes())
	return err == nil, err
}

func writeBridgeErr(out io.Writer, line []byte, err error) {
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(line, &probe) != nil || len(probe.ID) == 0 || string(probe.ID) == "null" {
		return
	}
	env := map[string]any{
		"jsonrpc": "2.0",
		"id":      probe.ID,
		"error":   map[string]any{"code": -32000, "message": err.Error()},
	}
	b, _ := json.Marshal(env)
	b = append(b, '\n')
	_, _ = out.Write(b)
}
