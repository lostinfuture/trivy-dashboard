package logx

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	stdout := capture(t, func() {
		Info("tvd", "loaded",
			"privatekey", "hidden-private",
			"private_key", "hidden-private-2",
			"preshared", "hidden-psk",
			"psk", "hidden-short",
			"password", "hidden-pass",
			"token", "hidden-token",
			"image", "alpine:3.24",
		)
	})
	for _, leak := range []string{"hidden-private", "hidden-private-2", "hidden-psk", "hidden-short", "hidden-pass", "hidden-token"} {
		if strings.Contains(stdout, leak) {
			t.Fatalf("log leaked %q in %s", leak, stdout)
		}
	}
	if !strings.Contains(stdout, "image=alpine:3.24") {
		t.Fatal(stdout)
	}
	if strings.Count(stdout, "[redacted]") != 6 {
		t.Fatal(stdout)
	}
}

func TestEscapeQuotes(t *testing.T) {
	stdout := capture(t, func() {
		Warn("tvd", "has space", "note", `say "hi"`)
	})
	if !strings.Contains(stdout, `msg="has space"`) || !strings.Contains(stdout, "note=\"say 'hi'\"") {
		t.Fatal(stdout)
	}
}

func TestDebugGated(t *testing.T) {
	SetLevel("info")
	stdout := capture(t, func() {
		Debug("proxy", "allowed", "path", "/_ping")
	})
	if stdout != "" {
		t.Fatal(stdout)
	}
	SetLevel("debug")
	stdout = capture(t, func() {
		Debug("proxy", "allowed", "path", "/_ping")
	})
	if !strings.Contains(stdout, "level=debug") || !strings.Contains(stdout, "path=/_ping") {
		t.Fatal(stdout)
	}
	SetLevel("info")
}

func TestChildLines(t *testing.T) {
	stdout := capture(t, func() {
		Error("tvd", "failed", "image", "abc")
		Child("trivy", "hello \"there\"")
	})
	if !strings.Contains(stdout, "level=error") || !strings.Contains(stdout, "image=abc") {
		t.Fatal(stdout)
	}
	if !strings.Contains(stdout, `msg="hello 'there'"`) {
		t.Fatal(stdout)
	}
}

func capture(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	Capture(&buf, fn)
	return buf.String()
}
