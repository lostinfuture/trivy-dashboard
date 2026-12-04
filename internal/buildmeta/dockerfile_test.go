package buildmeta

import (
	"os"
	"strings"
	"testing"
)

func TestTrivyVersionAppearsOnce(t *testing.T) {
	b, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	ver := ""
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "ARG TRIVY_VERSION=") {
			ver = strings.TrimPrefix(line, "ARG TRIVY_VERSION=")
		}
	}
	if ver == "" {
		t.Fatal("missing ARG TRIVY_VERSION")
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, ver) {
			n++
			if !strings.Contains(line, "ARG TRIVY_VERSION="+ver) {
				t.Fatalf("version outside the ARG: %s", line)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%s appears %d times", ver, n)
	}
}
