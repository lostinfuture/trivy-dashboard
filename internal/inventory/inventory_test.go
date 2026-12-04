package inventory

import (
	"regexp"
	"testing"

	"trivy-dashboard/internal/docker"
)

func hid(c byte) string { return stringsRepeat(c, 64) }

func stringsRepeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func TestDiff(t *testing.T) {
	a, b := hid('a'), hid('b')
	prev := []PrevImage{{ID: "sha256:" + a, Tags: []string{"plexinc/pms-docker:latest"}}}
	images := []docker.Image{{
		ID: "sha256:" + a, RepoTags: []string{"plexinc/pms-docker:edge"},
	}}
	got := Diff(prev, images, nil, nil, false)
	if len(got.New) != 0 {
		t.Fatalf("retag counted as new: %+v", got.New)
	}
	if len(got.Scan) != 1 || got.Scan[0] != a {
		t.Fatalf("scan %+v", got.Scan)
	}

	images = []docker.Image{{ID: "sha256:" + b, RepoTags: []string{"plexinc/pms-docker:latest"}}}
	got = Diff(prev, images, nil, nil, false)
	if len(got.New) != 1 || got.New[0] != b {
		t.Fatalf("new %+v", got.New)
	}
	if got.PreviousForTag["sha256:"+b]["plexinc/pms-docker:latest"] != "sha256:"+a {
		t.Fatalf("previous %+v", got.PreviousForTag)
	}
	if len(got.Gone) != 1 || got.Gone[0] != "sha256:"+a {
		t.Fatalf("gone %+v", got.Gone)
	}

	images = []docker.Image{{ID: "sha256:" + a, RepoTags: []string{"golang:1.27-bookworm"}}}
	got = Diff(nil, images, nil, []string{"golang:*"}, false)
	if len(got.Kept) != 0 {
		t.Fatal("excluded image kept")
	}
	cons := []docker.Container{{Names: []string{"/builder"}, ImageID: "sha256:" + a, State: "running"}}
	got = Diff(nil, images, cons, []string{"golang:*"}, false)
	if len(got.Scan) != 1 || len(got.InUse["sha256:"+a]) != 1 || got.InUse["sha256:"+a][0].Name != "builder" {
		t.Fatalf("in use excluded %+v", got)
	}

	dangling := []docker.Image{{ID: "sha256:" + b, RepoTags: nil}}
	got = Diff(nil, dangling, nil, nil, false)
	if len(got.Kept) != 0 {
		t.Fatal("dangling kept")
	}
	dangling[0].RepoTags = []string{"<none>:<none>"}
	got = Diff(nil, dangling, nil, nil, false)
	if len(got.Kept) != 0 {
		t.Fatal("none kept")
	}
	got = Diff(nil, dangling, nil, nil, true)
	if len(got.Scan) != 1 || !got.Kept[0].Untagged {
		t.Fatal("include untagged")
	}
	got = Diff(nil, dangling, []docker.Container{{Names: []string{"/x"}, ImageID: "sha256:" + b, State: "exited"}}, nil, false)
	if len(got.Scan) != 1 || !got.Kept[0].Untagged {
		t.Fatal("untagged in use dropped")
	}

	re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, id := range append(append([]string{}, got.Scan...), got.New...) {
		if !re.MatchString(id) || len(id) != 64 {
			t.Fatalf("bad target %s", id)
		}
	}
}
