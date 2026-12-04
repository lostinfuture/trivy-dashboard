package docker

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func hex(c byte) string { return strings.Repeat(string(c), 64) }

func TestClassify(t *testing.T) {
	id := hex('a')
	line := func(typ, action, actor, image string) string {
		return `{"Type":"` + typ + `","Action":"` + action + `","Actor":{"ID":"` + actor + `","Attributes":{"image":"` + image + `"}}}`
	}
	has := func(id string) bool { return id == "sha256:"+hex('b') }
	cases := []struct {
		line  string
		class Class
	}{
		{line("image", "pull", "sha256:"+id, ""), ClassScan},
		{line("image", "load", "sha256:"+id, ""), ClassScan},
		{line("image", "import", "sha256:"+id, ""), ClassScan},
		{line("image", "tag", "sha256:"+id, ""), ClassScan},
		{line("container", "create", "c1", "sha256:"+id), ClassScan},
		{line("container", "create", "c1", "alpine:3"), ClassScan},
		{line("container", "create", "c1", "sha256:"+hex('b')), ClassInventory},
		{line("container", "start", "c1", "sha256:"+id), ClassInventory},
		{line("container", "die", "c1", "sha256:"+id), ClassInventory},
		{line("container", "destroy", "c1", "sha256:"+id), ClassInventory},
		{line("image", "untag", "sha256:"+id, ""), ClassInventory},
		{line("image", "delete", "sha256:"+id, ""), ClassInventory},
		{line("image", "prune", "sha256:"+id, ""), ClassIgnore},
	}
	for _, tc := range cases {
		got := Classify([]byte(tc.line), has)
		if got.Class != tc.class {
			t.Fatalf("%s class %d want %d", tc.line, got.Class, tc.class)
		}
	}
}

func TestBackoff(t *testing.T) {
	if Backoff(1) != time.Second || Backoff(2) != 2*time.Second || Backoff(3) != 4*time.Second {
		t.Fatal(Backoff(1), Backoff(2), Backoff(3))
	}
	if Backoff(7) != 60*time.Second || Backoff(20) != 60*time.Second {
		t.Fatal(Backoff(7), Backoff(20))
	}
}

func TestFollowResyncAndReset(t *testing.T) {
	id := hex('c')
	var opens int
	open := func(ctx context.Context) (io.ReadCloser, error) {
		opens++
		switch opens {
		case 1:
			return io.NopCloser(strings.NewReader(`{"Type":"image","Action":"pull","Actor":{"ID":"sha256:` + id + `"}}` + "\n")), nil
		case 2:
			return nil, io.ErrUnexpectedEOF
		case 3:
			return io.NopCloser(strings.NewReader("")), nil
		default:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	var mu sync.Mutex
	var sleeps []time.Duration
	now := time.Now()
	cur := now
	samples := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Parsed)
	done := make(chan struct{})
	go func() {
		Follow(ctx, open, func(d time.Duration) {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
		}, func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			// The third connection's start sample stays put. The sample after
			// that stream ends is six minutes later, which resets the backoff.
			if opens >= 3 {
				samples++
				if samples >= 2 {
					return now.Add(6 * time.Minute)
				}
			}
			return cur
		}, func(string) bool { return false }, out)
		close(done)
	}()
	var got []Parsed
	timeout := time.After(2 * time.Second)
	for len(got) < 2 {
		select {
		case ev := <-out:
			got = append(got, ev)
		case <-timeout:
			t.Fatal("timeout", got, opens)
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
	}
	cancel()
	if got[0].Class != ClassScan || got[0].ImageID != "sha256:"+id {
		t.Fatalf("first %+v", got[0])
	}
	if got[1].Class != ClassResync {
		t.Fatalf("second %+v", got[1])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sleeps) < 3 || sleeps[0] != time.Second || sleeps[len(sleeps)-1] != time.Second {
		t.Fatalf("sleeps %v", sleeps)
	}
}
