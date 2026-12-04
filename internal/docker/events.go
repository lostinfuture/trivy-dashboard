package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"
)

// Class is what the supervisor should do with one Docker event.
type Class int

const (
	ClassIgnore Class = iota
	ClassScan
	ClassInventory
	ClassResync
)

// Parsed is one classified event.
type Parsed struct {
	Class   Class
	Action  string
	ImageID string
}

// Backoff is the reconnect delay for a failure streak starting at 1.
// It doubles from 1s and caps at 60s.
func Backoff(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := time.Second
	for i := 1; i < streak; i++ {
		d *= 2
		if d >= 60*time.Second {
			return 60 * time.Second
		}
	}
	return d
}

// Classify reads one Docker event JSON line.
// create is a scan only when hasResult reports no stored result for the image.
func Classify(line []byte, hasResult func(imageID string) bool) Parsed {
	var ev struct {
		Type   string `json:"Type"`
		Action string `json:"Action"`
		Actor  struct {
			ID         string            `json:"ID"`
			Attributes map[string]string `json:"Attributes"`
		} `json:"Actor"`
	}
	if err := json.Unmarshal(line, &ev); err != nil {
		return Parsed{Class: ClassIgnore}
	}
	action := ev.Action
	id := imageIDFrom(ev.Type, ev.Actor.ID, ev.Actor.Attributes)
	switch action {
	case "pull", "load", "import", "tag":
		return Parsed{Class: ClassScan, Action: action, ImageID: id}
	case "create":
		// A tag in Actor.Attributes["image"] does not normalize to a digest.
		// Treat that create as a scan trigger. An image that already has a
		// report stays inventory-only.
		if id == "" || hasResult == nil || !hasResult(id) {
			return Parsed{Class: ClassScan, Action: action, ImageID: id}
		}
		return Parsed{Class: ClassInventory, Action: action, ImageID: id}
	case "start", "die", "destroy", "untag", "delete":
		return Parsed{Class: ClassInventory, Action: action, ImageID: id}
	default:
		return Parsed{Class: ClassIgnore, Action: action, ImageID: id}
	}
}

func imageIDFrom(typ, actorID string, attr map[string]string) string {
	if typ == "image" {
		return normalizeID(actorID)
	}
	if attr != nil {
		if id := normalizeID(attr["imageID"]); id != "" {
			return id
		}
		if id := normalizeID(attr["image"]); id != "" {
			return id
		}
	}
	return ""
}

func normalizeID(v string) string {
	v = strings.TrimPrefix(v, "sha256:")
	if len(v) != 64 {
		return ""
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return "sha256:" + v
}

// Follow reads the event stream, reconnects with backoff, and emits one Resync
// after each reconnect. sleep is injected. A connection that lasts connectedFor
// at least 5 minutes resets the backoff. The clock is time.Now unless now is set.
func Follow(ctx context.Context, open func(context.Context) (io.ReadCloser, error), sleep func(time.Duration), now func() time.Time, hasResult func(string) bool, out chan<- Parsed) {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	streak := 0
	connected := false
	for {
		if ctx.Err() != nil {
			return
		}
		rc, err := open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			streak++
			sleep(Backoff(streak))
			continue
		}
		start := now()
		if connected {
			select {
			case <-ctx.Done():
				rc.Close()
				return
			case out <- Parsed{Class: ClassResync, Action: "resync"}:
			}
		}
		connected = true
		readEvents(ctx, rc, hasResult, out)
		rc.Close()
		if ctx.Err() != nil {
			return
		}
		if now().Sub(start) >= 5*time.Minute {
			streak = 0
		}
		streak++
		sleep(Backoff(streak))
	}
}

func readEvents(ctx context.Context, rc io.Reader, hasResult func(string) bool, out chan<- Parsed) {
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		ev := Classify(sc.Bytes(), hasResult)
		if ev.Class == ClassIgnore {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case out <- ev:
		}
	}
}
