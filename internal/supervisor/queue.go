package supervisor

import (
	"sort"
	"sync"
)

const (
	priSchedule = 1
	priEvent    = 2
	priManual   = 3
)

// Item is one queued scan.
type Item struct {
	ID     string
	Pri    int
	Reason string
	Regen  bool
	Cycle  bool
	seq    int
}

// Progress is the queue snapshot the page polls.
type Progress struct {
	Done     int
	Total    int
	Running  string
	Refresh  bool
	Cycle    bool
	Pending  int
	Schedule int
}

// Queue is a single-worker scan queue.
type Queue struct {
	mu        sync.Mutex
	items     []Item
	seq       int
	cycle     bool
	refresh   bool
	scanning  string
	scanCycle bool
	done      int
	total     int
}

// Push adds an item. A duplicate image keeps the higher priority.
func (q *Queue) Push(it Item) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pushLocked(it)
}

func (q *Queue) pushLocked(it Item) {
	for i := range q.items {
		if q.items[i].ID == it.ID {
			if it.Pri > q.items[i].Pri {
				q.items[i].Pri = it.Pri
				q.items[i].Reason = it.Reason
			}
			if it.Regen {
				q.items[i].Regen = true
			}
			if it.Cycle {
				q.items[i].Cycle = true
			}
			return
		}
	}
	q.seq++
	it.seq = q.seq
	q.items = append(q.items, it)
}

// EnqueueCycle queues a full pass. A second call while one is active does nothing.
func (q *Queue) EnqueueCycle(ids []string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.cycle {
		return false
	}
	q.cycle = true
	q.done = 0
	q.total = len(ids)
	for _, id := range ids {
		q.pushLocked(Item{ID: id, Pri: priSchedule, Reason: "schedule", Cycle: true})
	}
	return true
}

// Next removes the highest-priority item.
func (q *Queue) Next() (Item, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return Item{}, false
	}
	sort.SliceStable(q.items, func(i, j int) bool {
		if q.items[i].Pri != q.items[j].Pri {
			return q.items[i].Pri > q.items[j].Pri
		}
		return q.items[i].seq < q.items[j].seq
	})
	it := q.items[0]
	q.items = q.items[1:]
	q.scanning = it.ID
	q.scanCycle = it.Cycle
	return it, true
}

// Done marks the running scan finished. Only scheduled cycle items advance the counter.
func (q *Queue) Done() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.scanning != "" && q.cycle && q.scanCycle {
		q.done++
	}
	q.scanning = ""
	q.scanCycle = false
}

// EndCycle clears the full-cycle flag.
func (q *Queue) EndCycle() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cycle = false
	q.scanning = ""
	q.scanCycle = false
}

// Clear drops queued work after an interrupted cycle.
func (q *Queue) Clear() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = nil
	q.scanning = ""
	q.scanCycle = false
	q.cycle = false
}

// DropGone removes queued images that are no longer scan targets.
func (q *Queue) DropGone(present map[string]bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var keep []Item
	for _, it := range q.items {
		if present[it.ID] || it.Pri == priManual {
			keep = append(keep, it)
		}
	}
	q.items = keep
}

// Position is the 1-based queue index of an image, or 0 when it is not queued.
func (q *Queue) Position(id string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	items := append([]Item(nil), q.items...)
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Pri != items[j].Pri {
			return items[i].Pri > items[j].Pri
		}
		return items[i].seq < items[j].seq
	})
	for i, it := range items {
		if it.ID == id {
			return i + 1
		}
	}
	return 0
}

// Progress returns the current counters.
func (q *Queue) Progress() Progress {
	q.mu.Lock()
	defer q.mu.Unlock()
	sched := 0
	for _, it := range q.items {
		if it.Cycle {
			sched++
		}
	}
	return Progress{
		Done: q.done, Total: q.total, Running: q.scanning,
		Refresh: q.refresh, Cycle: q.cycle, Pending: len(q.items), Schedule: sched,
	}
}

// Busy reports whether a kind of work is queued or running.
func (q *Queue) Busy(kind string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch kind {
	case "cycle":
		return q.cycle
	case "refresh":
		return q.refresh
	case "image":
		return q.scanning != "" || len(q.items) > 0
	default:
		return false
	}
}

// SetRefresh records a database refresh.
func (q *Queue) SetRefresh(on bool) {
	q.mu.Lock()
	q.refresh = on
	q.mu.Unlock()
}

// ImageBusy reports whether id is queued or scanning.
func (q *Queue) ImageBusy(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.scanning == id {
		return true
	}
	for _, it := range q.items {
		if it.ID == id {
			return true
		}
	}
	return false
}

// HasWork reports whether a scan is queued.
func (q *Queue) HasWork() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) > 0 || q.scanning != ""
}
