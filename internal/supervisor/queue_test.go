package supervisor

import "testing"

func TestQueuePriorityDedupAndDrop(t *testing.T) {
	q := &Queue{}
	if !q.EnqueueCycle([]string{"a", "b"}) {
		t.Fatal("cycle")
	}
	if q.EnqueueCycle([]string{"c"}) {
		t.Fatal("second cycle")
	}
	q.Push(Item{ID: "a", Pri: priManual, Reason: "manual", Regen: true})
	q.Push(Item{ID: "d", Pri: priEvent, Reason: "event"})
	if q.Progress().Schedule != 2 {
		t.Fatal(q.Progress().Schedule)
	}
	if q.Position("a") != 1 || q.Position("d") != 2 {
		t.Fatalf("pos a %d d %d", q.Position("a"), q.Position("d"))
	}
	first, ok := q.Next()
	if !ok || first.ID != "a" || first.Pri != priManual || !first.Regen || !first.Cycle {
		t.Fatalf("manual %+v", first)
	}
	q.Done()
	if q.Progress().Done != 1 {
		t.Fatal(q.Progress().Done)
	}
	second, _ := q.Next()
	if second.ID != "d" || second.Reason != "event" {
		t.Fatalf("event %+v", second)
	}
	q.Done()
	q.DropGone(map[string]bool{"b": false})
	if _, ok := q.Next(); ok {
		t.Fatal("gone item remained")
	}
	if !q.Busy("cycle") {
		t.Fatal("cycle flag")
	}
	q.EndCycle()
	if q.Busy("cycle") {
		t.Fatal("ended")
	}
	q.SetRefresh(true)
	if !q.Busy("refresh") || !q.Progress().Refresh {
		t.Fatal("refresh")
	}
}
