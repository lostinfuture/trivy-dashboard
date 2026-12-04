package schedule

import (
	"testing"
	"time"
)

func TestNextOrdinary(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 11, 19, 4, 0, 0, 0, loc)
	got := Next(now, "05:15", loc)
	want := time.Date(2026, 11, 19, 5, 15, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatal(got)
	}
	now = time.Date(2026, 11, 19, 6, 0, 0, 0, loc)
	got = Next(now, "05:15", loc)
	want = time.Date(2026, 11, 20, 5, 15, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatal(got)
	}
}

func TestNextDST(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-08 spring forward: 02:30 does not exist and runs at 03:00.
	now := time.Date(2026, 3, 8, 1, 0, 0, 0, loc)
	got := Next(now, "02:30", loc)
	if got.In(loc).Hour() != 3 || got.In(loc).Minute() != 0 || got.In(loc).Day() != 8 {
		t.Fatalf("spring %s", got.In(loc))
	}
	// 2026-11-01 fall back: 01:30 happens twice and runs once.
	now = time.Date(2026, 11, 1, 0, 30, 0, 0, loc)
	first := Next(now, "01:30", loc)
	if first.In(loc).Hour() != 1 || first.In(loc).Minute() != 30 {
		t.Fatal(first)
	}
	between := first.Add(30 * time.Minute)
	second := Next(between, "01:30", loc)
	if second.In(loc).Day() == 1 && second.In(loc).Hour() == 1 {
		t.Fatalf("ran twice: first %s second %s", first, second)
	}
	if !second.After(first) {
		t.Fatal(second)
	}
}
