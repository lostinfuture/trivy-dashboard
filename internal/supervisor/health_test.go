package supervisor

import (
	"testing"
	"time"
)

func healthy(now time.Time) Status {
	return Status{
		At: now, ProxyOKAt: now, DBUpdatedAt: now, DBPresent: true,
		FailedAllStreak: 0, LastCycleImages: 2,
	}
}

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	maxAge := 72 * time.Hour
	if err := Evaluate(healthy(now), now, maxAge); err != nil {
		t.Fatal(err)
	}
	st := healthy(now.Add(-121 * time.Second))
	st.At = now.Add(-121 * time.Second)
	if err := Evaluate(st, now, maxAge); err == nil || !contains(err.Error(), "stale") {
		t.Fatal(err)
	}
	st = healthy(now)
	st.ProxyOKAt = now.Add(-11 * time.Minute)
	if err := Evaluate(st, now, maxAge); err == nil || !contains(err.Error(), "proxy") {
		t.Fatal(err)
	}
	st = healthy(now)
	st.DBPresent = false
	if err := Evaluate(st, now, maxAge); err == nil || !contains(err.Error(), "database") {
		t.Fatal(err)
	}
	st = healthy(now)
	st.DBUpdatedAt = now.Add(-73 * time.Hour)
	if err := Evaluate(st, now, maxAge); err == nil {
		t.Fatal("old db")
	}
	st = healthy(now)
	st.FailedAllStreak = 2
	if err := Evaluate(st, now, maxAge); err == nil || !contains(err.Error(), "failed") {
		t.Fatal(err)
	}
	st = healthy(now)
	st.LastCycleImages = 0
	st.FailedAllStreak = 0
	if err := Evaluate(st, now, maxAge); err != nil {
		t.Fatal(err)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || (len(s) > 0 && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()))
}
