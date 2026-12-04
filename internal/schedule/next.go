// Package schedule computes the next daily scan time.
package schedule

import (
	"strconv"
	"time"
)

// Next returns the next instant the clock matches hhmm in loc.
// A time that does not exist on a spring-forward day runs at the first valid minute after it.
// A time that happens twice on a fall-back day runs once, at the earlier instant.
func Next(now time.Time, hhmm string, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	hour, min := 5, 15
	if len(hhmm) == 5 && hhmm[2] == ':' {
		if h, err := strconv.Atoi(hhmm[:2]); err == nil {
			hour = h
		}
		if m, err := strconv.Atoi(hhmm[3:]); err == nil {
			min = m
		}
	}
	for day := 0; day < 4; day++ {
		y, m, d := now.AddDate(0, 0, day).Date()
		if occ := occurrences(y, m, d, hour, min, loc); len(occ) > 0 {
			if occ[0].After(now) {
				return occ[0]
			}
			continue
		}
		if t := firstValidAtOrAfter(y, m, d, hour, min, loc); !t.IsZero() && t.After(now) {
			return t
		}
	}
	return now.Add(24 * time.Hour)
}

func occurrences(y int, m time.Month, d, hour, min int, loc *time.Location) []time.Time {
	start := time.Date(y, m, d, 12, 0, 0, 0, loc).Add(-18 * time.Hour)
	var out []time.Time
	for i := 0; i < 36*60; i++ {
		t := start.Add(time.Duration(i) * time.Minute)
		lt := t.In(loc)
		if lt.Year() != y || lt.Month() != m || lt.Day() != d || lt.Hour() != hour || lt.Minute() != min || lt.Second() != 0 {
			continue
		}
		if len(out) == 0 || !out[len(out)-1].Equal(lt) {
			out = append(out, lt)
		}
	}
	return out
}

func firstValidAtOrAfter(y int, m time.Month, d, hour, min int, loc *time.Location) time.Time {
	start := time.Date(y, m, d, 12, 0, 0, 0, loc).Add(-18 * time.Hour)
	want := hour*60 + min
	var best time.Time
	for i := 0; i < 36*60; i++ {
		t := start.Add(time.Duration(i) * time.Minute)
		lt := t.In(loc)
		if lt.Year() != y || lt.Month() != m || lt.Day() != d {
			continue
		}
		if lt.Hour()*60+lt.Minute() < want {
			continue
		}
		if best.IsZero() || lt.Before(best) {
			best = lt
		}
	}
	return best
}
