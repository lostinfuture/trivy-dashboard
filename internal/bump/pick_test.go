package bump

import (
	"testing"
	"time"
)

func TestPick(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	old := now.Add(-8 * 24 * time.Hour)
	young := now.Add(-2 * 24 * time.Hour)
	rels := []Release{
		{TagName: "v0.75.1", Immutable: true, PublishedAt: now.Add(-24 * time.Hour)},
		{TagName: "v0.76.2", Immutable: true, PublishedAt: old.Add(-24 * time.Hour)},
		{TagName: "not-a-version", Immutable: true, PublishedAt: old},
		{TagName: "v0.76.3", Immutable: true, PublishedAt: young},
		{TagName: "v0.76.3", Immutable: false, PublishedAt: old},
		{TagName: "v0.76.4-rc1", Prerelease: true, Immutable: true, PublishedAt: old},
		{TagName: "v0.77.0", Draft: true, Immutable: true, PublishedAt: old},
	}
	d, err := Pick(rels, "0.76.2", now)
	if err != nil || d.Action != "stop" {
		t.Fatalf("%+v %v", d, err)
	}
	rels = append(rels, Release{TagName: "v0.76.5", Immutable: true, PublishedAt: old})
	d, err = Pick(rels, "0.76.2", now)
	if err != nil || d.Action != "bump" || d.Version != "0.76.5" || d.Major {
		t.Fatalf("%+v %v", d, err)
	}
	rels = append(rels, Release{TagName: "v1.0.0", Immutable: true, PublishedAt: old})
	d, err = Pick(rels, "0.76.2", now)
	if err != nil || d.Action != "bump-issue" || !d.Major || d.Version != "0.76.5" || d.MajorVersion != "1.0.0" {
		t.Fatalf("%+v %v", d, err)
	}
	onlyMajor := []Release{{TagName: "v1.0.0", Immutable: true, PublishedAt: old}}
	d, err = Pick(onlyMajor, "0.76.2", now)
	if err != nil || d.Action != "issue" || d.Version != "" || d.MajorVersion != "1.0.0" {
		t.Fatalf("%+v %v", d, err)
	}
}
