// Package bump picks the next pinned Trivy release.
package bump

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Release is the subset of a GitHub release the picker reads.
type Release struct {
	TagName     string
	Draft       bool
	Prerelease  bool
	Immutable   bool
	PublishedAt time.Time
}

// Decision is what the daily bump job should do.
// Version is the highest eligible release in the current major.
// MajorVersion is a newer major, which is reported and not committed.
type Decision struct {
	Version      string
	MajorVersion string
	Major        bool
	Action       string
}

// Pick chooses the highest eligible same-major release and, separately, a newer major.
// A newer major does not block a same-major bump.
func Pick(releases []Release, current string, now time.Time) (Decision, error) {
	cur, err := parse(current)
	if err != nil {
		return Decision{}, err
	}
	var same, major ver
	haveSame, haveMajor := false, false
	for _, rel := range releases {
		if rel.Draft || rel.Prerelease || !rel.Immutable {
			continue
		}
		if now.Sub(rel.PublishedAt) < 7*24*time.Hour {
			continue
		}
		v, err := parse(strings.TrimPrefix(rel.TagName, "v"))
		if err != nil {
			continue
		}
		if v.major == cur.major {
			if !haveSame || v.newer(same) {
				same = v
				haveSame = true
			}
			continue
		}
		if v.major > cur.major && (!haveMajor || v.newer(major)) {
			major = v
			haveMajor = true
		}
	}
	d := Decision{Action: "stop"}
	if haveSame && same.newer(cur) {
		d.Version = same.String()
		d.Action = "bump"
	}
	if haveMajor {
		d.MajorVersion = major.String()
		d.Major = true
		if d.Action == "bump" {
			d.Action = "bump-issue"
		} else {
			d.Action = "issue"
		}
	}
	return d, nil
}

type ver struct{ major, minor, patch int }

func (v ver) String() string {
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
}

func (v ver) newer(o ver) bool {
	if v.major != o.major {
		return v.major > o.major
	}
	if v.minor != o.minor {
		return v.minor > o.minor
	}
	return v.patch > o.patch
}

func parse(s string) (ver, error) {
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return ver{}, fmt.Errorf("semver")
	}
	var v ver
	nums := []*int{&v.major, &v.minor, &v.patch}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return ver{}, fmt.Errorf("semver")
		}
		*nums[i] = n
	}
	return v, nil
}
