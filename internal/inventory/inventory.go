// Package inventory diffs Docker images and containers into scan targets.
package inventory

import (
	"path"
	"sort"
	"strings"
	"time"

	"trivy-dashboard/internal/docker"
)

// PrevImage is the previous inventory row.
type PrevImage struct {
	ID   string
	Tags []string
}

// Use is a container that references an image.
type Use struct {
	Name  string
	State string
}

// Image is one image kept by the diff.
type Image struct {
	ID          string
	Hex         string
	Tags        []string
	RepoDigests []string
	Size        int64
	Created     time.Time
	Untagged    bool
}

// Result is one inventory diff.
type Result struct {
	Scan           []string
	New            []string
	Gone           []string
	InUse          map[string][]Use
	PreviousForTag map[string]map[string]string
	Kept           []Image
}

// Diff compares the previous inventory with the current lists.
// Scan and New hold 64-hex IDs with no sha256: prefix.
// An excluded tag is still scanned when a container uses the image.
// Dangling images are skipped unless includeUntagged is set, except when a container uses them.
func Diff(prev []PrevImage, images []docker.Image, containers []docker.Container, excludes []string, includeUntagged bool) Result {
	prevByID := map[string]PrevImage{}
	tagOwner := map[string]string{}
	for _, p := range prev {
		id := canon(p.ID)
		if id == "" {
			continue
		}
		p.ID = id
		prevByID[id] = p
		for _, tag := range realTags(p.Tags) {
			tagOwner[tag] = id
		}
	}
	inUse := map[string][]Use{}
	for _, c := range containers {
		id := canon(c.ImageID)
		if id == "" {
			continue
		}
		name := containerName(c.Names)
		inUse[id] = append(inUse[id], Use{Name: name, State: c.State})
	}
	var res Result
	res.InUse = inUse
	res.PreviousForTag = map[string]map[string]string{}
	seen := map[string]bool{}
	for _, img := range images {
		id := canon(img.ID)
		if id == "" {
			continue
		}
		seen[id] = true
		tags := realTags(img.RepoTags)
		untagged := len(tags) == 0
		used := len(inUse[id]) > 0
		if untagged && !used && !includeUntagged {
			continue
		}
		if !untagged && !used && excluded(tags, excludes) {
			continue
		}
		row := Image{
			ID: id, Hex: strings.TrimPrefix(id, "sha256:"), Tags: tags,
			RepoDigests: append([]string(nil), img.RepoDigests...),
			Size:        img.Size, Created: time.Unix(img.Created, 0).UTC(), Untagged: untagged,
		}
		res.Kept = append(res.Kept, row)
		res.Scan = append(res.Scan, row.Hex)
		if _, ok := prevByID[id]; !ok {
			res.New = append(res.New, row.Hex)
		}
		for _, tag := range tags {
			if old, ok := tagOwner[tag]; ok && old != id {
				if res.PreviousForTag[id] == nil {
					res.PreviousForTag[id] = map[string]string{}
				}
				res.PreviousForTag[id][tag] = old
			}
		}
	}
	for id := range prevByID {
		if !seen[id] {
			res.Gone = append(res.Gone, id)
		}
	}
	sort.Strings(res.Scan)
	sort.Strings(res.New)
	sort.Strings(res.Gone)
	sort.Slice(res.Kept, func(i, j int) bool { return res.Kept[i].ID < res.Kept[j].ID })
	return res
}

func canon(id string) string {
	hex := strings.TrimPrefix(id, "sha256:")
	if len(hex) != 64 {
		return ""
	}
	for _, c := range hex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return "sha256:" + hex
}

func realTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if t == "" || t == "<none>:<none>" {
			continue
		}
		out = append(out, t)
	}
	return out
}

func containerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}

func excluded(tags, patterns []string) bool {
	if len(patterns) == 0 || len(tags) == 0 {
		return false
	}
	for _, tag := range tags {
		ok := false
		for _, p := range patterns {
			match, err := path.Match(p, tag)
			if err == nil && match {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
