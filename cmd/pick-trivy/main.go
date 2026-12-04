// Command pick-trivy reads GitHub release JSON on stdin and prints a bump decision.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"trivy-dashboard/internal/bump"
)

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Immutable   bool      `json:"immutable"`
	PublishedAt time.Time `json:"published_at"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pick-trivy <current>")
		os.Exit(2)
	}
	var rels []ghRelease
	if err := json.NewDecoder(os.Stdin).Decode(&rels); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	in := make([]bump.Release, 0, len(rels))
	for _, rel := range rels {
		in = append(in, bump.Release{
			TagName: rel.TagName, Draft: rel.Draft, Prerelease: rel.Prerelease,
			Immutable: rel.Immutable, PublishedAt: rel.PublishedAt,
		})
	}
	d, err := bump.Pick(in, os.Args[1], time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	fmt.Printf("action=%s\nversion=%s\nmajor=%s\n", d.Action, d.Version, d.MajorVersion)
}
