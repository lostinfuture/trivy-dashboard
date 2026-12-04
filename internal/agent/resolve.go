package agent

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const goneKeep = 7 * 24 * time.Hour

func visible(img ImageView, now time.Time) bool {
	if img.GoneAt == nil {
		return true
	}
	return now.Sub(*img.GoneAt) <= goneKeep
}

// Resolve picks one image using container, tag, then digest precedence.
func Resolve(images []ImageView, target string, now time.Time) (ImageView, *Error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return ImageView{}, errCode(400, "invalid_parameter", "target is empty")
	}
	var pool []ImageView
	for _, img := range images {
		if visible(img, now) {
			pool = append(pool, img)
		}
	}
	if name, ok := strings.CutPrefix(target, "container:"); ok {
		return one(matchContainer(pool, name), target)
	}
	if got := matchContainer(pool, target); len(got) == 1 {
		return got[0], nil
	} else if len(got) > 1 {
		return ImageView{}, ambiguous(target, got)
	}
	if got := matchTag(pool, target); len(got) == 1 {
		return got[0], nil
	} else if len(got) > 1 {
		return ImageView{}, ambiguous(target, got)
	}
	hex := strings.TrimPrefix(target, "sha256:")
	if strings.HasPrefix(target, "sha256:") || isHexPrefix(hex) {
		if !isHexPrefix(hex) && len(hex) != 64 {
			return ImageView{}, errCode(404, "not_found", "target "+quote(target)+" was not found")
		}
		if len(hex) == 64 && isHexPrefix(hex) {
			for _, img := range pool {
				if img.Hex == hex {
					return img, nil
				}
			}
			return ImageView{}, errCode(404, "not_found", "target "+quote(target)+" was not found")
		}
		if isHexPrefix(hex) && len(hex) < 64 {
			var got []ImageView
			for _, img := range pool {
				if strings.HasPrefix(img.Hex, hex) {
					got = append(got, img)
				}
			}
			return one(got, target)
		}
	}
	return ImageView{}, errCode(404, "not_found", "target "+quote(target)+" was not found")
}

func matchContainer(images []ImageView, name string) []ImageView {
	var got []ImageView
	for _, img := range images {
		for _, c := range img.Containers {
			if c.Name == name {
				got = append(got, img)
				break
			}
		}
	}
	return got
}

func matchTag(images []ImageView, tag string) []ImageView {
	var got []ImageView
	for _, img := range images {
		for _, t := range img.Tags {
			if t == tag {
				got = append(got, img)
				break
			}
		}
	}
	return got
}

func one(got []ImageView, target string) (ImageView, *Error) {
	switch len(got) {
	case 0:
		return ImageView{}, errCode(404, "not_found", "target "+quote(target)+" was not found")
	case 1:
		return got[0], nil
	default:
		return ImageView{}, ambiguous(target, got)
	}
}

func ambiguous(target string, got []ImageView) *Error {
	sort.Slice(got, func(i, j int) bool {
		if got[i].InUse != got[j].InUse {
			return got[i].InUse
		}
		if got[i].Gone != got[j].Gone {
			return !got[i].Gone
		}
		return got[i].Hex < got[j].Hex
	})
	n := len(got)
	if len(got) > 10 {
		got = append([]ImageView(nil), got[:10]...)
	}
	cands := make([]Candidate, 0, len(got))
	for _, img := range got {
		names := make([]string, 0, len(img.Containers))
		for _, c := range img.Containers {
			names = append(names, CleanToken(c.Name))
		}
		cands = append(cands, Candidate{
			Hex: img.Hex, ShortID: ShortID(img.Hex), Tags: tokens(img.Tags), Containers: names, Gone: img.Gone,
		})
	}
	return &Error{Status: 409, API: APIError{
		Code: "ambiguous_target", Message: fmt.Sprintf("target %s matches %d images", quote(target), n),
		Candidates: cands,
	}}
}

func quote(s string) string { return `"` + s + `"` }
