package store

import (
	"sort"
	"sync"

	"trivy-dashboard/internal/trivy"
)

// CrossRow is one vulnerability grouped across images.
type CrossRow struct {
	VulnID    string
	Severity  string
	Pkg       string
	Installed string
	Fixed     string
	Images    int
	FixImages int
}

// Index holds the current findings for each image.
type Index struct {
	mu      sync.RWMutex
	byImage map[string][]trivy.Finding
}

// NewIndex returns an empty index.
func NewIndex() *Index { return &Index{byImage: map[string][]trivy.Finding{}} }

// Replace swaps one image's findings.
func (x *Index) Replace(id string, fs []trivy.Finding) {
	x.mu.Lock()
	defer x.mu.Unlock()
	cp := append([]trivy.Finding(nil), fs...)
	x.byImage[id] = cp
}

// Load replaces the whole index.
func (x *Index) Load(m map[string][]trivy.Finding) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.byImage = map[string][]trivy.Finding{}
	for id, fs := range m {
		x.byImage[id] = append([]trivy.Finding(nil), fs...)
	}
}

// Delete removes one image from the index.
func (x *Index) Delete(id string) {
	x.mu.Lock()
	delete(x.byImage, id)
	x.mu.Unlock()
}

// Get returns a copy of one image's findings.
func (x *Index) Get(id string) []trivy.Finding {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return append([]trivy.Finding(nil), x.byImage[id]...)
}

// Totals sums findings for the given image IDs.
func (x *Index) Totals(ids []string) (counts, fixable Counts) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	for _, id := range ids {
		for _, f := range x.byImage[id] {
			add(&counts, f.Severity, 1)
			if f.Fixable() {
				add(&fixable, f.Severity, 1)
			}
		}
	}
	return counts, fixable
}

// Cross groups in-use findings by vulnerability and package.
func (x *Index) Cross(inUse map[string]bool) []CrossRow {
	x.mu.RLock()
	defer x.mu.RUnlock()
	type acc struct {
		sev              string
		rank             int
		installed, fixed map[string]int
		images           map[string]struct{}
		fixImages        map[string]struct{}
	}
	groups := map[string]*acc{}
	for id, fs := range x.byImage {
		if inUse != nil && !inUse[id] {
			continue
		}
		seen := map[string]bool{}
		for _, f := range fs {
			k := f.VulnerabilityID + "\x00" + f.PkgName
			g := groups[k]
			if g == nil {
				g = &acc{installed: map[string]int{}, fixed: map[string]int{}, images: map[string]struct{}{}, fixImages: map[string]struct{}{}}
				groups[k] = g
			}
			if rank(f.Severity) < rank(g.sev) || g.sev == "" {
				g.sev = f.Severity
			}
			if !seen[k] {
				g.images[id] = struct{}{}
				seen[k] = true
			}
			g.installed[f.InstalledVersion]++
			g.fixed[f.FixedVersion]++
			if f.FixedVersion != "" {
				g.fixImages[id] = struct{}{}
			}
		}
	}
	var rows []CrossRow
	for k, g := range groups {
		vuln, pkg, _ := stringsCut(k, "\x00")
		row := CrossRow{VulnID: vuln, Severity: g.sev, Pkg: pkg, Images: len(g.images), FixImages: len(g.fixImages)}
		if len(g.installed) == 1 {
			for v := range g.installed {
				row.Installed = v
			}
		} else {
			row.Installed = "Various"
		}
		if len(g.fixed) == 1 {
			for v := range g.fixed {
				if v == "" {
					row.Fixed = "—"
				} else {
					row.Fixed = v
				}
			}
		} else {
			row.Fixed = "Fixed in " + itoa(len(g.fixImages)) + " of " + itoa(len(g.images))
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rank(rows[i].Severity) != rank(rows[j].Severity) {
			return rank(rows[i].Severity) < rank(rows[j].Severity)
		}
		if rows[i].Images != rows[j].Images {
			return rows[i].Images > rows[j].Images
		}
		return rows[i].VulnID < rows[j].VulnID
	})
	return rows
}

func add(c *Counts, sev string, n int) {
	switch sev {
	case "CRITICAL":
		c.Critical += n
	case "HIGH":
		c.High += n
	case "MEDIUM":
		c.Medium += n
	case "LOW":
		c.Low += n
	default:
		c.Unknown += n
	}
}

func rank(sev string) int {
	switch sev {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func stringsCut(s, sep string) (string, string, bool) {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
