package store

import (
	"sort"

	"trivy-dashboard/internal/trivy"
)

type ident struct {
	vuln, pkg, inst, key string
}

func idOf(f trivy.Finding) ident {
	return ident{f.VulnerabilityID, f.PkgName, f.InstalledVersion, f.Key}
}

// DiffFindings returns findings present only in cur (new) and only in prev (fixed).
func DiffFindings(prev, cur []trivy.Finding) (newer, fixed []trivy.Finding) {
	pm := map[ident]trivy.Finding{}
	cm := map[ident]trivy.Finding{}
	for _, f := range prev {
		pm[idOf(f)] = f
	}
	for _, f := range cur {
		cm[idOf(f)] = f
	}
	for k, f := range cm {
		if _, ok := pm[k]; !ok {
			newer = append(newer, f)
		}
	}
	for k, f := range pm {
		if _, ok := cm[k]; !ok {
			fixed = append(fixed, f)
		}
	}
	sortFindings(newer)
	sortFindings(fixed)
	return newer, fixed
}

func sortFindings(fs []trivy.Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].VulnerabilityID != fs[j].VulnerabilityID {
			return fs[i].VulnerabilityID < fs[j].VulnerabilityID
		}
		return fs[i].PkgName < fs[j].PkgName
	})
}

// Items converts findings into the changes.jsonl shape.
func Items(fs []trivy.Finding) []ChangeItem {
	out := make([]ChangeItem, 0, len(fs))
	for _, f := range fs {
		out = append(out, ChangeItem{
			Vuln: f.VulnerabilityID, Pkg: f.PkgName, Installed: f.InstalledVersion,
			Fixed: f.FixedVersion, Severity: f.Severity,
		})
	}
	return out
}
