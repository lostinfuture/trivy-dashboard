package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

const sbomCap = 16 << 20

// SBOMPackage is one CycloneDX component kept for inventory search.
type SBOMPackage struct {
	Name    string
	Version string
	PkgType string
	SrcName string
	PkgPath string
	PURL    string
	OS      bool
}

type cachedSBOM struct {
	at   time.Time
	pkgs []SBOMPackage
}

type sbomIndex struct {
	mu sync.Mutex
	m  map[string]cachedSBOM
}

func parseSBOM(raw []byte) ([]SBOMPackage, error) {
	var doc struct {
		Components []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			Version    string `json:"version"`
			PURL       string `json:"purl"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []SBOMPackage
	for _, c := range doc.Components {
		osLike := c.Type == "operating-system" || c.Type == "container"
		pkgType, src, path := "", "", ""
		for _, p := range c.Properties {
			switch p.Name {
			case "aquasecurity:trivy:PkgType":
				pkgType = p.Value
			case "aquasecurity:trivy:SrcName":
				src = p.Value
			case "aquasecurity:trivy:FilePath":
				path = p.Value
			}
		}
		item := SBOMPackage{
			Name: CleanToken(c.Name), Version: CleanToken(c.Version), PkgType: CleanToken(pkgType),
			SrcName: CleanToken(src), PkgPath: CleanPath(path), PURL: CleanToken(c.PURL), OS: osLike,
		}
		key := item.Name + "\x00" + item.Version + "\x00" + item.PkgType + "\x00" + item.PkgPath
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out, nil
}

func (s *Service) loadSBOM(all, want []ImageView) (map[string][]SBOMPackage, []string) {
	s.sbom.mu.Lock()
	defer s.sbom.mu.Unlock()
	if s.sbom.m == nil {
		s.sbom.m = map[string]cachedSBOM{}
	}
	keep := map[string]bool{}
	for _, img := range all {
		keep[img.Hex] = true
	}
	var warnings []string
	missing, limited := false, false
	out := map[string][]SBOMPackage{}
	for _, img := range want {
		if img.SBOM == nil {
			missing = true
			continue
		}
		if hit, ok := s.sbom.m[img.Hex]; ok && hit.at.Equal(img.SBOM.At) {
			out[img.Hex] = hit.pkgs
			continue
		}
		raw, err := s.B.SBOM(img.Hex, sbomCap)
		if err != nil {
			if errors.Is(err, store.ErrTooLarge) {
				limited = true
			} else {
				missing = true
			}
			continue
		}
		pkgs, err := parseSBOM(raw)
		if err != nil {
			missing = true
			continue
		}
		s.sbom.m[img.Hex] = cachedSBOM{at: img.SBOM.At, pkgs: pkgs}
		out[img.Hex] = pkgs
	}
	for hex := range s.sbom.m {
		if !keep[hex] {
			delete(s.sbom.m, hex)
		}
	}
	if missing {
		warnings = append(warnings, "sbom_missing")
	}
	if limited {
		warnings = append(warnings, "sbom_limit_exceeded")
	}
	return out, warnings
}

func vulnJoin(fs []trivy.Finding) map[string]struct {
	total, fixable int
	sev            string
} {
	out := map[string]struct {
		total, fixable int
		sev            string
	}{}
	for _, f := range fs {
		k := f.PkgName + "\x00" + f.InstalledVersion
		row := out[k]
		row.total++
		if f.Fixable() {
			row.fixable++
		}
		if row.sev == "" || sevRank(f.Severity) < sevRank(row.sev) {
			row.sev = f.Severity
		}
		out[k] = row
	}
	return out
}

func sevRank(s string) int {
	switch strings.ToUpper(s) {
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
