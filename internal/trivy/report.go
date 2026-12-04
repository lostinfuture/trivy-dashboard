package trivy

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// ErrSchema is returned when SchemaVersion is not 2.
var ErrSchema = errors.New("unsupported report schema")

// Finding is one vulnerability tvd keeps.
type Finding struct {
	VulnerabilityID  string
	PkgName          string
	PkgPath          string
	InstalledVersion string
	FixedVersion     string
	Status           string
	Severity         string
	Title            string
	Description      string
	PrimaryURL       string
	PublishedDate    string
	Target           string
	Class            string
	Type             string
	Key              string
}

// Result is one Trivy result group.
type Result struct {
	Target          string
	Class           string
	Type            string
	Vulnerabilities []Finding
}

// Report is the subset of a Trivy JSON report tvd reads.
type Report struct {
	SchemaVersion int
	OSFamily      string
	OSName        string
	Results       []Result
}

// Link returns PrimaryURL when it is an https URL, otherwise empty.
func (f Finding) Link() string {
	u, err := url.Parse(f.PrimaryURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return f.PrimaryURL
}

// Fixable reports whether FixedVersion is set.
func (f Finding) Fixable() bool { return f.FixedVersion != "" }

// Parse decodes a Trivy JSON report.
func Parse(data []byte) (*Report, error) {
	var raw struct {
		SchemaVersion int `json:"SchemaVersion"`
		Metadata      struct {
			OS struct {
				Family string `json:"Family"`
				Name   string `json:"Name"`
			} `json:"OS"`
		} `json:"Metadata"`
		Results []struct {
			Target          string          `json:"Target"`
			Class           string          `json:"Class"`
			Type            string          `json:"Type"`
			Vulnerabilities json.RawMessage `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw.SchemaVersion != 2 {
		return nil, ErrSchema
	}
	rep := &Report{SchemaVersion: 2, OSFamily: raw.Metadata.OS.Family, OSName: raw.Metadata.OS.Name}
	for _, rr := range raw.Results {
		group := Result{Target: rr.Target, Class: rr.Class, Type: rr.Type}
		if len(rr.Vulnerabilities) > 0 && string(rr.Vulnerabilities) != "null" {
			var vulns []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				PkgPath          string `json:"PkgPath"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Status           string `json:"Status"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				Description      string `json:"Description"`
				PrimaryURL       string `json:"PrimaryURL"`
				PublishedDate    string `json:"PublishedDate"`
			}
			if err := json.Unmarshal(rr.Vulnerabilities, &vulns); err != nil {
				return nil, err
			}
			for _, v := range vulns {
				f := Finding{
					VulnerabilityID: v.VulnerabilityID, PkgName: v.PkgName, PkgPath: v.PkgPath,
					InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion, Status: v.Status,
					Severity: strings.ToUpper(v.Severity), Title: v.Title, Description: v.Description,
					PrimaryURL: v.PrimaryURL, PublishedDate: v.PublishedDate,
					Target: rr.Target, Class: rr.Class, Type: rr.Type,
					Key: ResultKey(rr.Class, rr.Target),
				}
				group.Vulnerabilities = append(group.Vulnerabilities, f)
			}
		}
		rep.Results = append(rep.Results, group)
	}
	return rep, nil
}

// ResultKey is os-pkgs for OS results and the target path otherwise.
func ResultKey(class, target string) string {
	if class == "os-pkgs" {
		return "os-pkgs"
	}
	return target
}

// Findings flattens every vulnerability in the report.
func (r *Report) Findings() []Finding {
	var out []Finding
	if r == nil {
		return nil
	}
	for _, g := range r.Results {
		out = append(out, g.Vulnerabilities...)
	}
	return out
}

// Counts returns totals and fixable totals keyed by severity.
func (r *Report) Counts() (counts, fixable map[string]int) {
	counts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
	fixable = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
	for _, f := range r.Findings() {
		sev := f.Severity
		if _, ok := counts[sev]; !ok {
			sev = "UNKNOWN"
		}
		counts[sev]++
		if f.Fixable() {
			fixable[sev]++
		}
	}
	return counts, fixable
}

// OSGroupName renders "Debian 12.8 (OS packages)" from Metadata.OS.
func OSGroupName(family, name string) string {
	if family == "" {
		return ""
	}
	label := displayFamily(family)
	if name != "" {
		label += " " + name
	}
	return label + " (OS packages)"
}

// OSLabel renders the state.json os field, "debian 12.8".
func OSLabel(family, name string) string {
	if family == "" {
		return ""
	}
	if name == "" {
		return strings.ToLower(family)
	}
	return strings.ToLower(family) + " " + name
}

func displayFamily(f string) string {
	if f == "" {
		return ""
	}
	return strings.ToUpper(f[:1]) + f[1:]
}
