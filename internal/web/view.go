package web

import (
	"bytes"
	"embed"
	"html/template"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

//go:embed layout.html overview.html image.html vuln.html changes.html page.css script.js
var assets embed.FS

// Snapshot is the read model for one request.
type Snapshot struct {
	Token         string
	HostLabel     string
	Now           time.Time
	Loc           *time.Location
	Trivy         string
	DBUpdated     time.Time
	DBMaxAge      time.Duration
	RefreshError  string
	DockerOK      bool
	LastScan      time.Time
	LastScanCount int
	LastDuration  time.Duration
	NextScan      time.Time
	Booting       bool
	Images        []ImageSnap
	Findings      map[string][]trivy.Finding
	Changes       []store.ChangeLine
	HostUpdate    *HostUpdate
	CycleBusy     bool
	RefreshBusy   bool
	WorkBusy      bool
	Busy          map[string]string
	ProgressLine  string
	Cross         []CrossSnap
}

// ImageSnap is one image row.
type ImageSnap struct {
	Hex         string
	Tags        []string
	OSFamily    string
	OSName      string
	InUse       bool
	Used        string
	Counts      store.Counts
	Fixable     store.Counts
	Scanned     bool
	ScanState   string
	ScanAt      time.Time
	Created     time.Time
	ErrorTail   string
	JavaSkipped bool
	JavaReason  string
	DeltaNew    int
	DeltaFixed  int
	HasDelta    bool
	DeltaItems  []string
	HasSBOM     bool
	Gone        bool
}

// CrossSnap is one cross-image row.
type CrossSnap struct {
	ID, Severity, Pkg, Installed, Fixed string
	Images                              int
}

// HostUpdate is the display file from the host timer.
type HostUpdate struct {
	At     time.Time
	Result string
	From   string
	To     string
}

// Page is the template view.
type Page struct {
	Body         string
	Gate         bool
	Title        string
	Token        string
	HostLabel    string
	LeadClass    string
	Figure       string
	Sentence     string
	HasScan      bool
	Counts       store.Counts
	FixLine      string
	LastScan     string
	NextScan     string
	DBTitle      string
	DBLine       string
	Trivy        string
	ImageUpdated string
	ImageClass   string
	CycleBusy    bool
	RefreshBusy  bool
	WorkBusy     bool
	ProgressLine string
	SinceNew     int
	SinceFixed   int
	AllTab       bool
	InUseCount   int
	AllCount     int
	Rows         []imageRow
	Cross        []crossRow
	Banners      []string
	Name         string
	Hex          string
	JavaNote     string
	ErrorTail    string
	Since        string
	DeltaItems   []string
	HasSBOM      bool
	ScanBusy     bool
	Meta         []meta
	SevLinks     []link
	FixLinks     []link
	Groups       []group
	Word         string
	Dot          string
	Description  string
	Advisory     string
	RawURL       string
	Published    string
	Hits         []hit
	Days         int
	ChangeGroups []changeGroup
}

type imageRow struct {
	Hex, Name, Sub, Filter, Used, Mobile     string
	Crit, High, Med, Low, Fix                string
	CritClass, HighClass, MedClass, LowClass string
}

type crossRow struct {
	ID, Severity, Pkg, Installed, Fixed, Dot string
	Images                                   int
}

type meta struct {
	Label, Value string
	NoTrans      bool
}

type link struct {
	Href, Label, Count string
	Current            bool
}

type group struct {
	ID, Name string
	Count    int
	Big      bool
	Rows     []findingRow
}

type findingRow struct {
	Dot, Word, Vuln, Title, URL, RawURL, Pkg, Installed, Fixed, Filter string
}

type hit struct {
	Hex, Image, Pkg, Installed, Fixed, InUse string
}

type changeGroup struct {
	Image, When, Summary string
	Rows                 []changeRow
}

type changeRow struct {
	Kind, Vuln, Pkg, Installed, Fixed string
}

var tmpl = template.Must(template.New("").ParseFS(assets, "layout.html", "overview.html", "image.html", "vuln.html", "changes.html"))

// RenderHTML renders one page.
func RenderHTML(snap Snapshot, kind string, q url.Values) ([]byte, error) {
	return execute(build(snap, kind, q))
}

func execute(page Page) ([]byte, error) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", page); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func build(snap Snapshot, kind string, q url.Values) Page {
	if snap.Loc == nil {
		snap.Loc = time.UTC
	}
	if snap.HostLabel == "" {
		snap.HostLabel = "this host"
	}
	if snap.Booting {
		return Page{Body: "gate", Gate: true, Title: "Downloading the vulnerability database", HostLabel: snap.HostLabel}
	}
	switch kind {
	case "image":
		return buildImage(snap, q)
	case "vuln":
		return buildVuln(snap, q.Get("id"))
	case "changes":
		return buildChanges(snap, q)
	default:
		return buildOverview(snap, q)
	}
}

func buildOverview(snap Snapshot, q url.Values) Page {
	p := base(snap)
	p.Body = "overview"
	p.Title = "Images on " + snap.HostLabel
	p.AllTab = q.Get("tab") == "all"
	inUse := 0
	scanned := false
	var leadN, withCrit int
	for _, im := range snap.Images {
		if im.InUse {
			inUse++
			p.Counts.Critical += im.Counts.Critical
			p.Counts.High += im.Counts.High
			p.Counts.Medium += im.Counts.Medium
			p.Counts.Low += im.Counts.Low
			if im.Fixable.Critical > 0 || im.Fixable.High > 0 {
				leadN++
			}
			if im.Fixable.Critical > 0 {
				withCrit++
			}
		}
		if im.Scanned {
			scanned = true
		}
	}
	p.InUseCount = inUse
	p.AllCount = 0
	for _, im := range snap.Images {
		if !im.Gone {
			p.AllCount++
		}
	}
	p.HasScan = scanned
	if !scanned {
		p.Figure = "—"
		p.LeadClass = "sev-muted"
		p.Sentence = "No scan has finished yet."
	} else if leadN == 0 {
		p.Figure = "0"
		p.LeadClass = "sev-ok"
		p.Sentence = "No image in use has a fix waiting for a Critical or High finding."
	} else {
		p.Figure = strconv.Itoa(leadN)
		if withCrit > 0 {
			p.LeadClass = "sev-critical"
		} else {
			p.LeadClass = "sev-high"
		}
		p.Sentence = "of " + strconv.Itoa(inUse) + " images in use have a fix for a Critical or High finding."
	}
	fixC, fixH := 0, 0
	for _, im := range snap.Images {
		if im.InUse {
			fixC += im.Fixable.Critical
			fixH += im.Fixable.High
		}
	}
	p.FixLine = strconv.Itoa(fixC) + " Critical, " + strconv.Itoa(fixH) + " High"
	p.LastScan = formatScan(snap)
	p.NextScan = formatWhen(snap.NextScan, snap.Now, snap.Loc)
	p.DBLine, p.DBTitle = dbLine(snap)
	p.Banners = banners(snap)
	if snap.HostUpdate != nil {
		p.ImageUpdated = hostLine(*snap.HostUpdate)
		if !snap.HostUpdate.At.IsZero() && snap.Now.Sub(snap.HostUpdate.At) > 8*24*time.Hour {
			p.ImageClass = "sev-high"
		}
	}
	p.SinceNew, p.SinceFixed = sinceYesterday(snap)
	rows := make([]imageRow, 0, len(snap.Images))
	for _, im := range snap.Images {
		if im.Gone {
			continue
		}
		if !p.AllTab && !im.InUse {
			continue
		}
		rows = append(rows, rowOf(im, snap))
	}
	sort.SliceStable(rows, func(i, j int) bool { return lessRow(snap, rows[i], rows[j]) })
	p.Rows = rows
	for _, c := range snap.Cross {
		if c.Images < 2 {
			continue
		}
		p.Cross = append(p.Cross, crossRow{ID: c.ID, Severity: word(c.Severity), Pkg: c.Pkg, Installed: c.Installed, Fixed: c.Fixed, Images: c.Images, Dot: dot(c.Severity)})
		if len(p.Cross) == 20 {
			break
		}
	}
	return p
}

func lessRow(snap Snapshot, a, b imageRow) bool {
	ia, ib := findImage(snap, a.Hex), findImage(snap, b.Hex)
	if ia.InUse != ib.InUse {
		return ia.InUse
	}
	if ia.Fixable.Critical != ib.Fixable.Critical {
		return ia.Fixable.Critical > ib.Fixable.Critical
	}
	if ia.Fixable.High != ib.Fixable.High {
		return ia.Fixable.High > ib.Fixable.High
	}
	if ia.Counts.Critical != ib.Counts.Critical {
		return ia.Counts.Critical > ib.Counts.Critical
	}
	if ia.Counts.High != ib.Counts.High {
		return ia.Counts.High > ib.Counts.High
	}
	return a.Name < b.Name
}

func findImage(snap Snapshot, hex string) ImageSnap {
	for _, im := range snap.Images {
		if im.Hex == hex {
			return im
		}
	}
	return ImageSnap{}
}

func rowOf(im ImageSnap, snap Snapshot) imageRow {
	name := "<none>"
	if len(im.Tags) > 0 {
		name = im.Tags[0]
	}
	sub := short(im.Hex)
	if label := trivy.OSLabel(im.OSFamily, im.OSName); label != "" {
		sub += " " + label
	}
	if extra := len(im.Tags) - 1; extra == 1 {
		sub += " +1 tag"
	} else if extra > 1 {
		sub += " +" + strconv.Itoa(extra) + " tags"
	}
	r := imageRow{Hex: im.Hex, Name: name, Sub: sub, Used: im.Used, Filter: strings.ToLower(name + " " + im.Used + " " + im.Hex)}
	if !im.Scanned {
		r.Crit, r.High, r.Med, r.Low = "—", "—", "—", "—"
		switch snap.Busy[im.Hex] {
		case "scanning":
			r.Fix = "Scanning…"
		case "queued":
			r.Fix = "Queued"
		default:
			if im.ScanState == "failed" {
				r.Fix = "Scan failed " + im.ScanAt.In(snap.Loc).Format("15:04")
			} else {
				r.Fix = "—"
			}
		}
		r.Mobile = "C — · H — · M — · L — · Fix " + r.Fix
		return r
	}
	r.Crit, r.CritClass = num(im.Counts.Critical, "sev-critical")
	r.High, r.HighClass = num(im.Counts.High, "sev-high")
	r.Med, r.MedClass = num(im.Counts.Medium, "sev-medium")
	r.Low, r.LowClass = num(im.Counts.Low, "sev-low")
	r.Fix = strconv.Itoa(im.Fixable.Critical + im.Fixable.High + im.Fixable.Medium + im.Fixable.Low)
	r.Mobile = "C " + r.Crit + " · H " + r.High + " · M " + r.Med + " · L " + r.Low + " · Fix " + r.Fix
	return r
}

func num(n int, class string) (string, string) {
	if n == 0 {
		return "0", "num-zero"
	}
	return strconv.Itoa(n), class
}

func buildImage(snap Snapshot, q url.Values) Page {
	hex := q.Get("id")
	im := findImage(snap, hex)
	p := base(snap)
	p.Body = "image"
	p.Hex = hex
	if len(im.Tags) > 0 {
		p.Name = im.Tags[0]
	} else {
		p.Name = "<none>"
	}
	p.Title = p.Name
	p.Figure = strconv.Itoa(im.Fixable.Critical + im.Fixable.High + im.Fixable.Medium + im.Fixable.Low)
	if im.Fixable.Critical > 0 {
		p.LeadClass = "sev-critical"
	} else if im.Fixable.High > 0 {
		p.LeadClass = "sev-high"
	} else {
		p.LeadClass = "sev-ok"
	}
	p.Sentence = "fixable findings, " + strconv.Itoa(im.Fixable.Critical) + " Critical and " + strconv.Itoa(im.Fixable.High) + " High."
	if im.JavaSkipped {
		p.JavaNote = im.JavaReason
	}
	if im.ScanState == "failed" {
		p.ErrorTail = im.ErrorTail
	}
	if !im.HasDelta {
		p.Since = "First scan"
	} else {
		p.Since = "Since last scan: " + strconv.Itoa(im.DeltaNew) + " new, " + strconv.Itoa(im.DeltaFixed) + " fixed"
		p.DeltaItems = im.DeltaItems
	}
	p.HasSBOM = im.HasSBOM
	p.ScanBusy = snap.Busy[hex] != ""
	p.Meta = []meta{
		{Label: "Image ID", Value: "sha256:" + hex, NoTrans: true},
		{Label: "Created", Value: formatWhen(im.Created, snap.Now, snap.Loc)},
		{Label: "Scanned", Value: formatWhen(im.ScanAt, snap.Now, snap.Loc) + " with Trivy " + snap.Trivy},
		{Label: "Database", Value: formatWhen(snap.DBUpdated, snap.Now, snap.Loc)},
	}
	for _, tag := range im.Tags {
		p.Meta = append(p.Meta, meta{Label: "Tag", Value: tag, NoTrans: true})
	}
	sev := q.Get("sev")
	fix := q.Get("fix") == "1"
	findings := snap.Findings[hex]
	p.SevLinks = sevNav(hex, findings, sev, fix)
	p.FixLinks = []link{
		{Href: imageQuery(hex, sev, false), Label: "All", Current: !fix},
		{Href: imageQuery(hex, sev, true), Label: "Fixable only", Current: fix},
	}
	p.Groups = groupFindings(im, findings, sev, fix)
	return p
}

func sevNav(hex string, fs []trivy.Finding, sev string, fix bool) []link {
	counts := map[string]int{"": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, f := range fs {
		if fix && !f.Fixable() {
			continue
		}
		counts[""]++
		counts[strings.ToLower(f.Severity)]++
	}
	order := []struct{ key, label string }{{"", "All"}, {"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"}}
	var out []link
	for _, o := range order {
		out = append(out, link{Href: imageQuery(hex, o.key, fix), Label: o.label, Count: strconv.Itoa(counts[o.key]), Current: sev == o.key})
	}
	return out
}

func imageQuery(hex, sev string, fix bool) string {
	v := url.Values{}
	if sev != "" {
		v.Set("sev", sev)
	}
	if fix {
		v.Set("fix", "1")
	}
	if len(v) == 0 {
		return "/image/" + hex
	}
	return "/image/" + hex + "?" + v.Encode()
}

func groupFindings(im ImageSnap, fs []trivy.Finding, sev string, fix bool) []group {
	type key struct{ name, class string }
	order := []key{}
	buckets := map[key][]findingRow{}
	osName := trivy.OSGroupName(im.OSFamily, im.OSName)
	for _, f := range fs {
		if sev != "" && !strings.EqualFold(f.Severity, sev) {
			continue
		}
		if fix && !f.Fixable() {
			continue
		}
		name := f.Target
		if f.Class == "os-pkgs" {
			name = osName
		} else if f.Type != "" {
			name = f.Target + " (" + f.Type + ")"
		}
		k := key{name: name, class: f.Class}
		if _, ok := buckets[k]; !ok {
			order = append(order, k)
		}
		fixed := f.FixedVersion
		if fixed == "" {
			fixed = "—"
		}
		row := findingRow{
			Dot: dot(f.Severity), Word: word(f.Severity), Vuln: f.VulnerabilityID, Title: f.Title,
			Pkg: f.PkgName, Installed: f.InstalledVersion, Fixed: fixed,
			Filter: strings.ToLower(f.VulnerabilityID + " " + f.PkgName + " " + f.Title),
		}
		if link := f.Link(); link != "" {
			row.URL = link
		} else {
			row.RawURL = f.PrimaryURL
		}
		buckets[k] = append(buckets[k], row)
	}
	var out []group
	used := map[string]int{}
	for _, k := range order {
		rows := buckets[k]
		sort.SliceStable(rows, func(i, j int) bool {
			if rankWord(rows[i].Word) != rankWord(rows[j].Word) {
				return rankWord(rows[i].Word) < rankWord(rows[j].Word)
			}
			return rows[i].Vuln < rows[j].Vuln
		})
		id := slug(k.name)
		used[id]++
		if used[id] > 1 {
			id = id + "-" + strconv.Itoa(used[id])
		}
		out = append(out, group{ID: id, Name: k.name, Count: len(rows), Big: len(rows) > 50, Rows: rows})
	}
	return out
}

func rankWord(word string) int {
	switch word {
	case "Critical":
		return 0
	case "High":
		return 1
	case "Medium":
		return 2
	case "Low":
		return 3
	default:
		return 4
	}
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' || r == '-' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "group"
	}
	return out
}

func buildVuln(snap Snapshot, id string) Page {
	p := base(snap)
	p.Body = "vuln"
	p.Name = id
	p.Title = id
	ids := make([]string, 0, len(snap.Findings))
	for hex := range snap.Findings {
		ids = append(ids, hex)
	}
	sort.Strings(ids)
	for _, hex := range ids {
		fs := snap.Findings[hex]
		for _, f := range fs {
			if f.VulnerabilityID != id {
				continue
			}
			if p.Description == "" {
				p.Description = f.Description
				p.Word = word(f.Severity)
				p.Dot = dot(f.Severity)
				p.Published = publishedDay(f.PublishedDate, snap.Loc)
				if f.Link() != "" {
					p.Advisory = f.Link()
				} else {
					p.RawURL = f.PrimaryURL
				}
			}
		}
	}
	for _, im := range snap.Images {
		for _, f := range snap.Findings[im.Hex] {
			if f.VulnerabilityID != id {
				continue
			}
			use := "no"
			if im.InUse {
				use = "yes"
			}
			name := "<none> " + short(im.Hex)
			if len(im.Tags) > 0 {
				name = im.Tags[0]
			}
			fixed := f.FixedVersion
			if fixed == "" {
				fixed = "—"
			}
			p.Hits = append(p.Hits, hit{Hex: im.Hex, Image: name, Pkg: f.PkgName, Installed: f.InstalledVersion, Fixed: fixed, InUse: use})
		}
	}
	sort.Slice(p.Hits, func(i, j int) bool {
		if p.Hits[i].InUse != p.Hits[j].InUse {
			return p.Hits[i].InUse == "yes"
		}
		if p.Hits[i].Image != p.Hits[j].Image {
			return p.Hits[i].Image < p.Hits[j].Image
		}
		if p.Hits[i].Hex != p.Hits[j].Hex {
			return p.Hits[i].Hex < p.Hits[j].Hex
		}
		if p.Hits[i].Pkg != p.Hits[j].Pkg {
			return p.Hits[i].Pkg < p.Hits[j].Pkg
		}
		return p.Hits[i].Installed < p.Hits[j].Installed
	})
	return p
}

func buildChanges(snap Snapshot, q url.Values) Page {
	p := base(snap)
	p.Body = "changes"
	p.Title = "Changes"
	p.Days = 7
	if q.Get("days") != "" {
		n, err := strconv.Atoi(q.Get("days"))
		if err == nil && n >= 1 && n <= 90 {
			p.Days = n
		}
	}
	cutoff := snap.Now.AddDate(0, 0, -p.Days)
	lines := append([]store.ChangeLine(nil), snap.Changes...)
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].At.After(lines[j].At) })
	for _, line := range lines {
		if line.At.Before(cutoff) {
			continue
		}
		g := changeGroup{Image: shortName(snap, line.ID), When: formatWhen(line.At, snap.Now, snap.Loc), Summary: strconv.Itoa(len(line.New)) + " new, " + strconv.Itoa(len(line.Fixed)) + " fixed"}
		for _, it := range line.New {
			g.Rows = append(g.Rows, changeRow{Kind: "New", Vuln: it.Vuln, Pkg: it.Pkg, Installed: it.Installed, Fixed: fixedOrDash(it.Fixed)})
		}
		for _, it := range line.Fixed {
			g.Rows = append(g.Rows, changeRow{Kind: "Fixed", Vuln: it.Vuln, Pkg: it.Pkg, Installed: it.Installed, Fixed: fixedOrDash(it.Fixed)})
		}
		p.ChangeGroups = append(p.ChangeGroups, g)
	}
	return p
}

func base(snap Snapshot) Page {
	return Page{
		Token: snap.Token, HostLabel: snap.HostLabel, Trivy: snap.Trivy,
		CycleBusy: snap.CycleBusy, RefreshBusy: snap.RefreshBusy, WorkBusy: snap.WorkBusy, ProgressLine: snap.ProgressLine,
	}
}

func banners(snap Snapshot) []string {
	var out []string
	if snap.RefreshError != "" {
		out = append(out, "The vulnerability database could not be updated. Results use the copy from "+formatWhen(snap.DBUpdated, snap.Now, snap.Loc)+".")
	}
	if !snap.DBUpdated.IsZero() && snap.DBMaxAge > 0 && snap.Now.Sub(snap.DBUpdated) > snap.DBMaxAge {
		out = append(out, "Results may miss vulnerabilities published since then.")
	}
	if !snap.DockerOK {
		out = append(out, "Docker is not reachable. Scans are paused. The results below are from "+formatWhen(snap.LastScan, snap.Now, snap.Loc)+".")
	}
	return out
}

func dbLine(snap Snapshot) (string, string) {
	if snap.DBUpdated.IsZero() {
		return "Not downloaded yet", ""
	}
	d := snap.Now.Sub(snap.DBUpdated)
	line := "Updated " + ago(d)
	return line, formatWhen(snap.DBUpdated, snap.Now, snap.Loc)
}

func ago(d time.Duration) string {
	if d < time.Hour {
		n := int(d.Minutes())
		if n < 1 {
			n = 1
		}
		return strconv.Itoa(n) + "\u00a0min ago"
	}
	if d < 48*time.Hour {
		return strconv.Itoa(int(d.Hours())) + "\u00a0h ago"
	}
	return strconv.Itoa(int(d.Hours()/24)) + "\u00a0d ago"
}

func hostLine(h HostUpdate) string {
	switch h.Result {
	case "updated":
		return "Updated to " + short(strings.TrimPrefix(h.To, "sha256:"))
	case "rolled back":
		return "Rolled back"
	case "no new image":
		return "No new image"
	default:
		if h.Result == "" {
			return ""
		}
		return h.Result
	}
}

func sinceYesterday(snap Snapshot) (int, int) {
	start := time.Date(snap.Now.In(snap.Loc).Year(), snap.Now.In(snap.Loc).Month(), snap.Now.In(snap.Loc).Day(), 0, 0, 0, 0, snap.Loc).AddDate(0, 0, -1)
	n, f := 0, 0
	for _, c := range snap.Changes {
		if c.At.Before(start) {
			continue
		}
		n += len(c.New)
		f += len(c.Fixed)
	}
	return n, f
}

func formatScan(snap Snapshot) string {
	if snap.LastScan.IsZero() {
		return "—"
	}
	s := formatWhen(snap.LastScan, snap.Now, snap.Loc)
	if snap.LastScanCount > 0 {
		s += ", " + strconv.Itoa(snap.LastScanCount) + "\u00a0images"
	}
	if snap.LastDuration > 0 && snap.LastDuration < time.Minute {
		s += ", " + strconv.Itoa(int(snap.LastDuration.Seconds())) + "\u00a0s"
	} else if snap.LastDuration >= time.Minute {
		s += ", " + strconv.Itoa(int(snap.LastDuration.Minutes())) + "\u00a0min"
	}
	return s
}

func formatWhen(t, now time.Time, loc *time.Location) string {
	if t.IsZero() {
		return "—"
	}
	t = t.In(loc)
	now = now.In(loc)
	clock := t.Format("15:04")
	if sameDay(t, now) {
		return "Today " + clock
	}
	if sameDay(t, now.AddDate(0, 0, -1)) {
		return "Yesterday " + clock
	}
	if sameDay(t, now.AddDate(0, 0, 1)) {
		return "Tomorrow " + clock
	}
	return t.Format("2006-01-02 15:04")
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

func fixedOrDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func publishedDay(s string, loc *time.Location) string {
	if s == "" {
		return ""
	}
	if loc == nil {
		loc = time.UTC
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.In(loc).Format("2006-01-02")
		}
	}
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	return s
}

func short(hex string) string {
	if len(hex) > 7 {
		return hex[:7]
	}
	return hex
}

func shortName(snap Snapshot, id string) string {
	hex := strings.TrimPrefix(id, "sha256:")
	im := findImage(snap, hex)
	if len(im.Tags) > 0 {
		return im.Tags[0]
	}
	return short(hex)
}

func word(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "Critical"
	case "HIGH":
		return "High"
	case "MEDIUM":
		return "Medium"
	case "LOW":
		return "Low"
	default:
		return "Unknown"
	}
}

func dot(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	default:
		return "low"
	}
}
