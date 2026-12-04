package agent

import (
	"sort"
	"strings"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

// ImageQuery filters GET /api/v1/images.
type ImageQuery struct {
	Scope       string `json:"scope"`
	MinSeverity string `json:"min_severity"`
	ScanState   string `json:"scan_state"`
	Q           string `json:"q"`
	Sort        string `json:"sort"`
	Fixable     *bool  `json:"fixable"`
	Limit       *int   `json:"limit"`
	Offset      *int   `json:"offset"`
}

// Images lists tracked images.
func (s *Service) Images(q ImageQuery) (any, *Error) {
	if q.Scope == "" {
		q.Scope = "in_use"
	}
	if !oneOf(q.Scope, "in_use", "unused", "all", "gone") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	floor, err := normSev(q.MinSeverity, true)
	if err != nil {
		return nil, err
	}
	if q.ScanState != "" && !oneOf(q.ScanState, "ok", "failed", "pending") {
		return nil, errCode(400, "invalid_parameter", "scan_state")
	}
	if q.Sort == "" {
		q.Sort = "risk"
	}
	if !oneOf(q.Sort, "risk", "fixable", "scan_at", "delta_new", "tag") {
		return nil, errCode(400, "invalid_parameter", "sort")
	}
	limit, offset, err := limitOffset(q.Limit, q.Offset)
	if err != nil {
		return nil, err
	}
	v := s.B.StateView()
	var rows []ImageView
	needle := strings.ToLower(q.Q)
	for _, img := range v.Images {
		if !scopeOK(img, q.Scope) {
			continue
		}
		if q.ScanState != "" && scanState(img) != q.ScanState {
			continue
		}
		if q.Fixable != nil || floor != "" {
			src := img.Counts
			if q.Fixable != nil && *q.Fixable {
				src = img.Fixable
			}
			if q.Fixable != nil && !*q.Fixable {
				src = unfixable(img.Counts, img.Fixable)
			}
			if !atLeast(src, floor) {
				continue
			}
		}
		if needle != "" && !imageHit(img, needle) {
			continue
		}
		rows = append(rows, img)
	}
	sort.Slice(rows, func(i, j int) bool { return imageSort(rows[i], rows[j], q.Sort) })
	a, b, page := cutPage(len(rows), offset, limit)
	items := make([]any, 0, b-a)
	for _, img := range rows[a:b] {
		items = append(items, imageFull(img, v.JavaDBConfigured))
	}
	return listBody(BuildMeta(v, s.now(), s.Actions, nil), page, items), nil
}

func scopeOK(img ImageView, scope string) bool {
	switch scope {
	case "in_use":
		return img.InUse && !img.Gone
	case "unused":
		return !img.InUse && !img.Gone
	case "gone":
		return img.Gone
	case "all":
		return !img.Gone
	default:
		return false
	}
}

func atLeast(c store.Counts, floor string) bool {
	switch floor {
	case "":
		return c.Total() > 0
	case "CRITICAL":
		return c.Critical > 0
	case "HIGH":
		return c.Critical+c.High > 0
	case "MEDIUM":
		return c.Critical+c.High+c.Medium > 0
	case "LOW":
		return c.Critical+c.High+c.Medium+c.Low > 0
	default:
		return c.Total() > 0
	}
}

func unfixable(total, fix store.Counts) store.Counts {
	return store.Counts{
		Critical: nonneg(total.Critical - fix.Critical),
		High:     nonneg(total.High - fix.High),
		Medium:   nonneg(total.Medium - fix.Medium),
		Low:      nonneg(total.Low - fix.Low),
		Unknown:  nonneg(total.Unknown - fix.Unknown),
	}
}

func nonneg(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func imageHit(img ImageView, q string) bool {
	if strings.Contains(strings.ToLower(img.Hex), q) || strings.Contains(strings.ToLower(img.OS), q) {
		return true
	}
	for _, t := range img.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	for _, c := range img.Containers {
		if strings.Contains(strings.ToLower(c.Name), q) {
			return true
		}
	}
	return false
}

func imageSort(a, b ImageView, sortKey string) bool {
	switch sortKey {
	case "fixable":
		if a.Fixable.Total() != b.Fixable.Total() {
			return a.Fixable.Total() > b.Fixable.Total()
		}
	case "scan_at":
		if !a.Scan.At.Equal(b.Scan.At) {
			return a.Scan.At.After(b.Scan.At)
		}
	case "delta_new":
		if a.Delta.New != b.Delta.New {
			return a.Delta.New > b.Delta.New
		}
	case "tag":
		if tagOf(a) != tagOf(b) {
			return tagOf(a) < tagOf(b)
		}
	default:
		return riskLess(a, b)
	}
	return a.Hex < b.Hex
}

func tagOf(img ImageView) string {
	if len(img.Tags) == 0 {
		return ""
	}
	return img.Tags[0]
}

func imageFull(img ImageView, javaConfigured bool) map[string]any {
	against := ""
	if img.Delta.Against != nil {
		against = *img.Delta.Against
	}
	var sbom any
	if img.SBOM != nil {
		sbom = map[string]any{"present": true, "at": ptrTime(img.SBOM.At), "trivy_version": img.SBOM.Trivy}
	} else {
		sbom = map[string]any{"present": false, "at": nil, "trivy_version": ""}
	}
	return map[string]any{
		"hex": img.Hex, "short_id": ShortID(img.Hex), "tags": tokens(img.Tags), "repo_digests": tokens(img.RepoDigests),
		"in_use": img.InUse, "gone": img.Gone, "gone_at": ptrTimePtr(img.GoneAt), "containers": refs(img.Containers),
		"os": CleanToken(img.OS), "size_bytes": img.Size, "created_at": ptrTime(img.Created),
		"first_seen": ptrTime(img.FirstSeen), "last_seen": ptrTime(img.LastSeen),
		"scan": map[string]any{
			"state": scanState(img), "queue_state": img.QueueState, "at": ptrTime(img.Scan.At),
			"trivy_version": img.Scan.Trivy, "db_updated_at": ptrTime(img.Scan.DBUpdatedAt),
			"java_skipped": img.Scan.JavaSkipped, "java_reason": javaReason(img, javaConfigured), "error_tail": CleanTail(img.Scan.ErrorTail),
		},
		"sbom": sbom, "counts": countsOf(img.Counts), "fixable": countsOf(img.Fixable),
		"delta": map[string]any{"has_baseline": against != "", "against": against, "new": img.Delta.New, "fixed": img.Delta.Fixed},
	}
}

func javaReason(img ImageView, configured bool) string {
	if !img.Scan.JavaSkipped {
		return ""
	}
	if !configured {
		return "TVD_JAVA_DB=false"
	}
	return "Java database not downloaded yet"
}

func ptrTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	return ptrTime(*t)
}

func listBody(meta Meta, page Page, items []any) map[string]any {
	return map[string]any{
		"meta": meta, "total": page.Total, "offset": page.Offset, "limit": page.Limit,
		"returned": page.Returned, "next_offset": page.Next, "truncated": page.Truncated, "items": items,
	}
}

// FindingQuery filters one image or a cross-image search.
type FindingQuery struct {
	Target             string `json:"target"`
	Scope              string `json:"scope"`
	Group              string `json:"group"`
	Severity           string `json:"severity"`
	MinSeverity        string `json:"min_severity"`
	Class              string `json:"class"`
	Pkg                string `json:"pkg"`
	CVE                string `json:"cve"`
	Q                  string `json:"q"`
	Sort               string `json:"sort"`
	Fixable            *bool  `json:"fixable"`
	IncludeDescription bool   `json:"include_description"`
	Limit              *int   `json:"limit"`
	Offset             *int   `json:"offset"`
}

// ImageFindings returns one image and a page of its findings.
func (s *Service) ImageFindings(target string, q FindingQuery) (any, *Error) {
	if q.Sort != "" && !oneOf(q.Sort, "severity", "pkg", "published") {
		return nil, errCode(400, "invalid_parameter", "sort")
	}
	v := s.B.StateView()
	img, err := Resolve(v.Images, target, s.now())
	if err != nil {
		return nil, err
	}
	fs := s.B.Findings(img.Hex)
	rows, err := filterFindings(fs, q)
	if err != nil {
		return nil, err
	}
	sortFindings(rows, q.Sort)
	limit, offset, err := limitOffset(q.Limit, q.Offset)
	if err != nil {
		return nil, err
	}
	a, b, page := cutPage(len(rows), offset, limit)
	items := make([]any, 0, b-a)
	for _, f := range rows[a:b] {
		items = append(items, findingJSON(f, q.IncludeDescription))
	}
	body := listBody(BuildMeta(v, s.now(), s.Actions, nil), page, nil)
	body["image"] = imageFull(img, v.JavaDBConfigured)
	body["latest_delta"] = s.latestDelta(img)
	body["findings"] = items
	delete(body, "items")
	return body, nil
}

func filterFindings(fs []trivy.Finding, q FindingQuery) ([]trivy.Finding, *Error) {
	allow, err := sevSet(q.Severity)
	if err != nil {
		return nil, err
	}
	floor, err := normSev(q.MinSeverity, true)
	if err != nil {
		return nil, err
	}
	if q.Class != "" && !oneOf(q.Class, "os-pkgs", "lang-pkgs") {
		return nil, errCode(400, "invalid_parameter", "class")
	}
	var out []trivy.Finding
	pkg := strings.ToLower(q.Pkg)
	cve := strings.ToLower(q.CVE)
	for _, f := range fs {
		sev := strings.ToUpper(f.Severity)
		if len(allow) > 0 && !allow[sev] {
			continue
		}
		if floor != "" && sevRank(sev) > sevRank(floor) {
			continue
		}
		if q.Fixable != nil && f.Fixable() != *q.Fixable {
			continue
		}
		if q.Class != "" && f.Class != q.Class {
			continue
		}
		if pkg != "" && !strings.Contains(strings.ToLower(f.PkgName), pkg) {
			continue
		}
		if cve != "" && !strings.HasPrefix(strings.ToLower(f.VulnerabilityID), cve) {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

func sortFindings(fs []trivy.Finding, key string) {
	if key == "" {
		key = "severity"
	}
	sort.SliceStable(fs, func(i, j int) bool {
		switch key {
		case "pkg":
			if fs[i].PkgName != fs[j].PkgName {
				return fs[i].PkgName < fs[j].PkgName
			}
		case "published":
			if fs[i].PublishedDate != fs[j].PublishedDate {
				return fs[i].PublishedDate > fs[j].PublishedDate
			}
		default:
			if sevRank(fs[i].Severity) != sevRank(fs[j].Severity) {
				return sevRank(fs[i].Severity) < sevRank(fs[j].Severity)
			}
			if fs[i].Fixable() != fs[j].Fixable() {
				return fs[i].Fixable()
			}
		}
		if fs[i].VulnerabilityID != fs[j].VulnerabilityID {
			return fs[i].VulnerabilityID < fs[j].VulnerabilityID
		}
		return fs[i].PkgName < fs[j].PkgName
	})
}

func findingJSON(f trivy.Finding, desc bool) map[string]any {
	m := map[string]any{
		"cve": f.VulnerabilityID, "severity": strings.ToUpper(f.Severity), "pkg_name": CleanToken(f.PkgName),
		"pkg_type": CleanToken(f.Type), "class": f.Class, "target": CleanToken(f.Target), "pkg_path": CleanPath(f.PkgPath),
		"installed_version": CleanToken(f.InstalledVersion), "fixed_version": CleanToken(f.FixedVersion),
		"fixable": f.Fixable(), "status": f.Status, "published_date": emptyNil(f.PublishedDate),
		"title": CleanTitle(f.Title), "advisory_url": CleanURL(f.PrimaryURL),
	}
	if desc {
		m["description"] = CleanDescription(f.Description)
	}
	return m
}

func emptyNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Service) latestDelta(img ImageView) map[string]any {
	against := ""
	if img.Delta.Against != nil {
		against = *img.Delta.Against
	}
	var newer, fixed []any
	if img.Delta.New > 0 || img.Delta.Fixed > 0 {
		lines, _ := s.B.Changes()
		var best *store.ChangeLine
		for i := range lines {
			line := &lines[i]
			if strings.TrimPrefix(line.ID, "sha256:") != img.Hex && line.ID != "sha256:"+img.Hex {
				continue
			}
			if len(line.New) != img.Delta.New || len(line.Fixed) != img.Delta.Fixed {
				continue
			}
			d := line.At.Sub(img.Scan.At)
			if d < 0 {
				d = -d
			}
			if d >= 5*time.Second {
				continue
			}
			if best == nil || line.At.After(best.At) {
				best = line
			}
		}
		if best != nil {
			against = best.Against
			newer = changeItems(best.New)
			fixed = changeItems(best.Fixed)
		}
	}
	if newer == nil {
		newer = []any{}
	}
	if fixed == nil {
		fixed = []any{}
	}
	return map[string]any{"against": against, "new_items": newer, "fixed_items": fixed}
}

func changeItems(in []store.ChangeItem) []any {
	items := append([]store.ChangeItem(nil), in...)
	sort.Slice(items, func(i, j int) bool { return sevRank(items[i].Severity) < sevRank(items[j].Severity) })
	if len(items) > 50 {
		items = items[:50]
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		out = append(out, map[string]any{
			"cve": it.Vuln, "pkg_name": CleanToken(it.Pkg), "installed_version": CleanToken(it.Installed),
			"fixed_version": CleanToken(it.Fixed), "severity": strings.ToUpper(it.Severity),
		})
	}
	return out
}

func oneOf(v string, opts ...string) bool {
	for _, o := range opts {
		if v == o {
			return true
		}
	}
	return false
}

func normSev(s string, allowEmpty bool) (string, *Error) {
	if s == "" && allowEmpty {
		return "", nil
	}
	u := strings.ToUpper(s)
	if !oneOf(u, "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") {
		return "", errCode(400, "invalid_parameter", "severity")
	}
	return u, nil
}

func sevSet(s string) (map[string]bool, *Error) {
	if s == "" {
		return nil, nil
	}
	out := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		u, err := normSev(strings.TrimSpace(p), false)
		if err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, nil
}
