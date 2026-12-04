package agent

import (
	"sort"
	"strings"
	"time"

	"trivy-dashboard/internal/store"
)

// Service answers agent queries from one Backend.
type Service struct {
	B       Backend
	Actions bool
	Now     func() time.Time
	sbom    sbomIndex
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Counts is the lowercase severity object.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Total    int `json:"total"`
}

func countsOf(c store.Counts) Counts {
	return Counts{Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low, Unknown: c.Unknown, Total: c.Total()}
}

type ref struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func refs(in []store.ContainerRef) []ref {
	out := make([]ref, 0, len(in))
	for _, c := range in {
		out = append(out, ref{Name: CleanToken(c.Name), State: CleanToken(c.State)})
	}
	return out
}

type Page struct {
	Total     int  `json:"total"`
	Offset    int  `json:"offset"`
	Limit     int  `json:"limit"`
	Returned  int  `json:"returned"`
	Next      *int `json:"next_offset"`
	Truncated bool `json:"truncated"`
}

func cutPage(n, offset, limit int) (int, int, Page) {
	if offset > n {
		offset = n
	}
	end := offset + limit
	if end > n {
		end = n
	}
	ret := end - offset
	p := Page{Total: n, Offset: offset, Limit: limit, Returned: ret, Truncated: offset+ret < n}
	if p.Truncated {
		next := offset + ret
		p.Next = &next
	}
	return offset, end, p
}

func limitOffset(limit, offset *int) (int, int, *Error) {
	l := 25
	if limit != nil {
		l = *limit
		if l < 1 || l > 100 {
			return 0, 0, errCode(400, "invalid_parameter", "limit must be 1..100")
		}
	}
	o := 0
	if offset != nil {
		o = *offset
		if o < 0 {
			return 0, 0, errCode(400, "invalid_parameter", "offset must be >= 0")
		}
	}
	return l, o, nil
}

func bound(v *int, min, max, def int, name string) (int, *Error) {
	if v == nil {
		return def, nil
	}
	if *v < min || *v > max {
		return 0, errCode(400, "invalid_parameter", name+" out of range")
	}
	return *v, nil
}

// Summary is GET /api/v1/summary.
func (s *Service) Summary(topImages, topVulns *int) (any, *Error) {
	ti, err := bound(topImages, 1, 20, 5, "top_images")
	if err != nil {
		return nil, err
	}
	tv, err := bound(topVulns, 1, 20, 5, "top_vulns")
	if err != nil {
		return nil, err
	}
	v := s.B.StateView()
	now := s.now()
	var inUse, unused, gone, ok, failed, pending, hot int
	var inCounts, inFix, allCounts, allFix store.Counts
	var risky []ImageView
	for _, img := range v.Images {
		if img.Gone {
			gone++
			continue
		}
		allCounts = addCounts(allCounts, img.Counts)
		allFix = addCounts(allFix, img.Fixable)
		switch scanState(img) {
		case "ok":
			ok++
		case "failed":
			failed++
		default:
			pending++
		}
		if img.InUse {
			inUse++
			inCounts = addCounts(inCounts, img.Counts)
			inFix = addCounts(inFix, img.Fixable)
			if img.Counts.Critical > 0 || img.Counts.High > 0 {
				hot++
			}
			risky = append(risky, img)
		} else {
			unused++
		}
	}
	sort.Slice(risky, func(i, j int) bool { return riskLess(risky[i], risky[j]) })
	if len(risky) > ti {
		risky = risky[:ti]
	}
	topI := make([]any, 0, len(risky))
	for _, img := range risky {
		topI = append(topI, imageBrief(img))
	}
	changes, _ := s.B.Changes()
	events, newN, fixedN, newHot := 0, 0, 0, 0
	cutoff := now.AddDate(0, 0, -7)
	for _, line := range changes {
		if line.At.Before(cutoff) {
			continue
		}
		events++
		newN += len(line.New)
		fixedN += len(line.Fixed)
		for _, it := range line.New {
			if sevRank(it.Severity) <= 1 {
				newHot++
			}
		}
	}
	meta := BuildMeta(v, now, s.Actions, nil)
	return map[string]any{
		"meta": meta,
		"schedule": map[string]any{
			"last_cycle_started":  ptrTime(v.Schedule.LastCycleStarted),
			"last_cycle_finished": ptrTime(v.Schedule.LastCycleFinished),
			"next_cycle":          ptrTime(v.Schedule.NextCycle),
			"last_cycle_images":   v.Schedule.LastCycleImages,
			"last_cycle_seconds":  v.Schedule.LastCycleSeconds,
			"failed_all_streak":   v.Schedule.FailedAllStreak,
		},
		"database": map[string]any{
			"updated_at": ptrTime(v.DBUpdated), "next_update": ptrTime(v.DBNext),
			"downloaded_at": ptrTime(v.DBDownloaded), "java_db_present": v.JavaDBPresent,
			"refresh_error": v.RefreshError,
		},
		"host_update": hostJSON(v.HostUpdate),
		"images": map[string]int{
			"in_use": inUse, "unused": unused, "gone": gone, "scanned_ok": ok,
			"failed": failed, "pending": pending, "with_critical_or_high_in_use": hot,
		},
		"totals": map[string]any{
			"in_use": map[string]Counts{"counts": countsOf(inCounts), "fixable": countsOf(inFix)},
			"all":    map[string]Counts{"counts": countsOf(allCounts), "fixable": countsOf(allFix)},
		},
		"recent_changes_7d": map[string]int{"events": events, "new_findings": newN, "fixed_findings": fixedN, "new_critical_or_high": newHot},
		"top_risky_images":  topI,
		"top_vulns":         s.topVulns(v, tv),
	}, nil
}

func addCounts(a, b store.Counts) store.Counts {
	a.Critical += b.Critical
	a.High += b.High
	a.Medium += b.Medium
	a.Low += b.Low
	a.Unknown += b.Unknown
	return a
}

func riskLess(a, b ImageView) bool {
	as := a.Fixable.Critical + a.Fixable.High
	bs := b.Fixable.Critical + b.Fixable.High
	if as != bs {
		return as > bs
	}
	if a.Counts.Critical != b.Counts.Critical {
		return a.Counts.Critical > b.Counts.Critical
	}
	if a.Counts.High != b.Counts.High {
		return a.Counts.High > b.Counts.High
	}
	if a.Counts.Total() != b.Counts.Total() {
		return a.Counts.Total() > b.Counts.Total()
	}
	return a.Hex < b.Hex
}

func imageBrief(img ImageView) map[string]any {
	return map[string]any{
		"hex": img.Hex, "short_id": ShortID(img.Hex), "tags": tokens(img.Tags),
		"containers": refs(img.Containers), "os": CleanToken(img.OS), "scan_state": scanState(img),
		"counts": countsOf(img.Counts), "fixable": countsOf(img.Fixable),
		"delta": map[string]int{"new": img.Delta.New, "fixed": img.Delta.Fixed},
	}
}

func hostJSON(h *HostUpdateView) any {
	if h == nil || h.Result == "" {
		return nil
	}
	return map[string]any{"at": ptrTime(h.At), "result": h.Result, "from": h.From, "to": h.To}
}

func (s *Service) topVulns(v StateView, n int) []any {
	type acc struct {
		cve, sev, pkg string
		images        map[string]bool
		fixImages     map[string]bool
		inst, fixed   map[string]int
	}
	groups := map[string]*acc{}
	var hexes []string
	for _, img := range v.Images {
		if img.InUse && !img.Gone {
			hexes = append(hexes, img.Hex)
		}
	}
	sort.Strings(hexes)
	found := s.B.FindingsFor(hexes)
	for _, hex := range hexes {
		for _, f := range found[hex] {
			key := strings.ToUpper(f.VulnerabilityID) + "\x00" + strings.ToLower(f.PkgName)
			g := groups[key]
			if g == nil {
				g = &acc{
					cve: f.VulnerabilityID, pkg: f.PkgName,
					images: map[string]bool{}, fixImages: map[string]bool{}, inst: map[string]int{}, fixed: map[string]int{},
				}
				groups[key] = g
			}
			if g.sev == "" || sevRank(f.Severity) < sevRank(g.sev) {
				g.sev = f.Severity
			}
			g.images[hex] = true
			if f.Fixable() {
				g.fixImages[hex] = true
			}
			if f.InstalledVersion != "" {
				g.inst[f.InstalledVersion]++
			}
			if f.FixedVersion != "" {
				g.fixed[f.FixedVersion]++
			}
		}
	}
	rows := make([]*acc, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, g)
	}
	sort.Slice(rows, func(i, j int) bool {
		if sevRank(rows[i].sev) != sevRank(rows[j].sev) {
			return sevRank(rows[i].sev) < sevRank(rows[j].sev)
		}
		if len(rows[i].fixImages) != len(rows[j].fixImages) {
			return len(rows[i].fixImages) > len(rows[j].fixImages)
		}
		if len(rows[i].images) != len(rows[j].images) {
			return len(rows[i].images) > len(rows[j].images)
		}
		if rows[i].cve != rows[j].cve {
			return rows[i].cve < rows[j].cve
		}
		return rows[i].pkg < rows[j].pkg
	})
	if len(rows) > n {
		rows = rows[:n]
	}
	out := make([]any, 0, len(rows))
	for _, g := range rows {
		out = append(out, map[string]any{
			"cve": g.cve, "severity": strings.ToUpper(g.sev), "pkg_name": CleanToken(g.pkg),
			"affected_in_use_images": len(g.images), "fixable_images": len(g.fixImages),
			"installed_versions": keys(g.inst), "fixed_versions": keys(g.fixed),
		})
	}
	return out
}

func keys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, CleanToken(k))
	}
	sort.Strings(out)
	return out
}

// Status is GET /api/v1/status.
func (s *Service) Status() any {
	v := s.B.StateView()
	q := s.B.Progress()
	v.Queue = q
	return map[string]any{
		"meta": BuildMeta(v, s.now(), s.Actions, nil),
		"queue": map[string]any{
			"busy": q.Busy, "refreshing": q.Refreshing, "cycle": q.Cycle,
			"done": q.Done, "total": q.Total, "pending": q.Pending,
			"running_hex": q.RunningHex, "line": q.Line,
		},
	}
}

// Scan enqueues a full cycle or one image.
func (s *Service) Scan(target string) (any, *Error) {
	if !s.Actions {
		return nil, errCode(403, "actions_disabled", "agent actions are disabled")
	}
	v := s.B.StateView()
	if v.Booting {
		return nil, errCode(503, "booting", "vulnerability database is not ready")
	}
	now := s.now()
	if strings.TrimSpace(target) == "" {
		queued := s.B.TriggerFullScan()
		status := "queued"
		if !queued {
			status = "already_running"
		}
		v = s.B.StateView()
		return map[string]any{
			"meta": BuildMeta(v, now, s.Actions, nil), "action": "scan_all", "status": status, "queue": s.queueMap(),
		}, nil
	}
	img, err := Resolve(v.Images, target, now)
	if err != nil {
		return nil, err
	}
	if img.GoneAt != nil {
		return nil, errCode(409, "image_gone", "image is gone")
	}
	pos, running := s.B.TriggerImageScan(img.Hex)
	status := "queued"
	if running {
		status = "already_scanning"
	}
	v = s.B.StateView()
	return map[string]any{
		"meta": BuildMeta(v, now, s.Actions, nil), "action": "scan_image", "status": status,
		"image":          map[string]any{"hex": img.Hex, "short_id": ShortID(img.Hex), "tags": tokens(img.Tags), "containers": refs(img.Containers)},
		"queue_position": pos, "queue": s.queueMap(),
	}, nil
}

// Refresh enqueues a database download.
func (s *Service) Refresh() (any, *Error) {
	if !s.Actions {
		return nil, errCode(403, "actions_disabled", "agent actions are disabled")
	}
	queued := s.B.TriggerRefresh()
	status := "queued"
	if !queued {
		status = "already_running"
	}
	v := s.B.StateView()
	return map[string]any{
		"meta": BuildMeta(v, s.now(), s.Actions, nil), "action": "db_refresh", "status": status, "queue": s.queueMap(),
	}, nil
}

func (s *Service) queueMap() map[string]any {
	q := s.B.Progress()
	return map[string]any{
		"busy": q.Busy, "refreshing": q.Refreshing, "cycle": q.Cycle,
		"done": q.Done, "total": q.Total, "pending": q.Pending,
		"running_hex": q.RunningHex, "line": q.Line,
	}
}
