package agent

import (
	"sort"
	"strings"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

// SearchFindings is GET /api/v1/findings.
func (s *Service) SearchFindings(q FindingQuery) (any, *Error) {
	if q.Scope == "" {
		q.Scope = "in_use"
	}
	if !oneOf(q.Scope, "in_use", "unused", "all") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	if q.Group == "" {
		q.Group = "cve_pkg"
	}
	if !oneOf(q.Group, "cve_pkg", "none") {
		return nil, errCode(400, "invalid_parameter", "group")
	}
	if q.IncludeDescription && q.Group != "none" {
		return nil, errCode(400, "invalid_parameter", "include_description")
	}
	if _, ferr := filterFindings(nil, q); ferr != nil {
		return nil, ferr
	}
	limit, offset, err := limitOffset(q.Limit, q.Offset)
	if err != nil {
		return nil, err
	}
	v := s.B.StateView()
	now := s.now()
	var selected []ImageView
	if q.Target != "" {
		img, err := Resolve(v.Images, q.Target, now)
		if err != nil {
			return nil, err
		}
		selected = []ImageView{img}
	} else {
		for _, img := range v.Images {
			if scopeOK(img, q.Scope) {
				selected = append(selected, img)
			}
		}
	}
	hexes := make([]string, len(selected))
	byHex := map[string]ImageView{}
	for i, img := range selected {
		hexes[i] = img.Hex
		byHex[img.Hex] = img
	}
	found := s.B.FindingsFor(hexes)
	if q.Group == "none" {
		return s.flatFindings(v, byHex, found, q, limit, offset)
	}
	return s.groupedFindings(v, byHex, found, q, limit, offset)
}

type flatRow struct {
	img ImageView
	f   trivy.Finding
}

func (s *Service) flatFindings(v StateView, byHex map[string]ImageView, found map[string][]trivy.Finding, q FindingQuery, limit, offset int) (any, *Error) {
	var rows []flatRow
	needle := strings.ToLower(q.Q)
	for hex, fs := range found {
		kept, err := filterFindings(fs, q)
		if err != nil {
			return nil, err
		}
		img := byHex[hex]
		for _, f := range kept {
			if needle != "" && !textHit(f, img, needle) {
				continue
			}
			rows = append(rows, flatRow{img, f})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if sevRank(rows[i].f.Severity) != sevRank(rows[j].f.Severity) {
			return sevRank(rows[i].f.Severity) < sevRank(rows[j].f.Severity)
		}
		if rows[i].img.Hex != rows[j].img.Hex {
			return rows[i].img.Hex < rows[j].img.Hex
		}
		if rows[i].f.VulnerabilityID != rows[j].f.VulnerabilityID {
			return rows[i].f.VulnerabilityID < rows[j].f.VulnerabilityID
		}
		if rows[i].f.PkgName != rows[j].f.PkgName {
			return rows[i].f.PkgName < rows[j].f.PkgName
		}
		return rows[i].f.PkgPath < rows[j].f.PkgPath
	})
	a, b, page := cutPage(len(rows), offset, limit)
	items := make([]any, 0, b-a)
	for _, row := range rows[a:b] {
		m := findingJSON(row.f, q.IncludeDescription)
		m["image"] = map[string]any{"hex": row.img.Hex, "short_id": ShortID(row.img.Hex), "tags": tokens(row.img.Tags), "in_use": row.img.InUse}
		items = append(items, m)
	}
	return listBody(BuildMeta(v, s.now(), s.Actions, nil), page, items), nil
}

type groupRow struct {
	cve, sev, pkg, pkgType, class, title, url, published string
	images                                               map[string]bool
	fixImages                                            map[string]bool
	inst, fixed                                          map[string]int
	seen                                                 map[string]bool
	affected                                             []map[string]any
}

func (s *Service) groupedFindings(v StateView, byHex map[string]ImageView, found map[string][]trivy.Finding, q FindingQuery, limit, offset int) (any, *Error) {
	groups := map[string]*groupRow{}
	needle := strings.ToLower(q.Q)
	hexes := make([]string, 0, len(found))
	for hex := range found {
		hexes = append(hexes, hex)
	}
	sort.Strings(hexes)
	for _, hex := range hexes {
		fs := found[hex]
		kept, err := filterFindings(fs, q)
		if err != nil {
			return nil, err
		}
		img := byHex[hex]
		for _, f := range kept {
			if needle != "" && !textHit(f, img, needle) {
				continue
			}
			key := strings.ToUpper(f.VulnerabilityID) + "\x00" + strings.ToLower(f.PkgName)
			g := groups[key]
			if g == nil {
				g = &groupRow{
					cve: f.VulnerabilityID, pkg: f.PkgName, pkgType: f.Type, class: f.Class,
					title: f.Title, url: f.PrimaryURL, published: f.PublishedDate,
					images: map[string]bool{}, fixImages: map[string]bool{}, inst: map[string]int{}, fixed: map[string]int{},
					seen: map[string]bool{},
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
			ak := hex + "\x00" + f.InstalledVersion + "\x00" + f.FixedVersion
			if g.seen[ak] {
				continue
			}
			g.seen[ak] = true
			names := make([]string, 0, len(img.Containers))
			for _, c := range img.Containers {
				names = append(names, CleanToken(c.Name))
			}
			g.affected = append(g.affected, map[string]any{
				"short_id": ShortID(img.Hex), "tags": tokens(img.Tags), "containers": names, "in_use": img.InUse,
				"installed_version": CleanToken(f.InstalledVersion), "fixed_version": CleanToken(f.FixedVersion),
			})
		}
	}
	rows := make([]*groupRow, 0, len(groups))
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
	a, b, page := cutPage(len(rows), offset, limit)
	items := make([]any, 0, b-a)
	for _, g := range rows[a:b] {
		aff := append([]map[string]any(nil), g.affected...)
		sort.Slice(aff, func(i, j int) bool {
			if aff[i]["short_id"].(string) != aff[j]["short_id"].(string) {
				return aff[i]["short_id"].(string) < aff[j]["short_id"].(string)
			}
			if aff[i]["installed_version"].(string) != aff[j]["installed_version"].(string) {
				return aff[i]["installed_version"].(string) < aff[j]["installed_version"].(string)
			}
			return aff[i]["fixed_version"].(string) < aff[j]["fixed_version"].(string)
		})
		if len(aff) > 20 {
			aff = aff[:20]
		}
		if aff == nil {
			aff = []map[string]any{}
		}
		items = append(items, map[string]any{
			"cve": g.cve, "severity": strings.ToUpper(g.sev), "pkg_name": CleanToken(g.pkg),
			"pkg_type": CleanToken(g.pkgType), "class": g.class, "title": CleanTitle(g.title),
			"advisory_url": CleanURL(g.url), "published_date": emptyNil(g.published),
			"affected_image_count": len(g.images), "fixable_image_count": len(g.fixImages),
			"installed_versions": keys(g.inst), "fixed_versions": keys(g.fixed), "affected_images": aff,
		})
	}
	return listBody(BuildMeta(v, s.now(), s.Actions, nil), page, items), nil
}

func textHit(f trivy.Finding, img ImageView, q string) bool {
	if strings.Contains(strings.ToLower(f.VulnerabilityID), q) || strings.Contains(strings.ToLower(f.PkgName), q) || strings.Contains(strings.ToLower(f.Title), q) {
		return true
	}
	return imageHit(img, q)
}

// Vulnerability is GET /api/v1/vulns/{cve}.
func (s *Service) Vulnerability(cve, scope string) (any, *Error) {
	if scope == "" {
		scope = "all"
	}
	if !oneOf(scope, "all", "in_use") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	v := s.B.StateView()
	var hexes []string
	byHex := map[string]ImageView{}
	for _, img := range v.Images {
		if img.Gone {
			continue
		}
		if scope == "in_use" && !img.InUse {
			continue
		}
		hexes = append(hexes, img.Hex)
		byHex[img.Hex] = img
	}
	found := s.B.FindingsFor(hexes)
	sort.Strings(hexes)
	want := strings.ToLower(cve)
	type occ struct {
		img ImageView
		f   trivy.Finding
	}
	var rows []occ
	var title, desc, url, published, sev, id string
	for _, hex := range hexes {
		fs := found[hex]
		for _, f := range fs {
			if strings.ToLower(f.VulnerabilityID) != want {
				continue
			}
			rows = append(rows, occ{byHex[hex], f})
			if id == "" {
				id = f.VulnerabilityID
			}
			if sev == "" || sevRank(f.Severity) < sevRank(sev) {
				sev = f.Severity
			}
			if title == "" {
				title = f.Title
			}
			if desc == "" {
				desc = f.Description
			}
			if url == "" {
				url = f.PrimaryURL
			}
			if published == "" {
				published = f.PublishedDate
			}
		}
	}
	if len(rows) == 0 {
		return nil, errCode(404, "not_found", "vulnerability not found")
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].img.InUse != rows[j].img.InUse {
			return rows[i].img.InUse
		}
		if rows[i].f.Fixable() != rows[j].f.Fixable() {
			return rows[i].f.Fixable()
		}
		if ShortID(rows[i].img.Hex) != ShortID(rows[j].img.Hex) {
			return ShortID(rows[i].img.Hex) < ShortID(rows[j].img.Hex)
		}
		if rows[i].f.PkgName != rows[j].f.PkgName {
			return rows[i].f.PkgName < rows[j].f.PkgName
		}
		if rows[i].f.PkgPath != rows[j].f.PkgPath {
			return rows[i].f.PkgPath < rows[j].f.PkgPath
		}
		return rows[i].f.InstalledVersion < rows[j].f.InstalledVersion
	})
	images := map[string]bool{}
	fixImages := map[string]bool{}
	var occurrences []any
	for _, row := range rows {
		images[row.img.Hex] = true
		if row.f.Fixable() {
			fixImages[row.img.Hex] = true
		}
		occurrences = append(occurrences, map[string]any{
			"hex": row.img.Hex, "short_id": ShortID(row.img.Hex), "tags": tokens(row.img.Tags),
			"containers": refs(row.img.Containers), "in_use": row.img.InUse, "pkg_name": CleanToken(row.f.PkgName),
			"pkg_type": CleanToken(row.f.Type), "class": row.f.Class, "pkg_path": CleanPath(row.f.PkgPath),
			"installed_version": CleanToken(row.f.InstalledVersion), "fixed_version": CleanToken(row.f.FixedVersion),
			"fixable": row.f.Fixable(), "status": row.f.Status,
		})
	}
	inUseImages := map[string]bool{}
	for _, row := range rows {
		if row.img.InUse {
			inUseImages[row.img.Hex] = true
		}
	}
	return map[string]any{
		"meta": BuildMeta(v, s.now(), s.Actions, nil), "cve": id, "severity": strings.ToUpper(sev),
		"title": CleanTitle(title), "description": CleanDescription(desc), "advisory_url": CleanURL(url),
		"published_date": emptyNil(published),
		"summary": map[string]int{
			"total_images": len(images), "in_use_images": len(inUseImages),
			"unused_images": len(images) - len(inUseImages), "fixable_images": len(fixImages), "total_occurrences": len(rows),
		},
		"occurrences": occurrences,
	}, nil
}

// ChangesQuery is GET /api/v1/changes.
type ChangesQuery struct {
	Days         *int   `json:"days"`
	Scope        string `json:"scope"`
	Target       string `json:"target"`
	MinSeverity  string `json:"min_severity"`
	Limit        *int   `json:"limit"`
	Offset       *int   `json:"offset"`
	IncludeTrend bool   `json:"include_trend"`
}

// Changes lists recent diffs.
func (s *Service) Changes(q ChangesQuery) (any, *Error) {
	days, err := bound(q.Days, 1, 365, 7, "days")
	if err != nil {
		return nil, err
	}
	if q.Scope == "" {
		q.Scope = "all"
	}
	if !oneOf(q.Scope, "all", "in_use") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	floor, err := normSev(q.MinSeverity, true)
	if err != nil {
		return nil, err
	}
	limit, offset, err := limitOffset(q.Limit, q.Offset)
	if err != nil {
		return nil, err
	}
	v := s.B.StateView()
	now := s.now()
	byHex := map[string]ImageView{}
	for _, img := range v.Images {
		byHex[img.Hex] = img
	}
	var only string
	if q.Target != "" {
		img, err := Resolve(v.Images, q.Target, now)
		if err != nil {
			return nil, err
		}
		only = img.Hex
	}
	lines, _ := s.B.Changes()
	cutoff := now.AddDate(0, 0, -days)
	sort.Slice(lines, func(i, j int) bool { return lines[i].At.After(lines[j].At) })
	var kept []store.ChangeLine
	for _, line := range lines {
		if line.At.Before(cutoff) {
			continue
		}
		hex := strings.TrimPrefix(line.ID, "sha256:")
		img := byHex[hex]
		if only != "" && hex != only {
			continue
		}
		if only == "" && q.Scope == "in_use" && !img.InUse {
			continue
		}
		line.New = filterChange(line.New, floor)
		line.Fixed = filterChange(line.Fixed, floor)
		if floor != "" && len(line.New) == 0 && len(line.Fixed) == 0 {
			continue
		}
		kept = append(kept, line)
	}
	a, b, page := cutPage(len(kept), offset, limit)
	items := make([]any, 0, b-a)
	for _, line := range kept[a:b] {
		hex := strings.TrimPrefix(line.ID, "sha256:")
		img := byHex[hex]
		newer := changeItems(line.New)
		fixed := changeItems(line.Fixed)
		trunc := len(line.New) > 50 || len(line.Fixed) > 50
		names := make([]string, 0, len(img.Containers))
		for _, c := range img.Containers {
			names = append(names, CleanToken(c.Name))
		}
		items = append(items, map[string]any{
			"at":      ptrTime(line.At),
			"image":   map[string]any{"hex": hex, "short_id": ShortID(hex), "tags": tokens(img.Tags), "containers": names, "in_use": img.InUse},
			"against": line.Against, "new_count": len(line.New), "fixed_count": len(line.Fixed),
			"new": newer, "fixed": fixed, "items_truncated": trunc,
		})
	}
	body := listBody(BuildMeta(v, now, s.Actions, nil), page, items)
	if q.IncludeTrend {
		pts, err := s.History(HistoryQuery{Days: &days, Scope: q.Scope, Target: q.Target})
		if err != nil {
			return nil, err
		}
		hm := pts.(map[string]any)
		body["trend"] = map[string]any{"days": hm["days"], "scope": hm["scope"], "points": hm["points"]}
	}
	return body, nil
}

func filterChange(in []store.ChangeItem, floor string) []store.ChangeItem {
	if floor == "" {
		return in
	}
	var out []store.ChangeItem
	for _, it := range in {
		if sevRank(it.Severity) <= sevRank(floor) {
			out = append(out, it)
		}
	}
	return out
}

// HistoryQuery is GET /api/v1/history.
type HistoryQuery struct {
	Days   *int   `json:"days"`
	Scope  string `json:"scope"`
	Target string `json:"target"`
}

// History returns daily totals, keeping the last line per image per day.
func (s *Service) History(q HistoryQuery) (any, *Error) {
	days, err := bound(q.Days, 1, 365, 30, "days")
	if err != nil {
		return nil, err
	}
	if q.Scope == "" {
		q.Scope = "in_use"
	}
	if !oneOf(q.Scope, "in_use", "all") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	v := s.B.StateView()
	now := s.now()
	var only string
	if q.Target != "" {
		img, err := Resolve(v.Images, q.Target, now)
		if err != nil {
			return nil, err
		}
		only = img.Hex
	}
	lines, _ := s.B.History()
	loc := v.Loc
	if loc == nil {
		loc = time.UTC
	}
	cutoff := now.In(loc).AddDate(0, 0, -days).Format("2006-01-02")
	type key struct{ date, id string }
	last := map[key]store.HistoryLine{}
	var order []key
	for _, line := range lines {
		if line.Date < cutoff {
			continue
		}
		hex := strings.TrimPrefix(line.ID, "sha256:")
		if only != "" && hex != only {
			continue
		}
		if only == "" && q.Scope == "in_use" && !line.InUse {
			continue
		}
		k := key{line.Date, hex}
		if _, ok := last[k]; !ok {
			order = append(order, k)
		}
		last[k] = line
	}
	type point struct {
		date string
		n    int
		c, f store.Counts
	}
	byDate := map[string]*point{}
	var dates []string
	for _, k := range order {
		line := last[k]
		p := byDate[k.date]
		if p == nil {
			p = &point{date: k.date}
			byDate[k.date] = p
			dates = append(dates, k.date)
		}
		p.n++
		p.c = addCounts(p.c, line.Counts)
		p.f = addCounts(p.f, line.Fixable)
	}
	sort.Strings(dates)
	points := make([]any, 0, len(dates))
	for _, d := range dates {
		p := byDate[d]
		points = append(points, map[string]any{"date": p.date, "images": p.n, "counts": countsOf(p.c), "fixable": countsOf(p.f)})
	}
	scope := q.Scope
	if only != "" {
		scope = "all"
	}
	return map[string]any{"meta": BuildMeta(v, now, s.Actions, nil), "days": days, "scope": scope, "points": points}, nil
}

// PackageQuery is GET /api/v1/packages.
type PackageQuery struct {
	Q            string `json:"q"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	VersionMatch string `json:"version_match"`
	PkgType      string `json:"pkg_type"`
	Scope        string `json:"scope"`
	Target       string `json:"target"`
	IncludeOS    bool   `json:"include_os"`
	Limit        *int   `json:"limit"`
	Offset       *int   `json:"offset"`
}

// Packages searches cached SBOMs.
func (s *Service) Packages(q PackageQuery) (any, *Error) {
	if q.Scope == "" {
		q.Scope = "in_use"
	}
	if !oneOf(q.Scope, "in_use", "unused", "all") {
		return nil, errCode(400, "invalid_parameter", "scope")
	}
	if q.VersionMatch == "" {
		q.VersionMatch = "prefix"
	}
	if !oneOf(q.VersionMatch, "prefix", "exact") {
		return nil, errCode(400, "invalid_parameter", "version_match")
	}
	if q.Q == "" && q.Name == "" && q.PkgType == "" && q.Target == "" {
		return nil, errCode(400, "invalid_parameter", "q, name, pkg_type, or target is required")
	}
	limit, offset, err := limitOffset(q.Limit, q.Offset)
	if err != nil {
		return nil, err
	}
	v := s.B.StateView()
	now := s.now()
	var selected []ImageView
	if q.Target != "" {
		img, err := Resolve(v.Images, q.Target, now)
		if err != nil {
			return nil, err
		}
		selected = []ImageView{img}
	} else {
		for _, img := range v.Images {
			if scopeOK(img, q.Scope) {
				selected = append(selected, img)
			}
		}
	}
	pkgs, extra := s.loadSBOM(v.Images, selected)
	needle := strings.ToLower(q.Q)
	name := strings.ToLower(q.Name)
	items := make([]any, 0)
	for _, img := range selected {
		fs := s.B.Findings(img.Hex)
		joined := vulnJoin(fs)
		for _, p := range pkgs[img.Hex] {
			if p.OS && !q.IncludeOS {
				continue
			}
			if needle != "" && !strings.Contains(strings.ToLower(p.Name), needle) && !strings.Contains(strings.ToLower(p.SrcName), needle) && !strings.Contains(strings.ToLower(p.PURL), needle) {
				continue
			}
			if name != "" && strings.ToLower(p.Name) != name {
				continue
			}
			if q.PkgType != "" && !strings.EqualFold(p.PkgType, q.PkgType) {
				continue
			}
			if q.Version != "" {
				if q.VersionMatch == "exact" && p.Version != q.Version {
					continue
				}
				if q.VersionMatch == "prefix" && !strings.HasPrefix(p.Version, q.Version) {
					continue
				}
			}
			row := joined[p.Name+"\x00"+p.Version]
			items = append(items, map[string]any{
				"name": p.Name, "version": p.Version, "pkg_type": p.PkgType, "src_name": p.SrcName,
				"pkg_path": p.PkgPath, "purl": p.PURL,
				"image": map[string]any{
					"hex": img.Hex, "short_id": ShortID(img.Hex), "tags": tokens(img.Tags),
					"containers": refs(img.Containers), "in_use": img.InUse,
				},
				"vulns": map[string]any{"total": row.total, "fixable": row.fixable, "highest_severity": strings.ToUpper(row.sev)},
			})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a := items[i].(map[string]any)
		b := items[j].(map[string]any)
		if a["name"].(string) != b["name"].(string) {
			return a["name"].(string) < b["name"].(string)
		}
		ai := a["image"].(map[string]any)
		bi := b["image"].(map[string]any)
		if ai["in_use"].(bool) != bi["in_use"].(bool) {
			return ai["in_use"].(bool)
		}
		at := a["vulns"].(map[string]any)["total"].(int)
		bt := b["vulns"].(map[string]any)["total"].(int)
		if at != bt {
			return at > bt
		}
		if a["version"].(string) != b["version"].(string) {
			return a["version"].(string) < b["version"].(string)
		}
		if ai["short_id"].(string) != bi["short_id"].(string) {
			return ai["short_id"].(string) < bi["short_id"].(string)
		}
		return a["pkg_path"].(string) < b["pkg_path"].(string)
	})
	a, b, page := cutPage(len(items), offset, limit)
	return listBody(BuildMeta(v, now, s.Actions, extra), page, items[a:b]), nil
}
