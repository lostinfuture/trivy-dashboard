package supervisor

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
	"trivy-dashboard/internal/web"
)

// Snapshot builds the dashboard read model.
func (e *Engine) Snapshot() web.Snapshot {
	e.mu.Lock()
	dockerOK := e.dockerOK
	wantRefresh := e.wantRefresh
	wantCycle := e.wantCycle || e.wantFull
	e.mu.Unlock()
	lines, _ := e.Store.Changes()
	hostUp := e.hostUpdate()
	e.Store.RLock()
	defer e.Store.RUnlock()
	st := e.Store.State()
	snap := web.Snapshot{
		HostLabel: e.Cfg.HostLabel, Now: e.now(), Loc: e.loc(), Trivy: e.Trivy.Version(),
		DBUpdated: st.DB.UpdatedAt, DBMaxAge: e.Cfg.DBMaxAge, RefreshError: st.DB.RefreshError,
		DockerOK: dockerOK, LastScan: st.Schedule.LastCycleFinished, NextScan: st.Schedule.NextCycle,
		LastScanCount: st.Schedule.LastCycleImages, LastDuration: time.Duration(st.Schedule.LastCycleSeconds) * time.Second,
		Booting: !e.dbReady(), CycleBusy: wantCycle || (e.Queue != nil && e.Queue.Busy("cycle")),
		RefreshBusy: e.Queue != nil && (e.Queue.Busy("refresh") || wantRefresh),
		WorkBusy:    e.Queue != nil && e.Queue.HasWork(),
		Busy:        map[string]string{},
		Findings:    map[string][]trivy.Finding{},
		HostUpdate:  hostUp,
		Changes:     lines,
	}
	switch {
	case snap.RefreshBusy:
		snap.ProgressLine = "Updating the database…"
	case snap.CycleBusy:
		if e.Queue == nil {
			snap.ProgressLine = "Scanning…"
			break
		}
		qp := e.Queue.Progress()
		n := qp.Done + 1
		if qp.Total > 0 && n > qp.Total {
			n = qp.Total
		}
		if !qp.Cycle || qp.Total == 0 {
			snap.ProgressLine = "Scanning…"
		} else {
			snap.ProgressLine = "Scanning " + itoa(n) + " of " + itoa(qp.Total) + "…"
		}
	case snap.WorkBusy:
		snap.ProgressLine = "Scanning this image…"
	}
	latest := map[string]store.ChangeLine{}
	for _, line := range lines {
		if prev, ok := latest[line.ID]; !ok || line.At.After(prev.At) {
			latest[line.ID] = line
		}
	}
	inUse := map[string]bool{}
	for id, img := range st.Images {
		if img.GoneAt != nil && e.now().Sub(*img.GoneAt) > 7*24*time.Hour {
			continue
		}
		hex := strings.TrimPrefix(id, "sha256:")
		row := web.ImageSnap{
			Hex: hex, Tags: append([]string(nil), img.Tags...), InUse: len(img.Containers) > 0,
			Counts: img.Counts, Fixable: img.Fixable, ScanState: img.Scan.State, ScanAt: img.Scan.At,
			ErrorTail: img.Scan.ErrorTail, JavaSkipped: img.Scan.JavaSkipped,
			DeltaNew: img.Delta.New, DeltaFixed: img.Delta.Fixed, HasDelta: img.Delta.Against != nil,
			HasSBOM: img.SBOM != nil, Created: img.Created, Gone: img.GoneAt != nil,
			Scanned: img.Scan.State == "ok" || img.Counts.Total() > 0,
		}
		fam, name, _ := strings.Cut(img.OS, " ")
		row.OSFamily, row.OSName = fam, name
		if img.Scan.JavaSkipped {
			if !e.Cfg.JavaDB {
				row.JavaReason = "TVD_JAVA_DB=false"
			} else {
				row.JavaReason = "Java database not downloaded yet"
			}
		}
		var used []string
		for _, c := range img.Containers {
			used = append(used, c.Name)
		}
		row.Used = strings.Join(used, ", ")
		if line, ok := latest[id]; ok && changeMatches(line, img) {
			for _, n := range line.New {
				row.DeltaItems = append(row.DeltaItems, "new "+n.Vuln+" "+n.Pkg)
			}
			for _, n := range line.Fixed {
				row.DeltaItems = append(row.DeltaItems, "fixed "+n.Vuln+" "+n.Pkg)
			}
		}
		if e.Queue != nil && e.Queue.ImageBusy(hex) {
			if e.Queue.Progress().Running == hex {
				snap.Busy[hex] = "scanning"
			} else {
				snap.Busy[hex] = "queued"
			}
		}
		snap.Images = append(snap.Images, row)
		if row.InUse {
			inUse[id] = true
		}
		if e.Index != nil {
			snap.Findings[hex] = e.Index.Get(id)
		}
	}
	if e.Index != nil {
		for _, row := range e.Index.Cross(inUse) {
			snap.Cross = append(snap.Cross, web.CrossSnap{
				ID: row.VulnID, Severity: row.Severity, Pkg: row.Pkg,
				Installed: row.Installed, Fixed: row.Fixed, Images: row.Images,
			})
		}
	}
	return snap
}

func changeMatches(line store.ChangeLine, img *store.ImageState) bool {
	if img.Delta.New == 0 && img.Delta.Fixed == 0 {
		return false
	}
	if len(line.New) != img.Delta.New || len(line.Fixed) != img.Delta.Fixed {
		return false
	}
	d := line.At.Sub(img.Scan.At)
	if d < 0 {
		d = -d
	}
	return d < 5*time.Second
}

func (e *Engine) hostUpdate() *web.HostUpdate {
	if e.UpdaterPath == "" {
		return nil
	}
	b, err := os.ReadFile(e.UpdaterPath)
	if err != nil {
		return nil
	}
	var raw struct {
		At     time.Time `json:"at"`
		Result string    `json:"result"`
		From   string    `json:"from"`
		To     string    `json:"to"`
	}
	if json.Unmarshal(b, &raw) != nil || raw.Result == "" {
		return nil
	}
	return &web.HostUpdate{At: raw.At, Result: raw.Result, From: raw.From, To: raw.To}
}

// Progress is a small status read for /progress. It does not copy findings.
func (e *Engine) Progress() web.Prog {
	p := web.Prog{}
	if e.Queue == nil {
		return p
	}
	q := e.Queue.Progress()
	e.mu.Lock()
	refresh := q.Refresh || e.wantRefresh
	wantCycle := e.wantCycle || e.wantFull
	e.mu.Unlock()
	switch {
	case refresh:
		p.Busy = true
		p.Refresh = true
		p.Line = "Updating the database…"
	case q.Cycle || wantCycle:
		p.Busy = true
		n := q.Done + 1
		if q.Total > 0 && n > q.Total {
			n = q.Total
		}
		if !q.Cycle || q.Total == 0 {
			p.Line = "Scanning…"
		} else {
			p.Line = "Scanning " + itoa(n) + " of " + itoa(q.Total) + "…"
		}
	case q.Running != "" || q.Pending > 0:
		p.Busy = true
		p.Line = "Scanning this image…"
	}
	return p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
