package supervisor

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"trivy-dashboard/internal/agent"
	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

// Adapter implements agent.Backend on the scan engine.
type Adapter struct {
	Eng *Engine
}

// NewAdapter wraps the engine for the agent API.
func NewAdapter(e *Engine) Adapter { return Adapter{Eng: e} }

func (a Adapter) StateView() agent.StateView {
	e := a.Eng
	e.mu.Lock()
	dockerOK := e.dockerOK
	wantRefresh := e.wantRefresh
	wantCycle := e.wantCycle || e.wantFull
	e.mu.Unlock()
	q := a.queue(wantRefresh, wantCycle)
	host := readHost(e.UpdaterPath)
	e.Store.RLock()
	defer e.Store.RUnlock()
	st := e.Store.State()
	view := agent.StateView{
		Host: e.Cfg.HostLabel, TrivyVersion: e.Trivy.Version(), DBMaxAge: e.Cfg.DBMaxAge,
		JavaDBConfigured: e.Cfg.JavaDB, DockerOK: dockerOK, Booting: !e.dbReady(),
		DBUpdated: st.DB.UpdatedAt, DBNext: st.DB.NextUpdate, DBDownloaded: st.DB.DownloadedAt,
		RefreshError: st.DB.RefreshError, JavaDBPresent: st.DB.JavaDBPresent,
		Schedule: st.Schedule, HostUpdate: host, Queue: q, Loc: e.loc(),
	}
	running := q.RunningHex
	for id, img := range st.Images {
		hex := strings.TrimPrefix(id, "sha256:")
		qs := "idle"
		if e.Queue != nil && e.Queue.ImageBusy(hex) {
			qs = "queued"
		}
		if running == hex {
			qs = "scanning"
		}
		delta := img.Delta
		delta.Against = cloneString(img.Delta.Against)
		row := agent.ImageView{
			Hex: hex, Tags: append([]string(nil), img.Tags...), RepoDigests: append([]string(nil), img.RepoDigests...),
			Containers: append([]store.ContainerRef(nil), img.Containers...), InUse: len(img.Containers) > 0,
			Gone: img.GoneAt != nil, GoneAt: cloneTime(img.GoneAt), OS: img.OS, Size: img.Size, Created: img.Created,
			FirstSeen: img.FirstSeen, LastSeen: img.LastSeen, Scan: img.Scan, SBOM: cloneSBOM(img.SBOM),
			Counts: img.Counts, Fixable: img.Fixable, Delta: delta, QueueState: qs,
		}
		view.Images = append(view.Images, row)
	}
	return view
}

func (a Adapter) Findings(hex string) []trivy.Finding {
	if a.Eng.Index == nil {
		return nil
	}
	return a.Eng.Index.Get("sha256:" + hex)
}

func (a Adapter) FindingsFor(hexes []string) map[string][]trivy.Finding {
	out := map[string][]trivy.Finding{}
	for _, hex := range hexes {
		out[hex] = a.Findings(hex)
	}
	return out
}

func (a Adapter) Changes() ([]store.ChangeLine, error) { return a.Eng.Store.Changes() }

func (a Adapter) History() ([]store.HistoryLine, error) { return a.Eng.Store.History() }

func (a Adapter) Report(hex string, maxBytes int64) ([]byte, error) {
	return a.Eng.Store.ReadReportLimit(hex, maxBytes)
}

func (a Adapter) SBOM(hex string, maxBytes int64) ([]byte, error) {
	return a.Eng.Store.ReadSBOMLimit(hex, maxBytes)
}

func (a Adapter) Progress() agent.QueueStatus {
	e := a.Eng
	e.mu.Lock()
	wantRefresh := e.wantRefresh
	wantCycle := e.wantCycle || e.wantFull
	e.mu.Unlock()
	return a.queue(wantRefresh, wantCycle)
}

func (a Adapter) queue(wantRefresh, wantCycle bool) agent.QueueStatus {
	e := a.Eng
	if e.Queue == nil {
		return agent.QueueStatus{}
	}
	q := e.Queue.Progress()
	refresh := q.Refresh || wantRefresh
	cycle := q.Cycle || wantCycle
	st := agent.QueueStatus{
		Refreshing: refresh, Cycle: cycle, Done: q.Done, Total: q.Total, Pending: q.Pending, RunningHex: q.Running,
	}
	switch {
	case refresh:
		st.Busy = true
		st.Line = "Updating the database…"
	case cycle:
		st.Busy = true
		n := q.Done + 1
		if q.Total > 0 && n > q.Total {
			n = q.Total
		}
		if !q.Cycle || q.Total == 0 {
			st.Line = "Scanning…"
		} else {
			st.Line = "Scanning " + itoa(n) + " of " + itoa(q.Total) + "…"
		}
	case q.Running != "" || q.Pending > 0:
		st.Busy = true
		st.Line = "Scanning this image…"
	}
	return st
}

func (a Adapter) TriggerFullScan() bool { return a.Eng.EnqueueScan() }

func (a Adapter) TriggerImageScan(hex string) (int, bool) {
	if a.Eng.Queue != nil && a.Eng.Queue.Progress().Running == hex {
		return 0, true
	}
	return a.Eng.RequestScan(hex), false
}

func (a Adapter) TriggerRefresh() bool {
	e := a.Eng
	e.mu.Lock()
	defer e.mu.Unlock()
	if (e.Queue != nil && e.Queue.Busy("refresh")) || e.wantRefresh {
		return false
	}
	e.wantRefresh = true
	return true
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneString(s *string) *string {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

func cloneSBOM(s *store.SBOMState) *store.SBOMState {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

func readHost(path string) *agent.HostUpdateView {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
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
	return &agent.HostUpdateView{At: raw.At, Result: raw.Result, From: raw.From, To: raw.To}
}
