// Package agent serves the JSON API and MCP interface.
package agent

import (
	"time"

	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

// Backend is the read model and the opt-in action hooks.
type Backend interface {
	StateView() StateView
	Findings(hex string) []trivy.Finding
	FindingsFor(hexes []string) map[string][]trivy.Finding
	Changes() ([]store.ChangeLine, error)
	History() ([]store.HistoryLine, error)
	Report(hex string, maxBytes int64) ([]byte, error)
	SBOM(hex string, maxBytes int64) ([]byte, error)
	Progress() QueueStatus
	TriggerFullScan() (queued bool)
	TriggerImageScan(hex string) (position int, running bool)
	TriggerRefresh() (queued bool)
}

// StateView is one consistent read of host metadata. It does not include findings.
type StateView struct {
	Host             string
	TrivyVersion     string
	DBMaxAge         time.Duration
	JavaDBConfigured bool
	DockerOK         bool
	Booting          bool
	DBUpdated        time.Time
	DBNext           time.Time
	DBDownloaded     time.Time
	RefreshError     string
	JavaDBPresent    bool
	Schedule         store.ScheduleState
	HostUpdate       *HostUpdateView
	Images           []ImageView
	Queue            QueueStatus
	Loc              *time.Location
}

// HostUpdateView is the display file written by the host updater.
type HostUpdateView struct {
	At     time.Time
	Result string
	From   string
	To     string
}

// ImageView is one tracked image without its finding rows.
type ImageView struct {
	Hex         string
	Tags        []string
	RepoDigests []string
	Containers  []store.ContainerRef
	InUse       bool
	Gone        bool
	GoneAt      *time.Time
	OS          string
	Size        int64
	Created     time.Time
	FirstSeen   time.Time
	LastSeen    time.Time
	Scan        store.ScanState
	SBOM        *store.SBOMState
	Counts      store.Counts
	Fixable     store.Counts
	Delta       store.DeltaState
	QueueState  string
}

// QueueStatus is the scan queue without a findings copy.
type QueueStatus struct {
	Busy       bool
	Refreshing bool
	Cycle      bool
	Done       int
	Total      int
	Pending    int
	RunningHex string
	Line       string
}

// ShortID is the first 12 hex characters.
func ShortID(hex string) string {
	if len(hex) <= 12 {
		return hex
	}
	return hex[:12]
}
