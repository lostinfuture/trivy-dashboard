package store

import "time"

// Counts is a severity tally.
type Counts struct {
	Critical int `json:"CRITICAL"`
	High     int `json:"HIGH"`
	Medium   int `json:"MEDIUM"`
	Low      int `json:"LOW"`
	Unknown  int `json:"UNKNOWN"`
}

// Total sums every severity.
func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

// State is /data/state.json.
type State struct {
	Version      int                    `json:"version"`
	TrivyVersion string                 `json:"trivy_version"`
	DB           DBState                `json:"db"`
	Schedule     ScheduleState          `json:"schedule"`
	Images       map[string]*ImageState `json:"images"`
}

// DBState is the vulnerability database record.
type DBState struct {
	UpdatedAt     time.Time `json:"updated_at"`
	NextUpdate    time.Time `json:"next_update"`
	DownloadedAt  time.Time `json:"downloaded_at"`
	RefreshError  string    `json:"refresh_error"`
	JavaDBPresent bool      `json:"java_db_present"`
}

// ScheduleState is the cycle clock.
type ScheduleState struct {
	LastCycleStarted  time.Time `json:"last_cycle_started"`
	LastCycleFinished time.Time `json:"last_cycle_finished"`
	NextCycle         time.Time `json:"next_cycle"`
	FailedAllStreak   int       `json:"failed_all_streak"`
	LastCycleImages   int       `json:"last_cycle_images,omitempty"`
	LastCycleSeconds  int       `json:"last_cycle_seconds,omitempty"`
}

// ContainerRef is one container using an image.
type ContainerRef struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// ScanState is the last scan of one image.
type ScanState struct {
	State       string    `json:"state"`
	At          time.Time `json:"at"`
	Trivy       string    `json:"trivy"`
	DBUpdatedAt time.Time `json:"db_updated_at"`
	JavaSkipped bool      `json:"java_skipped"`
	ErrorTail   string    `json:"error_tail"`
}

// SBOMState records the Trivy version that wrote the SBOM.
type SBOMState struct {
	At    time.Time `json:"at"`
	Trivy string    `json:"trivy"`
}

// DeltaState is the comparison with the previous report.
type DeltaState struct {
	New     int     `json:"new"`
	Fixed   int     `json:"fixed"`
	Against *string `json:"against"`
}

// ImageState is one image in state.json.
type ImageState struct {
	Tags             []string          `json:"tags"`
	RepoDigests      []string          `json:"repo_digests"`
	PreviousIDForTag map[string]string `json:"previous_id_for_tag"`
	FirstSeen        time.Time         `json:"first_seen"`
	LastSeen         time.Time         `json:"last_seen"`
	GoneAt           *time.Time        `json:"gone_at"`
	Containers       []ContainerRef    `json:"containers"`
	OS               string            `json:"os"`
	Size             int64             `json:"size,omitempty"`
	Created          time.Time         `json:"created,omitempty"`
	Scan             ScanState         `json:"scan"`
	SBOM             *SBOMState        `json:"sbom"`
	Counts           Counts            `json:"counts"`
	Fixable          Counts            `json:"fixable"`
	Delta            DeltaState        `json:"delta"`
}

// HistoryLine is one history.jsonl record.
type HistoryLine struct {
	Date    string `json:"date"`
	ID      string `json:"id"`
	InUse   bool   `json:"in_use"`
	Counts  Counts `json:"counts"`
	Fixable Counts `json:"fixable"`
}

// ChangeItem is one changed finding.
type ChangeItem struct {
	Vuln      string `json:"vuln"`
	Pkg       string `json:"pkg"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed"`
	Severity  string `json:"severity"`
}

// ChangeLine is one changes.jsonl record.
type ChangeLine struct {
	At      time.Time    `json:"at"`
	ID      string       `json:"id"`
	Against string       `json:"against"`
	New     []ChangeItem `json:"new"`
	Fixed   []ChangeItem `json:"fixed"`
}

func newState() *State {
	return &State{Version: 1, Images: map[string]*ImageState{}}
}
