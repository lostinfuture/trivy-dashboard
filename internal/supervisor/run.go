package supervisor

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"trivy-dashboard/internal/config"
	"trivy-dashboard/internal/docker"
	"trivy-dashboard/internal/inventory"
	"trivy-dashboard/internal/logx"
	"trivy-dashboard/internal/schedule"
	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

// DockerAPI is the subset of the Docker client the supervisor uses.
type DockerAPI interface {
	Ping(ctx context.Context) error
	Images(ctx context.Context) ([]docker.Image, error)
	Containers(ctx context.Context) ([]docker.Container, error)
	Events(ctx context.Context) (io.ReadCloser, error)
}

// TrivyAPI is the scanner the supervisor drives. One child runs at a time.
type TrivyAPI interface {
	DownloadDB(ctx context.Context) error
	DownloadJavaDB(ctx context.Context) error
	Scan(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error)
	SBOM(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error)
	CleanScanCache(ctx context.Context) error
	DBMeta() (updated, next, downloaded time.Time, ok bool)
	JavaPresent() bool
	CacheBytes() int64
	Version() string
	Stop()
}

// Engine is the schedule, queue, and scan loop.
type Engine struct {
	Cfg          config.Run
	Docker       DockerAPI
	Trivy        TrivyAPI
	Store        *store.Store
	Index        *store.Index
	Queue        *Queue
	StatusPath   string
	CatchUpDelay time.Duration
	Now          func() time.Time
	Hook         func()
	OnScan       func()

	dockerOK    bool
	proxyOKAt   time.Time
	catchUpAt   time.Time
	retryDB     time.Time
	invDue      time.Time
	eventInvDue time.Time
	wantResync  bool
	lastImages  int
	lastSeconds int
	lastFailed  int
	waiters     []chan waitResult
	wantCycle   bool
	wantFull    bool
	wantRefresh bool
	UpdaterPath string
	mu          sync.Mutex
	statusMu    sync.Mutex
}

type waitResult struct {
	failed int
	total  int
}

// Startup opens the index, pings Docker, and downloads a missing database.
// The call order is load index, ping, mark the event follower, then the databases.
func (e *Engine) Startup(ctx context.Context) {
	if e.Queue == nil {
		e.Queue = &Queue{}
	}
	if e.Index == nil {
		e.Index = store.NewIndex()
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	_ = e.Store.LoadIndex(e.Index)
	dockerUp := false
	if err := e.Docker.Ping(ctx); err != nil {
		e.setDocker(false, time.Time{})
		logx.Error("tvd", "docker unreachable", "err", err.Error())
	} else {
		dockerUp = true
		e.setDocker(true, e.now())
	}
	e.ensureDB(ctx)
	if !e.dbReady() {
		e.retryDB = e.now().Add(5 * time.Minute)
		e.WriteStatus()
		return
	}
	e.Store.Lock()
	sched := &e.Store.State().Schedule
	if sched.NextCycle.IsZero() && !sched.LastCycleFinished.IsZero() {
		sched.NextCycle = schedule.Next(e.now(), e.Cfg.ScanAt, e.loc())
	}
	e.Store.Unlock()
	if e.needsCatchUp() && e.dbReady() {
		delay := e.CatchUpDelay
		if delay == 0 {
			delay = 2 * time.Minute
		}
		e.catchUpAt = e.now().Add(delay)
	}
	// A restart does not wait for the next Docker event. Never-scanned images
	// left behind by an earlier inventory pass are queued here.
	// When catch-up is armed, that cycle scans every image once. Queuing
	// them now would scan the same images twice.
	if dockerUp && e.catchUpAt.IsZero() {
		e.syncInventory(ctx, "event")
	}
	e.WriteStatus()
}

// Tick runs due work: database retry, catch-up, the daily cycle, and debounced events.
func (e *Engine) Tick(ctx context.Context, now time.Time) {
	if !e.dbReady() {
		if e.retryDB.IsZero() || !now.Before(e.retryDB) {
			e.ensureDB(ctx)
			if !e.dbReady() {
				e.retryDB = now.Add(5 * time.Minute)
			}
		}
		return
	}
	if !e.catchUpAt.IsZero() && !now.Before(e.catchUpAt) && !e.Queue.Busy("cycle") {
		e.catchUpAt = time.Time{}
		e.Cycle(ctx, "schedule")
		return
	}
	if !e.Queue.Busy("cycle") && e.scheduleDue(now) {
		e.Cycle(ctx, "schedule")
		return
	}
	e.mu.Lock()
	refresh := e.wantRefresh
	if refresh {
		e.wantRefresh = false
	}
	full := e.wantFull
	manual := e.wantCycle
	if full {
		e.wantFull = false
	} else if manual {
		e.wantCycle = false
	}
	e.mu.Unlock()
	if refresh && !e.Queue.Busy("refresh") {
		e.RequestRefresh(ctx)
		return
	}
	if full && !e.Queue.Busy("cycle") {
		e.Cycle(ctx, "schedule")
		return
	}
	if manual && !e.Queue.Busy("cycle") {
		e.Cycle(ctx, "manual")
		return
	}
	if !e.Queue.Busy("cycle") && e.Queue.HasWork() {
		if it, ok := e.Queue.Next(); ok {
			_ = e.scanOne(ctx, it)
			e.Queue.Done()
			_ = e.Store.Save()
		}
		return
	}
	e.fire(ctx, now)
}

// NoteEvent records a Docker event for the debounce window.
func (e *Engine) NoteEvent(ev docker.Parsed, now time.Time) {
	switch ev.Class {
	case docker.ClassScan:
		// Actor IDs from Docker are often a tag, not a digest. One inventory
		// after the debounce queues whatever new image IDs appeared.
		e.eventInvDue = now.Add(e.Cfg.EventDebounce)
	case docker.ClassInventory:
		e.invDue = now.Add(5 * time.Second)
	case docker.ClassResync:
		e.wantResync = true
	}
}

func (e *Engine) interruptCycle() {
	e.Queue.Clear()
	_ = e.Store.Save()
	e.WriteStatus()
}

// Cycle refreshes databases, inventories images, and scans each one.
func (e *Engine) Cycle(ctx context.Context, reason string) {
	if !e.dbReady() {
		e.finishWaiters(1, 0)
		return
	}
	now := e.now()
	e.Store.Lock()
	e.Store.State().Schedule.LastCycleStarted = now
	e.Store.Unlock()
	if reason != "manual" {
		e.refresh(ctx)
	}
	if err := e.Docker.Ping(ctx); err != nil {
		e.setDocker(false, time.Time{})
		logx.Error("tvd", "docker unreachable", "err", err.Error())
		e.noteCycle(0, 0)
		_ = e.Store.Save()
		e.WriteStatus()
		e.finishWaiters(1, 0)
		return
	}
	e.setDocker(true, e.now())
	e.syncInventory(ctx, "cycle")
	failed := 0
	total := e.Queue.Progress().Total
	started := e.now()
	for {
		if ctx.Err() != nil {
			e.interruptCycle()
			e.finishWaiters(1, 0)
			return
		}
		if e.Hook != nil {
			e.Hook()
		}
		it, ok := e.Queue.Next()
		if !ok {
			break
		}
		if e.OnScan != nil {
			e.OnScan()
		}
		err := e.scanOne(ctx, it)
		if errors.Is(err, context.Canceled) {
			e.interruptCycle()
			e.finishWaiters(1, 0)
			return
		}
		if err != nil && it.Cycle {
			failed++
		}
		e.Queue.Done()
		_ = e.Store.Save()
	}
	e.lastSeconds = int(e.now().Sub(started).Seconds())
	e.Store.Retain(e.now(), e.Cfg.RetentionDays, e.Cfg.KeepReports)
	for _, id := range e.Store.ForgetGone(e.now()) {
		if e.Index != nil {
			e.Index.Delete(id)
		}
	}
	limit := int64(e.Cfg.ScanCacheMaxGB) * 1024 * 1024 * 1024
	if size := e.Trivy.CacheBytes(); limit > 0 && size > limit {
		if err := e.Trivy.CleanScanCache(ctx); err != nil {
			logx.Error("tvd", "scan cache clear failed", "err", err.Error())
		} else {
			logx.Info("tvd", "scan cache cleared", "size_gb", strconv.FormatFloat(float64(size)/(1024*1024*1024), 'f', 1, 64))
		}
	}
	e.Queue.EndCycle()
	e.noteCycle(total, failed)
	e.Store.Lock()
	st := e.Store.State()
	st.Schedule.LastCycleFinished = e.now()
	st.Schedule.NextCycle = schedule.Next(e.now(), e.Cfg.ScanAt, e.Cfg.Location)
	st.TrivyVersion = e.Trivy.Version()
	e.Store.Unlock()
	_ = e.Store.Save()
	e.WriteStatus()
	e.finishWaiters(failed, total)
}

// EnqueueScan asks the run loop for a full cycle without a database refresh.
func (e *Engine) EnqueueScan() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Queue.Busy("cycle") || e.wantCycle || e.wantFull {
		return false
	}
	e.wantCycle = true
	return true
}

// EnqueueImage queues one image at manual priority.
func (e *Engine) EnqueueImage(id string) { e.RequestScan(id) }

// EnqueueRefresh asks the run loop to refresh the databases.
func (e *Engine) EnqueueRefresh() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.Queue.Busy("refresh") {
		e.wantRefresh = true
	}
}

// Report returns the newest uncompressed report.
func (e *Engine) Report(id string) ([]byte, error) { return e.Store.ReadReport(id) }

// SBOM returns the uncompressed CycloneDX document.
func (e *Engine) SBOM(id string) ([]byte, error) { return e.Store.ReadSBOM(id) }

// Known reports whether the image is on the dashboard.
func (e *Engine) Known(id string) bool {
	e.Store.RLock()
	defer e.Store.RUnlock()
	_, ok := e.Store.State().Images["sha256:"+id]
	return ok
}

// Match returns the unique image ID with the hex prefix.
func (e *Engine) Match(prefix string) (string, int) {
	e.Store.RLock()
	defer e.Store.RUnlock()
	var hit string
	n := 0
	for id := range e.Store.State().Images {
		hex := strings.TrimPrefix(id, "sha256:")
		if strings.HasPrefix(hex, prefix) {
			hit = hex
			n++
		}
	}
	return hit, n
}

// RequestRefresh runs a database refresh when one is not already running.
func (e *Engine) RequestRefresh(ctx context.Context) {
	if e.Queue.Busy("refresh") {
		return
	}
	e.Queue.SetRefresh(true)
	e.refresh(ctx)
	e.Queue.SetRefresh(false)
	_ = e.Store.Save()
}

// RequestScan queues one image at manual priority and regenerates its SBOM.
func (e *Engine) RequestScan(id string) int {
	e.Queue.Push(Item{ID: id, Pri: priManual, Reason: "manual", Regen: true})
	return e.Queue.Position(id)
}

func (e *Engine) ensureDB(ctx context.Context) {
	if _, _, _, ok := e.Trivy.DBMeta(); !ok {
		if err := e.Trivy.DownloadDB(ctx); err != nil {
			logx.Error("tvd", "db refresh failed", "err", err.Error())
			e.setRefreshError(err.Error())
		}
	}
	if _, _, _, ok := e.Trivy.DBMeta(); ok {
		e.recordDB()
		if e.Cfg.JavaDB && !e.Trivy.JavaPresent() {
			if err := e.Trivy.DownloadJavaDB(ctx); err != nil {
				logx.Error("tvd", "java db refresh failed", "err", err.Error())
			}
		}
	}
	e.setJavaPresent(e.Trivy.JavaPresent())
}

func (e *Engine) refresh(ctx context.Context) {
	if err := e.Trivy.DownloadDB(ctx); err != nil {
		logx.Error("tvd", "db refresh failed", "err", err.Error())
		e.setRefreshError(err.Error())
	} else {
		e.setRefreshError("")
		e.recordDB()
		e.Store.RLock()
		updated := e.Store.State().DB.UpdatedAt
		e.Store.RUnlock()
		logx.Info("tvd", "db refreshed", "updated_at", updated.Format(time.RFC3339))
	}
	if e.Cfg.JavaDB {
		if err := e.Trivy.DownloadJavaDB(ctx); err != nil {
			logx.Error("tvd", "java db refresh failed", "err", err.Error())
		}
	}
	e.setJavaPresent(e.Trivy.JavaPresent())
}

func (e *Engine) recordDB() {
	u, n, d, ok := e.Trivy.DBMeta()
	if !ok {
		return
	}
	e.Store.Lock()
	db := &e.Store.State().DB
	db.UpdatedAt = u
	db.NextUpdate = n
	db.DownloadedAt = d
	e.Store.Unlock()
}

func (e *Engine) setRefreshError(msg string) {
	e.Store.Lock()
	e.Store.State().DB.RefreshError = msg
	e.Store.Unlock()
}

func (e *Engine) setJavaPresent(on bool) {
	e.Store.Lock()
	e.Store.State().DB.JavaDBPresent = on
	e.Store.Unlock()
}

func (e *Engine) setDocker(ok bool, at time.Time) {
	e.mu.Lock()
	e.dockerOK = ok
	if ok {
		e.proxyOKAt = at
	}
	e.mu.Unlock()
}

func (e *Engine) dbReady() bool {
	_, _, _, ok := e.Trivy.DBMeta()
	return ok
}

func (e *Engine) needsCatchUp() bool {
	e.Store.RLock()
	last := e.Store.State().Schedule.LastCycleFinished
	e.Store.RUnlock()
	return last.IsZero() || e.now().Sub(last) > 24*time.Hour
}

func (e *Engine) scheduleDue(now time.Time) bool {
	e.Store.RLock()
	next := e.Store.State().Schedule.NextCycle
	e.Store.RUnlock()
	if next.IsZero() {
		return false
	}
	return !now.Before(next)
}

func (e *Engine) fire(ctx context.Context, now time.Time) {
	if e.wantResync {
		e.wantResync = false
		e.syncInventory(ctx, "resync")
		logx.Info("tvd", "events reconnected", "after", "resync")
	}
	if !e.invDue.IsZero() && !now.Before(e.invDue) {
		e.invDue = time.Time{}
		e.syncInventory(ctx, "touch")
	}
	if !e.eventInvDue.IsZero() && !now.Before(e.eventInvDue) {
		e.eventInvDue = time.Time{}
		e.syncInventory(ctx, "event")
	}
}

func (e *Engine) syncInventory(ctx context.Context, mode string) {
	images, err := e.Docker.Images(ctx)
	if err != nil {
		e.setDocker(false, time.Time{})
		logx.Error("tvd", "docker unreachable", "err", err.Error())
		return
	}
	cons, err := e.Docker.Containers(ctx)
	if err != nil {
		e.setDocker(false, time.Time{})
		return
	}
	e.setDocker(true, e.now())
	liveTags := map[string][]string{}
	for _, img := range images {
		id := dockerID(img.ID)
		if id == "" {
			continue
		}
		liveTags[id] = copyRealTags(img.RepoTags)
	}
	e.Store.Lock()
	var prev []inventory.PrevImage
	for id, img := range e.Store.State().Images {
		prev = append(prev, inventory.PrevImage{ID: id, Tags: img.Tags})
	}
	diff := inventory.Diff(prev, images, cons, e.Cfg.Exclude, e.Cfg.IncludeUntagged)
	now := e.now()
	kept := map[string]bool{}
	for _, img := range diff.Kept {
		st := e.Store.Image(img.ID)
		if st.FirstSeen.IsZero() {
			st.FirstSeen = now
		}
		st.LastSeen = now
		st.GoneAt = nil
		st.Tags = img.Tags
		st.RepoDigests = img.RepoDigests
		st.Size = img.Size
		st.Created = img.Created
		var uses []store.ContainerRef
		for _, u := range diff.InUse[img.ID] {
			uses = append(uses, store.ContainerRef{Name: u.Name, State: u.State})
		}
		st.Containers = uses
		if len(diff.PreviousForTag[img.ID]) > 0 {
			if st.PreviousIDForTag == nil {
				st.PreviousIDForTag = map[string]string{}
			}
			for tag, old := range diff.PreviousForTag[img.ID] {
				st.PreviousIDForTag[tag] = old
			}
		}
		kept[img.ID] = true
	}
	for _, id := range diff.Gone {
		st := e.Store.Image(id)
		if st.GoneAt == nil {
			t := now
			st.GoneAt = &t
		}
		st.Containers = nil
	}
	for id, st := range e.Store.State().Images {
		if kept[id] || st.GoneAt != nil {
			continue
		}
		// Still on the host, but excluded or an unused dangling image.
		if tags, ok := liveTags[id]; ok {
			st.Tags = tags
		}
		st.Containers = nil
		if len(st.Tags) == 0 && len(st.Containers) == 0 {
			t := now
			st.GoneAt = &t
		}
	}
	present := map[string]bool{}
	for _, hex := range diff.Scan {
		present[hex] = true
	}
	e.Queue.DropGone(present)
	switch mode {
	case "cycle":
		e.Queue.EnqueueCycle(diff.Scan)
	case "resync", "event":
		// diff.New misses an image that a touch sync already inserted.
		for _, img := range diff.Kept {
			st := e.Store.State().Images[img.ID]
			if st == nil || st.Scan.State == "" {
				e.Queue.Push(Item{ID: img.Hex, Pri: priEvent, Reason: "event"})
			}
		}
	}
	inUse := 0
	for id := range diff.InUse {
		if kept[id] {
			inUse++
		}
	}
	logx.Info("tvd", "inventory", "images", strconv.Itoa(len(diff.Kept)), "in_use", strconv.Itoa(inUse), "new", strconv.Itoa(len(diff.New)), "gone", strconv.Itoa(len(diff.Gone)))
	e.Store.Unlock()
	if mode == "touch" || mode == "event" || mode == "resync" {
		_ = e.Store.Save()
	}
}

func (e *Engine) scanOne(ctx context.Context, it Item) error {
	hex := it.ID
	id := "sha256:" + hex
	java := e.Cfg.JavaDB && e.Trivy.JavaPresent()
	logx.Info("tvd", "scan started", "image", hex, "reason", it.Reason)
	start := e.now()
	raw, tail, err := e.Trivy.Scan(ctx, hex, e.Cfg.ScanTimeout, java)
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	e.Store.Lock()
	img := e.Store.Image(id)
	if err != nil {
		img.Scan.State = "failed"
		img.Scan.At = e.now()
		img.Scan.ErrorTail = tail
		img.Scan.JavaSkipped = !java
		e.Store.Unlock()
		logx.Error("tvd", "scan failed", "image", hex, "exit", err.Error())
		return err
	}
	rep, err := trivy.Parse(raw)
	if err != nil {
		img.Scan.State = "failed"
		img.Scan.At = e.now()
		img.Scan.ErrorTail = err.Error()
		e.Store.Unlock()
		logx.Error("tvd", "scan failed", "image", hex, "exit", err.Error())
		return err
	}
	against, prevFindings, hasPrev := e.Store.Comparison(hex, img.Tags, img.PreviousIDForTag)
	var newer, fixed []trivy.Finding
	if hasPrev {
		newer, fixed = store.DiffFindings(prevFindings, rep.Findings())
		img.Delta = store.DeltaState{New: len(newer), Fixed: len(fixed), Against: &against}
	} else {
		img.Delta = store.DeltaState{}
	}
	if _, err := e.Store.WriteReport(hex, e.now(), raw); err != nil {
		e.Store.Unlock()
		return err
	}
	counts, fixable := rep.Counts()
	img.Counts = countOf(counts)
	img.Fixable = countOf(fixable)
	img.OS = trivy.OSLabel(rep.OSFamily, rep.OSName)
	img.Scan = store.ScanState{
		State: "ok", At: e.now(), Trivy: e.Trivy.Version(),
		DBUpdatedAt: e.Store.State().DB.UpdatedAt, JavaSkipped: !java, ErrorTail: "",
	}
	e.Index.Replace(id, rep.Findings())
	if len(newer) > 0 || len(fixed) > 0 {
		_ = e.Store.AppendChange(store.ChangeLine{
			At: e.now(), ID: id, Against: against, New: store.Items(newer), Fixed: store.Items(fixed),
		})
	}
	inUse := len(img.Containers) > 0
	_ = e.Store.AppendHistory(store.HistoryLine{
		Date: e.now().In(e.loc()).Format("2006-01-02"), ID: id, InUse: inUse,
		Counts: img.Counts, Fixable: img.Fixable,
	})
	needSBOM := it.Regen || img.SBOM == nil || img.SBOM.Trivy != e.Trivy.Version()
	critical, high, fixHigh := img.Counts.Critical, img.Counts.High, img.Fixable.High
	deltaNew, deltaFixed := img.Delta.New, img.Delta.Fixed
	e.Store.Unlock()
	if needSBOM {
		body, _, sbomErr := e.Trivy.SBOM(ctx, hex, e.Cfg.ScanTimeout, java)
		if errors.Is(sbomErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		e.Store.Lock()
		img = e.Store.Image(id)
		if sbomErr != nil {
			logx.Error("tvd", "sbom failed", "image", hex, "err", sbomErr.Error())
		} else if err := e.Store.WriteSBOM(hex, body); err != nil {
			logx.Error("tvd", "sbom failed", "image", hex, "err", err.Error())
		} else {
			img.SBOM = &store.SBOMState{At: e.now(), Trivy: e.Trivy.Version()}
		}
		e.Store.Unlock()
	}
	logx.Info("tvd", "scan finished", "image", hex, "critical", strconv.Itoa(critical), "high", strconv.Itoa(high), "fixable_high", strconv.Itoa(fixHigh), "new", strconv.Itoa(deltaNew), "fixed", strconv.Itoa(deltaFixed), "java_skipped", strconv.FormatBool(!java), "seconds", strconv.Itoa(int(e.now().Sub(start).Seconds())))
	return nil
}

func (e *Engine) noteCycle(total, failed int) {
	e.mu.Lock()
	e.lastImages = total
	e.lastFailed = failed
	e.mu.Unlock()
	e.Store.Lock()
	defer e.Store.Unlock()
	sched := &e.Store.State().Schedule
	sched.LastCycleImages = total
	sched.LastCycleSeconds = e.lastSeconds
	if total == 0 {
		return
	}
	if failed == total {
		sched.FailedAllStreak++
		return
	}
	sched.FailedAllStreak = 0
}

func (e *Engine) finishWaiters(failed, total int) {
	e.mu.Lock()
	waiters := e.waiters
	e.waiters = nil
	e.mu.Unlock()
	for _, ch := range waiters {
		ch <- waitResult{failed: failed, total: total}
	}
}

// ScanNow queues a full cycle. With wait, it blocks until that cycle ends.
func (e *Engine) ScanNow(wait bool) (int, func() (int, int)) {
	e.mu.Lock()
	pos := 1
	if e.Queue.Busy("cycle") || e.wantFull || e.wantCycle {
		pos = 0
	} else {
		e.wantFull = true
	}
	var ch chan waitResult
	if wait {
		ch = make(chan waitResult, 1)
		e.waiters = append(e.waiters, ch)
	}
	e.mu.Unlock()
	if !wait {
		return pos, nil
	}
	return pos, func() (int, int) {
		res := <-ch
		return res.failed, res.total
	}
}

// Run is the process loop. It returns nil after SIGTERM once state is saved.
func (e *Engine) Run(ctx context.Context) error {
	e.Startup(ctx)
	if e.StatusPath == "" {
		e.StatusPath = "/run/tvd/status.json"
	}
	events := make(chan docker.Parsed, 32)
	go e.follow(ctx, events)
	go e.heartbeat(ctx)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.Trivy.Stop()
			_ = e.Store.Save()
			e.WriteStatus()
			return nil
		case ev := <-events:
			e.NoteEvent(ev, e.now())
		case <-tick.C:
			e.Tick(ctx, e.now())
		}
	}
}

func (e *Engine) heartbeat(ctx context.Context) {
	status := time.NewTicker(30 * time.Second)
	ping := time.NewTicker(2 * time.Minute)
	defer status.Stop()
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-status.C:
			e.WriteStatus()
		case <-ping.C:
			e.pingProxy(ctx)
		}
	}
}

func (e *Engine) pingProxy(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := e.Docker.Ping(pctx)
	e.mu.Lock()
	if err != nil {
		e.dockerOK = false
	} else {
		e.dockerOK = true
		e.proxyOKAt = e.now()
	}
	e.mu.Unlock()
}

func (e *Engine) follow(ctx context.Context, out chan<- docker.Parsed) {
	docker.Follow(ctx, func(ctx context.Context) (io.ReadCloser, error) {
		return e.Docker.Events(ctx)
	}, nil, e.Now, func(id string) bool {
		e.Store.RLock()
		defer e.Store.RUnlock()
		img := e.Store.State().Images[id]
		return img != nil && img.Scan.State == "ok"
	}, out)
}

// WriteStatus rewrites the health file.
func (e *Engine) WriteStatus() {
	if e.StatusPath == "" {
		return
	}
	_, _, _, ok := e.Trivy.DBMeta()
	e.Store.RLock()
	dbAt := e.Store.State().DB.UpdatedAt
	streak := e.Store.State().Schedule.FailedAllStreak
	e.Store.RUnlock()
	e.mu.Lock()
	st := Status{
		At: e.now(), ProxyOKAt: e.proxyOKAt, DBPresent: ok,
		DBUpdatedAt: dbAt, FailedAllStreak: streak,
		LastCycleImages: e.lastImages,
	}
	e.mu.Unlock()
	e.statusMu.Lock()
	defer e.statusMu.Unlock()
	_ = WriteStatus(e.StatusPath, st)
}

func dockerID(id string) string {
	hex := strings.TrimPrefix(id, "sha256:")
	if len(hex) != 64 {
		return ""
	}
	for _, c := range hex {
		if c < '0' || (c > '9' && c < 'a') || c > 'f' {
			return ""
		}
	}
	return "sha256:" + hex
}

func copyRealTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if t == "" || t == "<none>:<none>" {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) loc() *time.Location {
	if e.Cfg.Location != nil {
		return e.Cfg.Location
	}
	return time.UTC
}

func countOf(m map[string]int) store.Counts {
	return store.Counts{Critical: m["CRITICAL"], High: m["HIGH"], Medium: m["MEDIUM"], Low: m["LOW"], Unknown: m["UNKNOWN"]}
}
