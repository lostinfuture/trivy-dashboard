package supervisor

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"trivy-dashboard/internal/config"
	"trivy-dashboard/internal/docker"
	"trivy-dashboard/internal/store"
	"trivy-dashboard/internal/trivy"
)

type fakeDocker struct {
	mu         sync.Mutex
	calls      []string
	images     []docker.Image
	containers []docker.Container
	pingErr    error
}

func (f *fakeDocker) add(name string) {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
}
func (f *fakeDocker) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
func (f *fakeDocker) Ping(ctx context.Context) error {
	f.add("ping")
	return f.pingErr
}
func (f *fakeDocker) Images(ctx context.Context) ([]docker.Image, error) {
	f.add("images")
	return f.images, nil
}
func (f *fakeDocker) Containers(ctx context.Context) ([]docker.Container, error) {
	f.add("containers")
	return f.containers, nil
}
func (f *fakeDocker) Events(ctx context.Context) (io.ReadCloser, error) {
	f.add("events")
	pr, pw := io.Pipe()
	go func() {
		<-ctx.Done()
		_ = pw.Close()
	}()
	return pr, nil
}

type fakeTrivy struct {
	mu       sync.Mutex
	calls    []string
	db       bool
	java     bool
	noJava   bool
	failDB   int
	failScan bool
	running  int
	maxRun   int
	cache    int64
	updated  time.Time
	block    <-chan struct{}
}

func (f *fakeTrivy) add(name string) {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
}
func (f *fakeTrivy) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
func (f *fakeTrivy) DownloadDB(ctx context.Context) error {
	f.add("download-db")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDB > 0 {
		f.failDB--
		return errors.New("db down")
	}
	f.db = true
	if f.updated.IsZero() {
		f.updated = time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	}
	return nil
}
func (f *fakeTrivy) DownloadJavaDB(ctx context.Context) error {
	f.add("download-java")
	if f.noJava {
		return nil
	}
	f.mu.Lock()
	f.java = true
	f.mu.Unlock()
	return nil
}
func (f *fakeTrivy) Scan(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error) {
	f.mu.Lock()
	f.running++
	if f.running > f.maxRun {
		f.maxRun = f.running
	}
	f.calls = append(f.calls, "scan:"+id+":"+boolStr(java))
	block := f.block
	fail := f.failScan
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.running--
		f.mu.Unlock()
	}()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, "killed", ctx.Err()
		}
	}
	if fail {
		return nil, "boom", &trivy.ExitError{Code: 1, Tail: "boom"}
	}
	return []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.24.0"}},"Results":[{"Target":"t","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"musl","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}`), "", nil
}
func (f *fakeTrivy) SBOM(ctx context.Context, id string, timeout time.Duration, java bool) ([]byte, string, error) {
	f.add("sbom:" + id)
	return []byte(`{"bomFormat":"CycloneDX"}`), "", nil
}
func (f *fakeTrivy) CleanScanCache(ctx context.Context) error {
	f.add("clean")
	return nil
}
func (f *fakeTrivy) DBMeta() (time.Time, time.Time, time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.db {
		return time.Time{}, time.Time{}, time.Time{}, false
	}
	return f.updated, f.updated.Add(24 * time.Hour), f.updated, true
}
func (f *fakeTrivy) JavaPresent() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.java }
func (f *fakeTrivy) CacheBytes() int64 { return f.cache }
func (f *fakeTrivy) Version() string   { return "0.76.2" }
func (f *fakeTrivy) Stop()             { f.add("stop") }

func boolStr(v bool) string {
	if v {
		return "java"
	}
	return "nojava"
}

func hex(c byte) string { return strings.Repeat(string(c), 64) }

func newEng(t *testing.T, d *fakeDocker, tr *fakeTrivy) *Engine {
	t.Helper()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loc := time.UTC
	return &Engine{
		Cfg: config.Run{
			Location: loc, ScanAt: "05:15", ScanTimeout: time.Minute, EventDebounce: time.Minute,
			JavaDB: true, RetentionDays: 90, KeepReports: 14, ScanCacheMaxGB: 5,
		},
		Docker: d, Trivy: tr, Store: s, Index: store.NewIndex(), Queue: &Queue{},
		Now: func() time.Time { return time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC) },
	}
}

func TestStartupOrderAndBootGate(t *testing.T) {
	d := &fakeDocker{}
	tr := &fakeTrivy{failDB: 1}
	e := newEng(t, d, tr)
	e.Startup(context.Background())
	got := append(d.list(), tr.list()...)
	joined := strings.Join(got, ",")
	if !strings.Contains(joined, "ping") || !strings.Contains(joined, "download-db") {
		t.Fatal(joined)
	}
	if strings.Contains(joined, "scan:") {
		t.Fatal("scanned during boot")
	}
	if d.list()[0] != "ping" {
		t.Fatal(d.list())
	}
	now := e.now()
	e.Tick(context.Background(), now.Add(4*time.Minute))
	if strings.Count(strings.Join(tr.list(), ","), "download-db") != 1 {
		t.Fatal(tr.list())
	}
	e.Tick(context.Background(), now.Add(5*time.Minute))
	if strings.Count(strings.Join(tr.list(), ","), "download-db") != 2 {
		t.Fatal(tr.list())
	}
	if !e.dbReady() {
		t.Fatal("db")
	}
}

func TestCyclePaths(t *testing.T) {
	id := hex('a')
	d := &fakeDocker{images: []docker.Image{{ID: "sha256:" + id, RepoTags: []string{"alpine:3.24"}}}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)}
	e := newEng(t, d, tr)
	e.Store.Image("sha256:" + id).Counts.Critical = 5
	tr.failScan = true
	e.Cycle(context.Background(), "schedule")
	img := e.Store.State().Images["sha256:"+id]
	if img.Counts.Critical != 5 || img.Scan.State != "failed" {
		t.Fatalf("failed scan %+v", img)
	}
	if e.Store.State().Schedule.FailedAllStreak != 1 {
		t.Fatal(e.Store.State().Schedule.FailedAllStreak)
	}

	tr.failScan = false
	tr.java = false
	tr.noJava = true
	e.Queue.EndCycle()
	e.Cycle(context.Background(), "schedule")
	img = e.Store.State().Images["sha256:"+id]
	if img.Scan.State != "ok" || !img.Scan.JavaSkipped || img.Counts.High != 1 {
		t.Fatalf("java skip %+v", img.Scan)
	}
	if e.Store.State().Schedule.FailedAllStreak != 0 {
		t.Fatal("streak not reset")
	}
	calls := strings.Join(tr.list(), ",")
	if !strings.Contains(calls, "scan:"+id+":nojava") {
		t.Fatal(calls)
	}

	d.images = nil
	e.Queue.EndCycle()
	e.Cycle(context.Background(), "schedule")
	if e.Store.State().Schedule.FailedAllStreak != 0 {
		t.Fatal("zero image cycle counted")
	}

	d.pingErr = errors.New("down")
	d.images = []docker.Image{{ID: "sha256:" + id, RepoTags: []string{"alpine:3.24"}}}
	before := img.Counts.High
	e.Queue.EndCycle()
	e.Cycle(context.Background(), "schedule")
	if e.Store.State().Images["sha256:"+id].Counts.High != before {
		t.Fatal("unreachable changed results")
	}
	if e.dockerOK {
		t.Fatal("docker ok")
	}
}

func TestRefreshFailureStillScans(t *testing.T) {
	id := hex('b')
	d := &fakeDocker{images: []docker.Image{{ID: "sha256:" + id, RepoTags: []string{"alpine:3"}}}}
	tr := &fakeTrivy{db: true, java: true, failDB: 1, updated: time.Date(2026, 11, 19, 1, 0, 0, 0, time.UTC)}
	e := newEng(t, d, tr)
	e.Cycle(context.Background(), "schedule")
	if e.Store.State().DB.RefreshError == "" {
		t.Fatal("refresh error not recorded")
	}
	if e.Store.State().Images["sha256:"+id].Scan.State != "ok" {
		t.Fatal("did not scan")
	}
}

func TestScanNowWaitUnblocks(t *testing.T) {
	d := &fakeDocker{pingErr: errors.New("down")}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	_, wait := e.ScanNow(true)
	done := make(chan struct{})
	var failed, total int
	go func() {
		failed, total = wait()
		close(done)
	}()
	e.Cycle(context.Background(), "schedule")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scan-now --wait hung")
	}
	if failed != 1 || total != 0 {
		t.Fatalf("abort result failed=%d total=%d", failed, total)
	}
}

func TestStartupSkipsEventQueueDuringCatchUp(t *testing.T) {
	id := hex('a')
	d := &fakeDocker{images: []docker.Image{{ID: "sha256:" + id, RepoTags: []string{"app:1"}}}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	e.Startup(context.Background())
	if !e.catchUpAt.IsZero() && e.Queue.HasWork() {
		t.Fatal("catch-up queued an early scan")
	}
	if strings.Contains(strings.Join(d.list(), ","), "images") {
		t.Fatal(d.list())
	}
}

func TestStartupQueuesUnscannedWithoutCatchUp(t *testing.T) {
	id := hex('b')
	full := "sha256:" + id
	d := &fakeDocker{images: []docker.Image{{ID: full, RepoTags: []string{"app:1"}}}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	e.Store.State().Schedule.LastCycleFinished = e.now()
	e.Store.State().Schedule.NextCycle = e.now().Add(24 * time.Hour)
	e.Startup(context.Background())
	if !e.catchUpAt.IsZero() {
		t.Fatal("catch-up armed after a recent cycle")
	}
	if !e.Queue.HasWork() {
		t.Fatal("unscanned image was not queued")
	}
}

func TestScanNowWaitCancelIsAbort(t *testing.T) {
	id := hex('c')
	d := &fakeDocker{images: []docker.Image{{ID: "sha256:" + id, RepoTags: []string{"a:1"}}}}
	block := make(chan struct{})
	tr := &fakeTrivy{db: true, java: true, updated: time.Now(), block: block}
	e := newEng(t, d, tr)
	_, wait := e.ScanNow(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var failed, total int
	done := make(chan struct{})
	go func() {
		failed, total = wait()
		close(done)
	}()
	go e.Cycle(ctx, "schedule")
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(strings.Join(tr.list(), ","), "scan:") {
		if time.Now().After(deadline) {
			close(block)
			t.Fatal("scan did not start", tr.list())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(block)
		t.Fatal("scan-now --wait hung after cancel")
	}
	if failed != 1 || total != 0 {
		t.Fatalf("cancel result failed=%d total=%d", failed, total)
	}
}

func TestEventQueuesUnscanned(t *testing.T) {
	id := hex('a')
	full := "sha256:" + id
	d := &fakeDocker{images: []docker.Image{{ID: full, RepoTags: []string{"app:1"}}}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	img := e.Store.Image(full)
	img.Tags = []string{"app:1"}
	img.Scan.State = ""
	e.NoteEvent(docker.Parsed{Class: docker.ClassScan, Action: "pull"}, e.now())
	e.fire(context.Background(), e.now().Add(time.Minute))
	if !e.Queue.HasWork() {
		t.Fatal("unscanned image was not queued")
	}
}

func TestEvents(t *testing.T) {
	id := "sha256:" + hex('c')
	d := &fakeDocker{images: []docker.Image{{ID: id, RepoTags: []string{"new:1"}}}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	t0 := e.now()
	ev := docker.Parsed{Class: docker.ClassScan, Action: "pull", ImageID: id}
	e.NoteEvent(ev, t0)
	e.NoteEvent(ev, t0.Add(10*time.Second))
	e.NoteEvent(ev, t0.Add(20*time.Second))
	e.fire(context.Background(), t0.Add(20*time.Second+time.Minute-time.Second))
	if strings.Contains(strings.Join(tr.list(), ","), "scan:") || strings.Contains(strings.Join(d.list(), ","), "images") {
		t.Fatal("early", tr.list(), d.list())
	}
	e.fire(context.Background(), t0.Add(20*time.Second+time.Minute))
	if !e.Queue.HasWork() {
		t.Fatal("event did not queue the new image")
	}
	e.Tick(context.Background(), t0.Add(20*time.Second+time.Minute))
	n := strings.Count(strings.Join(tr.list(), ","), "scan:")
	if n != 1 {
		t.Fatal(tr.list())
	}
	before := len(d.list())
	e.NoteEvent(docker.Parsed{Class: docker.ClassInventory, Action: "start"}, t0)
	e.fire(context.Background(), t0.Add(4*time.Second))
	if len(d.list()) != before {
		t.Fatal("inventory early")
	}
	e.fire(context.Background(), t0.Add(5*time.Second))
	if len(d.list()) == before {
		t.Fatal("inventory missing")
	}
	if e.Queue.HasWork() {
		t.Fatal("inventory queued a scan")
	}
	id2 := "sha256:" + hex('9')
	d.images = []docker.Image{{ID: id2, RepoTags: []string{"other:1"}}}
	e.NoteEvent(docker.Parsed{Class: docker.ClassResync}, t0)
	e.fire(context.Background(), t0)
	if !e.Queue.HasWork() {
		t.Fatal("resync did not queue the new image")
	}
}

func TestManualAheadAndCache(t *testing.T) {
	a, b := hex('d'), hex('e')
	d := &fakeDocker{images: []docker.Image{
		{ID: "sha256:" + a, RepoTags: []string{"a:1"}},
		{ID: "sha256:" + b, RepoTags: []string{"b:1"}},
	}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now(), cache: 6 << 30}
	e := newEng(t, d, tr)
	once := true
	e.Hook = func() {
		if once {
			once = false
			e.Queue.Push(Item{ID: b, Pri: priManual, Reason: "manual", Regen: true})
		}
	}
	e.Cycle(context.Background(), "schedule")
	calls := tr.list()
	var scans []string
	for _, c := range calls {
		if strings.HasPrefix(c, "scan:") {
			scans = append(scans, c)
		}
	}
	if len(scans) < 2 || !strings.Contains(scans[0], b) {
		t.Fatalf("order %v", scans)
	}
	if !strings.Contains(strings.Join(calls, ","), "clean") {
		t.Fatal(calls)
	}
	if tr.maxRun != 1 {
		t.Fatal(tr.maxRun)
	}
}

func TestShutdownStopsChild(t *testing.T) {
	id1, id2 := hex('f'), hex('e')
	d := &fakeDocker{images: []docker.Image{
		{ID: "sha256:" + id1, RepoTags: []string{"a:1"}},
		{ID: "sha256:" + id2, RepoTags: []string{"b:1"}},
	}}
	block := make(chan struct{})
	tr := &fakeTrivy{db: true, java: true, updated: time.Now(), block: block}
	e := newEng(t, d, tr)
	e.CatchUpDelay = -time.Second
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(strings.Join(tr.list(), ","), "scan:") {
		if time.Now().After(deadline) {
			t.Fatal("scan did not start", tr.list())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		close(block)
		t.Fatal("run did not return")
	}
	calls := strings.Join(tr.list(), ",")
	if !strings.Contains(calls, "stop") {
		t.Fatal(tr.list())
	}
	if strings.Count(calls, "scan:") != 1 {
		t.Fatal(tr.list())
	}
	e.Store.RLock()
	defer e.Store.RUnlock()
	st := e.Store.State()
	if st.Schedule.FailedAllStreak != 0 || !st.Schedule.LastCycleFinished.IsZero() {
		t.Fatalf("schedule %+v", st.Schedule)
	}
	for _, id := range []string{id1, id2} {
		img := st.Images["sha256:"+id]
		if img != nil && img.Scan.State == "failed" {
			t.Fatalf("%s marked failed", id)
		}
	}
}

func TestSelfTestOK(t *testing.T) {
	rep := &trivy.Report{SchemaVersion: 2, OSFamily: "alpine"}
	if err := SelfTestOK(rep, []byte(`{"bomFormat":"CycloneDX"}`)); err != nil {
		t.Fatal(err)
	}
	if err := SelfTestOK(rep, []byte(`{}`)); err == nil {
		t.Fatal("bad sbom")
	}
	rep.OSFamily = "debian"
	if err := SelfTestOK(rep, []byte(`{"bomFormat":"CycloneDX"}`)); err == nil {
		t.Fatal("family")
	}
}

func TestSyncDropsDanglingTags(t *testing.T) {
	oldID := "sha256:" + hex('a')
	newID := "sha256:" + hex('b')
	excl := "sha256:" + hex('c')
	d := &fakeDocker{images: []docker.Image{
		{ID: newID, RepoTags: []string{"tvd:dev"}},
		{ID: oldID, RepoTags: []string{"<none>:<none>"}},
		{ID: excl, RepoTags: []string{"skip:1"}},
	}}
	tr := &fakeTrivy{db: true, java: true, updated: time.Now()}
	e := newEng(t, d, tr)
	e.Cfg.Exclude = []string{"skip:*"}
	old := e.Store.Image(oldID)
	old.Tags = []string{"tvd:dev"}
	old.Scan.State = "ok"
	ex := e.Store.Image(excl)
	ex.Tags = []string{"skip:1"}
	ex.Containers = []store.ContainerRef{{Name: "x", State: "running"}}
	e.syncInventory(context.Background(), "touch")
	e.Store.RLock()
	defer e.Store.RUnlock()
	st := e.Store.State()
	if st.Images[oldID] == nil || st.Images[oldID].GoneAt == nil || len(st.Images[oldID].Tags) != 0 {
		t.Fatalf("dangling %+v", st.Images[oldID])
	}
	if st.Images[excl] == nil || st.Images[excl].GoneAt != nil || len(st.Images[excl].Tags) != 1 || st.Images[excl].Tags[0] != "skip:1" {
		t.Fatalf("excluded %+v", st.Images[excl])
	}
	if len(st.Images[excl].Containers) != 0 {
		t.Fatal(st.Images[excl].Containers)
	}
	if st.Images[newID] == nil || st.Images[newID].GoneAt != nil || len(st.Images[newID].Tags) != 1 || st.Images[newID].Tags[0] != "tvd:dev" {
		t.Fatalf("kept %+v", st.Images[newID])
	}
}
