// Package store persists scan results as files under /data.
package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"trivy-dashboard/internal/logx"
	"trivy-dashboard/internal/trivy"
)

// Store is the /data directory.
type Store struct {
	mu    sync.RWMutex
	root  string
	state *State
}

// Lock guards state mutations from the run loop.
func (s *Store) Lock() { s.mu.Lock() }

// Unlock releases Lock.
func (s *Store) Unlock() { s.mu.Unlock() }

// RLock guards state reads from HTTP handlers.
func (s *Store) RLock() { s.mu.RLock() }

// RUnlock releases RLock.
func (s *Store) RUnlock() { s.mu.RUnlock() }

// Open loads state.json, rebuilding it from reports when the file is missing or invalid.
func Open(root string) (*Store, error) {
	s := &Store{root: root, state: newState()}
	for _, d := range []string{root, filepath.Join(root, "sbom"), filepath.Join(root, "reports"), filepath.Join(root, "tmp"), filepath.Join(root, "home")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		_ = os.Chmod(d, 0o700)
	}
	b, err := os.ReadFile(filepath.Join(root, "state.json"))
	missing := os.IsNotExist(err)
	invalid := err != nil || json.Unmarshal(b, s.state) != nil || s.state.Version != 1 || s.state.Images == nil
	if invalid {
		reports, _ := os.ReadDir(filepath.Join(root, "reports"))
		if !missing || len(reports) > 0 {
			logx.Warn("store", "state.json rebuilt", "err", errString(err, b))
		}
		s.state = newState()
		if err := s.rebuildFromReports(); err != nil {
			return nil, err
		}
		if err := s.Save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func errString(err error, b []byte) string {
	if err != nil {
		return err.Error()
	}
	if len(b) == 0 {
		return "empty"
	}
	return "invalid"
}

// State returns the in-memory state.
func (s *Store) State() *State { return s.state }

// Save writes state.json atomically.
func (s *Store) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeAtomic(filepath.Join(s.root, "state.json"), b)
}

// Image returns the state row for a sha256: id, creating it when missing.
func (s *Store) Image(id string) *ImageState {
	if s.state.Images == nil {
		s.state.Images = map[string]*ImageState{}
	}
	img := s.state.Images[id]
	if img == nil {
		img = &ImageState{}
		s.state.Images[id] = img
	}
	return img
}

// WriteReport gzips a report and stores it under reports/<hex>/.
func (s *Store) WriteReport(hex string, when time.Time, raw []byte) (string, error) {
	name := when.UTC().Format("20060102T150405") + "Z.json.gz"
	if strings.Contains(name, ":") {
		return "", fmt.Errorf("report name %s", name)
	}
	dir := filepath.Join(s.root, "reports", hex)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	body, err := gzipBytes(raw)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := writeAtomic(path, body); err != nil {
		return "", err
	}
	return path, nil
}

// WriteSBOM stores a gzipped CycloneDX document.
func (s *Store) WriteSBOM(hex string, raw []byte) error {
	body, err := gzipBytes(raw)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.root, "sbom", hex+".cdx.json.gz"), body)
}

// ErrTooLarge is returned when a decompressed report or SBOM exceeds the caller's cap.
var ErrTooLarge = errors.New("read limit exceeded")

// ReadReport returns the newest uncompressed report for an image.
func (s *Store) ReadReport(hex string) ([]byte, error) {
	return s.ReadReportLimit(hex, 0)
}

// ReadReportLimit reads the newest report, stopping after maxBytes decompressed bytes.
// maxBytes <= 0 means no cap.
func (s *Store) ReadReportLimit(hex string, maxBytes int64) ([]byte, error) {
	files := s.reportFiles(hex)
	if len(files) == 0 {
		return nil, os.ErrNotExist
	}
	return readGzipLimit(files[len(files)-1], maxBytes)
}

// ReadSBOM returns the uncompressed SBOM, or an error when none exists.
func (s *Store) ReadSBOM(hex string) ([]byte, error) {
	return s.ReadSBOMLimit(hex, 0)
}

// ReadSBOMLimit reads the SBOM, stopping after maxBytes decompressed bytes.
// maxBytes <= 0 means no cap.
func (s *Store) ReadSBOMLimit(hex string, maxBytes int64) ([]byte, error) {
	return readGzipLimit(filepath.Join(s.root, "sbom", hex+".cdx.json.gz"), maxBytes)
}

// ReportTime parses the newest report filename as UTC.
func (s *Store) ReportTime(hex string) time.Time {
	files := s.reportFiles(hex)
	if len(files) == 0 {
		return time.Time{}
	}
	base := filepath.Base(files[len(files)-1])
	base = strings.TrimSuffix(base, ".json.gz")
	base = strings.TrimSuffix(base, "Z")
	t, err := time.ParseInLocation("20060102T150405", base, time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Comparison selects the report to diff against.
// An image with its own report is compared with that report.
// The first scan uses previous_id_for_tag of the first tag in sorted order.
func (s *Store) Comparison(hex string, tags []string, prev map[string]string) (against string, findings []trivy.Finding, ok bool) {
	if files := s.reportFiles(hex); len(files) > 0 {
		rep, err := parseFile(files[len(files)-1])
		if err != nil {
			return "", nil, false
		}
		return "sha256:" + hex, rep.Findings(), true
	}
	if len(tags) == 0 || len(prev) == 0 {
		return "", nil, false
	}
	sorted := append([]string(nil), tags...)
	sort.Strings(sorted)
	for _, tag := range sorted {
		old := prev[tag]
		if old == "" {
			continue
		}
		oldHex := strings.TrimPrefix(old, "sha256:")
		files := s.reportFiles(oldHex)
		if len(files) == 0 {
			continue
		}
		rep, err := parseFile(files[len(files)-1])
		if err != nil {
			continue
		}
		return old, rep.Findings(), true
	}
	return "", nil, false
}

// LoadIndex fills an index from the newest report of each image directory.
func (s *Store) LoadIndex(idx *Index) error {
	m := map[string][]trivy.Finding{}
	root := filepath.Join(s.root, "reports")
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files := s.reportFiles(e.Name())
		if len(files) == 0 {
			continue
		}
		rep, err := parseFile(files[len(files)-1])
		if err != nil {
			continue
		}
		m["sha256:"+e.Name()] = rep.Findings()
	}
	idx.Load(m)
	return nil
}

// AppendHistory appends one history line.
func (s *Store) AppendHistory(line HistoryLine) error {
	return appendJSONL(filepath.Join(s.root, "history.jsonl"), line)
}

// AppendChange appends one changes line.
func (s *Store) AppendChange(line ChangeLine) error {
	return appendJSONL(filepath.Join(s.root, "changes.jsonl"), line)
}

// Changes reads changes.jsonl.
func (s *Store) Changes() ([]ChangeLine, error) {
	return readChanges(filepath.Join(s.root, "changes.jsonl"))
}

// History reads history.jsonl. A missing file is an empty slice.
func (s *Store) History() ([]HistoryLine, error) {
	f, err := os.Open(filepath.Join(s.root, "history.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []HistoryLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var h HistoryLine
		if err := json.Unmarshal(line, &h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, sc.Err()
}

// Retain drops old history and changes lines and extra reports.
func (s *Store) Retain(now time.Time, days, keep int) error {
	cutoff := now.AddDate(0, 0, -days)
	if err := filterJSONL(filepath.Join(s.root, "history.jsonl"), func(b []byte) bool {
		var line HistoryLine
		if json.Unmarshal(b, &line) != nil {
			return false
		}
		t, err := time.Parse("2006-01-02", line.Date)
		return err == nil && !t.Before(cutoff)
	}); err != nil {
		return err
	}
	if err := filterJSONL(filepath.Join(s.root, "changes.jsonl"), func(b []byte) bool {
		var line ChangeLine
		if json.Unmarshal(b, &line) != nil {
			return false
		}
		return !line.At.Before(cutoff)
	}); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "reports"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files := s.reportFiles(e.Name())
		if len(files) <= keep {
			continue
		}
		for _, f := range files[:len(files)-keep] {
			_ = os.Remove(f)
		}
	}
	return nil
}

// ForgetGone deletes SBOMs, reports, and state rows for images gone longer than 7 days.
// It returns the sha256 IDs removed so the findings index can drop them too.
func (s *Store) ForgetGone(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []string
	for id, img := range s.state.Images {
		if img.GoneAt == nil || now.Sub(*img.GoneAt) <= 7*24*time.Hour {
			continue
		}
		hex := strings.TrimPrefix(id, "sha256:")
		_ = os.Remove(filepath.Join(s.root, "sbom", hex+".cdx.json.gz"))
		_ = os.RemoveAll(filepath.Join(s.root, "reports", hex))
		delete(s.state.Images, id)
		gone = append(gone, id)
	}
	return gone
}

// EmptyTmp removes and recreates /data/tmp.
func (s *Store) EmptyTmp() error {
	tmp := filepath.Join(s.root, "tmp")
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	return os.MkdirAll(tmp, 0o700)
}

func (s *Store) rebuildFromReports() error {
	entries, err := os.ReadDir(filepath.Join(s.root, "reports"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files := s.reportFiles(e.Name())
		if len(files) == 0 {
			continue
		}
		rep, err := parseFile(files[len(files)-1])
		if err != nil {
			continue
		}
		id := "sha256:" + e.Name()
		img := s.Image(id)
		c, f := rep.Counts()
		img.Counts = countsFrom(c)
		img.Fixable = countsFrom(f)
		img.OS = trivy.OSLabel(rep.OSFamily, rep.OSName)
		img.Scan.State = "ok"
		img.Scan.At = fileTime(files[len(files)-1])
		img.Tags = nil
		img.Containers = nil
		if len(files) >= 2 {
			prev, err := parseFile(files[len(files)-2])
			if err == nil {
				n, fixed := DiffFindings(prev.Findings(), rep.Findings())
				against := id
				img.Delta = DeltaState{New: len(n), Fixed: len(fixed), Against: &against}
			}
		}
	}
	return nil
}

func (s *Store) reportFiles(hex string) []string {
	dir := filepath.Join(s.root, "reports", hex)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json.gz") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	return files
}

func countsFrom(m map[string]int) Counts {
	return Counts{Critical: m["CRITICAL"], High: m["HIGH"], Medium: m["MEDIUM"], Low: m["LOW"], Unknown: m["UNKNOWN"]}
}

func fileTime(path string) time.Time {
	base := strings.TrimSuffix(filepath.Base(path), ".json.gz")
	base = strings.TrimSuffix(base, "Z")
	t, err := time.ParseInLocation("20060102T150405", base, time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}

func parseFile(path string) (*trivy.Report, error) {
	b, err := readGzip(path)
	if err != nil {
		return nil, err
	}
	return trivy.Parse(b)
}

func gzipBytes(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readGzip(path string) ([]byte, error) {
	return readGzipLimit(path, 0)
}

func readGzipLimit(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var r io.Reader = zr
	if maxBytes > 0 {
		r = io.LimitReader(zr, maxBytes+1)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(b)) > maxBytes {
		return nil, ErrTooLarge
	}
	return b, nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

func appendJSONL(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

func readChanges(path string) ([]ChangeLine, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []ChangeLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var c ChangeLine
		if err := json.Unmarshal(line, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

func filterJSONL(path string, keep func([]byte) bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var buf bytes.Buffer
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if keep(line) {
			buf.Write(line)
			buf.WriteByte('\n')
		}
	}
	return writeAtomic(path, buf.Bytes())
}
