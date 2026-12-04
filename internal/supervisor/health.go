package supervisor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Status is the file tvd healthcheck reads.
type Status struct {
	At              time.Time `json:"at"`
	ProxyOKAt       time.Time `json:"proxy_ok_at"`
	DBUpdatedAt     time.Time `json:"db_updated_at"`
	DBPresent       bool      `json:"db_present"`
	FailedAllStreak int       `json:"failed_all_streak"`
	LastCycleImages int       `json:"last_cycle_images"`
}

// WriteStatus writes the health file atomically.
// Each call uses its own temporary file so two writers cannot truncate one shared tmp.
func WriteStatus(path string, st Status) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), "status-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	done = true
	return nil
}

// ReadStatus loads the health file.
func ReadStatus(path string) (Status, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return Status{}, err
	}
	return st, nil
}

// Evaluate exits the healthcheck when any failure condition holds.
func Evaluate(st Status, now time.Time, maxAge time.Duration) error {
	var bad []string
	if st.At.IsZero() || now.Sub(st.At) > 120*time.Second {
		bad = append(bad, "status stale")
	}
	if st.ProxyOKAt.IsZero() || now.Sub(st.ProxyOKAt) > 10*time.Minute {
		bad = append(bad, "proxy")
	}
	if !st.DBPresent || st.DBUpdatedAt.IsZero() || now.Sub(st.DBUpdatedAt) > maxAge {
		bad = append(bad, "database")
	}
	if st.FailedAllStreak >= 2 {
		bad = append(bad, "failed cycles")
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, ", "))
	}
	return nil
}
