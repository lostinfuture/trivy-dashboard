package agent

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"trivy-dashboard/internal/trivy"
)

// Meta is the envelope on every successful payload.
type Meta struct {
	SchemaVersion  string    `json:"schema_version"`
	Host           string    `json:"host"`
	GeneratedAt    time.Time `json:"generated_at"`
	TrivyVersion   string    `json:"trivy_version"`
	DBUpdatedAt    *string   `json:"db_updated_at"`
	DBStale        bool      `json:"db_stale"`
	JavaDBPresent  bool      `json:"java_db_present"`
	DockerOK       bool      `json:"docker_ok"`
	Booting        bool      `json:"booting"`
	ScanBusy       bool      `json:"scan_busy"`
	ActionsEnabled bool      `json:"actions_enabled"`
	Warnings       []string  `json:"warnings"`
}

// APIError is the error object returned to agents.
type APIError struct {
	Code       string      `json:"code"`
	Message    string      `json:"message"`
	Candidates []Candidate `json:"candidates,omitempty"`
}

// Candidate is one image that matched an ambiguous target.
type Candidate struct {
	Hex        string   `json:"hex"`
	ShortID    string   `json:"short_id"`
	Tags       []string `json:"tags"`
	Containers []string `json:"containers"`
	Gone       bool     `json:"gone"`
}

// Error is a domain failure with an HTTP status.
type Error struct {
	Status int
	API    APIError
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.API.Message
}

func errCode(status int, code, msg string) *Error {
	return &Error{Status: status, API: APIError{Code: code, Message: msg}}
}

// BuildMeta fills the shared envelope from a state view.
func BuildMeta(v StateView, now time.Time, actions bool, extra []string) Meta {
	warnings := make([]string, 0)
	if v.Booting {
		warnings = append(warnings, "booting")
	}
	stale := !v.Booting && (v.DBUpdated.IsZero() || (v.DBMaxAge > 0 && now.Sub(v.DBUpdated) > v.DBMaxAge))
	if stale {
		warnings = append(warnings, "db_stale")
	}
	if v.RefreshError != "" {
		warnings = append(warnings, "db_refresh_error")
	}
	if !v.DockerOK {
		warnings = append(warnings, "docker_unreachable")
	}
	if v.JavaDBConfigured && !v.JavaDBPresent {
		warnings = append(warnings, "java_db_missing")
	}
	busy := v.Queue.Busy
	if busy {
		warnings = append(warnings, "scan_in_progress")
	}
	failed, pending := false, false
	for _, img := range v.Images {
		if img.Gone {
			continue
		}
		switch scanState(img) {
		case "failed":
			failed = true
		case "pending":
			pending = true
		}
	}
	if failed {
		warnings = append(warnings, "failed_images_present")
	}
	if pending {
		warnings = append(warnings, "unscanned_images_present")
	}
	warnings = append(warnings, extra...)
	return Meta{
		SchemaVersion: "v1", Host: v.Host, GeneratedAt: now.UTC(), TrivyVersion: v.TrivyVersion,
		DBUpdatedAt: ptrTime(v.DBUpdated), DBStale: stale, JavaDBPresent: v.JavaDBPresent,
		DockerOK: v.DockerOK, Booting: v.Booting, ScanBusy: busy, ActionsEnabled: actions,
		Warnings: warnings,
	}
}

func ptrTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func scanState(img ImageView) string {
	switch img.Scan.State {
	case "", "pending":
		return "pending"
	default:
		return img.Scan.State
	}
}

func cleanControls(s string, keepNL bool) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && keepNL:
			b.WriteRune('\n')
		case r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

func truncBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	if cut < 0 {
		cut = 0
	}
	b := s[:cut]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b + "…"
}

// CleanTitle strips controls and caps the advisory title.
func CleanTitle(s string) string {
	return truncRunes(collapseSpace(cleanControls(s, false)), 200)
}

// CleanDescription keeps newlines and caps the advisory body.
func CleanDescription(s string) string {
	return truncRunes(strings.TrimSpace(cleanControls(s, true)), 1000)
}

// CleanPath strips controls from a filesystem path.
func CleanPath(s string) string {
	return truncRunes(strings.TrimSpace(cleanControls(s, false)), 256)
}

// CleanToken strips controls from names, tags, and versions.
func CleanToken(s string) string {
	return truncRunes(strings.TrimSpace(cleanControls(s, false)), 256)
}

// CleanTail caps subprocess stderr.
func CleanTail(s string) string {
	return truncBytes(strings.TrimSpace(cleanControls(s, true)), 1500)
}

// CleanURL keeps an https advisory link.
func CleanURL(raw string) string {
	link := (trivy.Finding{PrimaryURL: raw}).Link()
	if len(link) > 512 {
		return ""
	}
	return link
}

func tokens(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, CleanToken(s))
	}
	return out
}

func isHexPrefix(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !unicode.Is(unicode.ASCII_Hex_Digit, r) || (r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}
