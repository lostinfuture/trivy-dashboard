package web

import (
	"os"
	"strings"
	"testing"
	"time"

	"trivy-dashboard/internal/trivy"
)

func TestMarkup(t *testing.T) {
	s := snapBase()
	hex := strings.Repeat("a", 64)
	s.Images = []ImageSnap{{Hex: hex, Tags: []string{"alpine:3"}, InUse: true, Scanned: true, HasSBOM: true, OSFamily: "alpine", OSName: "3.24"}}
	s.Findings = map[string][]trivy.Finding{hex: {{
		VulnerabilityID: "CVE-1", PkgName: "musl", InstalledVersion: "1", FixedVersion: "2",
		Severity: "LOW", Title: "ok", PrimaryURL: "https://example.com/a", Class: "os-pkgs",
	}}}
	pages := []string{
		mustRender(t, s, "overview"),
		mustRender(t, s, "image", "id", hex),
		mustRender(t, s, "vuln", "id", "CVE-1"),
		mustRender(t, s, "changes"),
	}
	for _, body := range pages {
		if strings.Count(body, "<h1") != 1 {
			t.Fatalf("h1 %d", strings.Count(body, "<h1"))
		}
		if !strings.Contains(body, `class="skip"`) || !strings.Contains(body, `href="#main"`) {
			t.Fatal("skip")
		}
		if !strings.Contains(body, `name="theme-color" content="#101410"`) {
			t.Fatal("theme")
		}
		if strings.Contains(body, "http-equiv=\"refresh\"") {
			t.Fatal("refresh")
		}
		if strings.Contains(body, "<script>") || strings.Contains(body, "<script ") && !strings.Contains(body, `src="/script.js"`) {
			t.Fatal("inline script")
		}
		if strings.Contains(body, "<table") && (!strings.Contains(body, "<caption") || !strings.Contains(body, `scope="col"`)) {
			t.Fatal("table")
		}
		if strings.Contains(body, "<form") && !strings.Contains(body, `name="token"`) {
			t.Fatal("token")
		}
		if strings.Contains(body, "<button") && strings.Contains(body, "<button href") {
			t.Fatal("button navigates")
		}
	}
	img := pages[1]
	if !strings.Contains(img, `aria-current="page"`) || !strings.Contains(img, "Fixable only") {
		t.Fatal("fix control")
	}
	if !strings.Contains(img, `rel="noopener noreferrer"`) {
		t.Fatal("rel")
	}
	if !strings.Contains(pages[0], `translate="no"`) {
		t.Fatal("translate")
	}
	css, err := os.ReadFile("page.css")
	if err != nil {
		t.Fatal(err)
	}
	text := string(css)
	if strings.Contains(text, "transition: all") {
		t.Fatal("transition all")
	}
	if !strings.Contains(text, ":focus-visible") || !strings.Contains(text, "outline: 2px solid var(--ink)") {
		t.Fatal("focus")
	}
	if !strings.Contains(text, "color-scheme: dark") {
		t.Fatal("scheme")
	}
	gate := mustRender(t, Snapshot{Booting: true, Now: time.Now(), Loc: time.UTC}, "overview")
	if strings.Count(gate, `http-equiv="refresh"`) != 1 {
		t.Fatal("gate refresh")
	}
}
