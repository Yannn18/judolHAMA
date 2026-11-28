package page

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"judolHAMA/internal/rules"
)

func TestAnalyze_Benign(t *testing.T) {
	body := readFixture(t, "benign.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindClean {
		t.Errorf("expected KindClean, got %s", pa.Kind)
	}
	if pa.Title != "Benign Example Page" {
		t.Errorf("expected title 'Benign Example Page', got %q", pa.Title)
	}
	if len(pa.ScriptURLs) != 2 {
		t.Errorf("expected 2 script URLs, got %d: %v", len(pa.ScriptURLs), pa.ScriptURLs)
	}
}

func TestAnalyze_Gambling(t *testing.T) {
	body := readFixture(t, "gambling.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindClean {
		t.Errorf("expected KindClean (gambling content detected by YARA, not markers), got %s", pa.Kind)
	}
	if pa.Title != "Situs Judi Online Terpercaya" {
		t.Errorf("expected gambling title, got %q", pa.Title)
	}
}

func TestAnalyze_Blocked(t *testing.T) {
	body := readFixture(t, "blocked.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindBlocked {
		t.Errorf("expected KindBlocked, got %s", pa.Kind)
	}
	if len(pa.MarkerHits) == 0 {
		t.Errorf("expected marker hits for blocked page")
	}
}

func TestAnalyze_Challenge(t *testing.T) {
	body := readFixture(t, "challenge.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindChallenge {
		t.Errorf("expected KindChallenge, got %s", pa.Kind)
	}
	if len(pa.MarkerHits) == 0 {
		t.Errorf("expected marker hits for challenge page")
	}
}

func TestAnalyze_Parked(t *testing.T) {
	body := readFixture(t, "parked.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindParked {
		t.Errorf("expected KindParked, got %s", pa.Kind)
	}
	if len(pa.MarkerHits) == 0 {
		t.Errorf("expected marker hits for parked page")
	}
}

func TestAnalyze_NeedsRender(t *testing.T) {
	body := readFixture(t, "needs_render.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindNeedsRender {
		t.Errorf("expected KindNeedsRender, got %s", pa.Kind)
	}
	if len(pa.ScriptURLs) < 3 {
		t.Errorf("expected multiple script URLs, got %d", len(pa.ScriptURLs))
	}
}

func TestAnalyze_Empty(t *testing.T) {
	body := readFixture(t, "empty.html")
	pa := Analyze(body, "text/html", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindEmpty {
		t.Errorf("expected KindEmpty, got %s", pa.Kind)
	}
}

func TestAnalyze_NonText(t *testing.T) {
	// Binary content (PNG header)
	body := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	pa := Analyze(body, "image/png", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindNonText {
		t.Errorf("expected KindNonText, got %s", pa.Kind)
	}
}

func TestAnalyze_NoContentType_SniffText(t *testing.T) {
	body := []byte("<html><body>Hello World</body></html>")
	pa := Analyze(body, "", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindClean {
		t.Errorf("expected KindClean for text body without content-type, got %s", pa.Kind)
	}
}

func TestAnalyze_NoContentType_SniffBinary(t *testing.T) {
	// Binary with null byte
	body := []byte{0x00, 0x01, 0x02, 0x03}
	pa := Analyze(body, "", "http://example.com/", DefaultMarkerSet())

	if pa.Kind != KindNonText {
		t.Errorf("expected KindNonText for binary body without content-type, got %s", pa.Kind)
	}
}

func TestExtractScriptURLs_SameHost(t *testing.T) {
	html := `<html><head><script src="/js/app.js"></script><script src="https://example.com/js/lib.js"></script><script src="https://other.com/js/track.js"></script></head></body></html>`
	urls := extractScriptURLs(html, "https://example.com/page.html")

	if len(urls) != 2 {
		t.Errorf("expected 2 same-host URLs, got %d: %v", len(urls), urls)
	}
	for _, u := range urls {
		parsed, _ := url.Parse(u)
		if parsed.Host != "example.com" {
			t.Errorf("URL %s is not same-host", u)
		}
	}
}

func TestExtractScriptURLs_RelativePaths(t *testing.T) {
	html := `<script src="./local.js"></script><script src="../parent.js"></script>`
	urls := extractScriptURLs(html, "https://example.com/dir/page.html")

	if len(urls) != 2 {
		t.Errorf("expected 2 URLs, got %d: %v", len(urls), urls)
	}
}

func TestExtractTitle_Variations(t *testing.T) {
	tests := []struct {
		html     string
		expected string
	}{
		{`<html><head><title>Simple Title</title></head></html>`, "Simple Title"},
		{`<html><head><title>  Whitespace  </title></head></html>`, "Whitespace"},
		{`<html><head><meta property="og:title" content="OG Title"></head></html>`, "OG Title"},
		{`<html><head><meta name="title" content="Meta Title"></head></html>`, "Meta Title"},
		{`<html><head></head></html>`, ""},
	}

	for _, tc := range tests {
		title := extractTitle(tc.html)
		if title != tc.expected {
			t.Errorf("for html %q: expected %q, got %q", tc.html, tc.expected, title)
		}
	}
}

func TestClassifyFamily(t *testing.T) {
	tests := []struct {
		name     string
		expected rules.Family
	}{
		{"Judol_1", rules.FamilyKeywords},
		{"Judol_6", rules.FamilyKeywords},
		{"Judol_BlackSEO_Inject", rules.FamilyBlackSEO},
		{"Judol_JS_Inject", rules.FamilyJS},
		{"Judol_Htaccess_Redirect", rules.FamilyHtaccess},
		{"Judol_PHP_Backdoor", rules.FamilyPHP},
		{"Judol_WP_Plugin", rules.FamilyWP},
		{"Other_Rule", rules.FamilyOther},
	}

	for _, tc := range tests {
		family := rules.FamilyFromIdentifier(tc.name)
		if family != tc.expected {
			t.Errorf("rule %s: expected family %s, got %s", tc.name, tc.expected, family)
		}
	}
}

func TestLoadMarkerSet(t *testing.T) {
	content := `[blocked]
(?i)custom block pattern
[challenge]
(?i)custom challenge
[parked]
(?i)custom parked
`
	tmpfile := filepath.Join(t.TempDir(), "markers.txt")
	os.WriteFile(tmpfile, []byte(content), 0644)

	ms, err := LoadMarkerSet(tmpfile)
	if err != nil {
		t.Fatalf("LoadMarkerSet failed: %v", err)
	}

	if len(ms.BlockedPatterns) != 1 || len(ms.ChallengePatterns) != 1 || len(ms.ParkedPatterns) != 1 {
		t.Errorf("expected 1 pattern per section, got blocked=%d challenge=%d parked=%d",
			len(ms.BlockedPatterns), len(ms.ChallengePatterns), len(ms.ParkedPatterns))
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	// Testdata is in project root, tests run from internal/page
	path := filepath.Join("..", "..", "testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read fixture %s: %v", name, err)
	}
	return data
}
