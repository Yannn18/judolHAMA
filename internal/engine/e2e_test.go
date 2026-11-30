//go:build !noyara
// +build !noyara

package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"judolHAMA/internal/fetch"
	"judolHAMA/internal/rules"
)

// TestEndToEndScan tests the full scan pipeline with a local HTTP server
// serving synthetic gambling and benign pages.
func TestEndToEndScan(t *testing.T) {
	// Create a synthetic gambling page that should match keyword rules
	gamblingHTML := `<!DOCTYPE html>
<html>
<head>
    <title>Situs Judi Online Terpercaya</title>
    <meta name="keywords" content="slot gacor, bocoran rtp, judi online, situs judi, deposit pulsa">
</head>
<body>
    <h1>Selamat Datang di Situs Slot Gacor Terpercaya</h1>
    <p>Daftar sekarang dan dapatkan bonus new member 100%</p>
    <p>Slot gacor hari ini: Gates of Olympus, Sweet Bonanza, Mahjong Ways</p>
    <p>Deposit pulsa tanpa potongan via Dana, GoPay, OVO</p>
    <p>Link alternatif slot gacor maxwin anti navir</p>
    <p>Bocoran RTP live pragmatic play pg soft habanero</p>
    <p>Agen slot terpercaya situs judi online resmi</p>
    <p>Bandar togel online deposit pulsa 10rb</p>
</body>
</html>`

	// Create a benign page that should NOT match any gambling rules
	benignHTML := `<!DOCTYPE html>
<html>
<head>
    <title>Example Benign Page</title>
    <meta name="keywords" content="technology, programming, software, development">
</head>
<body>
    <h1>Welcome to Our Technology Blog</h1>
    <p>This is a benign page about software development.</p>
	<p>We discuss programming languages like Go, Python, and JavaScript.</p>
	<p>Learn about best practices for building web applications.</p>
	<p>Contact us for more information about our services.</p>
</body>
</html>`

	// Create HTTP test servers
	gamblingServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, gamblingHTML)
	}))
	defer gamblingServer.Close()

	benignServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, benignHTML)
	}))
	defer benignServer.Close()

	// Extract host from server URLs
	gamblingHost := gamblingServer.Listener.Addr().String()
	benignHost := benignServer.Listener.Addr().String()

	t.Logf("Gambling server: %s", gamblingHost)
	t.Logf("Benign server: %s", benignHost)

	// Load rules from committed synthetic fixtures in testdata/rules
	// This ensures the test is deterministic and requires no network/fetched rules
	ruleSet, err := rules.Load([]string{"../../testdata/rules"})
	if err != nil {
		t.Fatalf("Failed to load rules: %v", err)
	}
	t.Logf("Loaded %d rules from %d source files", ruleSet.Count(), len(ruleSet.SourceFiles))

	// Create engine
	eng, err := New([]string{"../../testdata/rules"})
	if err != nil {
		t.Fatalf("Failed to create engine: %v", err)
	}
	defer eng.Close()

	// Create fetcher with --allow-private equivalent
	fetcherConfig := fetch.FetcherConfig{
		MaxBody:      2 * 1024 * 1024,
		MaxRedirects: 5,
		Timeout:      15 * time.Second,
		HostTimeout:  60 * time.Second,
		RateLimit:    0,
		Profiles:     []fetch.Profile{fetch.ProfileBrowser},
		AllowPrivate: true, // Allow private IPs for testing
		VerifyTLS:    false,
	}
	fetcher := fetch.NewFetcher(fetcherConfig)

	// Test gambling page
	t.Run("GamblingPage", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		// Fetch the page
		fetchResults, _ := fetcher.FetchAll(ctx, "http://"+gamblingHost)
		browserResult := fetchResults[fetch.ProfileBrowser]

		if browserResult == nil || browserResult.Error != nil {
			t.Fatalf("Failed to fetch gambling page: %v", browserResult.Error)
		}

		t.Logf("Fetched gambling page: status=%d, bytes=%d", browserResult.StatusCode, len(browserResult.Body))

		// Scan with YARA
		matches, err := eng.Scan([]byte(browserResult.Body))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}

		if len(matches) == 0 {
			t.Fatalf("Expected matches for gambling page, got none")
		}

		t.Logf("Gambling page matched %d rules:", len(matches))
		for _, m := range matches {
			t.Logf("  Rule: %s, Family: %s, Score: %d, Strings: %d",
				m.Rule.Identifier, m.Rule.Family, m.Score, len(m.Strings))
			for _, s := range m.Strings {
				t.Logf("    String: %s at offset %d (len=%d): %q",
					s.Identifier, s.Offset, s.Length, s.Snippet)
			}
		}

		// Verify at least one keyword rule matched
		keywordMatch := false
		for _, m := range matches {
			if m.Rule.Family == "keywords" {
				keywordMatch = true
				break
			}
		}
		if !keywordMatch {
			t.Errorf("Expected at least one keyword rule match")
		}
	})

	// Test benign page
	t.Run("BenignPage", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		// Fetch the page
		fetchResults, _ := fetcher.FetchAll(ctx, "http://"+benignHost)
		browserResult := fetchResults[fetch.ProfileBrowser]

		if browserResult == nil || browserResult.Error != nil {
			t.Fatalf("Failed to fetch benign page: %v", browserResult.Error)
		}

		t.Logf("Fetched benign page: status=%d, bytes=%d", browserResult.StatusCode, len(browserResult.Body))

		// Scan with YARA
		matches, err := eng.Scan([]byte(browserResult.Body))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}

		if len(matches) > 0 {
			t.Logf("Benign page unexpectedly matched %d rules:", len(matches))
			for _, m := range matches {
				t.Logf("  Rule: %s, Family: %s, Score: %d",
					m.Rule.Identifier, m.Rule.Family, m.Score)
			}
			t.Errorf("Expected no matches for benign page, got %d", len(matches))
		}
	})
}
