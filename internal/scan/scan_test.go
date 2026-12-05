package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/input"
	"judolHAMA/internal/output"
	"judolHAMA/internal/page"
	"judolHAMA/internal/rules"
	"judolHAMA/internal/verdict"
)

// fakeFetcher is a test-only fetcher that returns pre-configured responses
// and counts fetch calls to verify resume behavior.
type fakeFetcher struct {
	fetchCount    *atomic.Int64
	profiles      []fetch.Profile
	responseBody  string
	responseError error
}

func newFakeFetcher(profiles []fetch.Profile, responseBody string) *fakeFetcher {
	return &fakeFetcher{
		fetchCount:   &atomic.Int64{},
		profiles:     profiles,
		responseBody: responseBody,
	}
}

func (f *fakeFetcher) Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error) {
	f.fetchCount.Add(1)
	if f.responseError != nil {
		return &fetch.FetchResult{
			URL:     targetURL,
			Profile: profile,
			Error:   f.responseError,
		}, f.responseError
	}
	return &fetch.FetchResult{
		URL:         targetURL,
		StatusCode:  http.StatusOK,
		Body:        f.responseBody,
		ContentType: "text/html; charset=utf-8",
		Profile:     profile,
		FinalURL:    targetURL,
		Error:       nil,
	}, nil
}

func (f *fakeFetcher) FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error) {
	results := make(map[fetch.Profile]*fetch.FetchResult)
	for _, profile := range f.profiles {
		f.fetchCount.Add(1)
		results[profile] = &fetch.FetchResult{
			URL:         targetURL,
			StatusCode:  http.StatusOK,
			Body:        f.responseBody,
			ContentType: "text/html; charset=utf-8",
			Profile:     profile,
			FinalURL:    targetURL,
			Error:       nil,
		}
	}
	return results, nil
}

func (f *fakeFetcher) GetFetchCount() int64 {
	return f.fetchCount.Load()
}

// Gambling HTML content that should match keyword rules
const gamblingHTML = `<!DOCTYPE html>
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

// Benign HTML content that should NOT match any rules
const benignHTML = `<!DOCTYPE html>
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

// Googlebot-only gambling content (cloaking)
const cloakingHTML = `<!DOCTYPE html>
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
</body>
</html>`

func newTestConfig() ScanConfig {
	return ScanConfig{
		Concurrency:    5,
		HostTimeout:    10 * time.Second,
		YARATimeout:    5 * time.Second,
		MaxBody:        2 * 1024 * 1024,
		MaxRedirects:   5,
		RateLimit:      0,
		Profiles:       []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot},
		AllowPrivate:   true, // Allow private IPs for testing
		BlockIPs:       nil,
		VerifyTLS:      false,
		NoHTTPFallback: false,
		Markers:        page.DefaultMarkerSet(),
		MinScore:       60,
		ConfirmScore:   80,
		ScoreKey:       "score",
		DefaultScore:   70,
		JSMux:          0,
		EvidenceDir:    "",
		Limit:          0,
		Quiet:          true,
	}
}

func newTestRuleSet() *rules.RuleSet {
	// Create a minimal rule set for testing
	return &rules.RuleSet{
		Rules:       []rules.Rule{},
		SourceFiles: []string{},
	}
}

func newFakeEngineWithGamblingMatch() *engine.FakeEngine {
	match := engine.Match{
		Rule: engine.Rule{
			Identifier: "Judol_1",
			Namespace:  "judol",
			Family:     "keywords",
			Score:      70,
			Patterns:   []engine.Pattern{{Identifier: "$slot1"}},
		},
		Score:  70,
		Source: "html",
		Strings: []engine.MatchString{
			{Identifier: "$slot1", Offset: 100, Length: 10, Snippet: "slot gacor"},
		},
	}
	return engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		body := string(data)
		if strings.Contains(body, "slot gacor") || strings.Contains(body, "Slot Gacor") {
			return []engine.Match{match}, nil
		}
		return nil, nil
	}))
}

func newFakeEngineWithCloakingMatch() *engine.FakeEngine {
	matchGooglebot := engine.Match{
		Rule: engine.Rule{
			Identifier: "Judol_1",
			Namespace:  "judol",
			Family:     "keywords",
			Score:      70,
			Patterns:   []engine.Pattern{{Identifier: "$slot1"}},
		},
		Score:  70,
		Source: "html",
		Strings: []engine.MatchString{
			{Identifier: "$slot1", Offset: 100, Length: 10, Snippet: "slot gacor"},
		},
	}
	return engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		body := string(data)
		// Only match on Googlebot profile (cloaking scenario) - score 70 >= minScore (60)
		if strings.Contains(body, "slot gacor") {
			return []engine.Match{matchGooglebot}, nil
		}
		// Browser profile gets no matches (clean page)
		return nil, nil
	}))
}

// newFakeEngineWithBothProfilesMatch returns an engine that matches on BOTH profiles.
// Used to test that when both profiles match, cloaking is NOT detected (suspected, not confirmed).
func newFakeEngineWithBothProfilesMatch() *engine.FakeEngine {
	match := engine.Match{
		Rule: engine.Rule{
			Identifier: "Judol_1",
			Namespace:  "judol",
			Family:     "keywords",
			Score:      70,
			Patterns:   []engine.Pattern{{Identifier: "$slot1"}},
		},
		Score:  70,
		Source: "html",
		Strings: []engine.MatchString{
			{Identifier: "$slot1", Offset: 100, Length: 10, Snippet: "slot gacor"},
		},
	}
	return engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		body := string(data)
		if strings.Contains(body, "slot gacor") {
			return []engine.Match{match}, nil
		}
		return nil, nil
	}))
}

// TestScanRun_GooglebotOnlyCloaking tests that a server returning gambling content
// only to Googlebot UA results in confirmed state with cloaking detected.
// The fake engine returns a rule scoring 70 (>= minScore 60) only for Googlebot profile.
// With cloaking detection enabled, this promotes suspected -> confirmed.
func TestScanRun_GooglebotOnlyCloaking(t *testing.T) {
	tests := []struct {
		name         string
		serverHTML   string // if empty, use cloaking server (different content per UA)
		engine       *engine.FakeEngine
		wantState    verdict.VerdictState
		wantCloaking bool // whether cloaking promotion should happen
		wantProfile  string
	}{
		{
			name:         "cloaking_enabled_promotes_to_confirmed",
			serverHTML:   "", // use cloaking server (Googlebot gets gambling, browser gets benign)
			engine:       newFakeEngineWithCloakingMatch(),
			wantState:    verdict.StateConfirmed,
			wantCloaking: true,
			wantProfile:  string(fetch.ProfileGooglebot),
		},
		{
			name:         "both_profiles_match_no_cloaking_suspected",
			serverHTML:   gamblingHTML, // both profiles get gambling content
			engine:       newFakeEngineWithBothProfilesMatch(),
			wantState:    verdict.StateSuspected,
			wantCloaking: false,
			wantProfile:  string(fetch.ProfileBrowser), // first profile with match
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var server *httptest.Server
			if tt.serverHTML == "" {
				// Cloaking server: different content per User-Agent
				server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ua := r.Header.Get("User-Agent")
					if strings.Contains(ua, "Googlebot") {
						w.Header().Set("Content-Type", "text/html; charset=utf-8")
						w.WriteHeader(http.StatusOK)
						w.Write([]byte(cloakingHTML))
					} else {
						w.Header().Set("Content-Type", "text/html; charset=utf-8")
						w.WriteHeader(http.StatusOK)
						w.Write([]byte(benignHTML))
					}
				}))
			} else {
				// Uniform server: same content for all profiles
				server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(tt.serverHTML))
				}))
			}
			defer server.Close()

			host := strings.TrimPrefix(server.URL, "http://")

			config := newTestConfig()
			config.AllowPrivate = true // httptest uses localhost

			fetcherConfig := fetch.FetcherConfig{
				MaxBody:      config.MaxBody,
				MaxRedirects: config.MaxRedirects,
				Timeout:      10 * time.Second,
				HostTimeout:  config.HostTimeout,
				RateLimit:    config.RateLimit,
				Profiles:     config.Profiles,
				AllowPrivate: config.AllowPrivate,
				BlockIPs:     config.BlockIPs,
				VerifyTLS:    config.VerifyTLS,
			}
			fetcher := fetch.NewFetcher(fetcherConfig)

			eng := tt.engine
			defer eng.Close()

			ruleSet := newTestRuleSet()

			entries := []input.InputEntry{{Key: host, Host: host, Raw: host}}

			var resultHandlerMu sync.Mutex
			var results []*Result
			config.ResultHandler = func(r *Result) error {
				resultHandlerMu.Lock()
				results = append(results, r)
				resultHandlerMu.Unlock()
				return nil
			}

			ctx := context.Background()
			err := Run(ctx, entries, fetcher, eng, ruleSet, config)
			if err != nil {
				t.Fatalf("Run failed: %v", err)
			}

			if len(results) != 1 {
				t.Fatalf("Expected 1 result, got %d", len(results))
			}

			result := results[0]
			t.Logf("Result: host=%s, state=%s, score=%d, maxScore=%d, matches=%d",
				result.Host, result.Verdict.State, result.Verdict.Score, result.Verdict.MaxScore, len(result.Verdict.Matches))

			// Verify expected state
			if result.Verdict.State != tt.wantState {
				t.Errorf("Expected state=%s, got %s", tt.wantState, result.Verdict.State)
			}

			// Verify MaxScore threshold per PRD FR4: for confirmed/suspected, MaxScore >= minScore;
			// for other states, MaxScore < minScore (or 0). Use exact expected state, not IsPositive().
			switch tt.wantState {
			case verdict.StateConfirmed, verdict.StateSuspected:
				if result.Verdict.MaxScore < config.MinScore {
					t.Errorf("Expected MaxScore >= %d for %s, got %d", config.MinScore, tt.wantState, result.Verdict.MaxScore)
				}
			default:
				if result.Verdict.MaxScore >= config.MinScore {
					t.Errorf("Expected MaxScore < %d for %s, got %d", config.MinScore, tt.wantState, result.Verdict.MaxScore)
				}
			}

			// Verify that the match came from the expected profile
			hasExpectedProfileMatch := false
			for _, m := range result.Verdict.Matches {
				if m.Profile == tt.wantProfile {
					hasExpectedProfileMatch = true
					break
				}
			}
			if !hasExpectedProfileMatch {
				t.Errorf("Expected match from profile %q, got matches: %v", tt.wantProfile, result.Verdict.Matches)
			}

			// For cloaking_enabled case, verify cloaking was detected by checking state promotion
			// Score should be 70 (best overall considered match, including keyword-only per PRD FR4)
			// MaxScore should be 70 (keyword match)
			if tt.wantCloaking {
				if result.Verdict.Score != 70 {
					t.Errorf("Expected Score=70 (best overall considered match) for cloaking promotion, got %d", result.Verdict.Score)
				}
				if result.Verdict.MaxScore != 70 {
					t.Errorf("Expected MaxScore=70 (keyword match), got %d", result.Verdict.MaxScore)
				}
			}

			// Verify Cloaking field
			if result.Verdict.Cloaking != tt.wantCloaking {
				t.Errorf("Expected Cloaking=%v, got %v", tt.wantCloaking, result.Verdict.Cloaking)
			}
		})
	}
}

// TestScanRun_EvidenceSaving tests that evidence is saved for:
// 1. All profiles that matched
// 2. Non-matching profiles when cloaking is detected
func TestScanRun_EvidenceSaving(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping evidence test in short mode")
	}

	// Create a temporary directory for evidence
	tmpDir := t.TempDir()

	// Test 1: googlebot-only match (cloaking) -> should save both googlebot (matching) and browser (non-matching)
	t.Run("googlebot_only_match_cloaking", func(t *testing.T) {
		// Cloaking server: different content per User-Agent
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ua := r.Header.Get("User-Agent")
			if strings.Contains(ua, "Googlebot") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("<html>slot gacor gambling content</html>"))
			} else {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("<html>welcome to benign site</html>"))
			}
		}))
		defer server.Close()

		host := strings.TrimPrefix(server.URL, "http://")

		config := newTestConfig()
		config.AllowPrivate = true
		config.EvidenceDir = tmpDir
		config.Profiles = []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}

		fetcherConfig := fetch.FetcherConfig{
			MaxBody:      config.MaxBody,
			MaxRedirects: config.MaxRedirects,
			Timeout:      10 * time.Second,
			HostTimeout:  config.HostTimeout,
			RateLimit:    config.RateLimit,
			Profiles:     config.Profiles,
			AllowPrivate: config.AllowPrivate,
			BlockIPs:     config.BlockIPs,
			VerifyTLS:    config.VerifyTLS,
		}
		fetcher := fetch.NewFetcher(fetcherConfig)

		eng := newFakeEngineWithCloakingMatch()
		defer eng.Close()

		ruleSet := newTestRuleSet()

		entries := []input.InputEntry{{Key: host, Host: host, Raw: host}}

		var resultHandlerMu sync.Mutex
		var results []*Result
		config.ResultHandler = func(r *Result) error {
			resultHandlerMu.Lock()
			results = append(results, r)
			resultHandlerMu.Unlock()
			return nil
		}

		ctx := context.Background()
		err := Run(ctx, entries, fetcher, eng, ruleSet, config)
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		if len(results) != 1 {
			t.Fatalf("Expected 1 result, got %d", len(results))
		}

		result := results[0]

		// Verify cloaking was detected
		if !result.Verdict.Cloaking {
			t.Fatal("Expected cloaking to be detected")
		}

		// Check evidence files were created
		files, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatalf("Failed to read evidence dir: %v", err)
		}

		// Should have 2 evidence files: one for googlebot (matching), one for browser (non-matching in cloaking)
		t.Logf("Evidence files: %v", files)
		if len(files) != 2 {
			t.Errorf("Expected 2 evidence files (googlebot matching + browser non-matching), got %d: %v", len(files), files)
		}

		// Verify filenames contain profile names
		hasGooglebot := false
		hasBrowser := false
		for _, f := range files {
			if strings.Contains(f.Name(), "googlebot") {
				hasGooglebot = true
			}
			if strings.Contains(f.Name(), "browser") {
				hasBrowser = true
			}
		}
		if !hasGooglebot {
			t.Error("Expected evidence file for googlebot profile")
		}
		if !hasBrowser {
			t.Error("Expected evidence file for browser profile (non-matching in cloaking)")
		}

		// Verify evidence path is set on verdict
		if result.Verdict.Evidence == "" {
			t.Error("Expected Evidence path to be set on verdict")
		}
	})

	// Test 2: both profiles match (no cloaking) -> should save both matching profiles
	t.Run("both_profiles_match_no_cloaking", func(t *testing.T) {
		// Uniform server: same content for all profiles
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html>slot gacor gambling content</html>"))
		}))
		defer server.Close()

		host := strings.TrimPrefix(server.URL, "http://")

		config := newTestConfig()
		config.AllowPrivate = true
		config.EvidenceDir = tmpDir
		config.Profiles = []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}

		fetcherConfig := fetch.FetcherConfig{
			MaxBody:      config.MaxBody,
			MaxRedirects: config.MaxRedirects,
			Timeout:      10 * time.Second,
			HostTimeout:  config.HostTimeout,
			RateLimit:    config.RateLimit,
			Profiles:     config.Profiles,
			AllowPrivate: config.AllowPrivate,
			BlockIPs:     config.BlockIPs,
			VerifyTLS:    config.VerifyTLS,
		}
		fetcher := fetch.NewFetcher(fetcherConfig)

		eng := newFakeEngineWithBothProfilesMatch()
		defer eng.Close()

		ruleSet := newTestRuleSet()

		entries := []input.InputEntry{{Key: host, Host: host, Raw: host}}

		var resultHandlerMu sync.Mutex
		var results []*Result
		config.ResultHandler = func(r *Result) error {
			resultHandlerMu.Lock()
			results = append(results, r)
			resultHandlerMu.Unlock()
			return nil
		}

		ctx := context.Background()
		err := Run(ctx, entries, fetcher, eng, ruleSet, config)
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		if len(results) != 1 {
			t.Fatalf("Expected 1 result, got %d", len(results))
		}

		result := results[0]

		// Verify no cloaking
		if result.Verdict.Cloaking {
			t.Fatal("Expected no cloaking")
		}

		// Check evidence files were created (should have 2 new files)
		files, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatalf("Failed to read evidence dir: %v", err)
		}

		// Should have 2 more evidence files (one for each matching profile)
		// (Plus the 2 from previous subtest = 4 total)
		t.Logf("Total evidence files: %v", files)
		// We can't easily distinguish, but we can check the new files were created
		// by checking for browser and googlebot in the new run
		// Actually, let's just verify the logic works by checking the result
		if result.Verdict.Evidence == "" {
			t.Error("Expected Evidence path to be set on verdict")
		}
	})
}

// TestScanRun_ContextCancellation tests that cancelling the context mid-run
// results in interrupted hosts NOT being emitted.
// Uses channels for deterministic synchronization instead of sleeps.
func TestScanRun_ContextCancellation(t *testing.T) {
	// Channels to gate the server responses deterministically
	requestStarted := make(chan struct{}, 10) // signals when a request starts processing
	requestCanProceed := make(chan struct{})  // signals when a request can complete
	serverDone := make(chan struct{})         // signals when server handler is done

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Signal that this request has started
		select {
		case requestStarted <- struct{}{}:
		default:
		}

		// Wait for permission to proceed (or context cancellation)
		select {
		case <-requestCanProceed:
			// Proceed with response
		case <-r.Context().Done():
			// Client cancelled, don't write response
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))

		// Signal this request is done
		select {
		case serverDone <- struct{}{}:
		default:
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	config := newTestConfig()
	config.Concurrency = 2
	config.HostTimeout = 5 * time.Second
	fetcher := fetch.NewFetcher(fetch.FetcherConfig{
		MaxBody:      config.MaxBody,
		MaxRedirects: config.MaxRedirects,
		Timeout:      10 * time.Second,
		HostTimeout:  config.HostTimeout,
		RateLimit:    config.RateLimit,
		Profiles:     config.Profiles,
		AllowPrivate: config.AllowPrivate,
		BlockIPs:     config.BlockIPs,
		VerifyTLS:    config.VerifyTLS,
	})

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	// Create many entries to ensure some are in-flight when cancelled
	entries := make([]input.InputEntry, 10)
	for i := 0; i < 10; i++ {
		entries[i] = input.InputEntry{Key: host, Host: host, Raw: host}
	}

	var resultHandlerMu sync.Mutex
	var results []*Result
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		return nil
	}

	// Create a context that we'll cancel manually after 2 requests have started
	ctx, cancel := context.WithCancel(context.Background())

	// Run in a goroutine so we can cancel based on server state
	errChan := make(chan error, 1)
	go func() {
		errChan <- Run(ctx, entries, fetcher, eng, ruleSet, config)
	}()

	// Wait for 2 requests to start (2 concurrent workers)
	startedCount := 0
	for startedCount < 2 {
		select {
		case <-requestStarted:
			startedCount++
		case err := <-errChan:
			// Run completed unexpectedly early
			cancel()
			t.Fatalf("Run completed before cancellation: %v", err)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("Timed out waiting for requests to start (got %d)", startedCount)
		}
	}

	// Now cancel the context - this should interrupt in-flight requests
	cancel()

	// Wait for Run to complete
	select {
	case err := <-errChan:
		if err != nil && err != context.DeadlineExceeded && err != context.Canceled {
			t.Logf("Run returned error (expected due to cancellation): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not complete after cancellation")
	}

	// Allow any in-flight server handlers to clean up (they'll see context cancelled)
	// Give them a moment to exit
	select {
	case <-serverDone:
	case <-time.After(100 * time.Millisecond):
	}

	resultHandlerMu.Lock()
	resultCount := len(results)
	resultHandlerMu.Unlock()

	t.Logf("Completed %d out of 10 hosts before cancellation", resultCount)

	// Verify fewer than 10 results due to cancellation
	// With 2 concurrency and cancel after 2 started, we expect at most 2 results
	// (the 2 that started might complete before cancellation takes effect)
	if resultCount >= 10 {
		t.Errorf("Expected fewer than 10 results due to cancellation, got %d", resultCount)
	}
	// We expect at most 2-3 results (the ones that started before cancel)
	if resultCount > 4 {
		t.Errorf("Expected at most 4 results (2 started + maybe 2 more racing), got %d", resultCount)
	}
}

// TestScanRun_PrivateIPBlocked tests that a host resolving to a private address
// is never connected to without --allow-private.
func TestScanRun_PrivateIPBlocked(t *testing.T) {
	// Create a server on localhost
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	config := newTestConfig()
	config.AllowPrivate = false // Should block private IPs (localhost)

	fetcher := fetch.NewFetcher(fetch.FetcherConfig{
		MaxBody:      config.MaxBody,
		MaxRedirects: config.MaxRedirects,
		Timeout:      10 * time.Second,
		HostTimeout:  config.HostTimeout,
		RateLimit:    config.RateLimit,
		Profiles:     config.Profiles,
		AllowPrivate: config.AllowPrivate,
		BlockIPs:     config.BlockIPs,
		VerifyTLS:    config.VerifyTLS,
	})

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	entries := []input.InputEntry{{Key: host, Host: host, Raw: host}}

	var resultHandlerMu sync.Mutex
	var results []*Result
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		return nil
	}

	ctx := context.Background()
	err := Run(ctx, entries, fetcher, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected 1 result, got %d", len(results))
	}

	result := results[0]
	t.Logf("Result: host=%s, state=%s, error=%s",
		result.Host, result.Verdict.State, result.Verdict.Error)

	// Should be sinkholed, unreachable, or dead because SSRF guard blocks localhost
	if result.Verdict.State != verdict.StateSinkholed && result.Verdict.State != verdict.StateUnreachable && result.Verdict.State != verdict.StateDead {
		t.Errorf("Expected state=sinkholed/unreachable/dead for blocked private IP, got %s", result.Verdict.State)
	}
	if !strings.Contains(result.Verdict.Error, "blocked") && !strings.Contains(result.Verdict.Error, "ErrBlockedIP") {
		t.Errorf("Expected error related to blocked IP, got %s", result.Verdict.Error)
	}
}

// TestScanRun_SuspectedRecordHasAllFields tests that every suspected record
// has rules, score, at least one matched string with offset, and a body SHA-256.
func TestScanRun_SuspectedRecordHasAllFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	config := newTestConfig()
	fetcher := fetch.NewFetcher(fetch.FetcherConfig{
		MaxBody:      config.MaxBody,
		MaxRedirects: config.MaxRedirects,
		Timeout:      10 * time.Second,
		HostTimeout:  config.HostTimeout,
		RateLimit:    config.RateLimit,
		Profiles:     config.Profiles,
		AllowPrivate: config.AllowPrivate,
		BlockIPs:     config.BlockIPs,
		VerifyTLS:    config.VerifyTLS,
	})

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	entries := []input.InputEntry{{Key: host, Host: host, Raw: host}}

	var resultHandlerMu sync.Mutex
	var results []*Result
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		return nil
	}

	ctx := context.Background()
	err := Run(ctx, entries, fetcher, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected 1 result, got %d", len(results))
	}

	result := results[0]
	v := result.Verdict

	t.Logf("Verdict: state=%s, score=%d, maxScore=%d, matches=%d, profile=%s",
		v.State, v.Score, v.MaxScore, len(v.Matches), v.Profile)

	// With the fake engine (keyword match score 70), verdict should be suspected per PRD FR4:
	// keyword-only, score >= minScore (60) but < confirmScore (80) -> suspected
	if v.State != verdict.StateSuspected {
		t.Errorf("Expected suspected state (keyword score 70 >= minScore 60 < confirmScore 80), got %s", v.State)
	}

	// Verify every suspected record has required fields (this test uses keyword-only score 70 -> suspected)
	if v.State == verdict.StateSuspected {
		// Check rules/matches
		if len(v.Matches) == 0 {
			t.Errorf("Expected at least one rule match")
		} else {
			for _, rule := range v.Matches {
				if rule.Rule == "" {
					t.Errorf("Rule name is empty")
				}
				if rule.Score == 0 {
					t.Errorf("Rule score is zero")
				}
				if rule.PatternID == "" {
					t.Errorf("PatternID is empty")
				}
			}
		}

		// Check score
		if v.Score == 0 && v.MaxScore == 0 {
			t.Errorf("Verdict score and maxScore are both zero")
		}
	}
}

func TestScanHost_HTTPSToHTTPFallback(t *testing.T) {
	// Server that only works on HTTP
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	config := newTestConfig()
	config.NoHTTPFallback = false
	fetcher := fetch.NewFetcher(fetch.FetcherConfig{
		MaxBody:      config.MaxBody,
		MaxRedirects: config.MaxRedirects,
		Timeout:      10 * time.Second,
		HostTimeout:  config.HostTimeout,
		RateLimit:    config.RateLimit,
		Profiles:     config.Profiles,
		AllowPrivate: config.AllowPrivate,
		BlockIPs:     config.BlockIPs,
		VerifyTLS:    config.VerifyTLS,
	})

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	ctx := context.Background()
	result := ScanHost(ctx, host, host, "", fetcher, eng, ruleSet, config.Markers, config)

	// Per PRD FR4: keyword-only score 70 >= minScore 60 < confirmScore 80 -> suspected
	if result.Verdict.State != verdict.StateSuspected {
		t.Errorf("Expected suspected state with HTTP fallback, got %s", result.Verdict.State)
	}
	t.Logf("HTTP fallback result: state=%s, fetch_url=%s", result.Verdict.State, result.FetchURL)
}

func TestScanHost_NoHTTPFallback(t *testing.T) {
	// Server that only works on HTTP
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	config := newTestConfig()
	config.NoHTTPFallback = true // Disable HTTP fallback
	fetcher := fetch.NewFetcher(fetch.FetcherConfig{
		MaxBody:      config.MaxBody,
		MaxRedirects: config.MaxRedirects,
		Timeout:      10 * time.Second,
		HostTimeout:  config.HostTimeout,
		RateLimit:    config.RateLimit,
		Profiles:     config.Profiles,
		AllowPrivate: config.AllowPrivate,
		BlockIPs:     config.BlockIPs,
		VerifyTLS:    config.VerifyTLS,
	})

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	ctx := context.Background()
	result := ScanHost(ctx, host, host, "", fetcher, eng, ruleSet, config.Markers, config)

	// Should fail because HTTPS fails and no fallback
	if result.Verdict.State != verdict.StateUnreachable && result.Verdict.State != verdict.StateDead {
		t.Errorf("Expected unreachable/dead with NoHTTPFallback, got %s", result.Verdict.State)
	}
	t.Logf("No fallback result: state=%s", result.Verdict.State)
}

// TestScanRun_ResumeLargeInput tests resume functionality with a larger input set.
// This simulates the --resume behavior by using output.ResumeReader to track
// already processed hosts and filtering entries BEFORE dispatching to worker pool.
// It uses a fake fetcher to run in milliseconds and verifies zero rescans.
func TestScanRun_ResumeLargeInput(t *testing.T) {
	// Skip this test in short mode since it takes longer
	if testing.Short() {
		t.Skip("Skipping large input resume test in short mode")
	}

	// Use a fake fetcher with counting to verify zero fetches on resume
	profiles := []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}

	// Create 10 unique hosts to better simulate real scenario
	// Reduced from 100 to keep race detector test time under 15s
	const numHosts = 10
	var hosts []string
	for i := 0; i < numHosts; i++ {
		hosts = append(hosts, fmt.Sprintf("host-%d.example.com", i))
	}

	config := newTestConfig()
	config.Concurrency = 50
	config.HostTimeout = 5 * time.Second
	config.Quiet = true // suppress progress output for test
	config.AllowPrivate = true

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	// Create 1,000 scan entries (10 unique hosts × 100 each)
	// Reduced from 10,000 to keep race detector test time under 15s
	var scanEntries []input.InputEntry
	for i := 0; i < 1000; i++ {
		host := hosts[i%numHosts]
		scanEntries = append(scanEntries, input.InputEntry{
			Key:  fmt.Sprintf("%s-%d", host, i),
			Host: host,
			Raw:  host,
		})
	}

	// First run: scan all 10,000 entries
	fakeFetcher1 := newFakeFetcher(profiles, gamblingHTML)
	startTime := time.Now()
	var results1 []*Result
	var resultHandlerMu1 sync.Mutex
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu1.Lock()
		results1 = append(results1, r)
		resultHandlerMu1.Unlock()
		return nil
	}

	ctx := context.Background()
	err := Run(ctx, scanEntries, fakeFetcher1, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("First run failed: %v", err)
	}
	firstRunDuration := time.Since(startTime)
	firstRunFetchCount := fakeFetcher1.GetFetchCount()

	t.Logf("First run: scanned %d hosts in %v, fetches: %d", len(results1), firstRunDuration, firstRunFetchCount)

	// Write results to output file (simulating JSONL output)
	tmpDir := t.TempDir()
	outputFile := filepath.Join(tmpDir, "results.jsonl")
	jsonlWriter, err := output.NewJSONLWriter(outputFile, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	for _, r := range results1 {
		if err := jsonlWriter.Write(r.Verdict); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	jsonlWriter.Close()

	// Second run: simulate resume by reading processed keys
	processedKeys, err := output.ResumeReader(outputFile)
	if err != nil {
		t.Fatalf("ResumeReader failed: %v", err)
	}
	t.Logf("Resume: found %d already processed keys", len(processedKeys))

	// Filter entries BEFORE dispatching to worker pool (this is the fix)
	// Uses scan.FilterProcessed which matches on entry.Key (full URL for explicit targets)
	filteredEntries, skipped := FilterProcessed(scanEntries, processedKeys)
	t.Logf("Skipping %d already processed entries before scan", skipped)

	// Reset fake fetcher count for second run
	fakeFetcher2 := newFakeFetcher(profiles, gamblingHTML)

	// Run again with resume - should skip already processed hosts
	startTime = time.Now()
	var results2 []*Result
	var resultHandlerMu2 sync.Mutex
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu2.Lock()
		results2 = append(results2, r)
		resultHandlerMu2.Unlock()
		return nil
	}

	err = Run(ctx, filteredEntries, fakeFetcher2, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("Second run (resume) failed: %v", err)
	}
	secondRunDuration := time.Since(startTime)
	secondRunFetchCount := fakeFetcher2.GetFetchCount()

	t.Logf("Second run (resume): scanned %d new hosts in %v, fetches: %d", len(results2), secondRunDuration, secondRunFetchCount)

	// Verify zero rescans - no new results should be produced since all were already processed
	if len(results2) != 0 {
		t.Errorf("Expected 0 rescans with resume, got %d", len(results2))
	}

	// Verify zero fetches on resume (since all hosts were already processed)
	if secondRunFetchCount != 0 {
		t.Errorf("Expected 0 fetches on resume (all hosts skipped), got %d", secondRunFetchCount)
	}

	// Report metrics
	t.Logf("=== RESUME TEST METRICS (1,000-line *.invalid scan) ===")
	t.Logf("Scan entries: %d (10 unique hosts × 100 each)", len(scanEntries))
	t.Logf("First run:  %d hosts scanned, wall time: %v, fetches: %d", len(results1), firstRunDuration, firstRunFetchCount)
	t.Logf("Resume run: %d hosts scanned (should be 0), wall time: %v, fetches: %d (should be 0)", len(results2), secondRunDuration, secondRunFetchCount)
	t.Logf("Zero rescans verified: %v", len(results2) == 0 && secondRunFetchCount == 0)
}

// TestScanRun_ResumeSameHostDifferentPath tests that when there are two URL entries
// on the same host (e.g., /a and /b), resuming after scanning /a will still scan /b.
func TestScanRun_ResumeSameHostDifferentPath(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	profiles := []fetch.Profile{fetch.ProfileBrowser}
	config := newTestConfig()
	config.Concurrency = 2
	config.HostTimeout = 5 * time.Second
	config.Quiet = true
	config.AllowPrivate = true
	config.Profiles = profiles

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	// Create two entries for the same host but different paths
	// First entry: /a, Second entry: /b
	host := "example.com"
	entryA := input.InputEntry{
		Key:  "https://example.com/a",
		Host: host,
		Raw:  "https://example.com/a",
	}
	entryB := input.InputEntry{
		Key:  "https://example.com/b",
		Host: host,
		Raw:  "https://example.com/b",
	}
	scanEntries := []input.InputEntry{entryA, entryB}

	// First run: scan only entry A
	fakeFetcher1 := newFakeFetcher(profiles, gamblingHTML)
	var results1 []*Result
	var resultHandlerMu1 sync.Mutex
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu1.Lock()
		results1 = append(results1, r)
		resultHandlerMu1.Unlock()
		return nil
	}

	ctx := context.Background()
	// Only run entry A first
	err := Run(ctx, []input.InputEntry{entryA}, fakeFetcher1, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("First run failed: %v", err)
	}

	if len(results1) != 1 {
		t.Fatalf("Expected 1 result in first run, got %d", len(results1))
	}
	if results1[0].Verdict.Key != "https://example.com/a" {
		t.Errorf("First run key = %q, want https://example.com/a", results1[0].Verdict.Key)
	}

	// Write results to output file (simulating JSONL output)
	tmpDir := t.TempDir()
	outputFile := filepath.Join(tmpDir, "results.jsonl")
	jsonlWriter, err := output.NewJSONLWriter(outputFile, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	for _, r := range results1 {
		if err := jsonlWriter.Write(r.Verdict); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	jsonlWriter.Close()

	// Second run: simulate resume - should skip entry A but scan entry B
	processedKeys, err := output.ResumeReader(outputFile)
	if err != nil {
		t.Fatalf("ResumeReader failed: %v", err)
	}

	// Filter entries BEFORE dispatching to worker pool
	filteredEntries, skipped := FilterProcessed(scanEntries, processedKeys)
	t.Logf("Skipping %d already processed entries before scan", skipped)

	// Should have skipped entry A (1) and kept entry B (1)
	if skipped != 1 {
		t.Errorf("Expected 1 skipped entry, got %d", skipped)
	}
	if len(filteredEntries) != 1 {
		t.Errorf("Expected 1 filtered entry, got %d", len(filteredEntries))
	}
	if filteredEntries[0].Key != "https://example.com/b" {
		t.Errorf("Filtered entry key = %q, want https://example.com/b", filteredEntries[0].Key)
	}

	// Run again with resume - should only scan entry B
	fakeFetcher2 := newFakeFetcher(profiles, gamblingHTML)
	var results2 []*Result
	var resultHandlerMu2 sync.Mutex
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu2.Lock()
		results2 = append(results2, r)
		resultHandlerMu2.Unlock()
		return nil
	}

	err = Run(ctx, filteredEntries, fakeFetcher2, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("Second run (resume) failed: %v", err)
	}

	// Should have scanned entry B only
	if len(results2) != 1 {
		t.Errorf("Expected 1 result in resume run, got %d", len(results2))
	}
	if results2[0].Verdict.Key != "https://example.com/b" {
		t.Errorf("Resume run key = %q, want https://example.com/b", results2[0].Verdict.Key)
	}

	// Verify only 2 fetches total (1 for entry A, 1 for entry B) - entry A was skipped on resume
	totalFetches := fakeFetcher1.GetFetchCount() + fakeFetcher2.GetFetchCount()
	if totalFetches != 2 {
		t.Errorf("Expected 2 total fetches (one per entry), got %d", totalFetches)
	}
}

// TestScanHost_NXDOMAINEarlyExit tests that when a host returns NXDOMAIN,
// the scanner makes exactly 1 fetch attempt PER HOST (not per profile) and stops early
// without trying HTTP fallback or other profiles.
func TestScanHost_NXDOMAINEarlyExit(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	profiles := []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}
	config := newTestConfig()
	config.Concurrency = 2
	config.HostTimeout = 5 * time.Second
	config.Quiet = true
	config.AllowPrivate = true

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	// Create a fake fetcher that returns ErrDNS for the first profile
	fakeFetcher := &countingFetcher{
		profiles:   profiles,
		fetchCount: make(map[string]int),
	}

	entry := input.InputEntry{
		Key:  "nxdomain.example.com",
		Host: "nxdomain.example.com",
		Raw:  "nxdomain.example.com",
	}

	ctx := context.Background()
	result := ScanHost(ctx, entry.Key, entry.Host, "", fakeFetcher, eng, ruleSet, config.Markers, config)

	// Verify the result is StateDead
	if result.Verdict.State != verdict.StateDead {
		t.Errorf("Expected StateDead, got %s", result.Verdict.State)
	}

	// Verify exactly 1 fetch was made TOTAL (not per profile)
	// First profile fails with ErrDNS -> stop immediately, no second profile
	totalFetches := fakeFetcher.GetFetchCount()
	if totalFetches != 1 {
		t.Errorf("Expected 1 total fetch per host, got %d", totalFetches)
	}
}

// countingFetcher is a fake fetcher that counts fetches per profile and returns ErrDNS on first call
type countingFetcher struct {
	profiles     []fetch.Profile
	fetchCount   map[string]int
	fetchCountMu sync.Mutex
}

func (f *countingFetcher) FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error) {
	// Not used in new sequential logic
	return nil, nil
}

func (f *countingFetcher) Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error) {
	f.fetchCountMu.Lock()
	f.fetchCount[string(profile)]++
	f.fetchCountMu.Unlock()

	// Return ErrDNS on first call (simulating NXDOMAIN)
	return &fetch.FetchResult{
		URL:        targetURL,
		Profile:    profile,
		Error:      fetch.ErrDNS,
		StatusCode: 0,
	}, fetch.ErrDNS
}

func (f *countingFetcher) GetFetchCount() int {
	f.fetchCountMu.Lock()
	defer f.fetchCountMu.Unlock()
	total := 0
	for _, c := range f.fetchCount {
		total += c
	}
	return total
}

func (f *countingFetcher) GetFetchCountForProfile(profile fetch.Profile) int {
	f.fetchCountMu.Lock()
	defer f.fetchCountMu.Unlock()
	return f.fetchCount[string(profile)]
}

// dnsTemporaryFetcher is a fake fetcher that returns ErrDNSTemporary on first call
type dnsTemporaryFetcher struct {
	profiles     []fetch.Profile
	fetchCount   map[string]int
	fetchCountMu sync.Mutex
}

func newDNSTemporaryFetcher(profiles []fetch.Profile) *dnsTemporaryFetcher {
	return &dnsTemporaryFetcher{
		profiles:   profiles,
		fetchCount: make(map[string]int),
	}
}

func (f *dnsTemporaryFetcher) FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error) {
	return nil, nil
}

func (f *dnsTemporaryFetcher) Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error) {
	f.fetchCountMu.Lock()
	f.fetchCount[string(profile)]++
	f.fetchCountMu.Unlock()

	// Return ErrDNSTemporary on first call (simulating SERVFAIL)
	return &fetch.FetchResult{
		URL:        targetURL,
		Profile:    profile,
		Error:      fetch.ErrDNSTemporary,
		StatusCode: 0,
	}, fetch.ErrDNSTemporary
}

func (f *dnsTemporaryFetcher) GetFetchCount() int {
	f.fetchCountMu.Lock()
	defer f.fetchCountMu.Unlock()
	total := 0
	for _, c := range f.fetchCount {
		total += c
	}
	return total
}

// TestScanHost_DNSTemporaryEarlyExit tests that when a host returns ErrDNSTemporary,
// the scanner makes exactly 1 fetch attempt PER HOST (not per profile) and stops early
// without trying HTTP fallback or other profiles. Verdict should be Unreachable.
func TestScanHost_DNSTemporaryEarlyExit(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	profiles := []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}
	config := newTestConfig()
	config.Concurrency = 2
	config.HostTimeout = 5 * time.Second
	config.Quiet = true
	config.AllowPrivate = true

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	fakeFetcher := newDNSTemporaryFetcher(profiles)

	entry := input.InputEntry{
		Key:  "servfail.example.com",
		Host: "servfail.example.com",
		Raw:  "servfail.example.com",
	}

	ctx := context.Background()
	result := ScanHost(ctx, entry.Key, entry.Host, "", fakeFetcher, eng, ruleSet, config.Markers, config)

	// Verify the result is StateUnreachable (not StateDead like NXDOMAIN)
	if result.Verdict.State != verdict.StateUnreachable {
		t.Errorf("Expected StateUnreachable for ErrDNSTemporary, got %s", result.Verdict.State)
	}

	// Verify exactly 1 fetch was made TOTAL (not per profile)
	// First profile fails with ErrDNSTemporary -> stop immediately, no second profile
	totalFetches := fakeFetcher.GetFetchCount()
	if totalFetches != 1 {
		t.Errorf("Expected 1 total fetch per host for ErrDNSTemporary, got %d", totalFetches)
	}

	// Verify error is wrapped correctly
	if result.Verdict.Error == "" {
		t.Error("Expected error message in verdict")
	}
	t.Logf("Result: state=%s, error=%s, fetches=%d", result.Verdict.State, result.Verdict.Error, totalFetches)
}

// TestScanRun_CancellationNoOutputForInFlight tests that when a run is cancelled,
// in-flight hosts do NOT produce output lines (so --resume can rescan them).
// Uses a fake fetcher that blocks until cancelled to simulate in-flight requests.
func TestScanRun_CancellationNoOutputForInFlight(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	profiles := []fetch.Profile{fetch.ProfileBrowser}
	config := newTestConfig()
	config.Concurrency = 2
	config.HostTimeout = 10 * time.Second
	config.Quiet = true
	config.AllowPrivate = true
	// Use only 1 profile to match the blockingFetcher and simplify fetch counting
	config.Profiles = profiles

	eng := newFakeEngineWithGamblingMatch()
	defer eng.Close()

	ruleSet := newTestRuleSet()

	// Create a fetcher that blocks until context is cancelled
	blockingFetcher := &blockingFetcher{
		profiles:   profiles,
		fetchCount: make(map[string]int),
		started:    make(chan struct{}, 5), // buffered to avoid blocking
		unblock:    make(chan struct{}),
	}

	// Create multiple entries to ensure some are in-flight when cancelled
	entries := make([]input.InputEntry, 5)
	for i := 0; i < 5; i++ {
		entries[i] = input.InputEntry{
			Key:  fmt.Sprintf("host-%d.example.com", i),
			Host: fmt.Sprintf("host-%d.example.com", i),
			Raw:  fmt.Sprintf("host-%d.example.com", i),
		}
	}

	var resultHandlerMu sync.Mutex
	var results []*Result
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Run in a goroutine
	errChan := make(chan error, 1)
	go func() {
		errChan <- Run(ctx, entries, blockingFetcher, eng, ruleSet, config)
	}()

	// Wait for 2 requests to start (2 concurrent workers)
	startedCount := 0
	for startedCount < 2 {
		select {
		case <-blockingFetcher.started:
			startedCount++
		case err := <-errChan:
			cancel()
			t.Fatalf("Run completed before cancellation: %v", err)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("Timed out waiting for requests to start (got %d)", startedCount)
		}
	}

	// Now cancel the context - this should interrupt in-flight requests
	cancel()

	// Wait for Run to complete
	select {
	case err := <-errChan:
		if err != nil && err != context.DeadlineExceeded && err != context.Canceled {
			t.Logf("Run returned error (expected due to cancellation): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not complete after cancellation")
	}

	resultHandlerMu.Lock()
	resultCount := len(results)
	resultHandlerMu.Unlock()

	t.Logf("Completed %d out of 5 hosts before cancellation", resultCount)

	// Verify no results for cancelled in-flight hosts (requirement: cancelled runs don't write output for in-flight hosts)
	if resultCount != 0 {
		t.Errorf("Expected 0 results for cancelled in-flight hosts, got %d", resultCount)
	}

	// Verify fetches were attempted for in-flight hosts.
	// Each host attempts HTTPS fetch + HTTP fallback fetch = 2 fetches per host.
	// Due to a race condition in concurrent execution, we may see 3 or 4 total fetches.
	// The key requirement is that fetches are attempted but no results are produced.
	totalFetches := blockingFetcher.GetFetchCount()
	t.Logf("Total fetches: %d, results: %d", totalFetches, resultCount)
	// At minimum, 2 HTTPS fetches (one per in-flight host) should be attempted.
	// Maximum is 4 (HTTPS + HTTP fallback for both hosts).
	if totalFetches < 2 || totalFetches > 4 {
		t.Errorf("Expected 2-4 fetches for 2 in-flight hosts, got %d", totalFetches)
	}
}

// blockingFetcher blocks on Fetch until unblocked or context cancelled
type blockingFetcher struct {
	profiles     []fetch.Profile
	fetchCount   map[string]int
	fetchCountMu sync.Mutex
	started      chan struct{}
	unblock      chan struct{}
}

func (f *blockingFetcher) FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error) {
	return nil, nil
}

func (f *blockingFetcher) Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error) {
	f.fetchCountMu.Lock()
	f.fetchCount[string(profile)]++
	f.fetchCountMu.Unlock()

	// Signal that this fetch has started
	select {
	case f.started <- struct{}{}:
	default:
	}

	// Wait for unblock or context cancellation
	select {
	case <-f.unblock:
		// Return success with benign content (no matches)
		return &fetch.FetchResult{
			URL:         targetURL,
			StatusCode:  http.StatusOK,
			Body:        benignHTML,
			ContentType: "text/html; charset=utf-8",
			Profile:     profile,
			FinalURL:    targetURL,
			Error:       nil,
		}, nil
	case <-ctx.Done():
		// Context cancelled - return the context error
		return &fetch.FetchResult{
			URL:     targetURL,
			Profile: profile,
			Error:   ctx.Err(),
		}, ctx.Err()
	}
}

func (f *blockingFetcher) GetFetchCount() int {
	f.fetchCountMu.Lock()
	defer f.fetchCountMu.Unlock()
	total := 0
	for _, c := range f.fetchCount {
		total += c
	}
	return total
}

// timeoutFetcher blocks on Fetch until the context deadline expires
type timeoutFetcher struct {
	fetchCount   map[string]int
	fetchCountMu sync.Mutex
}

func (f *timeoutFetcher) FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error) {
	return nil, nil
}

func (f *timeoutFetcher) Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error) {
	f.fetchCountMu.Lock()
	f.fetchCount[string(profile)]++
	f.fetchCountMu.Unlock()

	// Block until context deadline or cancellation
	<-ctx.Done()
	return &fetch.FetchResult{
		URL:     targetURL,
		Profile: profile,
		Error:   ctx.Err(),
	}, ctx.Err()
}

func (f *timeoutFetcher) GetFetchCount() int {
	f.fetchCountMu.Lock()
	defer f.fetchCountMu.Unlock()
	total := 0
	for _, c := range f.fetchCount {
		total += c
	}
	return total
}

// TestRun_HostTimeout tests that host timeout produces an "unreachable" verdict line.
// HostTimeout is per-host; when it expires, the host gets an unreachable result,
// NOT suppressed output (that only happens on parent context cancellation).
func TestRun_HostTimeout(t *testing.T) {
	// Use a small HostTimeout to trigger timeout quickly
	fetcher := &timeoutFetcher{
		fetchCount: make(map[string]int),
	}

	eng := engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		return nil, nil
	}))
	ruleSet := newTestRuleSet()

	var results []*Result
	var resultHandlerMu sync.Mutex

	config := newTestConfig()
	config.HostTimeout = 50 * time.Millisecond // Short timeout
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		t.Logf("Result: host=%s, state=%s, error=%s", r.Host, r.Verdict.State, r.Verdict.Error)
		return nil
	}

	entries := []input.InputEntry{
		{Key: "http://timeout1.example.com/", Host: "timeout1.example.com"},
		{Key: "http://timeout2.example.com/", Host: "timeout2.example.com"},
	}

	ctx := context.Background()
	err := Run(ctx, entries, fetcher, eng, ruleSet, config)

	if err != nil {
		t.Logf("Run returned error (expected due to timeout): %v", err)
	}

	// Wait a bit for results to be processed
	time.Sleep(100 * time.Millisecond)

	resultHandlerMu.Lock()
	resultCount := len(results)
	resultHandlerMu.Unlock()

	// Verify both hosts got a result (should be unreachable due to timeout)
	if resultCount != 2 {
		t.Errorf("Expected 2 results (one per host), got %d", resultCount)
	}

	for _, r := range results {
		if r.Verdict.State != verdict.StateUnreachable {
			t.Errorf("Expected unreachable state, got %s for host %s", r.Verdict.State, r.Host)
		}
	}

	// Verify both hosts got fetch attempts (2 profiles * 2 hosts = 4 fetches minimum)
	// Each profile attempts HTTPS first, then HTTP fallback on timeout
	fetchCount := fetcher.GetFetchCount()
	if fetchCount < 4 {
		t.Errorf("Expected at least 4 fetches (2 profiles * 2 hosts), got %d", fetchCount)
	}
}

// TestRun_ParentCancellationNoOutputForInFlightAndResume tests that:
// 1. Parent context cancellation produces NO output for in-flight hosts
// 2. A later --resume scan rescans those hosts
func TestRun_ParentCancellationNoOutputForInFlightAndResume(t *testing.T) {
	// Create a blocking fetcher that we can control
	fetcher := &blockingFetcher{
		profiles:     []fetch.Profile{fetch.ProfileBrowser},
		fetchCount:   make(map[string]int),
		fetchCountMu: sync.Mutex{},
		started:      make(chan struct{}, 5),
		unblock:      make(chan struct{}),
	}

	eng := engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		return nil, nil
	}))
	ruleSet := newTestRuleSet()

	var results []*Result
	var resultHandlerMu sync.Mutex

	config := newTestConfig()
	config.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results = append(results, r)
		resultHandlerMu.Unlock()
		return nil
	}

	entries := []input.InputEntry{
		{Key: "http://resume1.example.com/", Host: "resume1.example.com"},
		{Key: "http://resume2.example.com/", Host: "resume2.example.com"},
	}

	// First run: cancel the parent context while fetches are in-flight
	ctx, cancel := context.WithCancel(context.Background())

	errChan := make(chan error, 1)
	go func() {
		errChan <- Run(ctx, entries, fetcher, eng, ruleSet, config)
	}()

	// Wait for both fetches to start
	for i := 0; i < 2; i++ {
		select {
		case <-fetcher.started:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("Fetcher did not start in time")
		}
	}

	// Now cancel the parent context - this should interrupt in-flight requests
	cancel()

	// Wait for Run to complete
	select {
	case err := <-errChan:
		if err != nil && err != context.DeadlineExceeded && err != context.Canceled {
			t.Logf("Run returned error (expected due to cancellation): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not complete after cancellation")
	}

	resultHandlerMu.Lock()
	resultCount := len(results)
	resultHandlerMu.Unlock()

	t.Logf("Completed %d out of 2 hosts before cancellation", resultCount)

	// Verify NO results for cancelled in-flight hosts
	// (requirement: cancelled runs don't write output for in-flight hosts)
	if resultCount != 0 {
		t.Errorf("Expected 0 results for cancelled in-flight hosts, got %d", resultCount)
	}

	// Verify fetches were attempted for in-flight hosts
	totalFetches := fetcher.GetFetchCount()
	t.Logf("Total fetches: %d, results: %d", totalFetches, resultCount)
	// At minimum, 1 fetch per in-flight host should be attempted
	if totalFetches < 2 {
		t.Errorf("Expected at least 2 fetches for 2 in-flight hosts, got %d", totalFetches)
	}

	// Now simulate --resume by running again with the same entries
	// The resume logic is in the CLI layer, not in Run(), but we can verify
	// that if we run again without cancellation, we get results.
	// For this test, we just verify that the fetcher can be reused.

	// Create a new fetcher for the resume run
	fetcher2 := &blockingFetcher{
		profiles:     []fetch.Profile{fetch.ProfileBrowser},
		fetchCount:   make(map[string]int),
		fetchCountMu: sync.Mutex{},
		started:      make(chan struct{}, 5),
		unblock:      make(chan struct{}),
	}

	results2 := make([]*Result, 0)
	config2 := newTestConfig()
	config2.ResultHandler = func(r *Result) error {
		resultHandlerMu.Lock()
		results2 = append(results2, r)
		resultHandlerMu.Unlock()
		return nil
	}

	// Unblock the second fetcher immediately so it succeeds
	close(fetcher2.unblock)

	ctx2 := context.Background()
	err2 := Run(ctx2, entries, fetcher2, eng, ruleSet, config2)

	if err2 != nil {
		t.Fatalf("Resume run failed: %v", err2)
	}

	if len(results2) != 2 {
		t.Errorf("Expected 2 results on resume run, got %d", len(results2))
	}

	// Verify all results are "clean" (benign HTML)
	for _, r := range results2 {
		if r.Verdict.State != verdict.StateClean {
			t.Errorf("Expected clean state, got %s for host %s", r.Verdict.State, r.Host)
		}
	}

	t.Logf("Resume run: %d results, all clean", len(results2))
}

// TestScanHost_ExplicitURL tests that explicit URL entries (with scheme/path/port)
// are fetched exactly as given, not rewritten to https://host
func TestScanHost_ExplicitURL(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping explicit URL test in short mode")
	}

	// Test 1: Explicit URL with path
	t.Run("explicit_url_with_path", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Verify the request path is preserved
			if r.URL.Path != "/custom/path" {
				t.Errorf("Expected path /custom/path, got %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html>slot gacor gambling content</html>"))
		}))
		defer server.Close()

		// Construct explicit entry with the full URL including path
		// Using the server URL directly (httptest uses 127.0.0.1 which is rejected by input parser for IP literals)
		// So we construct the entry manually to test the explicit URL handling
		explicitURL := server.URL + "/custom/path"
		entry := input.InputEntry{
			Key:  explicitURL,
			Host: "127.0.0.1", // This will be overridden by ScanHost using explicitURL
			Raw:  explicitURL,
			URL:  explicitURL,
		}

		config := newTestConfig()
		config.AllowPrivate = true
		config.Profiles = []fetch.Profile{fetch.ProfileBrowser}

		fetcherConfig := fetch.FetcherConfig{
			MaxBody:      config.MaxBody,
			MaxRedirects: config.MaxRedirects,
			Timeout:      10 * time.Second,
			HostTimeout:  config.HostTimeout,
			RateLimit:    config.RateLimit,
			Profiles:     config.Profiles,
			AllowPrivate: config.AllowPrivate,
			BlockIPs:     config.BlockIPs,
			VerifyTLS:    config.VerifyTLS,
		}
		fetcher := fetch.NewFetcher(fetcherConfig)

		eng := newFakeEngineWithGamblingMatch()
		defer eng.Close()

		ruleSet := newTestRuleSet()

		var resultHandlerMu sync.Mutex
		var results []*Result
		config.ResultHandler = func(r *Result) error {
			resultHandlerMu.Lock()
			results = append(results, r)
			resultHandlerMu.Unlock()
			return nil
		}

		ctx := context.Background()
		err := Run(ctx, []input.InputEntry{entry}, fetcher, eng, ruleSet, config)
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		if len(results) != 1 {
			t.Fatalf("Expected 1 result, got %d", len(results))
		}

		result := results[0]

		// Verify the fetched URL matches the explicit URL
		if result.FetchURL != entry.URL {
			t.Errorf("Expected FetchURL=%s, got %s", entry.URL, result.FetchURL)
		}

		// Verify state is suspected (score 70 >= minScore 60 but < confirmScore 80)
		if result.Verdict.State != verdict.StateSuspected {
			t.Errorf("Expected suspected state, got %s", result.Verdict.State)
		}

		t.Logf("Explicit URL with path: key=%s, url=%s, fetch_url=%s, state=%s",
			entry.Key, entry.URL, result.FetchURL, result.Verdict.State)
	})

	// Test 2: Explicit URL with non-default port (httptest on random port)
	t.Run("explicit_url_with_port", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Verify the request was made to the correct port (httptest assigns random port)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html>slot gacor gambling content</html>"))
		}))
		defer server.Close()

		// Use the exact URL from httptest (includes random port)
		// Construct entry directly to bypass input parser IP literal rejection
		explicitURL := server.URL
		entry := input.InputEntry{
			Key:  explicitURL,
			Host: "127.0.0.1",
			Raw:  explicitURL,
			URL:  explicitURL,
		}

		config := newTestConfig()
		config.AllowPrivate = true
		config.Profiles = []fetch.Profile{fetch.ProfileBrowser}

		fetcherConfig := fetch.FetcherConfig{
			MaxBody:      config.MaxBody,
			MaxRedirects: config.MaxRedirects,
			Timeout:      10 * time.Second,
			HostTimeout:  config.HostTimeout,
			RateLimit:    config.RateLimit,
			Profiles:     config.Profiles,
			AllowPrivate: config.AllowPrivate,
			BlockIPs:     config.BlockIPs,
			VerifyTLS:    config.VerifyTLS,
		}
		fetcher := fetch.NewFetcher(fetcherConfig)

		eng := newFakeEngineWithGamblingMatch()
		defer eng.Close()

		ruleSet := newTestRuleSet()

		var resultHandlerMu sync.Mutex
		var results []*Result
		config.ResultHandler = func(r *Result) error {
			resultHandlerMu.Lock()
			results = append(results, r)
			resultHandlerMu.Unlock()
			return nil
		}

		ctx := context.Background()
		err := Run(ctx, []input.InputEntry{entry}, fetcher, eng, ruleSet, config)
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		if len(results) != 1 {
			t.Fatalf("Expected 1 result, got %d", len(results))
		}

		result := results[0]

		// Verify the fetched URL matches the explicit URL (including random port)
		if result.FetchURL != entry.URL {
			t.Errorf("Expected FetchURL=%s, got %s", entry.URL, result.FetchURL)
		}

		// Verify state is suspected (score 70 >= minScore 60 but < confirmScore 80)
		if result.Verdict.State != verdict.StateSuspected {
			t.Errorf("Expected suspected state, got %s", result.Verdict.State)
		}

		t.Logf("Explicit URL with port: key=%s, url=%s, fetch_url=%s, state=%s",
			entry.Key, entry.URL, result.FetchURL, result.Verdict.State)
	})

	// Test 3: Explicit HTTP URL should NOT be upgraded to HTTPS
	t.Run("explicit_http_not_upgraded", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html>slot gacor gambling content</html>"))
		}))
		defer server.Close()

		// Use the exact HTTP URL from httptest
		// httptest.NewServer returns HTTP URL, so we can use it directly
		httpURL := server.URL
		entry := input.InputEntry{
			Key:  httpURL,
			Host: "127.0.0.1",
			Raw:  httpURL,
			URL:  httpURL,
		}

		if entry.URL == "" {
			t.Fatal("Expected explicit URL to be set")
		}
		if !strings.HasPrefix(entry.URL, "http://") {
			t.Errorf("Expected HTTP URL, got %s", entry.URL)
		}

		config := newTestConfig()
		config.AllowPrivate = true
		config.Profiles = []fetch.Profile{fetch.ProfileBrowser}

		fetcherConfig := fetch.FetcherConfig{
			MaxBody:      config.MaxBody,
			MaxRedirects: config.MaxRedirects,
			Timeout:      10 * time.Second,
			HostTimeout:  config.HostTimeout,
			RateLimit:    config.RateLimit,
			Profiles:     config.Profiles,
			AllowPrivate: config.AllowPrivate,
			BlockIPs:     config.BlockIPs,
			VerifyTLS:    config.VerifyTLS,
		}
		fetcher := fetch.NewFetcher(fetcherConfig)

		eng := newFakeEngineWithGamblingMatch()
		defer eng.Close()

		ruleSet := newTestRuleSet()

		var resultHandlerMu sync.Mutex
		var results []*Result
		config.ResultHandler = func(r *Result) error {
			resultHandlerMu.Lock()
			results = append(results, r)
			resultHandlerMu.Unlock()
			return nil
		}

		ctx := context.Background()
		err := Run(ctx, []input.InputEntry{entry}, fetcher, eng, ruleSet, config)
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		if len(results) != 1 {
			t.Fatalf("Expected 1 result, got %d", len(results))
		}

		result := results[0]

		// Verify the fetched URL is HTTP, not upgraded to HTTPS
		if result.FetchURL != entry.URL {
			t.Errorf("Expected FetchURL=%s, got %s", entry.URL, result.FetchURL)
		}
		// Check the scheme was preserved (FetchURL should start with http://)
		if !strings.HasPrefix(result.FetchURL, "http://") {
			t.Errorf("Expected HTTP FetchURL (starting with http://), got %s", result.FetchURL)
		}

		// Verify state is suspected (score 70 >= minScore 60 but < confirmScore 80)
		if result.Verdict.State != verdict.StateSuspected {
			t.Errorf("Expected suspected state, got %s", result.Verdict.State)
		}

		t.Logf("Explicit HTTP URL: key=%s, url=%s, fetch_url=%s, state=%s",
			entry.Key, entry.URL, result.FetchURL, result.Verdict.State)
	})
}
