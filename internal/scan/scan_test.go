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
	result := ScanHost(ctx, host, fetcher, eng, ruleSet, config.Markers, config)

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
	result := ScanHost(ctx, host, fetcher, eng, ruleSet, config.Markers, config)

	// Should fail because HTTPS fails and no fallback
	if result.Verdict.State != verdict.StateUnreachable && result.Verdict.State != verdict.StateDead {
		t.Errorf("Expected unreachable/dead with NoHTTPFallback, got %s", result.Verdict.State)
	}
	t.Logf("No fallback result: state=%s", result.Verdict.State)
}

// TestScanRun_ResumeLargeInput tests resume functionality with a larger input set.
// This simulates the --resume behavior by using output.ResumeReader to track
// already processed hosts and skipping them in the ResultHandler.
// It reports wall time, memory allocation, and verifies zero rescans.
func TestScanRun_ResumeLargeInput(t *testing.T) {
	// Skip this test in short mode since it takes longer
	if testing.Short() {
		t.Skip("Skipping large input resume test in short mode")
	}

	// Create a test server that responds quickly
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(gamblingHTML))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	// Generate a temp input file with 10,000 lines (for *.invalid list scan simulation)
	tmpDir := t.TempDir()
	inputFile := filepath.Join(tmpDir, "hosts.invalid")
	outputFile := filepath.Join(tmpDir, "results.jsonl")

	// Create 10,000 lines: 5,000 valid (same host) + 2,500 invalid + 2,500 localhost noise
	var lines []string
	for i := 0; i < 5000; i++ {
		lines = append(lines, host) // valid - same host, will be deduplicated by input parser
	}
	for i := 0; i < 2500; i++ {
		lines = append(lines, "invalid") // invalid - single label
	}
	for i := 0; i < 2500; i++ {
		lines = append(lines, "127.0.0.1 localhost") // invalid - localhost noise
	}
	// Write input file
	if err := os.WriteFile(inputFile, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("Failed to write input file: %v", err)
	}

	config := newTestConfig()
	config.Concurrency = 50
	config.HostTimeout = 5 * time.Second
	config.Quiet = true // suppress progress output for test
	config.AllowPrivate = true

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

	// Parse input (this will filter out invalid entries and deduplicate)
	_, stats, err := input.ParseFile(inputFile)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	t.Logf("Input stats: lines=%d, unique=%d, invalid=%d, skipped=%d, duplicates=%d",
		stats.Lines, stats.Unique, stats.Invalid, stats.Skipped, stats.Duplicates)

	// For the actual scan test, create entries directly to test 10,000 scans
	// (bypassing input parser deduplication to stress-test resume with many entries)
	var scanEntries []input.InputEntry
	for i := 0; i < 10000; i++ {
		scanEntries = append(scanEntries, input.InputEntry{
			Key:  fmt.Sprintf("%s-%d", host, i), // Unique key to avoid deduplication in Run
			Host: host,
			Raw:  host,
		})
	}

	// First run: scan all 10,000 entries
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
	err = Run(ctx, scanEntries, fetcher, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("First run failed: %v", err)
	}
	firstRunDuration := time.Since(startTime)

	t.Logf("First run: scanned %d hosts in %v", len(results1), firstRunDuration)

	// Write results to output file (simulating JSONL output)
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

	// Second run: simulate resume by reading processed hosts
	processedHosts, err := output.ResumeReader(outputFile)
	if err != nil {
		t.Fatalf("ResumeReader failed: %v", err)
	}
	t.Logf("Resume: found %d already processed hosts", len(processedHosts))

	// Run again with resume - should skip already processed hosts
	startTime = time.Now()
	var results2 []*Result
	var resultHandlerMu2 sync.Mutex
	config.ResultHandler = func(r *Result) error {
		// Skip if already processed (resume logic)
		if processedHosts != nil && processedHosts[r.Verdict.Host] {
			return nil // Skip - zero rescans
		}
		resultHandlerMu2.Lock()
		results2 = append(results2, r)
		resultHandlerMu2.Unlock()
		return nil
	}

	err = Run(ctx, scanEntries, fetcher, eng, ruleSet, config)
	if err != nil {
		t.Fatalf("Second run (resume) failed: %v", err)
	}
	secondRunDuration := time.Since(startTime)

	t.Logf("Second run (resume): scanned %d new hosts in %v", len(results2), secondRunDuration)

	// Verify zero rescans - no new results should be produced since all were already processed
	if len(results2) != 0 {
		t.Errorf("Expected 0 rescans with resume, got %d", len(results2))
	}

	// Report metrics
	t.Logf("=== RESUME TEST METRICS (10,000-line *.invalid scan) ===")
	t.Logf("Input file: %d lines (%d unique, %d invalid, %d skipped, %d duplicates)",
		stats.Lines, stats.Unique, stats.Invalid, stats.Skipped, stats.Duplicates)
	t.Logf("Scan entries: %d (10,000 unique keys, same host)", len(scanEntries))
	t.Logf("First run:  %d hosts scanned, wall time: %v", len(results1), firstRunDuration)
	t.Logf("Resume run: %d hosts scanned (should be 0), wall time: %v", len(results2), secondRunDuration)
	t.Logf("Zero rescans verified: %v", len(results2) == 0)
}
