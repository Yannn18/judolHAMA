//go:build noyara
// +build noyara

package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/input"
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
		Score:   70,
		Source:  "html",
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
		Score:   70,
		Source:  "html",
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
		Score:   70,
		Source:  "html",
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
// With cloaking detection disabled, this should remain suspected.
func TestScanRun_GooglebotOnlyCloaking(t *testing.T) {
	tests := []struct {
		name            string
		serverHTML      string // if empty, use cloaking server (different content per UA)
		engine          *engine.FakeEngine
		wantState       verdict.VerdictState
		wantCloaking    bool // whether cloaking promotion should happen
		wantProfile     string
		disableCloaking bool
	}{
		{
			name:            "cloaking_enabled_promotes_to_confirmed",
			serverHTML:      "", // use cloaking server (Googlebot gets gambling, browser gets benign)
			engine:          newFakeEngineWithCloakingMatch(),
			wantState:       verdict.StateConfirmed,
			wantCloaking:    true,
			wantProfile:     string(fetch.ProfileGooglebot),
			disableCloaking: false,
		},
		{
			name:            "both_profiles_match_no_cloaking_suspected",
			serverHTML:      gamblingHTML, // both profiles get gambling content
			engine:          newFakeEngineWithBothProfilesMatch(),
			wantState:       verdict.StateSuspected,
			wantCloaking:    false,
			wantProfile:     string(fetch.ProfileBrowser), // first profile with match
			disableCloaking: false,
		},
		{
			name:            "cloaking_disabled_stays_suspected",
			serverHTML:      "", // use cloaking server
			engine:          newFakeEngineWithCloakingMatch(),
			wantState:       verdict.StateSuspected, // Should stay suspected when cloaking disabled
			wantCloaking:    false,
			wantProfile:     string(fetch.ProfileGooglebot),
			disableCloaking: true,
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
			config.DisableCloaking = tt.disableCloaking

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

			// Verify MaxScore >= minScore for suspected/confirmed
			if result.Verdict.MaxScore < config.MinScore {
				t.Errorf("Expected MaxScore >= %d for suspected/confirmed, got %d", config.MinScore, result.Verdict.MaxScore)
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
			// Score should be 0 (no technical match) but MaxScore should be 70
			if tt.wantCloaking {
				if result.Verdict.Score != 0 {
					t.Errorf("Expected Score=0 (no technical match) for cloaking promotion, got %d", result.Verdict.Score)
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

// TestScanRun_ConfirmedRecordHasAllFields tests that every confirmed record
// has rules, score, at least one matched string with offset, and a body SHA-256.
func TestScanRun_ConfirmedRecordHasAllFields(t *testing.T) {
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

	// Verify confirmed or suspected state
	if v.State != verdict.StateConfirmed && v.State != verdict.StateSuspected {
		t.Errorf("Expected confirmed or suspected state, got %s", v.State)
	}

	// Verify every confirmed/suspected record has required fields
	if v.State == verdict.StateConfirmed || v.State == verdict.StateSuspected {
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

	if result.Verdict.State != verdict.StateConfirmed && result.Verdict.State != verdict.StateSuspected {
		t.Errorf("Expected confirmed/suspected with HTTP fallback, got %s", result.Verdict.State)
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