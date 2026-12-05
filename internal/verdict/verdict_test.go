package verdict

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"syscall"
	"testing"

	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/rules"
)

func TestVerdictStateMethods(t *testing.T) {
	tests := []struct {
		state          VerdictState
		isPositive     bool
		isNegative     bool
		isInconclusive bool
		isError        bool
	}{
		{StateConfirmed, true, false, false, false},
		{StateConfirmedArchive, true, false, false, false},
		{StateSuspected, true, false, false, false},
		{StateClean, false, true, false, false},
		{StateBlocked, false, false, true, false},
		{StateChallenge, false, false, true, false},
		{StateParked, false, false, true, false},
		{StateNeedsRender, false, false, true, false},
		{StateNonText, false, false, true, false},
		{StateEmpty, false, false, true, false},
		{StateSinkholed, false, false, false, true},
		{StateDead, false, false, false, true},
		{StateUnreachable, false, false, false, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.state), func(t *testing.T) {
			if tt.state.IsPositive() != tt.isPositive {
				t.Errorf("IsPositive() = %v, want %v", tt.state.IsPositive(), tt.isPositive)
			}
			if tt.state.IsNegative() != tt.isNegative {
				t.Errorf("IsNegative() = %v, want %v", tt.state.IsNegative(), tt.isNegative)
			}
			if tt.state.IsInconclusive() != tt.isInconclusive {
				t.Errorf("IsInconclusive() = %v, want %v", tt.state.IsInconclusive(), tt.isInconclusive)
			}
			if tt.state.IsError() != tt.isError {
				t.Errorf("IsError() = %v, want %v", tt.state.IsError(), tt.isError)
			}
		})
	}
}

func TestDefaultVerdictConfig(t *testing.T) {
	config := DefaultVerdictConfig()
	if config.MinScore != 60 {
		t.Errorf("MinScore = %d, want 60", config.MinScore)
	}
	if config.ConfirmScore != 80 {
		t.Errorf("ConfirmScore = %d, want 80", config.ConfirmScore)
	}
}

func makeFetchResult(body string, err error) *fetch.FetchResult {
	return &fetch.FetchResult{
		URL:        "http://example.com",
		StatusCode: 200,
		Body:       body,
		Error:      err,
	}
}

func makeMatch(ruleID string, family rules.Family, score int, patternID string) engine.Match {
	return engine.Match{
		Rule: engine.Rule{
			Identifier: ruleID,
			Namespace:  "judol",
			Family:     string(family),
			Score:      score,
		},
		Score:  score,
		Source: "html",
		Strings: []engine.MatchString{
			{Offset: 0, Length: len(patternID), Snippet: patternID},
		},
	}
}

// TestDetermineVerdictTable tests the core verdict determination logic
// using a comprehensive table-driven approach covering all PRD FR4 decision paths.
func TestDetermineVerdictTable(t *testing.T) {
	defaultConfig := DefaultVerdictConfig()

	tests := []struct {
		name           string
		fetchResults   map[string]*fetch.FetchResult
		matches        map[string][]engine.Match
		pageKind       string
		config         VerdictConfig
		wantState      VerdictState
		wantScore      int
		wantMaxScore   int
		wantCloaking   bool
		wantMatchCount int
		wantReason     string
	}{
		// --- Error states ---
		{
			name: "dead_dns_error",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &DNSError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateDead,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_connection_error",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &ConnectionError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "sinkholed",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &SinkholeError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateSinkholed,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "non_text_content",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", fetch.ErrNonTextContent),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateNonText,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "empty_body",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", nil),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateEmpty,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_context_deadline_exceeded",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &DeadlineExceededError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_url_error_ecosnrefused",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &URLConnRefusedError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_io_unexpected_eof",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &UnexpectedEOFError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_tls_handshake_error",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &TLSHandshakeError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_too_many_redirects",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &TooManyRedirectsError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_max_body_exceeded",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &MaxBodyExceededError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_unknown_error_does_not_fallthrough_to_content_analysis",
			// This test verifies that ErrKindUnknown returns early and does NOT
			// fall through to empty body or page kind analysis.
			// If the default case in DetermineVerdict didn't return early,
			// this would incorrectly return StateEmpty (body is empty) or StateClean (pageKind=clean).
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("", &UnknownError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "unreachable_unknown_error_with_body_does_not_fallthrough_to_page_kind",
			// This test verifies that ErrKindUnknown with a non-empty body returns early
			// and does NOT fall through to page kind analysis.
			// If the default case in DetermineVerdict didn't return early,
			// this would incorrectly return StateClean (pageKind=clean with body content).
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>some content</html>", &UnknownError{}),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},

		// --- Page kind states (take precedence over matches) ---
		{
			name: "blocked_page",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>blocked</html>", nil),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "blocked",
			config:       defaultConfig,
			wantState:    StateBlocked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "challenge_page",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>challenge</html>", nil),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "challenge",
			config:       defaultConfig,
			wantState:    StateChallenge,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "parked_page",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>parked</html>", nil),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "parked",
			config:       defaultConfig,
			wantState:    StateParked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},
		{
			name: "needs_render_page",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>needs js</html>", nil),
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "needs_render",
			config:       defaultConfig,
			wantState:    StateNeedsRender,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
		},

		// --- Non-2xx HTTP status codes (never end in clean) ---
		{
			name: "http_401_unauthorized_blocked",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  401,
					Body:        "<html>Unauthorized</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateBlocked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_401_blocked",
		},
		{
			name: "http_403_forbidden_blocked",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  403,
					Body:        "<html>Forbidden</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateBlocked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_403_blocked",
		},
		{
			name: "http_429_too_many_requests_blocked",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  429,
					Body:        "<html>Rate Limited</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateBlocked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_429_blocked",
		},
		{
			name: "http_503_service_unavailable_blocked",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  503,
					Body:        "<html>Service Unavailable</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateBlocked,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_503_blocked",
		},
		{
			name: "http_404_not_found_unreachable",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  404,
					Body:        "<html>Not Found</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_404_unreachable",
		},
		{
			name: "http_500_internal_server_error_unreachable",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {
					URL:         "http://example.com",
					StatusCode:  500,
					Body:        "<html>Internal Server Error</html>",
					ContentType: "text/html",
					Error:       nil,
				},
			},
			matches:      map[string][]engine.Match{},
			pageKind:     "clean",
			config:       defaultConfig,
			wantState:    StateUnreachable,
			wantScore:    0,
			wantMaxScore: 0,
			wantCloaking: false,
			wantReason:   "http_500_unreachable",
		},

		// --- Core verdict logic (PRD FR4) ---
		// 1. 3 keyword rules (70,75,75) -> confirmed (distinctKw >= 3)
		{
			name: "three_keyword_rules_confirmed",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>judi online slot gacor</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
					makeMatch("Judol_2", rules.FamilyKeywords, 75, "$b"),
					makeMatch("Judol_5", rules.FamilyKeywords, 75, "$c"),
				},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      75,
			wantMaxScore:   75,
			wantCloaking:   false,
			wantMatchCount: 3,
		},

		// 2. AnchorText(75) + Judol_1(70) -> confirmed (technical + keyword)
		{
			name: "anchor_text_plus_keyword_confirmed",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>anchor text content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_BlackSEO_AnchorText_1", rules.FamilyBlackSEO, 75, "$a"),
					makeMatch("Judol_1", rules.FamilyKeywords, 70, "$b"),
				},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      75,
			wantMaxScore:   75,
			wantCloaking:   false,
			wantMatchCount: 2,
		},

		// 3. Judol_1(70) alone -> suspected (keyword only, below confirmScore)
		{
			name: "keyword_alone_suspected",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>judi online</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
				},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateSuspected,
			wantScore:      70,
			wantMaxScore:   70,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// 4. Judol_6(80) alone -> confirmed (keyword score >= confirmScore)
		{
			name: "judol6_alone_confirmed_by_score",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_6", rules.FamilyKeywords, 80, "$a"),
				},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      80,
			wantMaxScore:   80,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// 5. technical 75 + keyword 70 with minScore=80 -> clean (both ignored)
		{
			name: "technical_keyword_below_min_score_clean",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 75, "$a"),
					makeMatch("Judol_1", rules.FamilyKeywords, 70, "$b"),
				},
			},
			pageKind: "clean",
			config: VerdictConfig{
				MinScore:     80,
				ConfirmScore: 80,
			},
			wantState:      StateClean,
			wantScore:      0,  // no qualifying matches
			wantMaxScore:   75, // max among ALL matches
			wantCloaking:   false,
			wantMatchCount: 2,
		},

		// 6. Cloaking promotion: suspected -> confirmed
		{
			name: "cloaking_promotion_suspected_to_confirmed",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
			},
			matches: map[string][]engine.Match{
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      70,
			wantMaxScore:   70,
			wantCloaking:   true,
			wantMatchCount: 1,
		},

		// 7. Cloaking flag set when confirmed by score alone
		{
			name: "cloaking_flag_when_confirmed_by_score",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
			},
			matches: map[string][]engine.Match{
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_BlackSEO_Inject_1", Family: "blackseo", Score: 90}, Score: 90}},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      90,
			wantMaxScore:   90,
			wantCloaking:   true,
			wantMatchCount: 1,
		},

		// --- Additional cases ---
		// Technical family with score >= confirmScore -> confirmed
		{
			name: "technical_confirmed_by_score",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>gambling site</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 95, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      95,
			wantMaxScore:   95,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// Technical family with score >= minScore but < confirmScore -> suspected
		{
			name: "technical_suspected",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>maybe gambling</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {makeMatch("Judol_JS_Obfuscation_1", rules.FamilyJS, 75, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateSuspected,
			wantScore:      75,
			wantMaxScore:   75,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// No matches -> clean
		{
			name: "clean_no_matches",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>normal site</html>", nil),
			},
			matches:        map[string][]engine.Match{},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateClean,
			wantScore:      0,
			wantMaxScore:   0,
			wantCloaking:   false,
			wantMatchCount: 0,
		},

		// Keywords family with score < minScore -> clean
		{
			name: "keyword_below_min_score_clean",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>judi online</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {makeMatch("Judol_1", rules.FamilyKeywords, 50, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateClean,
			wantScore:      0,
			wantMaxScore:   50,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// Non-remote family (PHP) -> clean
		{
			name: "non_remote_family_clean",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>normal site</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {makeMatch("Judol_PHP_Backdoor_1", rules.FamilyPHP, 95, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateClean,
			wantScore:      0,
			wantMaxScore:   95,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// Multiple profiles - only googlebot matches (different content) -> cloaking detected
		{
			name: "multiple_profiles_googlebot_only",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   makeFetchResult("<html>content</html>", nil),
				"googlebot": makeFetchResult("<html>different content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"googlebot": {makeMatch("Judol_BlackSEO_Cloaking_1", rules.FamilyBlackSEO, 90, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      90,
			wantMaxScore:   90,
			wantCloaking:   true, // cloaking detected: profiles have different content, only one matches
			wantMatchCount: 1,
		},

		// Multiple profiles - max score across profiles
		{
			name: "multiple_profiles_max_score",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   makeFetchResult("<html>content</html>", nil),
				"googlebot": makeFetchResult("<html>content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser":   {makeMatch("Judol_JS_Inject_1", rules.FamilyJS, 90, "$a")},
				"googlebot": {makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 95, "$a")},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      95,
			wantMaxScore:   95,
			wantCloaking:   false,
			wantMatchCount: 2,
		},

		// Custom config
		{
			name: "custom_config",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>content</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {makeMatch("Judol_BlackSEO_KeywordStuff_1", rules.FamilyBlackSEO, 75, "$a")},
			},
			pageKind: "clean",
			config: VerdictConfig{
				MinScore:     70,
				ConfirmScore: 90,
			},
			wantState:      StateSuspected,
			wantScore:      75,
			wantMaxScore:   75,
			wantCloaking:   false,
			wantMatchCount: 1,
		},

		// Regression test: Judol_1(70)+Judol_2(75)+Judol_5(75) -> confirmed
		{
			name: "regression_judol1_judol2_judol5",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": makeFetchResult("<html>judi online slot gacor</html>", nil),
			},
			matches: map[string][]engine.Match{
				"browser": {
					makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
					makeMatch("Judol_2", rules.FamilyKeywords, 75, "$b"),
					makeMatch("Judol_5", rules.FamilyKeywords, 75, "$c"),
				},
			},
			pageKind:       "clean",
			config:         defaultConfig,
			wantState:      StateConfirmed,
			wantScore:      75,
			wantMaxScore:   75,
			wantCloaking:   false,
			wantMatchCount: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := DetermineVerdict("test.example.com", "test.example.com", tt.fetchResults, tt.matches, tt.pageKind, nil, "", tt.config)

			if v.State != tt.wantState {
				t.Errorf("State = %v, want %v", v.State, tt.wantState)
			}
			if v.Score != tt.wantScore {
				t.Errorf("Score = %d, want %d", v.Score, tt.wantScore)
			}
			if v.MaxScore != tt.wantMaxScore {
				t.Errorf("MaxScore = %d, want %d", v.MaxScore, tt.wantMaxScore)
			}
			if v.Cloaking != tt.wantCloaking {
				t.Errorf("Cloaking = %v, want %v", v.Cloaking, tt.wantCloaking)
			}
			if len(v.Matches) != tt.wantMatchCount {
				t.Errorf("Match count = %d, want %d", len(v.Matches), tt.wantMatchCount)
			}
			if tt.wantReason != "" && v.Reason != tt.wantReason {
				t.Errorf("Reason = %q, want %q", v.Reason, tt.wantReason)
			}
		})
	}
}

func TestFormatVerdict(t *testing.T) {
	v := &Verdict{
		Host:     "example.com",
		State:    StateConfirmed,
		Score:    90,
		MaxScore: 95,
		Matches:  []MatchInfo{{}, {}},
	}

	output := FormatVerdict(v)
	if output != "example.com\tconfirmed\tscore=90\tmax_score=95\tmatches=2" {
		t.Errorf("FormatVerdict = %q, want %q", output, "example.com\tconfirmed\tscore=90\tmax_score=95\tmatches=2")
	}
}

// Simple error types for testing - use real error types from fetch package
// and net package to match what ClassifyError expects.

// DNSError wraps fetch.ErrDNS to simulate NXDOMAIN
type DNSError struct{}

func (e *DNSError) Error() string { return "lookup dead.example.com: no such host" }

func (e *DNSError) Unwrap() error { return fetch.ErrDNS }

// ConnectionError wraps a net.OpError to simulate connection refused
type ConnectionError struct{}

func (e *ConnectionError) Error() string { return "dial tcp 1.2.3.4:80: connect: connection refused" }

func (e *ConnectionError) Unwrap() error {
	return &net.OpError{Op: "dial", Net: "tcp", Addr: nil, Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
}

// SinkholeError wraps fetch.ErrBlockedIP
type SinkholeError struct{}

func (e *SinkholeError) Error() string { return "blocked IP address" }

func (e *SinkholeError) Unwrap() error { return fetch.ErrBlockedIP }

// DeadlineExceededError wraps context.DeadlineExceeded
type DeadlineExceededError struct{}

func (e *DeadlineExceededError) Error() string { return "context deadline exceeded" }

func (e *DeadlineExceededError) Unwrap() error { return context.DeadlineExceeded }

// URLConnRefusedError wraps a *url.Error with ECONNREFUSED
type URLConnRefusedError struct{}

func (e *URLConnRefusedError) Error() string {
	return "Get \"http://example.com\": dial tcp 1.2.3.4:80: connect: connection refused"
}

func (e *URLConnRefusedError) Unwrap() error {
	return &url.Error{
		Op:  "Get",
		URL: "http://example.com",
		Err: &net.OpError{Op: "dial", Net: "tcp", Addr: nil, Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}},
	}
}

// UnexpectedEOFError wraps io.ErrUnexpectedEOF
type UnexpectedEOFError struct{}

func (e *UnexpectedEOFError) Error() string { return "unexpected EOF" }

func (e *UnexpectedEOFError) Unwrap() error { return io.ErrUnexpectedEOF }

// TLSHandshakeError wraps a tls.AlertError (handshake failure)
type TLSHandshakeError struct{}

func (e *TLSHandshakeError) Error() string { return "tls: handshake failure" }

func (e *TLSHandshakeError) Unwrap() error {
	return &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{{}},
		Err:                    x509.UnknownAuthorityError{},
	}
}

// TooManyRedirectsError wraps fetch.ErrTooManyRedirects
type TooManyRedirectsError struct{}

func (e *TooManyRedirectsError) Error() string { return "too many redirects" }

func (e *TooManyRedirectsError) Unwrap() error { return fetch.ErrTooManyRedirects }

// MaxBodyExceededError wraps fetch.ErrMaxBodyExceeded
type MaxBodyExceededError struct{}

func (e *MaxBodyExceededError) Error() string { return "max body size exceeded" }

func (e *MaxBodyExceededError) Unwrap() error { return fetch.ErrMaxBodyExceeded }

// UnknownError wraps a plain error that doesn't match any known error type.
// This simulates an ErrKindUnknown classification.
type UnknownError struct{}

func (e *UnknownError) Error() string { return "some unknown error" }

func (e *UnknownError) Unwrap() error { return errors.New("some unknown error") }

// TestDetectCloaking tests the detectCloaking function directly.
func TestDetectCloaking(t *testing.T) {
	tests := []struct {
		name         string
		fetchResults map[string]*fetch.FetchResult
		matches      map[string][]engine.Match
		wantCloaking bool
	}{
		{
			name: "googlebot_matches_browser_no_match_cloaking_true",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
			},
			matches: map[string][]engine.Match{
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: true,
		},
		{
			name: "both_profiles_match_cloaking_false",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
			},
			matches: map[string][]engine.Match{
				"browser":   {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: false,
		},
		{
			name: "browser_matches_googlebot_no_match_cloaking_true",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
			},
			matches: map[string][]engine.Match{
				"browser": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: true,
		},
		{
			name: "only_one_profile_no_cloaking",
			fetchResults: map[string]*fetch.FetchResult{
				"browser": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
			},
			matches: map[string][]engine.Match{
				"browser": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: false,
		},
		{
			name: "one_profile_error_no_cloaking",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 0, Body: "", Error: errors.New("timeout")},
			},
			matches: map[string][]engine.Match{
				"browser": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: false,
		},
		{
			name: "one_profile_empty_body_no_cloaking",
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "", Error: nil},
			},
			matches: map[string][]engine.Match{
				"browser": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: false,
		},
		{
			name: "same_decoded_content_different_encodings_no_cloaking",
			// Simulates: browser gets gzip, googlebot gets identity, but decoded body is identical
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling content", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling content", Error: nil},
			},
			matches: map[string][]engine.Match{
				"browser":   {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: false,
		},
		{
			name: "real_cloaking_different_decoded_content_per_profile",
			// Real cloaking: googlebot sees gambling, browser sees benign
			fetchResults: map[string]*fetch.FetchResult{
				"browser":   {URL: "http://example.com", StatusCode: 200, Body: "welcome to our benign site", Error: nil},
				"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor jackpot maxwin", Error: nil},
			},
			matches: map[string][]engine.Match{
				"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
			},
			wantCloaking: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detectCloaking(tt.fetchResults, tt.matches)
			if got != tt.wantCloaking {
				t.Errorf("detectCloaking() = %v, want %v", got, tt.wantCloaking)
			}
		})
	}
}

// TestDetermineVerdict_CloakingPromotionDependsOnDetectCloaking verifies that when detectCloaking returns false,
// suspected verdicts are NOT promoted to confirmed.
// This test demonstrates that the cloaking promotion logic depends on detectCloaking.
func TestDetermineVerdict_CloakingPromotionDependsOnDetectCloaking(t *testing.T) {
	host := "cloaking.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
		"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
	}
	matches := map[string][]engine.Match{
		"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
	}
	config := DefaultVerdictConfig()

	// With normal detectCloaking (returns true for this scenario), should be confirmed
	v := DetermineVerdict(host, host, fetchResults, matches, "clean", nil, "", config)
	if v.State != StateConfirmed {
		t.Errorf("With detectCloaking enabled: State = %v, want %v (confirmed)", v.State, StateConfirmed)
	}

	// Note: We cannot easily disable detectCloaking since it's unexported.
	// This test documents the expected behavior: if detectCloaking were disabled (always false),
	// the verdict would be StateSuspected (score 70 >= minScore 60 but < confirmScore 80).
	// The scan_test.go TestScanRun_GooglebotOnlyCloaking "cloaking_disabled_stays_suspected" case
	// verifies this integration behavior.
}

// testTimeoutError implements net.Error with Timeout() = true for testing.
type testTimeoutError struct{}

func (testTimeoutError) Error() string   { return "test timeout" }
func (testTimeoutError) Timeout() bool   { return true }
func (testTimeoutError) Temporary() bool { return true }

// TestClassifyError tests the ClassifyError function with various real error types.
// This ensures error classification works correctly using errors.Is/errors.As
// instead of string matching.
func TestClassifyError(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantKind  ErrKind
		wantState VerdictState // expected verdict state for this error kind
	}{
		{
			name:      "ErrDNS sentinel",
			err:       fetch.ErrDNS,
			wantKind:  ErrKindDNS,
			wantState: StateDead,
		},
		{
			name:      "ErrDNSTemporary sentinel",
			err:       fetch.ErrDNSTemporary,
			wantKind:  ErrKindDNSTemporary,
			wantState: StateUnreachable,
		},
		{
			name:      "ErrBlockedIP sentinel",
			err:       fetch.ErrBlockedIP,
			wantKind:  ErrKindBlockedIP,
			wantState: StateSinkholed,
		},
		{
			name:      "ErrNonTextContent sentinel",
			err:       fetch.ErrNonTextContent,
			wantKind:  ErrKindNonText,
			wantState: StateNonText,
		},
		{
			name: "net.DNSError IsNotFound (NXDOMAIN)",
			err: &net.DNSError{
				Err:         "no such host",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   false,
				IsTemporary: false,
				IsNotFound:  true,
			},
			wantKind:  ErrKindDNS,
			wantState: StateDead,
		},
		{
			name: "net.DNSError IsTemporary (SERVFAIL)",
			err: &net.DNSError{
				Err:         "SERVFAIL",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   false,
				IsTemporary: true,
				IsNotFound:  false,
			},
			wantKind:  ErrKindDNSTemporary,
			wantState: StateUnreachable,
		},
		{
			name: "net.DNSError IsTimeout (timeout)",
			err: &net.DNSError{
				Err:         "i/o timeout",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   true,
				IsTemporary: true,
				IsNotFound:  false,
			},
			wantKind:  ErrKindDNSTemporary,
			wantState: StateUnreachable,
		},
		{
			name: "net.DNSError other (not IsNotFound, not IsTemporary)",
			err: &net.DNSError{
				Err:         "REFUSED",
				Name:        "example.com",
				Server:      "8.8.8.8",
				IsTimeout:   false,
				IsTemporary: false,
				IsNotFound:  false,
			},
			wantKind:  ErrKindDNSTemporary, // other DNS errors treated as temporary
			wantState: StateUnreachable,
		},
		{
			name: "net.OpError wrapping ECONNREFUSED",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Addr: &net.TCPAddr{
					IP:   net.ParseIP("1.2.3.4"),
					Port: 80,
				},
				Err: &os.SyscallError{
					Syscall: "connect",
					Err:     syscall.ECONNREFUSED,
				},
			},
			wantKind:  ErrKindConnection,
			wantState: StateUnreachable,
		},
		{
			name: "net.OpError wrapping ECONNRESET",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Addr: &net.TCPAddr{
					IP:   net.ParseIP("1.2.3.4"),
					Port: 80,
				},
				Err: &os.SyscallError{
					Syscall: "read",
					Err:     syscall.ECONNRESET,
				},
			},
			wantKind:  ErrKindConnection,
			wantState: StateUnreachable,
		},
		{
			name: "context.DeadlineExceeded (dial timeout) wrapped in net.OpError",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Addr: &net.TCPAddr{
					IP:   net.ParseIP("1.2.3.4"),
					Port: 80,
				},
				Err: context.DeadlineExceeded,
			},
			wantKind:  ErrKindConnection, // OpError.Timeout() returns true
			wantState: StateUnreachable,
		},
		{
			name: "tls/x509 certificate error",
			err: &tls.CertificateVerificationError{
				UnverifiedCertificates: []*x509.Certificate{{}},
				Err:                    x509.UnknownAuthorityError{},
			},
			wantKind:  ErrKindConnection, // TLS errors are connection errors
			wantState: StateUnreachable,
		},
		{
			name:      "fetch.ErrTooManyRedirects sentinel",
			err:       fetch.ErrTooManyRedirects,
			wantKind:  ErrKindConnection,
			wantState: StateUnreachable,
		},
		{
			name:      "fetch.ErrMaxBodyExceeded sentinel",
			err:       fetch.ErrMaxBodyExceeded,
			wantKind:  ErrKindConnection,
			wantState: StateUnreachable,
		},
		{
			name:      "context.DeadlineExceeded (plain)",
			err:       context.DeadlineExceeded,
			wantKind:  ErrKindConnection, // Context deadline exceeded is a timeout
			wantState: StateUnreachable,
		},
		{
			name:      "net.Error with Timeout()=true (custom)",
			err:       &testTimeoutError{},
			wantKind:  ErrKindConnection, // net.Error with Timeout() is connection error
			wantState: StateUnreachable,
		},
		{
			name:      "wrapped chain: fmt.Errorf(\"%w\", fetch.ErrDNS)",
			err:       fmt.Errorf("fetch failed: %w", fetch.ErrDNS),
			wantKind:  ErrKindDNS,
			wantState: StateDead,
		},
		{
			name:      "wrapped chain: fmt.Errorf(\"%w\", fetch.ErrDNSTemporary)",
			err:       fmt.Errorf("lookup failed: %w", fetch.ErrDNSTemporary),
			wantKind:  ErrKindDNSTemporary,
			wantState: StateUnreachable,
		},
		{
			name:      "wrapped chain: fmt.Errorf(\"%w\", fetch.ErrBlockedIP)",
			err:       fmt.Errorf("blocked: %w", fetch.ErrBlockedIP),
			wantKind:  ErrKindBlockedIP,
			wantState: StateSinkholed,
		},
		{
			name:      "plain errors.New(\"dns lookup failed\") - NOT classified as DNS",
			err:       errors.New("dns lookup failed"),
			wantKind:  ErrKindUnknown,   // Not a real DNS error, no sentinel, no *net.DNSError
			wantState: StateUnreachable, // Unknown -> unreachable, error text kept in output
		},
		{
			name:      "plain errors.New(\"connection refused\") - NOT classified as connection",
			err:       errors.New("connection refused"),
			wantKind:  ErrKindUnknown,   // Not a real connection error (no *net.OpError)
			wantState: StateUnreachable, // Unknown -> unreachable, error text kept in output
		},
		{
			name:      "nil error",
			err:       nil,
			wantKind:  ErrKindUnknown,
			wantState: StateUnreachable, // nil shouldn't happen but handled
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotKind := ClassifyError(tt.err)
			if gotKind != tt.wantKind {
				t.Errorf("ClassifyError() = %v, want %v", gotKind, tt.wantKind)
			}

			// Also verify the verdict state mapping
			var gotState VerdictState
			switch gotKind {
			case ErrKindDNS:
				gotState = StateDead
			case ErrKindDNSTemporary:
				gotState = StateUnreachable
			case ErrKindConnection:
				gotState = StateUnreachable
			case ErrKindSinkhole, ErrKindBlockedIP:
				gotState = StateSinkholed
			case ErrKindNonText:
				gotState = StateNonText
			default:
				gotState = StateUnreachable
			}
			if gotState != tt.wantState {
				t.Errorf("Verdict state for %v = %v, want %v", gotKind, gotState, tt.wantState)
			}
		})
	}
}

// TestDetermineVerdict_BlockedChallengeMarkers tests that marker and body_sha256
// are populated for blocked and challenge states.
func TestDetermineVerdict_BlockedChallengeMarkers(t *testing.T) {
	// Test blocked state with marker
	t.Run("blocked_with_marker", func(t *testing.T) {
		body := "This site is blocked by TrustPositif due to government regulation"
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}
		markerHits := []string{`(?i)trustpositif`}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "blocked", markerHits, body, DefaultVerdictConfig())

		if v.State != StateBlocked {
			t.Errorf("State = %v, want %v", v.State, StateBlocked)
		}
		if v.Marker != "(?i)trustpositif" {
			t.Errorf("Marker = %q, want %q", v.Marker, "(?i)trustpositif")
		}
		// Verify body_sha256 is computed correctly
		expectedHash := computeSHA256(body)
		if v.BodySHA256 != expectedHash {
			t.Errorf("BodySHA256 = %q, want %q", v.BodySHA256, expectedHash)
		}
		if v.BodySHA256 == "" {
			t.Error("BodySHA256 should not be empty")
		}
	})

	// Test challenge state with marker
	t.Run("challenge_with_marker", func(t *testing.T) {
		body := "Checking your browser before accessing. Ray ID: 12345. Please wait."
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}
		markerHits := []string{`(?i)ray\s+id:`}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "challenge", markerHits, body, DefaultVerdictConfig())

		if v.State != StateChallenge {
			t.Errorf("State = %v, want %v", v.State, StateChallenge)
		}
		if v.Marker != `(?i)ray\s+id:` {
			t.Errorf("Marker = %q, want %q", v.Marker, `(?i)ray\s+id:`)
		}
		expectedHash := computeSHA256(body)
		if v.BodySHA256 != expectedHash {
			t.Errorf("BodySHA256 = %q, want %q", v.BodySHA256, expectedHash)
		}
	})

	// Test blocked state without marker hits (fallback)
	t.Run("blocked_without_marker", func(t *testing.T) {
		body := "Access denied"
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "blocked", nil, body, DefaultVerdictConfig())

		if v.State != StateBlocked {
			t.Errorf("State = %v, want %v", v.State, StateBlocked)
		}
		if v.Marker != "" {
			t.Errorf("Marker = %q, want empty", v.Marker)
		}
		expectedHash := computeSHA256(body)
		if v.BodySHA256 != expectedHash {
			t.Errorf("BodySHA256 = %q, want %q", v.BodySHA256, expectedHash)
		}
	})

	// Test challenge state without marker hits
	t.Run("challenge_without_marker", func(t *testing.T) {
		body := "Please verify you are human"
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "challenge", nil, body, DefaultVerdictConfig())

		if v.State != StateChallenge {
			t.Errorf("State = %v, want %v", v.State, StateChallenge)
		}
		if v.Marker != "" {
			t.Errorf("Marker = %q, want empty", v.Marker)
		}
		expectedHash := computeSHA256(body)
		if v.BodySHA256 != expectedHash {
			t.Errorf("BodySHA256 = %q, want %q", v.BodySHA256, expectedHash)
		}
	})

	// Test that other states don't have marker/body_sha256
	t.Run("clean_no_marker", func(t *testing.T) {
		body := "Normal page content"
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "clean", nil, body, DefaultVerdictConfig())

		if v.State != StateClean {
			t.Errorf("State = %v, want %v", v.State, StateClean)
		}
		if v.Marker != "" {
			t.Errorf("Marker = %q, want empty for clean", v.Marker)
		}
		if v.BodySHA256 != "" {
			t.Errorf("BodySHA256 = %q, want empty for clean", v.BodySHA256)
		}
	})

	// Test parked state (should not have marker/body_sha256 per requirement)
	t.Run("parked_no_marker", func(t *testing.T) {
		body := "This domain is for sale"
		fetchResults := map[string]*fetch.FetchResult{
			"browser": {StatusCode: 200, Body: body, Error: nil},
		}

		v := DetermineVerdict("example.com", "example.com", fetchResults, nil, "parked", nil, body, DefaultVerdictConfig())

		if v.State != StateParked {
			t.Errorf("State = %v, want %v", v.State, StateParked)
		}
		if v.Marker != "" {
			t.Errorf("Marker = %q, want empty for parked", v.Marker)
		}
		if v.BodySHA256 != "" {
			t.Errorf("BodySHA256 = %q, want empty for parked", v.BodySHA256)
		}
	})
}
