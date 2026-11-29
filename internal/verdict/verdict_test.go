package verdict

import (
	"errors"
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

func TestDetermineVerdict_Dead(t *testing.T) {
	host := "dead.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("", &DNSError{}),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateDead {
		t.Errorf("State = %v, want %v", v.State, StateDead)
	}
	if v.Host != host {
		t.Errorf("Host = %v, want %v", v.Host, host)
	}
}

func TestDetermineVerdict_Unreachable(t *testing.T) {
	host := "unreachable.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("", &ConnectionError{}),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateUnreachable {
		t.Errorf("State = %v, want %v", v.State, StateUnreachable)
	}
}

func TestDetermineVerdict_Sinkholed(t *testing.T) {
	host := "sinkholed.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("", &SinkholeError{}),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateSinkholed {
		t.Errorf("State = %v, want %v", v.State, StateSinkholed)
	}
}

func TestDetermineVerdict_NonText(t *testing.T) {
	host := "image.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("", fetch.ErrNonTextContent),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateNonText {
		t.Errorf("State = %v, want %v", v.State, StateNonText)
	}
}

func TestDetermineVerdict_Empty(t *testing.T) {
	host := "empty.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("", nil),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateEmpty {
		t.Errorf("State = %v, want %v", v.State, StateEmpty)
	}
}

func TestDetermineVerdict_BlockedPage(t *testing.T) {
	host := "blocked.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>blocked</html>", nil),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "blocked", config)

	if v.State != StateBlocked {
		t.Errorf("State = %v, want %v", v.State, StateBlocked)
	}
}

func TestDetermineVerdict_ChallengePage(t *testing.T) {
	host := "challenge.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>challenge</html>", nil),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "challenge", config)

	if v.State != StateChallenge {
		t.Errorf("State = %v, want %v", v.State, StateChallenge)
	}
}

func TestDetermineVerdict_ParkedPage(t *testing.T) {
	host := "parked.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>parked</html>", nil),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "parked", config)

	if v.State != StateParked {
		t.Errorf("State = %v, want %v", v.State, StateParked)
	}
}

func TestDetermineVerdict_NeedsRender(t *testing.T) {
	host := "render.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>needs js</html>", nil),
	}
	matches := map[string][]engine.Match{}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "needs_render", config)

	if v.State != StateNeedsRender {
		t.Errorf("State = %v, want %v", v.State, StateNeedsRender)
	}
}

func TestDetermineVerdict_Confirmed(t *testing.T) {
	host := "confirmed.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>gambling site</html>", nil),
	}

	// Technical family rule with score >= confirmScore (80)
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 95, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v", v.State, StateConfirmed)
	}
	if v.Score != 95 {
		t.Errorf("Score = %d, want 95", v.Score)
	}
	if v.MaxScore != 95 {
		t.Errorf("MaxScore = %d, want 95", v.MaxScore)
	}
	if len(v.Matches) != 1 {
		t.Errorf("Matches = %d, want 1", len(v.Matches))
	}
}

func TestDetermineVerdict_Suspected(t *testing.T) {
	host := "suspected.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>maybe gambling</html>", nil),
	}

	// Technical family rule with score >= minScore (60) but < confirmScore (80)
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_JS_Obfuscation_1", rules.FamilyJS, 75, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateSuspected {
		t.Errorf("State = %v, want %v", v.State, StateSuspected)
	}
	if v.Score != 75 {
		t.Errorf("Score = %d, want 75", v.Score)
	}
}

func TestDetermineVerdict_Clean_NoMatch(t *testing.T) {
	host := "clean.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>normal site</html>", nil),
	}
	matches := map[string][]engine.Match{} // no matches
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateClean {
		t.Errorf("State = %v, want %v", v.State, StateClean)
	}
	if v.Score != 0 {
		t.Errorf("Score = %d, want 0", v.Score)
	}
}

func TestDetermineVerdict_Clean_TechnicalMatchBelowMinScore(t *testing.T) {
	host := "clean.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>normal site</html>", nil),
	}

	// Technical family rule but score < minScore (60)
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_1", rules.FamilyKeywords, 50, "$a")}, // keywords, not technical
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// Keywords family is not technical, so should be clean
	if v.State != StateClean {
		t.Errorf("State = %v, want %v", v.State, StateClean)
	}
}

func TestDetermineVerdict_Confirmed_KeywordsFamily(t *testing.T) {
	host := "confirmed.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online</html>", nil),
	}

	// Keywords family match with score >= confirmScore (80) -> confirmed per PRD
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_1", rules.FamilyKeywords, 90, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// Keywords family with score >= confirmScore should be confirmed
	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (keywords with score >= confirmScore)", v.State, StateConfirmed)
	}
	if v.MaxScore != 90 {
		t.Errorf("MaxScore = %d, want 90", v.MaxScore)
	}
}

func TestDetermineVerdict_Suspected_KeywordsFamily(t *testing.T) {
	host := "suspected.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online</html>", nil),
	}

	// Keywords family match with score >= minScore (60) but < confirmScore (80) -> suspected per PRD
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// Keywords family with score >= minScore but < confirmScore should be suspected
	if v.State != StateSuspected {
		t.Errorf("State = %v, want %v (keywords with score >= minScore but < confirmScore)", v.State, StateSuspected)
	}
	if v.MaxScore != 70 {
		t.Errorf("MaxScore = %d, want 70", v.MaxScore)
	}
}

func TestDetermineVerdict_Clean_KeywordsFamilyBelowMinScore(t *testing.T) {
	host := "clean.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online</html>", nil),
	}

	// Keywords family match with score < minScore (60) -> clean
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_1", rules.FamilyKeywords, 50, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// Keywords family with score < minScore should be clean
	if v.State != StateClean {
		t.Errorf("State = %v, want %v (keywords with score < minScore)", v.State, StateClean)
	}
}

func TestDetermineVerdict_Clean_NonRemoteFamily(t *testing.T) {
	host := "clean.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>normal site</html>", nil),
	}

	// PHP family - not applicable remotely
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_PHP_Backdoor_1", rules.FamilyPHP, 95, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// PHP family cannot apply remotely, so should be clean
	if v.State != StateClean {
		t.Errorf("State = %v, want %v (php not remote)", v.State, StateClean)
	}
}

func TestDetermineVerdict_MultipleProfiles(t *testing.T) {
	host := "multi.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser":   makeFetchResult("<html>content</html>", nil),
		"googlebot": makeFetchResult("<html>different content</html>", nil),
	}

	// Only googlebot profile matches
	matches := map[string][]engine.Match{
		"googlebot": {makeMatch("Judol_BlackSEO_Cloaking_1", rules.FamilyBlackSEO, 90, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v", v.State, StateConfirmed)
	}
	// Should have match from googlebot profile
	if len(v.Matches) != 1 {
		t.Errorf("Matches = %d, want 1", len(v.Matches))
	}
	if v.Matches[0].Profile != "googlebot" {
		t.Errorf("Match profile = %v, want googlebot", v.Matches[0].Profile)
	}
}

func TestDetermineVerdict_MaxScoreAcrossProfiles(t *testing.T) {
	host := "maxscore.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser":   makeFetchResult("<html>content</html>", nil),
		"googlebot": makeFetchResult("<html>content</html>", nil),
	}

	// Different scores from different profiles
	matches := map[string][]engine.Match{
		"browser":   {makeMatch("Judol_JS_Inject_1", rules.FamilyJS, 90, "$a")},
		"googlebot": {makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 95, "$a")},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v", v.State, StateConfirmed)
	}
	if v.MaxScore != 95 {
		t.Errorf("MaxScore = %d, want 95", v.MaxScore)
	}
	if v.Score != 95 {
		t.Errorf("Score = %d, want 95 (highest technical)", v.Score)
	}
}

func TestDetermineVerdict_CustomConfig(t *testing.T) {
	host := "custom.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>content</html>", nil),
	}

	// Score = 75
	matches := map[string][]engine.Match{
		"browser": {makeMatch("Judol_BlackSEO_KeywordStuff_1", rules.FamilyBlackSEO, 75, "$a")},
	}

	// Custom config: minScore=70, confirmScore=90
	config := VerdictConfig{
		MinScore:     70,
		ConfirmScore: 90,
	}

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	// 75 >= 70 but < 90 -> suspected
	if v.State != StateSuspected {
		t.Errorf("State = %v, want %v", v.State, StateSuspected)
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

// Simple error types for testing
type DNSError struct{}

func (e *DNSError) Error() string { return "dial tcp: lookup dead.example.com: no such host" }

type ConnectionError struct{}

func (e *ConnectionError) Error() string { return "dial tcp 1.2.3.4:80: connect: connection refused" }

type SinkholeError struct{}

func (e *SinkholeError) Error() string { return "blocked by sinkhole (spamhaus)" }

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
	v := DetermineVerdict(host, fetchResults, matches, "clean", config)
	if v.State != StateConfirmed {
		t.Errorf("With detectCloaking enabled: State = %v, want %v (confirmed)", v.State, StateConfirmed)
	}

	// Note: We cannot easily disable detectCloaking since it's unexported.
	// This test documents the expected behavior: if detectCloaking were disabled (always false),
	// the verdict would be StateSuspected (score 70 >= minScore 60 but < confirmScore 80).
	// The scan_test.go TestScanRun_GooglebotOnlyCloaking "cloaking_disabled_stays_suspected" case
	// verifies this integration behavior.
}

// TestDetermineVerdict_ThreeKeywordRules tests the case where 3 distinct keyword rules
// with scores >= minScore should result in confirmed (distinctKw >= 3).
func TestDetermineVerdict_ThreeKeywordRules(t *testing.T) {
	host := "three-kw.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online slot gacor</html>", nil),
	}

	// Three keyword rules: Judol_1(70), Judol_2(75), Judol_5(75)
	// All >= minScore (60), distinctKw = 3 -> confirmed per PRD
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
			makeMatch("Judol_2", rules.FamilyKeywords, 75, "$b"),
			makeMatch("Judol_5", rules.FamilyKeywords, 75, "$c"),
		},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (3 keyword rules >= minScore -> confirmed)", v.State, StateConfirmed)
	}
	if v.MaxScore != 75 {
		t.Errorf("MaxScore = %d, want 75", v.MaxScore)
	}
	if v.Score != 75 {
		t.Errorf("Score = %d, want 75 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_AnchorTextPlusKeyword tests the case where a technical match
// (AnchorText family = blackseo) plus a keyword match -> confirmed.
func TestDetermineVerdict_AnchorTextPlusKeyword(t *testing.T) {
	host := "anchor-kw.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>anchor text content</html>", nil),
	}

	// AnchorText (Judol_BlackSEO_AnchorText_1) is technical (blackseo) with score 75
	// Judol_1 is keyword with score 70
	// technical + keyword -> confirmed per PRD
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_BlackSEO_AnchorText_1", rules.FamilyBlackSEO, 75, "$a"),
			makeMatch("Judol_1", rules.FamilyKeywords, 70, "$b"),
		},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (technical + keyword -> confirmed)", v.State, StateConfirmed)
	}
	if v.MaxScore != 75 {
		t.Errorf("MaxScore = %d, want 75", v.MaxScore)
	}
	if v.Score != 75 {
		t.Errorf("Score = %d, want 75 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_KeywordAlone tests the case where a single keyword rule
// with score >= minScore but < confirmScore -> suspected.
func TestDetermineVerdict_KeywordAlone(t *testing.T) {
	host := "keyword-alone.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online</html>", nil),
	}

	// Single keyword rule Judol_1 with score 70 (>= minScore 60, < confirmScore 80)
	// Should be suspected (keyword-only, below confirmScore)
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
		},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateSuspected {
		t.Errorf("State = %v, want %v (keyword alone >= minScore < confirmScore -> suspected)", v.State, StateSuspected)
	}
	if v.MaxScore != 70 {
		t.Errorf("MaxScore = %d, want 70", v.MaxScore)
	}
	if v.Score != 70 {
		t.Errorf("Score = %d, want 70 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_Judol6Alone tests the case where Judol_6 (keywords family)
// with score 80 (>= confirmScore 80) -> confirmed.
func TestDetermineVerdict_Judol6Alone(t *testing.T) {
	host := "judol6.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>content</html>", nil),
	}

	// Judol_6 is keywords family with score 80 (>= confirmScore 80)
	// Should be confirmed (best >= confirmScore)
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_6", rules.FamilyKeywords, 80, "$a"),
		},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (keyword score >= confirmScore -> confirmed)", v.State, StateConfirmed)
	}
	if v.MaxScore != 80 {
		t.Errorf("MaxScore = %d, want 80", v.MaxScore)
	}
	if v.Score != 80 {
		t.Errorf("Score = %d, want 80 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_TechnicalKeywordBelowMinScore tests the case where
// technical 75 + keyword 70 with --min-score 80 -> both ignored -> clean.
func TestDetermineVerdict_TechnicalKeywordBelowMinScore(t *testing.T) {
	host := "below-min.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>content</html>", nil),
	}

	// Technical (blackseo) score 75, keyword score 70
	// But minScore is 80, so both are below minScore -> ignored -> clean
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_BlackSEO_Inject_1", rules.FamilyBlackSEO, 75, "$a"),
			makeMatch("Judol_1", rules.FamilyKeywords, 70, "$b"),
		},
	}
	config := VerdictConfig{
		MinScore:     80,
		ConfirmScore: 80,
	}

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateClean {
		t.Errorf("State = %v, want %v (both below minScore -> clean)", v.State, StateClean)
	}
	// MaxScore is max among ALL matches (including those below minScore)
	if v.MaxScore != 75 {
		t.Errorf("MaxScore = %d, want 75 (max among all matches)", v.MaxScore)
	}
	// Score is best among considered matches (>= minScore), so 0 when none qualify
	if v.Score != 0 {
		t.Errorf("Score = %d, want 0 (no qualifying matches)", v.Score)
	}
}

// TestDetermineVerdict_CloakingPromotion tests that cloaking promotes suspected -> confirmed.
func TestDetermineVerdict_CloakingPromotion(t *testing.T) {
	host := "cloaking-promo.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
		"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
	}
	// Keyword match with score 70 (>= minScore 60, < confirmScore 80) -> suspected
	// But cloaking detected (googlebot matches, browser doesn't) -> promoted to confirmed
	matches := map[string][]engine.Match{
		"googlebot": {{Rule: engine.Rule{Identifier: "Judol_1", Family: "keywords", Score: 70}, Score: 70}},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (cloaking promotion suspected -> confirmed)", v.State, StateConfirmed)
	}
	if !v.Cloaking {
		t.Errorf("Cloaking = false, want true (cloaking detected)")
	}
	if v.MaxScore != 70 {
		t.Errorf("MaxScore = %d, want 70", v.MaxScore)
	}
	if v.Score != 70 {
		t.Errorf("Score = %d, want 70 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_CloakingFlagWhenConfirmedByScore tests that cloaking flag is set
// even when the verdict is confirmed by score alone (best >= confirmScore).
func TestDetermineVerdict_CloakingFlagWhenConfirmedByScore(t *testing.T) {
	host := "cloaking-score.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser":   {URL: "http://example.com", StatusCode: 200, Body: "benign content", Error: nil},
		"googlebot": {URL: "http://example.com", StatusCode: 200, Body: "slot gacor gambling", Error: nil},
	}
	// Technical match with score 90 (>= confirmScore 80) -> confirmed by score
	// But profiles disagree -> cloaking flag should still be set
	matches := map[string][]engine.Match{
		"googlebot": {{Rule: engine.Rule{Identifier: "Judol_BlackSEO_Inject_1", Family: "blackseo", Score: 90}, Score: 90}},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (score >= confirmScore -> confirmed)", v.State, StateConfirmed)
	}
	if !v.Cloaking {
		t.Errorf("Cloaking = false, want true (cloaking detected even when confirmed by score)")
	}
	if v.MaxScore != 90 {
		t.Errorf("MaxScore = %d, want 90", v.MaxScore)
	}
	if v.Score != 90 {
		t.Errorf("Score = %d, want 90 (best overall)", v.Score)
	}
}

// TestDetermineVerdict_Regression_Judol1Judol2Judol5 tests the original bug:
// Judol_1(70)+Judol_2(75)+Judol_5(75) was yielding suspected, but should be confirmed.
// This is a regression test to prevent the bug from reoccurring.
func TestDetermineVerdict_Regression_Judol1Judol2Judol5(t *testing.T) {
	host := "regression.example.com"
	fetchResults := map[string]*fetch.FetchResult{
		"browser": makeFetchResult("<html>judi online slot gacor</html>", nil),
	}

	// Original failing case: 3 keyword rules (70,75,75)
	// Should be confirmed (distinctKw >= 3)
	matches := map[string][]engine.Match{
		"browser": {
			makeMatch("Judol_1", rules.FamilyKeywords, 70, "$a"),
			makeMatch("Judol_2", rules.FamilyKeywords, 75, "$b"),
			makeMatch("Judol_5", rules.FamilyKeywords, 75, "$c"),
		},
	}
	config := DefaultVerdictConfig()

	v := DetermineVerdict(host, fetchResults, matches, "clean", config)

	if v.State != StateConfirmed {
		t.Errorf("State = %v, want %v (regression: 3 keyword rules -> confirmed)", v.State, StateConfirmed)
	}
}
