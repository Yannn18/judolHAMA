package verdict

import (
	"fmt"
	"strings"
	"time"

	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/rules"
)

// VerdictState represents the final verdict state for a host.
// Per PRD section 5.4 / 9:
// - confirmed: technical family match with score >= confirmScore
// - suspected: technical family match with score >= minScore but < confirmScore
// - clean: no matches, page rendered normally
// - blocked: no match but page is blocked (captcha, WAF, etc.)
// - challenge: challenge page (JS challenge, turnstile, etc.)
// - parked: parked domain
// - needs_render: page needs JS rendering to evaluate
// - non_text: response is not text (image, binary, etc.)
// - empty: empty response body
// - sinkholed: resolved to sinkhole IP
// - dead: host not found / NXDOMAIN
// - unreachable: connection timeout / refused
type VerdictState string

const (
	StateConfirmed   VerdictState = "confirmed"
	StateSuspected   VerdictState = "suspected"
	StateClean       VerdictState = "clean"
	StateBlocked     VerdictState = "blocked"
	StateChallenge   VerdictState = "challenge"
	StateParked      VerdictState = "parked"
	StateNeedsRender VerdictState = "needs_render"
	StateNonText     VerdictState = "non_text"
	StateEmpty       VerdictState = "empty"
	StateSinkholed   VerdictState = "sinkholed"
	StateDead        VerdictState = "dead"
	StateUnreachable VerdictState = "unreachable"
)

// IsPositive returns true if the verdict indicates a positive detection.
func (v VerdictState) IsPositive() bool {
	return v == StateConfirmed || v == StateSuspected
}

// IsNegative returns true if the verdict indicates a clean/negative result.
func (v VerdictState) IsNegative() bool {
	return v == StateClean
}

// IsInconclusive returns true if the verdict is inconclusive (needs further analysis).
func (v VerdictState) IsInconclusive() bool {
	return v == StateBlocked || v == StateChallenge || v == StateParked ||
		v == StateNeedsRender || v == StateNonText || v == StateEmpty
}

// IsError returns true if the verdict indicates an error/unreachable state.
func (v VerdictState) IsError() bool {
	return v == StateSinkholed || v == StateDead || v == StateUnreachable
}

// VerdictConfig holds configuration for verdict determination.
type VerdictConfig struct {
	MinScore       int  // minimum score for suspected (default: 60)
	ConfirmScore   int  // minimum score for confirmed (default: 80)
	DisableCloaking bool // if true, skip cloaking detection (for testing)
}

// DefaultVerdictConfig returns the default verdict configuration.
func DefaultVerdictConfig() VerdictConfig {
	return VerdictConfig{
		MinScore:     60,
		ConfirmScore: 80,
	}
}

// MatchInfo holds information about a rule match for verdict determination.
type MatchInfo struct {
	Rule      string // rule identifier (e.g., "Judol_1")
	Matched   bool
	Profile   string // which fetch profile matched
	PatternID string // which pattern matched
	Score     int    // rule score
	Family    string // rule family
}

// Verdict represents the final verdict for a host.
type Verdict struct {
	Host      string
	State     VerdictState
	Score     int // highest score among matching technical rules
	MaxScore  int // maximum score among all matching rules
	Matches   []MatchInfo
	Evidence  string // path to evidence file if saved
	FetchURL  string // URL that was fetched
	Profile   string // profile that produced the verdict
	Error     string // error message if any
	Timestamp string // RFC3339 timestamp
	Cloaking  bool   // true if cloaking was detected (one profile matches, another doesn't)
}

// DetermineVerdict determines the verdict for a host based on fetch results and rule matches.
// It implements the PRD section 5.4 / 9 logic:
// 1. If fetch error (dead/unreachable/sinkholed) -> error state
// 2. If non-text content -> non_text
// 3. If empty body -> empty
// 4. If blocked/challenge/parked/needs_render page -> those states
// 5. If technical family rule matches with score >= confirmScore -> confirmed
// 6. If technical family rule matches with score >= minScore -> suspected
// 7. If keyword family matches with score >= confirmScore -> confirmed
// 8. If keyword family matches with score >= minScore -> suspected (keyword-only)
// 9. If technical + keyword combination -> confirmed
// 10. If >=3 distinct keyword rules -> confirmed
// 11. If cloaking detected (one profile matches, another doesn't) -> promote suspected to confirmed
// 12. Otherwise -> clean
func DetermineVerdict(
	host string,
	fetchResults map[string]*fetch.FetchResult,
	matches map[string][]engine.Match, // profile -> matches
	pageKind string, // from page.DetectKind: clean, blocked, challenge, parked, needs_render, etc.
	config VerdictConfig,
) *Verdict {
	v := &Verdict{
		Host:      host,
		Matches:   nil,
		MaxScore:  0,
		Score:     0,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	// Collect all matches from all profiles
	var allMatches []MatchInfo
	for profile, profileMatches := range matches {
		for _, m := range profileMatches {
			// Extract pattern ID from matched strings
			patternID := ""
			if len(m.Strings) > 0 {
				patternID = m.Strings[0].Identifier
			}

			// Use rule info from engine.Rule
			ruleID := m.Rule.Identifier
			family := m.Rule.Family
			score := m.Score

			matchInfo := MatchInfo{
				Rule:      ruleID,
				Matched:   true,
				Profile:   profile,
				PatternID: patternID,
				Score:     score,
				Family:    family,
			}
			allMatches = append(allMatches, matchInfo)
			if score > v.MaxScore {
				v.MaxScore = score
			}
		}
	}
	v.Matches = allMatches

	// Check for non-text content first (specific error)
	for _, result := range fetchResults {
		if result.Error == fetch.ErrNonTextContent {
			v.State = StateNonText
			return v
		}
	}

	// Check for fetch errors
	for _, result := range fetchResults {
		if result.Error != nil {
			errStr := result.Error.Error()
			v.Error = errStr

			// Classify error type
			if isDNSErr(errStr) {
				v.State = StateDead
				return v
			}
			if isConnectionErr(errStr) {
				v.State = StateUnreachable
				return v
			}
			if isSinkholeErr(errStr) {
				v.State = StateSinkholed
				return v
			}
			// Generic error -> unreachable
			v.State = StateUnreachable
			return v
		}
	}

	// Check for empty body
	allEmpty := true
	for _, result := range fetchResults {
		if result.Body != "" {
			allEmpty = false
			break
		}
	}
	if allEmpty {
		v.State = StateEmpty
		return v
	}

	// Check page classification
	switch pageKind {
	case "blocked":
		v.State = StateBlocked
		return v
	case "challenge":
		v.State = StateChallenge
		return v
	case "parked":
		v.State = StateParked
		return v
	case "needs_render":
		v.State = StateNeedsRender
		return v
	}

	// Separate matches by family
	var technicalMatches []MatchInfo
	var keywordMatches []MatchInfo
	keywordRuleNames := make(map[string]bool)

	for _, match := range allMatches {
		family := rules.Family(match.Family)
		if rules.IsTechnicalFamily(family) && rules.CanApplyRemotely(family) {
			technicalMatches = append(technicalMatches, match)
		}
		if family == rules.FamilyKeywords && rules.CanApplyRemotely(family) {
			keywordMatches = append(keywordMatches, match)
			keywordRuleNames[match.Rule] = true
		}
	}

	// Find highest scoring technical match
	maxTechnicalScore := 0
	for _, m := range technicalMatches {
		if m.Score > maxTechnicalScore {
			maxTechnicalScore = m.Score
		}
	}

	// Find highest scoring keyword match
	maxKeywordScore := 0
	for _, m := range keywordMatches {
		if m.Score > maxKeywordScore {
			maxKeywordScore = m.Score
		}
	}

	// Set v.Score to highest technical score (for backwards compatibility)
	v.Score = maxTechnicalScore

	// Check for confirmed by technical family
	if maxTechnicalScore >= config.ConfirmScore {
		v.State = StateConfirmed
		return v
	}

	// Check for suspected by technical family
	if maxTechnicalScore >= config.MinScore {
		v.State = StateSuspected
		// Check for cloaking promotion
		if !config.DisableCloaking && detectCloaking(fetchResults, matches) {
			v.State = StateConfirmed
			v.Cloaking = true
		}
		return v
	}

	// Check for confirmed by keyword family (score >= confirmScore)
	if maxKeywordScore >= config.ConfirmScore {
		v.State = StateConfirmed
		return v
	}

	// Check for suspected by keyword family (score >= minScore but < confirmScore)
	if maxKeywordScore >= config.MinScore {
		v.State = StateSuspected
		// Check for cloaking promotion
		if !config.DisableCloaking && detectCloaking(fetchResults, matches) {
			v.State = StateConfirmed
			v.Cloaking = true
		}
		return v
	}

	// Check for technical + keyword combination -> confirmed
	if len(technicalMatches) > 0 && len(keywordMatches) > 0 {
		v.State = StateConfirmed
		return v
	}

	// Check for >=3 distinct keyword rules -> confirmed
	if len(keywordRuleNames) >= 3 {
		v.State = StateConfirmed
		return v
	}

	// No qualifying matches
	v.State = StateClean
	return v
}

// detectCloaking checks if there's a cloaking scenario:
// one profile has matches while another profile (that fetched successfully) has no matches.
func detectCloaking(fetchResults map[string]*fetch.FetchResult, matches map[string][]engine.Match) bool {
	// Need at least 2 profiles to detect cloaking
	if len(fetchResults) < 2 {
		return false
	}

	// Find profiles that fetched successfully (no error, has body)
	var successfulProfiles []string
	for profile, result := range fetchResults {
		if result != nil && result.Error == nil && result.Body != "" {
			successfulProfiles = append(successfulProfiles, profile)
		}
	}

	if len(successfulProfiles) < 2 {
		return false
	}

	// Check if any successful profile has matches and another successful profile has no matches
	hasMatchProfile := false
	hasNoMatchProfile := false

	for _, profile := range successfulProfiles {
		profileMatches := matches[profile]
		if len(profileMatches) > 0 {
			hasMatchProfile = true
		} else {
			hasNoMatchProfile = true
		}
	}

	return hasMatchProfile && hasNoMatchProfile
}

// isDNSErr checks if the error is a DNS-related error.
func isDNSErr(err string) bool {
	errLower := strings.ToLower(err)
	// Check for common DNS error patterns
	dnsPatterns := []string{
		"no such host",
		"nxdomain",
		"dns",
		"lookup",
		"resolve",
		"unknown host",
		"name or service not known",
	}
	for _, p := range dnsPatterns {
		if strings.Contains(errLower, p) {
			return true
		}
	}
	return false
}

// isConnectionErr checks if the error is a connection-related error.
func isConnectionErr(err string) bool {
	errLower := strings.ToLower(err)
	connPatterns := []string{
		"connection refused",
		"connection reset",
		"timeout",
		"no route to host",
		"network is unreachable",
		"connect:",
		"dial",
		"i/o timeout",
	}
	for _, p := range connPatterns {
		if strings.Contains(errLower, p) {
			return true
		}
	}
	return false
}

// isSinkholeErr checks if the error indicates a sinkhole.
func isSinkholeErr(err string) bool {
	errLower := strings.ToLower(err)
	sinkholePatterns := []string{
		"sinkhole",
		"blocked",
		"malware",
		"phishing",
		"spamhaus",
		"sbl",
		"xbl",
		"pbl",
	}
	for _, p := range sinkholePatterns {
		if strings.Contains(errLower, p) {
			return true
		}
	}
	return false
}

// FormatVerdict formats a verdict as a human-readable string.
func FormatVerdict(v *Verdict) string {
	return fmt.Sprintf("%s\t%s\tscore=%d\tmax_score=%d\tmatches=%d",
		v.Host, v.State, v.Score, v.MaxScore, len(v.Matches))
}
