package verdict

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/rules"
)

// VerdictState represents the final verdict state for a host.
// Per PRD section 5.4 / 9:
// - confirmed: technical family match with score >= confirmScore
// - confirmed_archive: gambling evidence found in a Wayback snapshot of an unreachable host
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
	StateConfirmed        VerdictState = "confirmed"
	StateConfirmedArchive VerdictState = "confirmed_archive"
	StateSuspected        VerdictState = "suspected"
	StateClean            VerdictState = "clean"
	StateBlocked          VerdictState = "blocked"
	StateChallenge        VerdictState = "challenge"
	StateParked           VerdictState = "parked"
	StateNeedsRender      VerdictState = "needs_render"
	StateNonText          VerdictState = "non_text"
	StateEmpty            VerdictState = "empty"
	StateSinkholed        VerdictState = "sinkholed"
	StateDead             VerdictState = "dead"
	StateUnreachable      VerdictState = "unreachable"
)

// ErrKind classifies the type of fetch error for verdict determination.
type ErrKind int

const (
	ErrKindUnknown      ErrKind = iota
	ErrKindDNS                  // Permanent DNS error (NXDOMAIN) -> StateDead
	ErrKindDNSTemporary         // Temporary DNS error (SERVFAIL, timeout) -> StateUnreachable
	ErrKindConnection           // Connection error (refused, timeout, unreachable) -> StateUnreachable
	ErrKindSinkhole             // Sinkhole/blocked IP -> StateSinkholed
	ErrKindBlockedIP            // Explicitly blocked IP -> StateSinkholed
	ErrKindNonText              // Non-text content -> StateNonText
)

// ClassifyError classifies a fetch error into an ErrKind using errors.Is/errors.As
// instead of string matching. This is robust against error wrapping.
func ClassifyError(err error) ErrKind {
	if err == nil {
		return ErrKindUnknown
	}
	// Check for sentinel errors first (they are wrapped with %w, so errors.Is works)
	if errors.Is(err, fetch.ErrDNS) {
		return ErrKindDNS
	}
	if errors.Is(err, fetch.ErrDNSTemporary) {
		return ErrKindDNSTemporary
	}
	if errors.Is(err, fetch.ErrBlockedIP) {
		return ErrKindBlockedIP
	}
	if errors.Is(err, fetch.ErrNonTextContent) {
		return ErrKindNonText
	}
	if errors.Is(err, fetch.ErrTooManyRedirects) {
		return ErrKindConnection
	}
	if errors.Is(err, fetch.ErrMaxBodyExceeded) {
		return ErrKindConnection
	}
	// Check for DNS errors via errors.As
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return ErrKindDNS
		}
		// Temporary DNS error (timeout, SERVFAIL, etc.)
		if dnsErr.IsTemporary {
			return ErrKindDNSTemporary
		}
		// Other DNS errors treated as temporary
		return ErrKindDNSTemporary
	}
	// Connection errors - check for common patterns
	// Since we can't use string matching, we check for net.OpError which wraps connection errors
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		// Timeout errors (including dial timeout)
		if opErr.Timeout() {
			return ErrKindConnection
		}
		// Other connection errors (refused, reset, unreachable)
		return ErrKindConnection
	}
	// Check for syscall errors (connection refused, etc.)
	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) {
		return ErrKindConnection
	}
	// Check for TLS certificate verification errors
	var tlsErr *tls.CertificateVerificationError
	if errors.As(err, &tlsErr) {
		return ErrKindConnection
	}
	// Check for net.Error with Timeout() (covers dial timeouts, etc.)
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return ErrKindConnection
		}
	}
	// Check for context.DeadlineExceeded (context timeout)
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindConnection
	}
	// Default to unknown for any other error (not a recognized network error type)
	return ErrKindUnknown
}

// IsPositive returns true if the verdict indicates a positive detection.
func (v VerdictState) IsPositive() bool {
	return v == StateConfirmed || v == StateConfirmedArchive || v == StateSuspected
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
	MinScore     int // minimum score for suspected (default: 60)
	ConfirmScore int // minimum score for confirmed (default: 80)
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
	Key       string // input entry key (full URL for explicit targets, host otherwise)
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

	// Observability fields
	Reason      string // what decided the state (e.g., "matches", "cloaking", "non_text", "403_blocked")
	HTTPStatus  int    // HTTP status code from the fetch
	BodySize    int    // response body size in bytes
	ContentType string // Content-Type header
	FinalURL    string // final URL after redirects
	HopCount    int    // number of redirects (hops)

	// Blocked/Challenge observability
	Marker     string // heuristic pattern that triggered blocked/challenge (e.g., "(?i)trustpositif")
	BodySHA256 string // SHA256 of response body (hex, for forensic correlation)

	// Archive fallback evidence (state confirmed_archive)
	ArchiveSnapshot string // Wayback snapshot timestamp (RFC3339 UTC)
	ArchiveURL      string // raw Wayback snapshot URL
}

// DetermineVerdict determines the verdict for a host based on fetch results and rule matches.
// It implements the PRD FR4 logic:
// 1. Consider only matches with score >= minScore from remotely applicable families. If none, fall through to page-kind states / clean.
// 2. best = max considered score; techs = technical matches; kws = keyword matches; distinctKw = number of distinct keyword rules.
// 3. confirmed if best >= confirmScore, or (techs and kws both non-empty), or distinctKw >= 3. Otherwise suspected.
// 4. Set cloaking=true whenever profiles disagree (any path) and promote suspected -> confirmed.
// 5. Result score = best overall; the JSONL `score` must match (also keyword-only).
func DetermineVerdict(
	key string, // input entry key (full URL for explicit targets, host otherwise)
	host string,
	fetchResults map[string]*fetch.FetchResult,
	matches map[string][]engine.Match, // profile -> matches
	pageKind string, // from page.DetectKind: clean, blocked, challenge, parked, needs_render, etc.
	markerHits []string, // patterns that matched for blocked/challenge/parked
	body string, // response body for SHA256 computation
	config VerdictConfig,
) *Verdict {
	v := &Verdict{
		Key:       key,
		Host:      host,
		Matches:   nil,
		MaxScore:  0,
		Score:     0,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	// Pick a representative fetch result for observability fields
	// Prefer: first successful result with matches, then first successful result
	var representativeResult *fetch.FetchResult
	for profile, result := range fetchResults {
		if result != nil && result.Error == nil && result.Body != "" {
			if len(matches[profile]) > 0 {
				representativeResult = result
				break
			}
			if representativeResult == nil {
				representativeResult = result
			}
		}
	}
	// If no successful result, pick first non-nil result
	if representativeResult == nil {
		for _, result := range fetchResults {
			if result != nil {
				representativeResult = result
				break
			}
		}
	}

	// Populate observability fields from representative result
	if representativeResult != nil {
		v.HTTPStatus = representativeResult.StatusCode
		v.BodySize = len(representativeResult.Body)
		v.ContentType = representativeResult.ContentType
		v.FinalURL = representativeResult.FinalURL
		// Calculate hop count (redirects)
		if representativeResult.Redirected {
			v.HopCount = 1 // At least 1 redirect; exact count would need redirect history
		}
	}

	// Collect all matches from all profiles
	var allMatches []MatchInfo
	for profile, profileMatches := range matches {
		infos := MatchInfosFromEngine(profileMatches, profile)
		allMatches = append(allMatches, infos...)
		for _, info := range infos {
			if info.Score > v.MaxScore {
				v.MaxScore = info.Score
			}
		}
	}
	v.Matches = allMatches

	// Score will be computed from considered matches
	v.Score = 0

	// Check for non-text content first (specific error)
	for _, result := range fetchResults {
		if result.Error == fetch.ErrNonTextContent {
			v.State = StateNonText
			v.Reason = "non_text"
			return v
		}
	}

	// Check for fetch errors
	for _, result := range fetchResults {
		if result.Error != nil {
			v.Error = result.Error.Error()

			// Classify error type using ErrKind (robust against error wrapping)
			errKind := ClassifyError(result.Error)
			switch errKind {
			case ErrKindDNSTemporary:
				v.State = StateUnreachable
				v.Reason = "dns_temporary"
				return v
			case ErrKindDNS:
				v.State = StateDead
				v.Reason = "dns_nxdomain"
				return v
			case ErrKindConnection:
				v.State = StateUnreachable
				v.Reason = "connection_error"
				return v
			case ErrKindSinkhole, ErrKindBlockedIP:
				v.State = StateSinkholed
				v.Reason = "sinkholed"
				return v
			case ErrKindNonText:
				v.State = StateNonText
				v.Reason = "non_text"
				return v
			default:
				// Unknown error -> unreachable
				v.State = StateUnreachable
				v.Reason = "unknown_error"
				return v
			}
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
		v.Reason = "empty_body"
		return v
	}

	// Handle non-2xx HTTP status codes - never end in clean
	// Check all successful results for non-2xx status
	for _, result := range fetchResults {
		if result != nil && result.Error == nil {
			status := result.StatusCode
			if status < 200 || status >= 300 {
				// Non-2xx response
				switch status {
				case 401, 403, 429, 503:
					v.State = StateBlocked // or StateChallenge
					v.Reason = fmt.Sprintf("http_%d_blocked", status)
				default:
					v.State = StateUnreachable
					v.Reason = fmt.Sprintf("http_%d_unreachable", status)
				}
				return v
			}
		}
	}

	// Check page classification
	switch pageKind {
	case "blocked":
		v.State = StateBlocked
		v.Reason = "page_blocked"
		if len(markerHits) > 0 {
			v.Marker = markerHits[0]
		}
		if body != "" {
			v.BodySHA256 = computeSHA256(body)
		}
		return v
	case "challenge":
		v.State = StateChallenge
		v.Reason = "page_challenge"
		if len(markerHits) > 0 {
			v.Marker = markerHits[0]
		}
		if body != "" {
			v.BodySHA256 = computeSHA256(body)
		}
		return v
	case "parked":
		v.State = StateParked
		v.Reason = "page_parked"
		return v
	case "needs_render":
		v.State = StateNeedsRender
		v.Reason = "page_needs_render"
		return v
	}

	// STEP 1-3: Filter, score, and determine the base state from matches.
	eval := evaluateMatches(allMatches, config)
	if !eval.hasConsidered {
		v.State = StateClean
		v.Reason = "clean"
		return v
	}

	// v.MaxScore was already set to max of ALL matches during collection.
	// v.Score is the best among considered matches.
	v.Score = eval.score
	if eval.confirmed {
		v.State = StateConfirmed
	} else {
		v.State = StateSuspected
	}
	v.Reason = eval.reason

	// STEP 4: Cloaking detection and promotion
	cloaking := detectCloaking(fetchResults, matches)
	if cloaking {
		v.Cloaking = true
		if v.State == StateSuspected {
			v.State = StateConfirmed
			v.Reason = "cloaking_promotion"
		} else {
			v.Reason = "cloaking_detected"
		}
	}

	return v
}

// MatchInfosFromEngine converts engine matches into verdict MatchInfo values.
// profile records which fetch profile (or "archive") produced the match.
func MatchInfosFromEngine(matches []engine.Match, profile string) []MatchInfo {
	if len(matches) == 0 {
		return nil
	}
	infos := make([]MatchInfo, 0, len(matches))
	for _, m := range matches {
		patternID := ""
		if len(m.Strings) > 0 {
			patternID = m.Strings[0].Identifier
		}
		infos = append(infos, MatchInfo{
			Rule:      m.Rule.Identifier,
			Matched:   true,
			Profile:   profile,
			PatternID: patternID,
			Score:     m.Score,
			Family:    m.Rule.Family,
		})
	}
	return infos
}

// matchEvaluation is the shared scoring result for live and archived content.
type matchEvaluation struct {
	score         int
	confirmed     bool
	hasConsidered bool
	reason        string
}

// evaluateMatches applies the PRD FR4 scoring rules to a set of matches:
//   - only remotely applicable matches with score >= minScore are considered
//   - confirmed if best >= confirmScore, technical+keyword, or >= 3 keyword rules
func evaluateMatches(allMatches []MatchInfo, config VerdictConfig) matchEvaluation {
	var considered []MatchInfo
	for _, match := range allMatches {
		family := rules.Family(match.Family)
		if rules.CanApplyRemotely(family) && match.Score >= config.MinScore {
			considered = append(considered, match)
		}
	}
	if len(considered) == 0 {
		return matchEvaluation{reason: "clean"}
	}

	best := 0
	technical := 0
	keyword := 0
	kwRuleNames := make(map[string]bool)

	for _, match := range considered {
		if match.Score > best {
			best = match.Score
		}
		family := rules.Family(match.Family)
		if rules.IsTechnicalFamily(family) && rules.CanApplyRemotely(family) {
			technical++
		}
		if family == rules.FamilyKeywords && rules.CanApplyRemotely(family) {
			keyword++
			kwRuleNames[match.Rule] = true
		}
	}

	eval := matchEvaluation{score: best, hasConsidered: true}
	switch {
	case best >= config.ConfirmScore:
		eval.confirmed = true
		eval.reason = "score_above_confirm"
	case technical > 0 && keyword > 0:
		eval.confirmed = true
		eval.reason = "technical_plus_keyword"
	case len(kwRuleNames) >= 3:
		eval.confirmed = true
		eval.reason = "three_keyword_rules"
	default:
		eval.reason = "score_above_min"
	}
	return eval
}

// ArchiveEvidence describes the Wayback snapshot that produced archived matches.
type ArchiveEvidence struct {
	SnapshotTime string // RFC3339 UTC timestamp of the snapshot
	SnapshotURL  string // raw Wayback snapshot URL
	Body         string // snapshot body, for SHA-256 evidence
}

// DetermineArchiveVerdict returns a confirmed_archive verdict when matches found
// in an archived snapshot meet the same confirmation bar as live content.
// It returns nil when the archive does not provide enough evidence, so callers
// keep the host's original (unreachable) verdict.
func DetermineArchiveVerdict(
	key string,
	host string,
	matches []MatchInfo,
	evidence ArchiveEvidence,
	config VerdictConfig,
) *Verdict {
	eval := evaluateMatches(matches, config)
	if !eval.hasConsidered || !eval.confirmed {
		return nil
	}

	v := &Verdict{
		Key:             key,
		Host:            host,
		State:           StateConfirmedArchive,
		Score:           eval.score,
		MaxScore:        eval.score,
		Matches:         matches,
		Reason:          "archive_" + eval.reason,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		ArchiveSnapshot: evidence.SnapshotTime,
		ArchiveURL:      evidence.SnapshotURL,
	}
	for _, match := range matches {
		if match.Score > v.MaxScore {
			v.MaxScore = match.Score
		}
	}
	if evidence.Body != "" {
		v.BodySize = len(evidence.Body)
		v.BodySHA256 = computeSHA256(evidence.Body)
	}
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

// FormatVerdict formats a verdict as a human-readable string.
func FormatVerdict(v *Verdict) string {
	return fmt.Sprintf("%s\t%s\tscore=%d\tmax_score=%d\tmatches=%d",
		v.Host, v.State, v.Score, v.MaxScore, len(v.Matches))
}

// computeSHA256 returns the SHA256 hash of the input string as a hex string.
func computeSHA256(s string) string {
	hash := sha256.Sum256([]byte(s))
	return hex.EncodeToString(hash[:])
}
