package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"judolHAMA/internal/archive"
	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/input"
	"judolHAMA/internal/output"
	"judolHAMA/internal/page"
	"judolHAMA/internal/rules"
	"judolHAMA/internal/verdict"
)

// ScanConfig holds configuration for the scanner.
type ScanConfig struct {
	Concurrency    int
	HostTimeout    time.Duration
	YARATimeout    time.Duration
	MaxBody        int64
	MaxRedirects   int
	RateLimit      float64
	Profiles       []fetch.Profile
	AllowPrivate   bool
	BlockIPs       []string
	VerifyTLS      bool
	NoHTTPFallback bool
	Markers        *page.MarkerSet
	MinScore       int
	ConfirmScore   int
	ScoreKey       string
	DefaultScore   int
	JSMux          int // max same-host script files to fetch and scan per page
	EvidenceDir    string
	Limit          int
	Quiet          bool
	DebugFetch     bool            // print per-profile fetch status/size/final URL
	Archive        archive.Fetcher // optional Wayback fallback for unreachable hosts
	Progress       func(scanned, total int)
	ResultHandler  func(*Result) error
}

// Result represents the scan result for a single host.
type Result struct {
	Host     string
	Verdict  *verdict.Verdict
	FetchURL string
	Error    error
}

// FetcherInterface defines the methods needed by the scanner.
// This allows using a fake fetcher in tests.
type FetcherInterface interface {
	FetchAll(ctx context.Context, targetURL string) (map[fetch.Profile]*fetch.FetchResult, error)
	Fetch(ctx context.Context, targetURL string, profile fetch.Profile) (*fetch.FetchResult, error)
}

// ScanHost scans a single host with all configured profiles.
// key is the input entry key (full URL for explicit targets, host otherwise) used for resume deduplication.
// explicitURL is the original URL if the input was an explicit target (with scheme/path/port), empty otherwise.
func ScanHost(ctx context.Context, key, host, explicitURL string, fetcher FetcherInterface, eng engine.Engine, ruleSet *rules.RuleSet, markers *page.MarkerSet, config ScanConfig) *Result {
	// Try HTTPS first with sequential profile fetching
	// Stop on terminal error (DNS, blocked IP, temporary DNS) - exactly 1 fetch attempt per host for dead/unreachable hosts
	// Continue on other errors (try next profile)
	// Try all profiles for cloaking detection unless terminal error
	targetURL := explicitURL
	if targetURL == "" {
		targetURL = "https://" + host
	}
	fetchResults := make(map[fetch.Profile]*fetch.FetchResult)

	var terminalError error
	hasSuccessfulFetch := false

	for _, profile := range config.Profiles {
		result, err := fetcher.Fetch(ctx, targetURL, profile)
		if result != nil {
			fetchResults[profile] = result
		}

		if err != nil {
			// Check if it's a terminal error (DNS, blocked IP, temporary DNS)
			if errors.Is(err, fetch.ErrDNS) || errors.Is(err, fetch.ErrBlockedIP) || errors.Is(err, fetch.ErrDNSTemporary) {
				terminalError = err
				break // Stop immediately - no more profiles, no HTTP fallback
			}
			// For other errors (timeout, connection refused), continue to next profile
			continue
		}

		// Success - got a response
		hasSuccessfulFetch = true
		// Continue to next profile for cloaking detection
	}

	// If all profiles failed with terminal error, no HTTP fallback
	if terminalError != nil && !hasSuccessfulFetch {
		pageKind := "dead"
		if errors.Is(terminalError, fetch.ErrBlockedIP) {
			pageKind = "sinkholed"
		} else if errors.Is(terminalError, fetch.ErrDNSTemporary) {
			pageKind = "unreachable"
		}

		// Convert fetchResults for verdict
		fetchResultsStr := make(map[string]*fetch.FetchResult)
		for profile, result := range fetchResults {
			fetchResultsStr[string(profile)] = result
		}

		v := verdict.DetermineVerdict(key, host, fetchResultsStr, nil, pageKind, nil, "", verdict.VerdictConfig{
			MinScore:     config.MinScore,
			ConfirmScore: config.ConfirmScore,
		})
		v.FetchURL = targetURL

		// A temporarily unreachable host may still be provably gambling from
		// its last archived snapshot.
		if v.State == verdict.StateUnreachable {
			if archived := archiveFallback(ctx, key, host, eng, config); archived != nil {
				archived.FetchURL = targetURL
				v = archived
			}
		}

		return &Result{
			Host:     host,
			Verdict:  v,
			FetchURL: targetURL,
			Error:    nil,
		}
	}

	// If no successful fetch and no terminal error, try HTTP fallback
	// HTTP fallback only if ALL profiles failed with non-terminal errors
	// For explicit URLs, do NOT do HTTP fallback - use the URL exactly as given
	if !hasSuccessfulFetch && !config.NoHTTPFallback && explicitURL == "" {
		httpURL := "http://" + host
		for _, profile := range config.Profiles {
			result, err := fetcher.Fetch(ctx, httpURL, profile)
			if result != nil {
				fetchResults[profile] = result
			}
			if err != nil {
				if errors.Is(err, fetch.ErrDNS) || errors.Is(err, fetch.ErrBlockedIP) || errors.Is(err, fetch.ErrDNSTemporary) {
					break // Terminal error, stop
				}
				continue
			}
			hasSuccessfulFetch = true
			targetURL = httpURL
			// Continue to next profile for cloaking detection
		}
	}

	// Debug fetch output if enabled
	if config.DebugFetch {
		for _, profile := range config.Profiles {
			result := fetchResults[profile]
			if result == nil {
				fmt.Fprintf(os.Stderr, "DEBUG-FETCH: profile=%s host=%s error=nil result\n", profile, host)
				continue
			}
			status := result.StatusCode
			bodySize := len(result.Body)
			finalURL := result.FinalURL
			errStr := "<nil>"
			if result.Error != nil {
				errStr = result.Error.Error()
			}
			fmt.Fprintf(os.Stderr, "DEBUG-FETCH: profile=%s host=%s status=%d size=%d final_url=%s error=%s\n",
				profile, host, status, bodySize, finalURL, errStr)
		}
	}

	// Analyze page content from browser profile (default)
	var pageKind string
	var scriptURLs []string
	var markerHits []string
	var pageBody string
	browserResult := fetchResults[fetch.ProfileBrowser]
	if browserResult != nil && browserResult.Error == nil && browserResult.Body != "" {
		analysis := page.Analyze([]byte(browserResult.Body), browserResult.ContentType, targetURL, markers)
		pageKind = string(analysis.Kind)
		scriptURLs = analysis.ScriptURLs
		markerHits = analysis.MarkerHits
		pageBody = browserResult.Body
	} else if browserResult != nil && browserResult.Error == fetch.ErrNonTextContent {
		pageKind = "non_text"
	} else if browserResult != nil && browserResult.Error == nil && browserResult.Body == "" {
		pageKind = "empty"
	} else {
		// Default to clean if we couldn't analyze
		pageKind = "clean"
	}

	// Scan with YARA for each profile
	matches := make(map[string][]engine.Match)

	for profile, fetchResult := range fetchResults {
		if fetchResult == nil || fetchResult.Error != nil || fetchResult.Body == "" {
			continue
		}

		// Scan HTML body
		bodyMatches, err := eng.Scan([]byte(fetchResult.Body))
		if err != nil {
			// Continue with other profiles
			continue
		}
		for _, m := range bodyMatches {
			m.Source = "html"
			matches[string(profile)] = append(matches[string(profile)], m)
		}

		// Scan same-host script files if configured
		if config.JSMux > 0 && len(scriptURLs) > 0 {
			for i, scriptURL := range scriptURLs {
				if i >= config.JSMux {
					break
				}
				scriptResult, err := fetcher.Fetch(ctx, scriptURL, profile)
				if err != nil || scriptResult == nil || scriptResult.Error != nil || scriptResult.Body == "" {
					continue
				}
				jsMatches, err := eng.Scan([]byte(scriptResult.Body))
				if err != nil {
					continue
				}
				for _, m := range jsMatches {
					m.Source = "js:" + scriptURL
					matches[string(profile)] = append(matches[string(profile)], m)
				}
			}
		}
	}

	// Determine verdict
	verdictConfig := verdict.VerdictConfig{
		MinScore:     config.MinScore,
		ConfirmScore: config.ConfirmScore,
	}

	// Get the fetch URL that succeeded (first one)
	finalFetchURL := targetURL
	for _, res := range fetchResults {
		if res != nil && res.Error == nil {
			finalFetchURL = res.FinalURL
			break
		}
	}

	// Convert fetchResults from map[fetch.Profile]*fetch.FetchResult to map[string]*fetch.FetchResult
	fetchResultsStr := make(map[string]*fetch.FetchResult)
	for profile, result := range fetchResults {
		fetchResultsStr[string(profile)] = result
	}

	v := verdict.DetermineVerdict(key, host, fetchResultsStr, matches, pageKind, markerHits, pageBody, verdictConfig)
	v.FetchURL = finalFetchURL

	// A host can be unreachable via a non-2xx status or a transport error that
	// only surfaced after all profiles were tried; try the archive in that case.
	if v.State == verdict.StateUnreachable {
		if archived := archiveFallback(ctx, key, host, eng, config); archived != nil {
			archived.FetchURL = finalFetchURL
			v = archived
		}
	}

	// Save evidence if configured
	if config.EvidenceDir != "" && (v.State == verdict.StateConfirmed || v.State == verdict.StateSuspected) {
		// Save evidence for each profile that matched
		var evidencePaths []string
		for profile, fetchResult := range fetchResults {
			if fetchResult == nil || fetchResult.Error != nil || fetchResult.Body == "" {
				continue
			}
			profileMatches := matches[string(profile)]
			// Save if this profile has matches, or if cloaking and this profile has no matches (non-matching profile in cloaking)
			if len(profileMatches) > 0 || (v.Cloaking && len(profileMatches) == 0) {
				evidencePath := output.SaveEvidence(config.EvidenceDir, host, fetchResult)
				if evidencePath != "" {
					evidencePaths = append(evidencePaths, evidencePath)
				}
			}
		}
		// Store the first evidence path for backward compatibility
		if len(evidencePaths) > 0 {
			v.Evidence = evidencePaths[0]
		}
	}

	return &Result{
		Host:     host,
		Verdict:  v,
		FetchURL: finalFetchURL,
		Error:    nil,
	}
}

// archiveFallback scans the latest Wayback snapshot for a host that could not be
// reached live. It returns nil when there is no snapshot, the lookup fails, or
// the archived content does not meet the confirmation bar; callers then keep the
// original verdict. No fetch is made to the host itself.
func archiveFallback(ctx context.Context, key, host string, eng engine.Engine, config ScanConfig) *verdict.Verdict {
	if config.Archive == nil {
		return nil
	}

	snap, err := config.Archive.Latest(ctx, host)
	if err != nil || snap == nil || len(snap.Body) == 0 {
		return nil
	}

	matches, err := eng.Scan(snap.Body)
	if err != nil || len(matches) == 0 {
		return nil
	}

	infos := verdict.MatchInfosFromEngine(matches, "archive")
	v := verdict.DetermineArchiveVerdict(key, host, infos, verdict.ArchiveEvidence{
		SnapshotTime: snap.Date(),
		SnapshotURL:  snap.URL,
		Body:         string(snap.Body),
	}, verdict.VerdictConfig{
		MinScore:     config.MinScore,
		ConfirmScore: config.ConfirmScore,
	})
	if v == nil {
		return nil
	}

	// Archived evidence is saved under the "archive" profile so reviewers can
	// inspect exactly what the snapshot contained.
	if config.EvidenceDir != "" {
		if path := output.SaveEvidence(config.EvidenceDir, host, &fetch.FetchResult{
			Body:    string(snap.Body),
			Profile: fetch.Profile("archive"),
		}); path != "" {
			v.Evidence = path
		}
	}
	return v
}

// Run runs the scanner with the given configuration.
func Run(ctx context.Context, entries []input.InputEntry, fetcher FetcherInterface, eng engine.Engine, ruleSet *rules.RuleSet, config ScanConfig) error {
	if len(entries) == 0 {
		return nil
	}

	// Apply limit
	if config.Limit > 0 && len(entries) > config.Limit {
		entries = entries[:config.Limit]
	}

	// Create worker pool
	sem := make(chan struct{}, config.Concurrency)
	var wg sync.WaitGroup
	errCh := make(chan error, 1)

	scanned := 0
	total := len(entries)
	var scannedMu sync.Mutex

	for _, entry := range entries {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(entry input.InputEntry) {
			defer wg.Done()
			defer func() { <-sem }()

			// Create per-host context with timeout
			hostCtx, cancel := context.WithTimeout(ctx, config.HostTimeout)
			defer cancel()

			result := ScanHost(hostCtx, entry.Key, entry.Host, entry.URL, fetcher, eng, ruleSet, config.Markers, config)

			// Only suppress output if the PARENT context was explicitly cancelled.
			// Host timeout (DeadlineExceeded) should produce an "unreachable" verdict.
			if ctx.Err() == context.Canceled {
				return
			}

			// Handle result
			if config.ResultHandler != nil {
				if err := config.ResultHandler(result); err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}

			scannedMu.Lock()
			scanned++
			if config.Progress != nil {
				config.Progress(scanned, total)
			}
			scannedMu.Unlock()
		}(entry)
	}

	wg.Wait()
	close(errCh)

	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// NewFetcherFromConfig creates a fetcher from scan config.
func NewFetcherFromConfig(config ScanConfig) *fetch.Fetcher {
	fetchConfig := fetch.FetcherConfig{
		MaxBody:        config.MaxBody,
		MaxRedirects:   config.MaxRedirects,
		Timeout:        15 * time.Second, // per-request timeout
		HostTimeout:    config.HostTimeout,
		RateLimit:      config.RateLimit,
		Profiles:       config.Profiles,
		AllowPrivate:   config.AllowPrivate,
		BlockIPs:       config.BlockIPs,
		VerifyTLS:      config.VerifyTLS,
		NoHTTPFallback: config.NoHTTPFallback,
	}
	return fetch.NewFetcher(fetchConfig)
}

// ParseProfiles parses comma-separated profile strings.
func ParseProfiles(s string) ([]fetch.Profile, error) {
	if s == "" {
		return []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}, nil
	}
	parts := splitAndTrim(s)
	profiles := make([]fetch.Profile, 0, len(parts))
	for _, p := range parts {
		switch p {
		case "browser":
			profiles = append(profiles, fetch.ProfileBrowser)
		case "googlebot":
			profiles = append(profiles, fetch.ProfileGooglebot)
		case "mobile-google":
			profiles = append(profiles, fetch.ProfileMobileGoogle)
		default:
			return nil, fmt.Errorf("unknown profile: %s", p)
		}
	}
	if len(profiles) == 0 {
		return []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}, nil
	}
	return profiles, nil
}

func splitAndTrim(s string) []string {
	parts := make([]string, 0)
	for _, p := range splitComma(s) {
		p = trimSpace(p)
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func splitComma(s string) []string {
	result := make([]string, 0)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			result = append(result, s[start:i])
			start = i + 1
		}
	}
	result = append(result, s[start:])
	return result
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

// FilterProcessed filters out entries that have already been processed.
// It returns the filtered entries and the count of skipped entries.
// The processed map should use the same key as input.Entry.Key (full URL for explicit targets, host otherwise).
func FilterProcessed(entries []input.InputEntry, processed map[string]bool) ([]input.InputEntry, int) {
	if len(processed) == 0 {
		return entries, 0
	}
	var filtered []input.InputEntry
	skipped := 0
	for _, entry := range entries {
		if processed[entry.Key] {
			skipped++
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered, skipped
}
