package fetch

import (
	"compress/flate"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// ErrMaxBodyExceeded is returned when response body exceeds the limit.
var ErrMaxBodyExceeded = errors.New("max body size exceeded")

// ErrNonTextContent is returned when response is not text-based.
var ErrNonTextContent = errors.New("non-text content type")

// ErrTooManyRedirects is returned when redirect limit is exceeded.
var ErrTooManyRedirects = errors.New("too many redirects")

// ErrBlockedIP is returned when the resolved IP is in a blocked range.
var ErrBlockedIP = errors.New("blocked IP address")

// ErrDNS is returned when a DNS lookup fails with NXDOMAIN (IsNotFound).
var ErrDNS = errors.New("DNS lookup failed: NXDOMAIN")

// ErrDNSTemporary is returned when a DNS lookup fails with a temporary error (timeout, SERVFAIL, etc.).
var ErrDNSTemporary = errors.New("DNS lookup failed: temporary error")

// Profile represents a fetch profile with custom headers.
type Profile string

const (
	// ProfileBrowser simulates a regular desktop browser.
	ProfileBrowser Profile = "browser"
	// ProfileGooglebot simulates Google's crawler.
	ProfileGooglebot Profile = "googlebot"
	// ProfileMobileGoogle simulates mobile Google crawler.
	ProfileMobileGoogle Profile = "mobile-google"
)

// profileHeaders returns the HTTP headers for each profile.
func profileHeaders(profile Profile) http.Header {
	switch profile {
	case ProfileBrowser:
		return http.Header{
			"User-Agent":                {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"},
			"Accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
			"Accept-Language":           {"en-US,en;q=0.9"},
			// Accept-Encoding removed: let Go negotiate gzip/deflate and auto-decode.
			// Brotli is not auto-decoded by Go's http package.
			"Connection":                {"keep-alive"},
			"Upgrade-Insecure-Requests": {"1"},
			"Sec-Fetch-Dest":            {"document"},
			"Sec-Fetch-Mode":            {"navigate"},
			"Sec-Fetch-Site":            {"none"},
			"Sec-Fetch-User":            {"?1"},
			"Cache-Control":             {"max-age=0"},
		}
	case ProfileGooglebot:
		return http.Header{
			"User-Agent":      {"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
			"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"Accept-Language": {"en-US,en;q=0.5"},
			// Accept-Encoding removed: let Go negotiate gzip/deflate and auto-decode.
			"Connection":      {"keep-alive"},
		}
	case ProfileMobileGoogle:
		return http.Header{
			"User-Agent":      {"Mozilla/5.0 (Linux; Android 10; Pixel 3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
			"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"Accept-Language": {"en-US,en;q=0.5"},
			// Accept-Encoding removed: let Go negotiate gzip/deflate and auto-decode.
			"Connection":      {"keep-alive"},
		}
	default:
		return profileHeaders(ProfileBrowser)
	}
}

// Fetcher handles HTTP fetching with SSRF protection, rate limiting, and profiles.
type Fetcher struct {
	client         *http.Client
	transport      *http.Transport
	maxBody        int64
	maxRedirects   int
	timeout        time.Duration
	hostTimeout    time.Duration
	rateLimiter    *RateLimiter
	profiles       []Profile
	allowPrivate   bool
	blockIPs       map[string]bool
	verifyTLS      bool
	noHTTPFallback bool
	mu             sync.Mutex

	// Injectable for tests
	resolver func(ctx context.Context, network, host string) ([]net.IP, error)
	dialer   func(ctx context.Context, network, address string) (net.Conn, error)
}

// FetcherConfig holds configuration for creating a Fetcher.
type FetcherConfig struct {
	MaxBody        int64
	MaxRedirects   int
	Timeout        time.Duration
	HostTimeout    time.Duration
	RateLimit      float64 // requests per second, 0 = unlimited
	Profiles       []Profile
	AllowPrivate   bool
	BlockIPs       []string
	VerifyTLS      bool
	NoHTTPFallback bool

	// Optional: custom resolver for tests (e.g., to simulate NXDOMAIN)
	Resolver func(ctx context.Context, network, host string) ([]net.IP, error)
	// Optional: custom dialer for tests
	Dialer func(ctx context.Context, network, address string) (net.Conn, error)
}

// DefaultFetcherConfig returns a default configuration.
func DefaultFetcherConfig() FetcherConfig {
	return FetcherConfig{
		MaxBody:        2 * 1024 * 1024, // 2 MB
		MaxRedirects:   5,
		Timeout:        15 * time.Second,
		HostTimeout:    60 * time.Second,
		RateLimit:      0,
		Profiles:       []Profile{ProfileBrowser, ProfileGooglebot},
		AllowPrivate:   false,
		BlockIPs:       nil,
		VerifyTLS:      false,
		NoHTTPFallback: false,
	}
}

// NewFetcher creates a new Fetcher with the given configuration.
func NewFetcher(config FetcherConfig) *Fetcher {
	blockIPs := make(map[string]bool)
	for _, ip := range config.BlockIPs {
		blockIPs[ip] = true
	}

	jar, _ := cookiejar.New(&cookiejar.Options{
		PublicSuffixList: publicsuffix.List,
	})

	// Use custom resolver/dialer if provided, otherwise use defaults
	resolver := config.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver.LookupIP
	}
	dialer := config.Dialer
	if dialer == nil {
		dialer = (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}

	transport := &http.Transport{
		Proxy:                 nil,    // No env proxy - prevent proxy bypass
		DialContext:           dialer, // Will be replaced with ssrfGuardedDialer
		ForceAttemptHTTP2:     false,  // Disable HTTP/2 to avoid "Unsolicited response received on idle HTTP channel" logs
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   config.HostTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= config.MaxRedirects {
				return ErrTooManyRedirects
			}
			return nil
		},
	}

	f := &Fetcher{
		client:         client,
		transport:      transport,
		maxBody:        config.MaxBody,
		maxRedirects:   config.MaxRedirects,
		timeout:        config.Timeout,
		hostTimeout:    config.HostTimeout,
		profiles:       config.Profiles,
		allowPrivate:   config.AllowPrivate,
		blockIPs:       blockIPs,
		verifyTLS:      config.VerifyTLS,
		noHTTPFallback: config.NoHTTPFallback,
		resolver:       resolver,
		dialer:         dialer,
	}

	if config.RateLimit > 0 {
		f.rateLimiter = NewRateLimiter(config.RateLimit)
	}

	// Set up SSRF-protected dialer that dials CHECKED IPs directly
	f.transport.DialContext = f.ssrfGuardedDialer(config.AllowPrivate, blockIPs)

	if !config.VerifyTLS {
		f.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	return f
}

// ssrfGuardedDialer returns a dial function that resolves the host, checks all IPs,
// and dials allowed IPs in order (each with its own connect timeout) to prevent DNS rebinding.
// If an IP is blocked, the entire host is rejected. If all allowed IPs fail to connect,
// the last error is returned.
func (f *Fetcher) ssrfGuardedDialer(allowPrivate bool, blockIPs map[string]bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		// Resolve the host to IPs using injected resolver
		ips, err := f.resolver(ctx, "ip", host)
		if err != nil {
			// Check context cancellation FIRST - must propagate unwrapped
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Classify DNS error using errors.As
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) {
				if dnsErr.IsNotFound {
					// NXDOMAIN - permanent failure
					return nil, fmt.Errorf("%w: %v", ErrDNS, err)
				}
				// Temporary DNS error (timeout, SERVFAIL, etc.)
				if dnsErr.IsTemporary {
					return nil, fmt.Errorf("%w: %v", ErrDNSTemporary, err)
				}
				// Other DNS errors treated as temporary
				return nil, fmt.Errorf("%w: %v", ErrDNSTemporary, err)
			}
			// Other errors (e.g., network unreachable) treated as temporary
			return nil, fmt.Errorf("%w: %v", ErrDNSTemporary, err)
		}

		// Check all resolved IPs against blocked ranges
		// If ANY IP is blocked, reject the entire host (per SSRF best practice)
		for _, ip := range ips {
			if f.isBlockedIP(ip, allowPrivate, blockIPs) {
				return nil, ErrBlockedIP
			}
		}

		// All IPs are allowed. Try each allowed IP in order with its own connect timeout.
		// This prevents DNS rebinding by never passing hostname to dialer,
		// but allows failover to other resolved IPs if the first fails.
		// Each IP gets the dialer's full timeout (e.g., 10s) independently.
		var lastErr error
		for _, ip := range ips {
			dialAddr := net.JoinHostPort(ip.String(), port)

			conn, err := f.dialer(ctx, network, dialAddr)
			if err == nil {
				return conn, nil
			}

			// Check context cancellation FIRST in dial loop too
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			// Connect error after successful lookup - treat as unreachable, NOT DNS error
			lastErr = err

			// Only stop if the OUTER context was explicitly cancelled.
			// For other errors (timeout, refused), continue to next IP.
		}

		// All allowed IPs failed to connect
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no IPs to dial")
	}
}

// isBlockedIP checks if an IP address is in a blocked range.
func (f *Fetcher) isBlockedIP(ip net.IP, allowPrivate bool, blockIPs map[string]bool) bool {
	// Check explicit block list
	if blockIPs[ip.String()] {
		return true
	}

	if allowPrivate {
		return false
	}

	// Block loopback
	if ip.IsLoopback() {
		return true
	}

	// Block link-local (169.254.0.0/16, fe80::/10)
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}

	// Block private ranges (RFC 1918)
	// 10.0.0.0/8
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 10 {
			return true
		}
		// 172.16.0.0/12
		if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
			return true
		}
		// 192.168.0.0/16
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		// CGNAT (100.64.0.0/10)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// Multicast (224.0.0.0/4)
		if ip4[0] >= 224 {
			return true
		}
		// Reserved (240.0.0.0/4)
		if ip4[0] >= 240 {
			return true
		}
		// Broadcast
		if ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255 {
			return true
		}
		// 0.0.0.0/8
		if ip4[0] == 0 {
			return true
		}
	} else {
		// IPv6 private ranges
		// Unique local addresses (fc00::/7)
		if len(ip) == 16 && (ip[0]&0xfe) == 0xfc {
			return true
		}
		// Link-local (fe80::/10)
		if len(ip) == 16 && ip[0] == 0xfe && (ip[1]&0xc0) == 0x80 {
			return true
		}
		// Loopback (::1/128)
		if ip.IsLoopback() {
			return true
		}
		// Unspecified (::/128)
		if ip.IsUnspecified() {
			return true
		}
	}

	return false
}

// FetchResult contains the result of a fetch operation.
type FetchResult struct {
	URL         string
	StatusCode  int
	Body        string
	ContentType string
	Headers     http.Header
	Profile     Profile
	Redirected  bool
	FinalURL    string
	Error       error
}

// Fetch performs a single fetch with the given profile.
func (f *Fetcher) Fetch(ctx context.Context, targetURL string, profile Profile) (*FetchResult, error) {
	if f.rateLimiter != nil {
		f.rateLimiter.Wait(ctx)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	// Apply profile headers
	for k, v := range profileHeaders(profile) {
		req.Header[k] = v
	}

	// Don't send cookies (per PRD)
	req.Header.Del("Cookie")

	resp, err := f.client.Do(req)
	if err != nil {
		return &FetchResult{
			URL:     targetURL,
			Profile: profile,
			Error:   err,
		}, err
	}
	defer resp.Body.Close()

	// Handle Content-Encoding: manually decode deflate (Go only auto-decodes gzip)
	// For unsupported encodings (br, zstd, etc.), return non_text immediately.
	bodyReader := resp.Body
	contentEncoding := resp.Header.Get("Content-Encoding")

	// Normalize: Content-Encoding can have multiple values (e.g., "gzip, deflate")
	// We only handle gzip (auto), deflate (manual), and identity.
	// Any other encoding is unsupported.
	if contentEncoding != "" && contentEncoding != "identity" {
		// Parse comma-separated encodings
		encodings := strings.Split(contentEncoding, ",")
		for _, enc := range encodings {
			enc = strings.TrimSpace(strings.ToLower(enc))
			if enc != "gzip" && enc != "deflate" && enc != "identity" {
				// Unsupported content-encoding (br, zstd, compress, etc.)
				return &FetchResult{
					URL:         targetURL,
					StatusCode:  resp.StatusCode,
					ContentType: resp.Header.Get("Content-Type"),
					Profile:     profile,
					Error:       fmt.Errorf("%w: unsupported content-encoding: %s", ErrNonTextContent, enc),
				}, fmt.Errorf("%w: unsupported content-encoding: %s", ErrNonTextContent, enc)
			}
		}
	}

	if contentEncoding == "deflate" {
		// HTTP deflate is zlib-wrapped (RFC 1950), but some servers send raw deflate (RFC 1951).
		// Try zlib first, then fall back to raw deflate.
		zlibReader, err := zlib.NewReader(bodyReader)
		if err == nil {
			bodyReader = zlibReader
			defer zlibReader.Close()
		} else {
			// Fall back to raw deflate
			flateReader := flate.NewReader(bodyReader)
			bodyReader = flateReader
			defer flateReader.Close()
		}
	}

	// Check content type
	contentType := resp.Header.Get("Content-Type")
	if !isTextContentType(contentType) {
		return &FetchResult{
			URL:         targetURL,
			StatusCode:  resp.StatusCode,
			ContentType: contentType,
			Profile:     profile,
			Error:       ErrNonTextContent,
		}, ErrNonTextContent
	}

	// Read body with size limit
	limitedReader := io.LimitReader(bodyReader, f.maxBody+1)
	bodyBytes, err := io.ReadAll(limitedReader)
	if err != nil {
		return &FetchResult{
			URL:         targetURL,
			StatusCode:  resp.StatusCode,
			ContentType: contentType,
			Profile:     profile,
			Error:       err,
		}, err
	}

	if int64(len(bodyBytes)) > f.maxBody {
		return &FetchResult{
			URL:         targetURL,
			StatusCode:  resp.StatusCode,
			ContentType: contentType,
			Profile:     profile,
			Error:       ErrMaxBodyExceeded,
		}, ErrMaxBodyExceeded
	}

	// Check for residual compression magic bytes (brotli, etc.)
	// Go auto-decodes gzip; we manually decode deflate. If we see magic bytes,
	// the body is still compressed (e.g., brotli or invalid encoding) -> non-text.
	if len(bodyBytes) >= 2 {
		// gzip magic: 0x1f 0x8b (Go auto-decodes gzip, so this indicates invalid encoding)
		if bodyBytes[0] == 0x1f && bodyBytes[1] == 0x8b {
			return &FetchResult{
				URL:         targetURL,
				StatusCode:  resp.StatusCode,
				ContentType: contentType,
				Profile:     profile,
				Error:       fmt.Errorf("%w: body still gzip-compressed", ErrNonTextContent),
			}, fmt.Errorf("%w: body still gzip-compressed", ErrNonTextContent)
		}
		// zlib/deflate magic: 0x78 0x9c, 0x78 0xda, 0x78 0x01, etc.
		// We manually decode deflate, so this indicates invalid encoding
		if bodyBytes[0] == 0x78 && (bodyBytes[1] == 0x9c || bodyBytes[1] == 0xda || bodyBytes[1] == 0x01 || bodyBytes[1] == 0x5e) {
			return &FetchResult{
				URL:         targetURL,
				StatusCode:  resp.StatusCode,
				ContentType: contentType,
				Profile:     profile,
				Error:       fmt.Errorf("%w: body still deflate-compressed", ErrNonTextContent),
			}, fmt.Errorf("%w: body still deflate-compressed", ErrNonTextContent)
		}
		// Brotli magic: look for common brotli header patterns
		// Brotli doesn't have a fixed magic, but we can check for common patterns
		// First byte often 0x1b or 0x2b for brotli streams
		if len(bodyBytes) >= 1 && (bodyBytes[0] == 0x1b || bodyBytes[0] == 0x2b) {
			// Heuristic: could be brotli, treat as non-text if not valid text
			if !isLikelyText(bodyBytes) {
				return &FetchResult{
					URL:         targetURL,
					StatusCode:  resp.StatusCode,
					ContentType: contentType,
					Profile:     profile,
					Error:       fmt.Errorf("%w: body appears compressed (brotli?)", ErrNonTextContent),
				}, fmt.Errorf("%w: body appears compressed (brotli?)", ErrNonTextContent)
			}
		}
	}

	body := string(bodyBytes)

	result := &FetchResult{
		URL:         targetURL,
		StatusCode:  resp.StatusCode,
		Body:        body,
		ContentType: contentType,
		Headers:     resp.Header.Clone(),
		Profile:     profile,
		Redirected:  len(resp.Request.URL.String()) > len(targetURL) || resp.Request.URL.String() != targetURL,
		FinalURL:    resp.Request.URL.String(),
		Error:       nil,
	}

	return result, nil
}

// FetchAll fetches a URL with all configured profiles.
func (f *Fetcher) FetchAll(ctx context.Context, targetURL string) (map[Profile]*FetchResult, error) {
	results := make(map[Profile]*FetchResult)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error

	for _, profile := range f.profiles {
		wg.Add(1)
		go func(p Profile) {
			defer wg.Done()
			result, err := f.Fetch(ctx, targetURL, p)
			mu.Lock()
			results[p] = result
			if err != nil && firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}(profile)
	}

	wg.Wait()
	return results, firstErr
}

// isTextContentType checks if the content type is text-based.
func isTextContentType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	// Extract media type (before ;)
	if idx := strings.Index(contentType, ";"); idx != -1 {
		contentType = contentType[:idx]
	}
	contentType = strings.TrimSpace(contentType)

	textTypes := []string{
		"text/",
		"application/xhtml+xml",
		"application/xml",
		"application/json",
		"application/javascript",
		"application/ecmascript",
		"application/x-javascript",
	}

	for _, t := range textTypes {
		if strings.HasPrefix(contentType, t) {
			return true
		}
	}
	return false
}

// isLikelyText checks if the byte slice appears to be text (mostly printable ASCII/UTF-8).
// Used as a heuristic to detect residual compression (e.g., brotli) that Go didn't decode.
func isLikelyText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	// Sample first 512 bytes (or all if smaller)
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	nonPrintable := 0
	for _, b := range sample {
		// Allow printable ASCII (32-126), newline, tab, carriage return
		// and high bytes (UTF-8 continuation bytes >= 0x80)
		if b < 32 && b != '\n' && b != '\t' && b != '\r' {
			nonPrintable++
			if nonPrintable > len(sample)/10 { // >10% non-printable is suspicious
				return false
			}
		}
	}
	return true
}

// RateLimiter implements a simple token bucket rate limiter.
type RateLimiter struct {
	rate   float64
	tokens float64
	last   time.Time
	mu     sync.Mutex
}

// NewRateLimiter creates a new rate limiter.
func NewRateLimiter(rate float64) *RateLimiter {
	return &RateLimiter{
		rate:   rate,
		tokens: 1, // start with 1 token to allow first request immediately
		last:   time.Now(),
	}
}

// Wait blocks until a token is available.
func (rl *RateLimiter) Wait(ctx context.Context) error {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.last).Seconds()
	rl.tokens += elapsed * rl.rate
	if rl.tokens > rl.rate {
		rl.tokens = rl.rate
	}
	rl.last = now

	if rl.tokens >= 1 {
		rl.tokens--
		return nil
	}

	// Need to wait for a token
	waitTime := time.Duration((1 - rl.tokens) / rl.rate * float64(time.Second))
	rl.tokens = 0

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(waitTime):
		return nil
	}
}