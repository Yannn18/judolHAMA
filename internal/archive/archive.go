// Package archive fetches archived snapshots from the Internet Archive Wayback
// Machine. It is used as a last-resort evidence source for hosts that are
// unreachable at scan time.
package archive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultBaseURL is the public Wayback Machine endpoint.
const DefaultBaseURL = "https://web.archive.org"

// Errors returned by the archive client.
var (
	// ErrNoSnapshot means the Wayback Machine has no capture for the host.
	ErrNoSnapshot = errors.New("no Wayback snapshot found")
	// ErrBodyTooLarge means the snapshot body exceeds the configured limit.
	ErrBodyTooLarge = errors.New("archive snapshot exceeds max body size")
	// ErrNonText means the snapshot is not textual content.
	ErrNonText = errors.New("archive snapshot is not textual")
	// ErrUnsafeRedirect means the archive endpoint redirected off-site.
	ErrUnsafeRedirect = errors.New("archive redirect to unexpected host")
	// ErrInvalidSnapshot means the CDX metadata could not be used safely.
	ErrInvalidSnapshot = errors.New("invalid archive snapshot metadata")
)

// waybackTimestampRe matches the 14-digit UTC timestamp used by Wayback.
var waybackTimestampRe = regexp.MustCompile(`^[0-9]{14}$`)

// Snapshot is an archived capture of a host.
type Snapshot struct {
	Timestamp   string    // Wayback timestamp (YYYYMMDDhhmmss, UTC)
	Original    string    // original URL that was captured
	URL         string    // raw snapshot URL (id_ variant, no Wayback toolbar)
	Body        []byte    // snapshot body
	ContentType string    // Content-Type header from the archive
	Time        time.Time // parsed timestamp (UTC)
}

// Date returns the snapshot timestamp as RFC3339 in UTC.
func (s *Snapshot) Date() string {
	return s.Time.UTC().Format(time.RFC3339)
}

// Fetcher looks up the latest archived capture of a host.
type Fetcher interface {
	Latest(ctx context.Context, host string) (*Snapshot, error)
}

// Config configures the HTTP archive client.
type Config struct {
	BaseURL    string        // defaults to DefaultBaseURL
	Timeout    time.Duration // per-request timeout (default 15s)
	MaxBody    int64         // snapshot body cap in bytes (default 2 MiB)
	HTTPClient *http.Client  // optional; overrides the default client
}

// Client is an HTTP implementation of Fetcher backed by the Wayback CDX API.
type Client struct {
	base    *url.URL
	timeout time.Duration
	maxBody int64
	http    *http.Client
}

// NewClient creates a Wayback client. A zero Config is valid and uses defaults.
func NewClient(cfg Config) *Client {
	baseStr := cfg.BaseURL
	if baseStr == "" {
		baseStr = DefaultBaseURL
	}
	base, err := url.Parse(baseStr)
	if err != nil || base.Scheme == "" || base.Host == "" {
		// Fall back to the public endpoint for malformed configuration.
		base, _ = url.Parse(DefaultBaseURL)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = 2 * 1024 * 1024
	}

	c := &Client{
		base:    base,
		timeout: timeout,
		maxBody: maxBody,
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:       timeout,
			CheckRedirect: c.checkRedirect,
		}
	}
	c.http = client
	return c
}

// checkRedirect only follows redirects that stay on the archive host, so a
// crafted snapshot cannot turn the lookup into an SSRF pivot.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return ErrUnsafeRedirect
	}
	if !c.redirectAllowed(req.URL.Hostname()) {
		return ErrUnsafeRedirect
	}
	return nil
}

func (c *Client) redirectAllowed(host string) bool {
	host = strings.ToLower(host)
	baseHost := strings.ToLower(c.base.Hostname())
	if host == baseHost {
		return true
	}
	// web.archive.org may send clients to archive.org.
	if strings.HasSuffix(baseHost, "archive.org") {
		return host == "archive.org" || strings.HasSuffix(host, ".archive.org")
	}
	return false
}

// Latest returns the most recent textual capture of host, or ErrNoSnapshot.
func (c *Client) Latest(ctx context.Context, host string) (*Snapshot, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, ErrInvalidSnapshot
	}

	timestamp, original, err := c.latestCapture(ctx, host)
	if err != nil {
		return nil, err
	}

	snapURL := strings.TrimRight(c.base.String(), "/") + "/web/" + timestamp + "id_/" + original

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, snapURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "judolHAMA/0.1 (+https://github.com/Yannn18/judolHAMA)")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, ErrNoSnapshot
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("archive snapshot HTTP %d", resp.StatusCode)
	}

	contentType := resp.Header.Get("Content-Type")
	if isNonTextContentType(contentType) {
		return nil, ErrNonText
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > c.maxBody {
		return nil, ErrBodyTooLarge
	}
	if len(body) == 0 {
		return nil, ErrNoSnapshot
	}

	snapTime, err := time.ParseInLocation("20060102150405", timestamp, time.UTC)
	if err != nil {
		return nil, ErrInvalidSnapshot
	}

	return &Snapshot{
		Timestamp:   timestamp,
		Original:    original,
		URL:         snapURL,
		Body:        body,
		ContentType: contentType,
		Time:        snapTime,
	}, nil
}

// latestCapture queries the CDX API and returns the newest capture timestamp
// and original URL.
func (c *Client) latestCapture(ctx context.Context, host string) (string, string, error) {
	cdxURL := strings.TrimRight(c.base.String(), "/") + "/cdx/search/cdx"
	q, err := url.Parse(cdxURL)
	if err != nil {
		return "", "", err
	}
	values := q.Query()
	values.Set("url", host)
	values.Set("output", "json")
	values.Set("fl", "timestamp,original,statuscode")
	values.Set("filter", "statuscode:200")
	values.Set("limit", "-1")
	values.Set("fastLatest", "true")
	q.RawQuery = values.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, q.String(), nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "judolHAMA/0.1 (+https://github.com/Yannn18/judolHAMA)")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", "", ErrNoSnapshot
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("archive CDX HTTP %d", resp.StatusCode)
	}

	// CDX responses are small; a 1 MiB cap is generous and prevents abuse.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil {
		return "", "", err
	}
	if len(data) > 1024*1024 {
		return "", "", fmt.Errorf("archive CDX response too large")
	}

	var rows [][]string
	if err := json.Unmarshal(data, &rows); err != nil {
		return "", "", fmt.Errorf("decode archive CDX: %w", err)
	}

	if len(rows) == 0 {
		return "", "", ErrNoSnapshot
	}

	start := 0
	if len(rows[0]) > 0 && strings.EqualFold(rows[0][0], "timestamp") {
		start = 1
	}

	var bestTS, bestOriginal string
	sawRow := false
	for _, row := range rows[start:] {
		if len(row) < 2 {
			continue
		}
		sawRow = true
		ts, original := row[0], row[1]
		if !waybackTimestampRe.MatchString(ts) || !isHTTPURL(original) {
			continue
		}
		if bestTS == "" || ts > bestTS {
			bestTS, bestOriginal = ts, original
		}
	}

	if bestTS == "" {
		if sawRow {
			return "", "", ErrInvalidSnapshot
		}
		return "", "", ErrNoSnapshot
	}
	return bestTS, bestOriginal, nil
}

// normalizeHost accepts a bare host or a URL and returns a hostname.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			return u.Hostname()
		}
		return ""
	}
	return strings.TrimRight(host, ".")
}

func isHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func isNonTextContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.Index(ct, ";"); idx != -1 {
		ct = strings.TrimSpace(ct[:idx])
	}
	switch {
	case ct == "":
		return false
	case strings.HasPrefix(ct, "text/"):
		return false
	case ct == "application/xhtml+xml",
		ct == "application/xml",
		ct == "application/json",
		ct == "application/javascript",
		ct == "application/ecmascript",
		ct == "application/x-javascript":
		return false
	default:
		return true
	}
}
