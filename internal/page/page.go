package page

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// PageKind represents the classification of a fetched page.
type PageKind string

const (
	KindClean       PageKind = "clean"
	KindBlocked     PageKind = "blocked"
	KindChallenge   PageKind = "challenge"
	KindParked      PageKind = "parked"
	KindNeedsRender PageKind = "needs_render"
	KindNonText     PageKind = "non_text"
	KindEmpty       PageKind = "empty"
)

// MarkerSet holds configurable patterns for page classification.
type MarkerSet struct {
	BlockedPatterns   []*regexp.Regexp
	ChallengePatterns []*regexp.Regexp
	ParkedPatterns    []*regexp.Regexp
}

// DefaultMarkerSet returns the built-in marker patterns.
func DefaultMarkerSet() *MarkerSet {
	return &MarkerSet{
		BlockedPatterns: compilePatterns([]string{
			`(?i)akses\s+dilarang`,
			`(?i)website\s+ini\s+diblokir`,
			`(?i)blocked\s+by\s+(government|isp|authority)`,
			`(?i)trustpositif`,
			`(?i)internet\s+positif`,
			`(?i)site\s+blocked`,
			`(?i)access\s+denied`,
			`(?i)forbidden.*regulation`,
			`(?i)kominfo`,
			`(?i)direktori\s+blokir`,
		}),
		ChallengePatterns: compilePatterns([]string{
			`(?i)checking\s+your\s+browser`,
			`(?i)please\s+wait.*checking`,
			`(?i)ddos\s+protection`,
			`(?i)cloudflare.*challenge`,
			`(?i)captcha`,
			`(?i)verify\s+you\s+are\s+human`,
			`(?i)ray\s+id:`,
			`(?i)attention\s+required`,
			`(?i)turnstile`,
			`(?i)cf_chl_`,
		}),
		ParkedPatterns: compilePatterns([]string{
			`(?i)domain\s+(for\s+sale|is\s+for\s+sale|parking)`,
			`(?i)buy\s+this\s+domain`,
			`(?i)sedo\.com`,
			`(?i)godaddy.*parking`,
			`(?i)parkingcrew`,
			`(?i)domain\s+has\s+been\s+registered`,
			`(?i)under\s+construction`,
			`(?i)coming\s+soon`,
			`(?i)this\s+domain\s+is\s+parked`,
			`(?i)premium\s+domain`,
		}),
	}
}

// LoadMarkerSet loads marker patterns from a file.
// File format: one pattern per line, sections: [blocked], [challenge], [parked]
func LoadMarkerSet(path string) (*MarkerSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return parseMarkerFile(f)
}

func parseMarkerFile(r io.Reader) (*MarkerSet, error) {
	ms := &MarkerSet{}
	scanner := bufio.NewScanner(r)
	section := ""

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(line[1 : len(line)-1])
			continue
		}
		re, err := regexp.Compile(line)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", line, err)
		}
		switch section {
		case "blocked":
			ms.BlockedPatterns = append(ms.BlockedPatterns, re)
		case "challenge":
			ms.ChallengePatterns = append(ms.ChallengePatterns, re)
		case "parked":
			ms.ParkedPatterns = append(ms.ParkedPatterns, re)
		default:
			// Default to blocked for backward compatibility
			ms.BlockedPatterns = append(ms.BlockedPatterns, re)
		}
	}
	return ms, scanner.Err()
}

func compilePatterns(patterns []string) []*regexp.Regexp {
	var res []*regexp.Regexp
	for _, p := range patterns {
		re, _ := regexp.Compile(p)
		res = append(res, re)
	}
	return res
}

// PageAnalysis contains the results of analyzing a page.
type PageAnalysis struct {
	Kind        PageKind
	Title       string
	ScriptURLs  []string
	TextContent string
	ContentType string
	IsTruncated bool
	MarkerHits  []string
}

// Analyze analyzes the HTTP response body and classifies the page.
func Analyze(body []byte, contentType, baseURL string, markers *MarkerSet) *PageAnalysis {
	pa := &PageAnalysis{
		ContentType: contentType,
	}

	// Check if textual content
	if !isTextContent(contentType, body) {
		pa.Kind = KindNonText
		return pa
	}

	if len(body) == 0 {
		pa.Kind = KindEmpty
		return pa
	}

	// Convert to string for analysis
	text := string(body)
	pa.TextContent = text

	// Extract title
	pa.Title = extractTitle(text)

	// Extract same-host script URLs
	pa.ScriptURLs = extractScriptURLs(text, baseURL)

	// Check markers
	pa.Kind, pa.MarkerHits = classifyByMarkers(text, markers)

	// If no markers matched, apply heuristics
	if pa.Kind == KindClean {
		pa.Kind = heuristicClassify(text, pa.ScriptURLs)
	}

	return pa
}

func isTextContent(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	// Explicit text types
	if strings.HasPrefix(ct, "text/") ||
		strings.HasPrefix(ct, "application/json") ||
		strings.HasPrefix(ct, "application/xml") ||
		strings.HasPrefix(ct, "application/javascript") ||
		strings.HasPrefix(ct, "application/x-javascript") ||
		strings.HasPrefix(ct, "application/ecmascript") {
		return true
	}
	// No content-type: sniff
	if ct == "" {
		return isTextBody(body)
	}
	return false
}

func isTextBody(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	// Check for null bytes (binary)
	for i, b := range body {
		if b == 0 {
			return false
		}
		if i > 1024 { // Only check first 1KB
			break
		}
	}
	// Check if mostly printable
	printable := 0
	for _, b := range body[:min(len(body), 1024)] {
		if b >= 32 && b <= 126 || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(min(len(body), 1024)) > 0.8
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func extractTitle(html string) string {
	// Try <title> tag
	re := regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	if matches := re.FindStringSubmatch(html); len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		title = regexp.MustCompile(`\s+`).ReplaceAllString(title, " ")
		return title
	}
	// Try meta property="og:title"
	re = regexp.MustCompile(`(?i)<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']`)
	if matches := re.FindStringSubmatch(html); len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	// Try meta name="title"
	re = regexp.MustCompile(`(?i)<meta[^>]+name=["']title["'][^>]+content=["']([^"']+)["']`)
	if matches := re.FindStringSubmatch(html); len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

func extractScriptURLs(html, baseURL string) []string {
	re := regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	matches := re.FindAllStringSubmatch(html, -1)

	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}

	var urls []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		src := m[1]
		u, err := url.Parse(src)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(u)
		// Only same host
		if resolved.Host == base.Host {
			urls = append(urls, resolved.String())
		}
	}
	return urls
}

func classifyByMarkers(text string, markers *MarkerSet) (PageKind, []string) {
	if markers == nil {
		return KindClean, nil
	}

	for _, re := range markers.BlockedPatterns {
		if re.MatchString(text) {
			return KindBlocked, []string{re.String()}
		}
	}
	for _, re := range markers.ChallengePatterns {
		if re.MatchString(text) {
			return KindChallenge, []string{re.String()}
		}
	}
	for _, re := range markers.ParkedPatterns {
		if re.MatchString(text) {
			return KindParked, []string{re.String()}
		}
	}
	return KindClean, nil
}

func heuristicClassify(text string, scriptURLs []string) PageKind {
	// Check for very little VISIBLE text but scripts present -> needs_render
	visibleText := stripHTMLTags(text)
	visibleTextLen := len(strings.TrimSpace(visibleText))
	scriptTagCount := strings.Count(strings.ToLower(text), "<script")

	// needs_render: very little visible text (< 150 chars) AND multiple scripts
	// This catches SPA shells and JS-heavy pages, not normal pages with a few scripts
	if visibleTextLen < 150 && (scriptTagCount > 2 || len(scriptURLs) > 2) {
		return KindNeedsRender
	}

	// empty: truly empty content (0 chars visible text)
	if visibleTextLen == 0 {
		return KindEmpty
	}

	return KindClean
}

func stripHTMLTags(html string) string {
	// Simple tag stripping - replace tags with spaces
	re := regexp.MustCompile(`<[^>]+>`)
	return re.ReplaceAllString(html, " ")
}
