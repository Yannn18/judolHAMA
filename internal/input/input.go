package input

import (
	"bufio"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// InputEntry represents a parsed input entry.
type InputEntry struct {
	Key  string // Normalized key for deduplication (host + URL path/port if explicit)
	Raw  string // Original input line
	URL  string // Full URL if input was an explicit target with path/query/non-default port
	Host string // Normalized hostname
}

// Stats holds parsing statistics.
type Stats struct {
	Lines           int      // Total lines read
	Skipped         int      // Lines skipped (comments, blanks, exceptions, localhost noise)
	Invalid         int      // Lines that failed normalization
	Duplicates      int      // Duplicate entries (after first occurrence)
	Unique          int      // Unique entries returned
	InvalidSamples  []string // Sample of invalid lines (up to 5)
	Rejected        int      // Total rejected lines (skipped + invalid)
	RejectedSamples []string // Sample of rejected lines (up to 5)
}

const maxInvalidSamples = 5
const maxRejectedSamples = 5

// ParseFile parses input from a file path.
// If path is "-", reads from stdin.
func ParseFile(path string) ([]InputEntry, *Stats, error) {
	var reader io.Reader
	if path == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		reader = f
	}
	return ParseReader(reader)
}

// ParseReader parses input from an io.Reader.
func ParseReader(r io.Reader) ([]InputEntry, *Stats, error) {
	scanner := bufio.NewScanner(r)
	entries := make([]InputEntry, 0)
	seen := make(map[string]bool)
	stats := &Stats{
		InvalidSamples:  make([]string, 0, maxInvalidSamples),
		RejectedSamples: make([]string, 0, maxRejectedSamples),
	}

	for scanner.Scan() {
		stats.Lines++
		line := scanner.Text()
		rawLine := line // Keep original for stats

		// Handle blank lines before splitting (they count as skipped)
		if strings.TrimSpace(line) == "" {
			stats.Skipped++
			addRejectedSample(stats, rawLine)
			continue
		}

		// Split line on <br> and markdown links, process each part
		parts := splitInputLine(line)
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}

			// Check if this is a hosts file line (starts with IP address)
			hosts := parseHostsFileLine(part)
			if len(hosts) > 0 {
				// Process each host from the hosts file line
				for _, host := range hosts {
					normalizedHost, skip := ParseLine(host)
					if skip {
						stats.Skipped++
						addRejectedSample(stats, part)
						continue
					}
					if normalizedHost == "" {
						stats.Invalid++
						addInvalidSample(stats, part)
						addRejectedSample(stats, part)
						continue
					}
					addEntry(&entries, seen, stats, normalizedHost, host, rawLine, "")
				}
				continue
			}

			normalizedHost, skip := ParseLine(part)
			if skip {
				stats.Skipped++
				addRejectedSample(stats, part)
				continue
			}

			if normalizedHost == "" {
				stats.Invalid++
				addInvalidSample(stats, part)
				addRejectedSample(stats, part)
				continue
			}

			// Determine if this is an explicit URL target (has scheme, meaning user provided full URL)
			var explicitURL string
			if strings.Contains(part, "://") {
				parsedURL, err := url.Parse(part)
				if err == nil && parsedURL.Hostname() == normalizedHost {
					// Any URL with a scheme is an explicit target (user provided full URL)
					explicitURL = parsedURL.String()
				}
			}

			addEntry(&entries, seen, stats, normalizedHost, part, rawLine, explicitURL)
		}
	}

	stats.Rejected = stats.Skipped + stats.Invalid

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	return entries, stats, nil
}

// addInvalidSample adds a sample of invalid line if under the limit.
func addInvalidSample(stats *Stats, line string) {
	if len(stats.InvalidSamples) < maxInvalidSamples {
		stats.InvalidSamples = append(stats.InvalidSamples, line)
	}
}

// addRejectedSample adds a sample of rejected line if under the limit.
func addRejectedSample(stats *Stats, line string) {
	if len(stats.RejectedSamples) < maxRejectedSamples {
		stats.RejectedSamples = append(stats.RejectedSamples, line)
	}
}

// splitInputLine splits a line on <br> tags and markdown links.
// Returns a slice of parts to be processed as separate input lines.
func splitInputLine(line string) []string {
	// First, split on <br> (case insensitive)
	parts := splitOnBr(line)

	// Then, for each part, extract URLs from markdown links [text](url)
	var result []string
	for _, part := range parts {
		result = append(result, extractMarkdownLinks(part)...)
	}
	return result
}

// splitOnBr splits a string on <br> tags (case insensitive, with optional slash/space).
func splitOnBr(s string) []string {
	// Match <br>, <br/>, <br >, <BR>, <Br>, etc.
	re := regexp.MustCompile(`(?i)<br\s*/?\s*>`)
	return re.Split(s, -1)
}

// extractMarkdownLinks finds markdown links [text](url) and returns the URLs as separate parts,
// along with any remaining text that's not part of a link.
func extractMarkdownLinks(s string) []string {
	// Pattern to match [text](url)
	re := regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
	matches := re.FindAllStringSubmatchIndex(s, -1)

	if len(matches) == 0 {
		return []string{s}
	}

	var result []string
	lastEnd := 0

	for _, match := range matches {
		// match[0], match[1] = full match start, end
		// match[2], match[3] = first capture group (text) start, end
		// match[4], match[5] = second capture group (url) start, end

		// Add text before the markdown link (if any)
		if match[0] > lastEnd {
			textBefore := strings.TrimSpace(s[lastEnd:match[0]])
			if textBefore != "" {
				result = append(result, textBefore)
			}
		}

		// Extract the URL from the markdown link
		url := s[match[4]:match[5]]
		result = append(result, url)

		lastEnd = match[1]
	}

	// Add any remaining text after the last match
	if lastEnd < len(s) {
		textAfter := strings.TrimSpace(s[lastEnd:])
		if textAfter != "" {
			result = append(result, textAfter)
		}
	}

	return result
}

// parseHostsFileLine checks if a line is a hosts file format and returns all hosts.
// Returns empty slice if not a hosts file line.
func parseHostsFileLine(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	// Skip comments
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
		return nil
	}
	// Skip exception rules
	if strings.HasPrefix(line, "@@") {
		return nil
	}

	parts := strings.Fields(line)
	if len(parts) < 2 {
		return nil
	}
	// First part must be an IP address
	if !isIPAddress(parts[0]) {
		return nil
	}
	// Return all hosts after the IP
	hosts := make([]string, 0, len(parts)-1)
	for i := 1; i < len(parts); i++ {
		hosts = append(hosts, parts[i])
	}
	return hosts
}

// addEntry adds an entry to the results with deduplication.
// For explicit targets (URLs with path/query/non-default port), the key is the full URL.
// For bare hosts, the key is the normalized host.
func addEntry(entries *[]InputEntry, seen map[string]bool, stats *Stats, normalizedHost, line, rawLine, explicitURL string) {
	key := normalizedHost
	if explicitURL != "" {
		key = explicitURL
	}

	if seen[key] {
		stats.Duplicates++
		return
	}

	seen[key] = true
	*entries = append(*entries, InputEntry{
		Key:  key,
		Raw:  rawLine,
		URL:  explicitURL,
		Host: normalizedHost,
	})
	stats.Unique++
}
