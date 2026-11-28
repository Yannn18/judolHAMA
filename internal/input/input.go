package input

import (
	"bufio"
	"io"
	"net/url"
	"os"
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
	Lines          int      // Total lines read
	Skipped        int      // Lines skipped (comments, blanks, exceptions, localhost noise)
	Invalid        int      // Lines that failed normalization
	Duplicates     int      // Duplicate entries (after first occurrence)
	Unique         int      // Unique entries returned
	InvalidSamples []string // Sample of invalid lines (up to 5)
}

const maxInvalidSamples = 5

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
		InvalidSamples: make([]string, 0, maxInvalidSamples),
	}

	for scanner.Scan() {
		stats.Lines++
		line := scanner.Text()
		rawLine := line // Keep original for stats

		// Check if this is a hosts file line (starts with IP address)
		hosts := parseHostsFileLine(line)
		if len(hosts) > 0 {
			// Process each host from the hosts file line
			for _, host := range hosts {
				normalizedHost, skip := ParseLine(host)
				if skip {
					stats.Skipped++
					continue
				}
				if normalizedHost == "" {
					stats.Invalid++
					if len(stats.InvalidSamples) < maxInvalidSamples {
						stats.InvalidSamples = append(stats.InvalidSamples, host)
					}
					continue
				}
				addEntry(&entries, seen, stats, normalizedHost, host, rawLine, "")
			}
			continue
		}

		normalizedHost, skip := ParseLine(line)
		if skip {
			stats.Skipped++
			continue
		}

		if normalizedHost == "" {
			stats.Invalid++
			if len(stats.InvalidSamples) < maxInvalidSamples {
				stats.InvalidSamples = append(stats.InvalidSamples, rawLine)
			}
			continue
		}

		// Determine if this is an explicit URL target (has path, query, or non-default port)
		var explicitURL string
		if strings.Contains(line, "://") {
			parsedURL, err := url.Parse(line)
			if err == nil && parsedURL.Hostname() == normalizedHost {
				// Check if it has path, query, or non-default port
				hasExplicitTarget := parsedURL.Path != "" && parsedURL.Path != "/" ||
					parsedURL.RawQuery != "" ||
					parsedURL.RawFragment != "" ||
					parsedURL.Port() != ""
				if hasExplicitTarget {
					explicitURL = parsedURL.String()
				}
			}
		}

		addEntry(&entries, seen, stats, normalizedHost, line, rawLine, explicitURL)
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}

	return entries, stats, nil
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
