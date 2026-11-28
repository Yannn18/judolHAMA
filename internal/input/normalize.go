package input

import (
	"net"
	"net/url"
	"strings"
)

// ParseLine parses a single input line and returns the normalized host
// and whether the line should be skipped.
// Supported formats:
// - bare host: example.com
// - hosts-file: 0.0.0.0 example.com [host...]
// - adblock: ||example.com^
// - wildcard: *.example.com
// - leading dot: .example.com
// - URLs: http://example.com, https://example.com/path?query=1
// Skips: blanks, comments (#, !, ;), exception rules (@@), localhost-style noise
func ParseLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", true
	}

	// Check for comment lines
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
		return "", true
	}

	// Check for exception rules (adblock @@)
	if strings.HasPrefix(line, "@@") {
		return "", true
	}

	// Remove inline comments (but not in URLs)
	// Find first occurrence of #, !, ; that's not part of a URL
	commentIdx := -1
	for i, c := range line {
		if c == '#' || c == '!' || c == ';' {
			// Check if this looks like it's in a URL (has :// before it)
			if !strings.Contains(line[:i], "://") {
				commentIdx = i
				break
			}
		}
	}
	if commentIdx >= 0 {
		line = strings.TrimSpace(line[:commentIdx])
		if line == "" {
			return "", true
		}
	}

	var host string

	// Handle URLs - check first for URL scheme
	if strings.Contains(line, "://") {
		parsedURL, err := url.Parse(line)
		if err != nil {
			return "", false // invalid URL, let caller handle
		}
		host = parsedURL.Hostname()
		if host == "" {
			return "", false
		}
	} else if strings.HasPrefix(line, "||") && strings.HasSuffix(line, "^") {
		// Adblock format: ||example.com^
		host = strings.TrimSuffix(strings.TrimPrefix(line, "||"), "^")
	} else if strings.HasPrefix(line, "*.") {
		// Wildcard: *.example.com
		host = strings.TrimPrefix(line, "*.")
	} else if strings.HasPrefix(line, ".") {
		// Leading dot: .example.com
		host = strings.TrimPrefix(line, ".")
	} else {
		// Check if first token is an IP address (hosts file format)
		parts := strings.Fields(line)
		if len(parts) >= 2 && isIPAddress(parts[0]) {
			// Return the first host after the IP
			host = parts[1]
		} else {
			// Bare host
			host = line
		}
	}

	// Check for localhost-style noise BEFORE normalization
	// (since normalization rejects single-label names like "localhost")
	if isLocalhostNoiseRaw(host) {
		return "", true
	}

	normalized, err := NormalizeHost(host)
	if err != nil {
		return "", false // invalid host, let caller handle
	}

	return normalized, false
}

// isLocalhostNoiseRaw checks for localhost-style noise in a raw host string
// before full normalization. It lowercases and strips trailing dots for comparison.
func isLocalhostNoiseRaw(host string) bool {
	host = strings.ToLower(strings.TrimRight(host, "."))
	noise := map[string]bool{
		"localhost":             true,
		"localhost.localdomain": true,
		"local":                 true,
		"test":                  true,
		"invalid":               true,
	}
	return noise[host]
}

// NormalizeHost normalizes a hostname:
// - lowercase
// - strip trailing dot(s)
// - validate labels (RFC 1123)
// - reject IP literals
// - reject single-label names
func NormalizeHost(host string) (string, error) {
	if host == "" {
		return "", ErrInvalidHost
	}

	// Check for IP literal (IPv4 or IPv6)
	if ip := net.ParseIP(host); ip != nil {
		return "", ErrIPLiteral
	}
	// Check for IPv6 in brackets
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if ip := net.ParseIP(host[1 : len(host)-1]); ip != nil {
			return "", ErrIPLiteral
		}
	}

	// Lowercase
	host = strings.ToLower(host)

	// Strip trailing dot(s) (FQDN)
	host = strings.TrimRight(host, ".")

	// Must have at least one dot (not single-label)
	if !strings.Contains(host, ".") {
		return "", ErrSingleLabel
	}

	// Validate each label
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" {
			return "", ErrInvalidHost // empty label
		}
		if len(label) > 63 {
			return "", ErrLabelTooLong
		}
		// RFC 1123: labels must start and end with alphanumeric, can contain hyphens
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidLabel
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrInvalidLabel
			}
		}
	}

	return host, nil
}

// isIPAddress checks if a string is an IP address (IPv4 or IPv6)
func isIPAddress(s string) bool {
	return net.ParseIP(s) != nil
}

// isLocalhostNoise checks for localhost-style hostnames that should be skipped
func isLocalhostNoise(host string) bool {
	// Common localhost-style names (only actual localhost variants, not example.com)
	noise := map[string]bool{
		"localhost":             true,
		"localhost.localdomain": true,
		"local":                 true,
		"test":                  true,
		"invalid":               true,
		// Note: example.com, example.net, example.org are valid test domains per RFC 2606
	}
	return noise[host]
}

// Custom error types for better error handling
type NormalizeError string

func (e NormalizeError) Error() string {
	return string(e)
}

const (
	ErrInvalidHost  = NormalizeError("invalid host")
	ErrIPLiteral    = NormalizeError("IP literal not allowed")
	ErrSingleLabel  = NormalizeError("single-label name not allowed")
	ErrLabelTooLong = NormalizeError("label too long (>63 chars)")
	ErrInvalidLabel = NormalizeError("invalid label (must be alphanumeric/hyphen, not start/end with hyphen)")
)
