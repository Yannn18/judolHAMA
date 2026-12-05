package input

import (
	"os"
	"strings"
	"testing"
)

func TestParseLine(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		expected string
		skip     bool
	}{
		// Bare host
		{"bare host", "example.com", "example.com", false},
		{"bare host uppercase", "EXAMPLE.COM", "example.com", false},
		{"bare host with trailing dot", "example.com.", "example.com", false},

		// Hosts file format
		{"hosts file single", "0.0.0.0 example.com", "example.com", false},
		{"hosts file multiple", "0.0.0.0 example.com test.com", "example.com", false},
		{"hosts file 127.0.0.1", "127.0.0.1 example.com", "example.com", false},
		{"hosts file with tabs", "0.0.0.0\texample.com", "example.com", false},

		// Adblock format
		{"adblock basic", "||example.com^", "example.com", false},
		{"adblock with subdomain", "||sub.example.com^", "sub.example.com", false},

		// Wildcard host
		{"wildcard host", "*.example.com", "example.com", false},
		{"wildcard subdomain", "*.sub.example.com", "sub.example.com", false},

		// Leading dot host
		{"leading dot", ".example.com", "example.com", false},
		{"leading dot subdomain", ".sub.example.com", "sub.example.com", false},

		// URLs
		{"url http", "http://example.com", "example.com", false},
		{"url https", "https://example.com", "example.com", false},
		{"url with path", "https://example.com/path", "example.com", false},
		{"url with query", "https://example.com?query=1", "example.com", false},
		{"url with port", "https://example.com:8080", "example.com", false},
		{"url with path and query", "https://example.com/path?query=1#frag", "example.com", false},

		// Skip blanks
		{"empty line", "", "", true},
		{"whitespace only", "   ", "", true},
		{"tabs only", "\t\t", "", true},

		// Skip comments
		{"hash comment", "# comment", "", true},
		{"exclamation comment", "! comment", "", true},
		{"semicolon comment", "; comment", "", true},
		{"inline comment", "example.com # comment", "example.com", false},

		// Skip exception rules
		{"exception rule", "@@||example.com^", "", true},
		{"exception rule with domain", "@@example.com", "", true},

		// Skip localhost-style noise
		{"localhost", "localhost", "", true},
		{"localhost with dot", "localhost.", "", true},
		{"local", "local", "", true},
		{"test", "test", "", true},

		// Invalid cases (not skipped, but counted as invalid by caller)
		{"invalid single label", "singlelabel", "", false},
		{"IP literal IPv4", "192.168.1.1", "", false},
		{"IP literal IPv6", "2001:db8::1", "", false},
		{"IP literal with brackets", "[2001:db8::1]", "", false},
		{"invalid label with underscore", "ex_ample.com", "", false},
		{"invalid label starting with hyphen", "-example.com", "", false},
		{"invalid label ending with hyphen", "example-.com", "", false},
		{"label too long", strings.Repeat("a", 64) + ".com", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, skip := ParseLine(tc.line)
			if skip != tc.skip {
				t.Errorf("ParseLine(%q) skip = %v, want %v", tc.line, skip, tc.skip)
			}
			if result != tc.expected {
				t.Errorf("ParseLine(%q) = %q, want %q", tc.line, result, tc.expected)
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		err      bool
	}{
		{"lowercase", "EXAMPLE.COM", "example.com", false},
		{"strip trailing dot", "example.com.", "example.com", false},
		{"strip multiple trailing dots", "example.com..", "example.com", false}, // all trailing dots stripped
		{"valid subdomain", "sub.example.com", "sub.example.com", false},
		{"valid multi-level", "a.b.c.example.com", "a.b.c.example.com", false},
		{"reject IP literal IPv4", "192.168.1.1", "", true},
		{"reject IP literal IPv6", "2001:db8::1", "", true},
		{"reject single label", "localhost", "", true},
		{"reject single label 2", "example", "", true},
		{"reject empty", "", "", true},
		{"reject underscore", "ex_ample.com", "", true},
		{"reject leading hyphen", "-example.com", "", true},
		{"reject trailing hyphen", "example-.com", "", true},
		{"reject label too long", strings.Repeat("a", 64) + ".com", "", true},
		{"valid max label length", strings.Repeat("a", 63) + ".com", strings.Repeat("a", 63) + ".com", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := NormalizeHost(tc.input)
			if (err != nil) != tc.err {
				t.Errorf("NormalizeHost(%q) error = %v, want error? %v", tc.input, err, tc.err)
			}
			if result != tc.expected {
				t.Errorf("NormalizeHost(%q) = %q, want %q", tc.input, result, tc.expected)
			}
		})
	}
}

func TestParseReader(t *testing.T) {
	input := `# Comment line
! Another comment
; Semicolon comment
example.com
0.0.0.0 test.com another.com
||adblock.com^
*.wildcard.com
.leadingdot.com
https://url.com/path?query=1
@@||exception.com^
localhost
192.168.1.1
invalid_

`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	expectedEntries := []struct {
		Key  string
		Host string
		URL  string
	}{
		{Key: "example.com", Host: "example.com", URL: ""},
		{Key: "test.com", Host: "test.com", URL: ""},
		{Key: "another.com", Host: "another.com", URL: ""},
		{Key: "adblock.com", Host: "adblock.com", URL: ""},
		{Key: "wildcard.com", Host: "wildcard.com", URL: ""},
		{Key: "leadingdot.com", Host: "leadingdot.com", URL: ""},
		{Key: "https://url.com/path?query=1", Host: "url.com", URL: "https://url.com/path?query=1"},
	}

	if len(entries) != len(expectedEntries) {
		t.Errorf("expected %d entries, got %d", len(expectedEntries), len(entries))
		for i, e := range entries {
			t.Logf("  [%d] Key=%s Raw=%s URL=%s Host=%s", i, e.Key, e.Raw, e.URL, e.Host)
		}
	}

	for i, expected := range expectedEntries {
		if i >= len(entries) {
			break
		}
		if entries[i].Key != expected.Key {
			t.Errorf("entry[%d].Key = %q, want %q", i, entries[i].Key, expected.Key)
		}
		if entries[i].Host != expected.Host {
			t.Errorf("entry[%d].Host = %q, want %q", i, entries[i].Host, expected.Host)
		}
		if entries[i].URL != expected.URL {
			t.Errorf("entry[%d].URL = %q, want %q", i, entries[i].URL, expected.URL)
		}
	}

	// Check stats
	if stats.Lines != 14 {
		t.Errorf("stats.Lines = %d, want 14", stats.Lines)
	}
	if stats.Unique != 7 {
		t.Errorf("stats.Unique = %d, want 7", stats.Unique)
	}
	// Skipped: 3 comments + @@ + localhost + blank line = 6
	if stats.Skipped != 6 {
		t.Errorf("stats.Skipped = %d, want 6", stats.Skipped)
	}
	// Invalid: IP literal + invalid label = 2
	if stats.Invalid != 2 {
		t.Errorf("stats.Invalid = %d, want 2", stats.Invalid)
	}
	if stats.Duplicates != 0 {
		t.Errorf("stats.Duplicates = %d, want 0", stats.Duplicates)
	}
}

func TestParseReader_Duplicates(t *testing.T) {
	input := `example.com
example.com
test.com
example.com
`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	if len(entries) != 2 {
		t.Errorf("expected 2 unique entries, got %d", len(entries))
	}
	if stats.Duplicates != 2 {
		t.Errorf("stats.Duplicates = %d, want 2", stats.Duplicates)
	}
	if stats.Unique != 2 {
		t.Errorf("stats.Unique = %d, want 2", stats.Unique)
	}
}

func TestParseReader_URLWithExplicitTarget(t *testing.T) {
	input := `https://example.com/path
https://example.com:8080
http://example.com?query=1
https://example.com/path?query=1#frag
`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	if len(entries) != 4 {
		t.Errorf("expected 4 entries, got %d", len(entries))
	}

	// All should have the same host but different URLs
	for i, e := range entries {
		if e.Host != "example.com" {
			t.Errorf("entry[%d].Host = %q, want example.com", i, e.Host)
		}
		if e.URL == "" {
			t.Errorf("entry[%d].URL should be set for explicit target", i)
		}
		// Keys should be different because URLs differ
		if e.Key == "example.com" {
			t.Errorf("entry[%d].Key should include URL path/port, got %q", i, e.Key)
		}
	}

	if stats.Unique != 4 {
		t.Errorf("stats.Unique = %d, want 4 (different URLs)", stats.Unique)
	}
}

func TestParseReader_InvalidSamples(t *testing.T) {
	input := `invalid1_
invalid2_
invalid3_
valid.com
`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	if len(entries) != 1 {
		t.Errorf("expected 1 valid entry, got %d", len(entries))
	}
	if stats.Invalid != 3 {
		t.Errorf("stats.Invalid = %d, want 3", stats.Invalid)
	}
	if len(stats.InvalidSamples) != 3 {
		t.Errorf("stats.InvalidSamples = %d, want 3", len(stats.InvalidSamples))
	}
	for _, sample := range stats.InvalidSamples {
		if !strings.HasSuffix(sample, "_") {
			t.Errorf("invalid sample %q should end with _", sample)
		}
	}
}

func TestParseFile(t *testing.T) {
	// Create a temporary file
	content := `example.com
test.com
# comment
`
	tmpfile := "/tmp/judolhama_test_input.txt"
	err := os.WriteFile(tmpfile, []byte(content), 0644)
	if err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	defer os.Remove(tmpfile)

	entries, stats, err := ParseFile(tmpfile)
	if err != nil {
		t.Fatalf("ParseFile error: %v", err)
	}

	if len(entries) != 2 {
		t.Errorf("expected 2 entries, got %d", len(entries))
	}
	if stats.Unique != 2 {
		t.Errorf("stats.Unique = %d, want 2", stats.Unique)
	}
	if stats.Lines != 3 {
		t.Errorf("stats.Lines = %d, want 3", stats.Lines)
	}
}

func TestParseFile_Stdin(t *testing.T) {
	// Test that "-" reads from stdin
	content := `example.com
test.com
`
	reader := strings.NewReader(content)
	// We can't easily test ParseFile("-") without redirecting stdin,
	// but we can test ParseReader directly which is what ParseFile("-") uses.
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}
	if len(entries) != 2 {
		t.Errorf("expected 2 entries, got %d", len(entries))
	}
	if stats.Unique != 2 {
		t.Errorf("stats.Unique = %d, want 2", stats.Unique)
	}
}

// TestSplitInputLine tests the splitInputLine function for <br> and markdown links.
func TestSplitInputLine(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "simple br split",
			input:    "example.com<br>test.com",
			expected: []string{"example.com", "test.com"},
		},
		{
			name:     "br with slash",
			input:    "example.com<br/>test.com",
			expected: []string{"example.com", "test.com"},
		},
		{
			name:     "br with space",
			input:    "example.com<br />test.com",
			expected: []string{"example.com", "test.com"},
		},
		{
			name:     "uppercase BR",
			input:    "example.com<BR>test.com",
			expected: []string{"example.com", "test.com"},
		},
		{
			name:     "multiple br",
			input:    "a.com<br>b.com<br>c.com",
			expected: []string{"a.com", "b.com", "c.com"},
		},
		{
			name:     "markdown link",
			input:    "[Example](https://example.com)",
			expected: []string{"https://example.com"},
		},
		{
			name:     "markdown link with text before",
			input:    "Check out [Example](https://example.com) for more",
			expected: []string{"Check out", "https://example.com", "for more"},
		},
		{
			name:     "multiple markdown links",
			input:    "[A](https://a.com) and [B](https://b.com)",
			expected: []string{"https://a.com", "and", "https://b.com"},
		},
		{
			name:     "mixed br and markdown",
			input:    "example.com<br>[Test](https://test.com)",
			expected: []string{"example.com", "https://test.com"},
		},
		{
			name:     "no split needed",
			input:    "example.com",
			expected: []string{"example.com"},
		},
		{
			name:     "empty string",
			input:    "",
			expected: []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitInputLine(tt.input)
			if len(result) != len(tt.expected) {
				t.Errorf("splitInputLine(%q) = %v, want %v", tt.input, result, tt.expected)
				return
			}
			for i, v := range result {
				if v != tt.expected[i] {
					t.Errorf("splitInputLine(%q)[%d] = %q, want %q", tt.input, i, v, tt.expected[i])
				}
			}
		})
	}
}

// TestParseReader_BrSplit tests that lines with <br> are split into separate entries.
func TestParseReader_BrSplit(t *testing.T) {
	input := `example.com<br>test.com
another.com
`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	// Should have 3 entries: example.com, test.com, another.com
	if len(entries) != 3 {
		t.Errorf("expected 3 entries, got %d: %v", len(entries), entries)
	}
	if stats.Unique != 3 {
		t.Errorf("stats.Unique = %d, want 3", stats.Unique)
	}
	if stats.Lines != 2 {
		t.Errorf("stats.Lines = %d, want 2 (original lines)", stats.Lines)
	}
}

// TestParseReader_MarkdownLinks tests that markdown links are extracted as separate entries.
func TestParseReader_MarkdownLinks(t *testing.T) {
	input := `[Example](https://example.com)
[Test](http://test.com:8080/path)
`
	reader := strings.NewReader(input)
	entries, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	// Should have 2 entries with the URLs from markdown links
	if len(entries) != 2 {
		t.Errorf("expected 2 entries, got %d: %v", len(entries), entries)
	}
	if stats.Unique != 2 {
		t.Errorf("stats.Unique = %d, want 2", stats.Unique)
	}
	if stats.Lines != 2 {
		t.Errorf("stats.Lines = %d, want 2", stats.Lines)
	}

	// Check that the URLs are properly extracted
	if entries[0].URL != "https://example.com" {
		t.Errorf("entry[0].URL = %q, want https://example.com", entries[0].URL)
	}
	if entries[1].URL != "http://test.com:8080/path" {
		t.Errorf("entry[1].URL = %q, want http://test.com:8080/path", entries[1].URL)
	}
}

// TestParseReader_RejectedStats tests that rejected count and samples are tracked.
func TestParseReader_RejectedStats(t *testing.T) {
	input := `# comment
invalid_
localhost
valid.com
`
	reader := strings.NewReader(input)
	_, stats, err := ParseReader(reader)
	if err != nil {
		t.Fatalf("ParseReader error: %v", err)
	}

	// Rejected = skipped (comment, localhost) + invalid (invalid_) = 3
	if stats.Rejected != 3 {
		t.Errorf("stats.Rejected = %d, want 3", stats.Rejected)
	}
	if stats.Skipped != 2 {
		t.Errorf("stats.Skipped = %d, want 2", stats.Skipped)
	}
	if stats.Invalid != 1 {
		t.Errorf("stats.Invalid = %d, want 1", stats.Invalid)
	}
	if len(stats.RejectedSamples) != 3 {
		t.Errorf("stats.RejectedSamples = %d, want 3", len(stats.RejectedSamples))
	}
	// Check samples contain the rejected lines
	found := 0
	for _, sample := range stats.RejectedSamples {
		if strings.HasPrefix(sample, "#") || sample == "invalid_" || sample == "localhost" {
			found++
		}
	}
	if found != 3 {
		t.Errorf("RejectedSamples should contain all 3 rejected lines, got %d", found)
	}
}
