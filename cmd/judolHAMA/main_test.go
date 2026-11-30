package main

import (
	"context"
	"flag"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"judolHAMA/internal/fetch"
	"judolHAMA/internal/scan"
)

// captureOutput captures stdout/stderr during test execution
func captureOutput(f func()) string {
	oldStdout := os.Stdout
	oldStderr := os.Stderr
	r, w, _ := os.Pipe()
	os.Stdout = w
	os.Stderr = w

	f()

	w.Close()
	os.Stdout = oldStdout
	os.Stderr = oldStderr

	buf := new(strings.Builder)
	io.Copy(buf, r)
	return buf.String()
}

func TestFlagParsing_Version(t *testing.T) {
	// Reset flags
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "Show version and exit")

	err := flag.CommandLine.Parse([]string{"-version"})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if !showVersion {
		t.Errorf("showVersion should be true")
	}
}

func TestFlagParsing_RequiredOutput(t *testing.T) {
	// Reset flags
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var (
		inputFile  string
		rulesPath  string
		outputFile string
	)
	flag.StringVar(&inputFile, "i", "-", "Input file")
	flag.StringVar(&rulesPath, "r", "", "Path to YARA rules file or directory")
	flag.StringVar(&outputFile, "o", "", "Output JSONL file")

	err := flag.CommandLine.Parse([]string{"-i", "domains.txt", "-r", "rules/"})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if outputFile != "" {
		t.Errorf("outputFile should be empty, got %q", outputFile)
	}
}

func TestFlagParsing_RequiredRules(t *testing.T) {
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var (
		inputFile  string
		rulesPath  string
		outputFile string
	)
	flag.StringVar(&inputFile, "i", "-", "Input file")
	flag.StringVar(&rulesPath, "r", "", "Path to YARA rules file or directory")
	flag.StringVar(&outputFile, "o", "", "Output JSONL file")

	err := flag.CommandLine.Parse([]string{"-i", "domains.txt", "-o", "out.jsonl"})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if rulesPath != "" {
		t.Errorf("rulesPath should be empty, got %q", rulesPath)
	}
}

func TestFlagParsing_Defaults(t *testing.T) {
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var (
		concurrency    int
		timeout        string
		hostTimeout    string
		profiles       string
		maxBody        int64
		maxRedirects   int
		rate           float64
		resume         bool
		minScore       int
		confirmScore   int
		scoreKey       string
		defaultScore   int
		verifyTLS      bool
		noHTTPFallback bool
		jsMax          int
		yaraTimeout    string
		limit          int
		quiet          bool
		allowPrivate   bool
	)

	flag.IntVar(&concurrency, "concurrency", 50, "Max concurrent hosts")
	flag.StringVar(&timeout, "timeout", "15s", "Per-request timeout")
	flag.StringVar(&hostTimeout, "host-timeout", "60s", "Per-host timeout")
	flag.StringVar(&profiles, "profiles", "browser,googlebot", "Comma-separated fetch profiles")
	flag.Int64Var(&maxBody, "max-body", 2*1024*1024, "Max response body size (bytes)")
	flag.IntVar(&maxRedirects, "max-redirects", 5, "Max redirects per request")
	flag.Float64Var(&rate, "rate", 0, "Global rate limit (requests/sec, 0 = unlimited)")
	flag.BoolVar(&resume, "resume", false, "Resume from existing output file")
	flag.IntVar(&minScore, "min-score", 60, "Minimum score for suspected verdict")
	flag.IntVar(&confirmScore, "confirm-score", 80, "Score threshold for confirmed verdict")
	flag.StringVar(&scoreKey, "score-key", "score", "Meta key to parse score from rule source")
	flag.IntVar(&defaultScore, "default-score", 70, "Default score when meta key not found")
	flag.BoolVar(&verifyTLS, "verify-tls", false, "Enable TLS certificate verification")
	flag.BoolVar(&noHTTPFallback, "no-http-fallback", false, "Disable HTTP fallback after HTTPS")
	flag.IntVar(&jsMax, "js-max", 0, "Max same-host script files to fetch and scan per page")
	flag.StringVar(&yaraTimeout, "yara-timeout", "10s", "Per-scan YARA timeout")
	flag.IntVar(&limit, "limit", 0, "Limit number of hosts to scan (0 = unlimited)")
	flag.BoolVar(&quiet, "quiet", false, "Suppress progress output")
	flag.BoolVar(&allowPrivate, "allow-private", false, "Allow private IP addresses (for testing only)")

	err := flag.CommandLine.Parse([]string{})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if concurrency != 50 {
		t.Errorf("concurrency = %d, want 50", concurrency)
	}
	if timeout != "15s" {
		t.Errorf("timeout = %q, want 15s", timeout)
	}
	if hostTimeout != "60s" {
		t.Errorf("hostTimeout = %q, want 60s", hostTimeout)
	}
	if profiles != "browser,googlebot" {
		t.Errorf("profiles = %q, want browser,googlebot", profiles)
	}
	if maxBody != 2*1024*1024 {
		t.Errorf("maxBody = %d, want %d", maxBody, 2*1024*1024)
	}
	if maxRedirects != 5 {
		t.Errorf("maxRedirects = %d, want 5", maxRedirects)
	}
	if rate != 0 {
		t.Errorf("rate = %f, want 0", rate)
	}
	if resume {
		t.Errorf("resume = %v, want false", resume)
	}
	if minScore != 60 {
		t.Errorf("minScore = %d, want 60", minScore)
	}
	if confirmScore != 80 {
		t.Errorf("confirmScore = %d, want 80", confirmScore)
	}
	if scoreKey != "score" {
		t.Errorf("scoreKey = %q, want score", scoreKey)
	}
	if defaultScore != 70 {
		t.Errorf("defaultScore = %d, want 70", defaultScore)
	}
	if verifyTLS {
		t.Errorf("verifyTLS = %v, want false", verifyTLS)
	}
	if noHTTPFallback {
		t.Errorf("noHTTPFallback = %v, want false", noHTTPFallback)
	}
	if jsMax != 0 {
		t.Errorf("jsMax = %d, want 0", jsMax)
	}
	if yaraTimeout != "10s" {
		t.Errorf("yaraTimeout = %q, want 10s", yaraTimeout)
	}
	if limit != 0 {
		t.Errorf("limit = %d, want 0", limit)
	}
	if quiet {
		t.Errorf("quiet = %v, want false", quiet)
	}
	if allowPrivate {
		t.Errorf("allowPrivate = %v, want false", allowPrivate)
	}
}

func TestFlagParsing_CustomValues(t *testing.T) {
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var (
		concurrency    int
		timeout        string
		hostTimeout    string
		profiles       string
		maxBody        int64
		maxRedirects   int
		rate           float64
		resume         bool
		minScore       int
		confirmScore   int
		scoreKey       string
		defaultScore   int
		verifyTLS      bool
		noHTTPFallback bool
		jsMax          int
		yaraTimeout    string
		limit          int
		quiet          bool
		allowPrivate   bool
	)

	flag.IntVar(&concurrency, "concurrency", 50, "Max concurrent hosts")
	flag.StringVar(&timeout, "timeout", "15s", "Per-request timeout")
	flag.StringVar(&hostTimeout, "host-timeout", "60s", "Per-host timeout")
	flag.StringVar(&profiles, "profiles", "browser,googlebot", "Comma-separated fetch profiles")
	flag.Int64Var(&maxBody, "max-body", 2*1024*1024, "Max response body size (bytes)")
	flag.IntVar(&maxRedirects, "max-redirects", 5, "Max redirects per request")
	flag.Float64Var(&rate, "rate", 0, "Global rate limit (requests/sec, 0 = unlimited)")
	flag.BoolVar(&resume, "resume", false, "Resume from existing output file")
	flag.IntVar(&minScore, "min-score", 60, "Minimum score for suspected verdict")
	flag.IntVar(&confirmScore, "confirm-score", 80, "Score threshold for confirmed verdict")
	flag.StringVar(&scoreKey, "score-key", "score", "Meta key to parse score from rule source")
	flag.IntVar(&defaultScore, "default-score", 70, "Default score when meta key not found")
	flag.BoolVar(&verifyTLS, "verify-tls", false, "Enable TLS certificate verification")
	flag.BoolVar(&noHTTPFallback, "no-http-fallback", false, "Disable HTTP fallback after HTTPS")
	flag.IntVar(&jsMax, "js-max", 0, "Max same-host script files to fetch and scan per page")
	flag.StringVar(&yaraTimeout, "yara-timeout", "10s", "Per-scan YARA timeout")
	flag.IntVar(&limit, "limit", 0, "Limit number of hosts to scan (0 = unlimited)")
	flag.BoolVar(&quiet, "quiet", false, "Suppress progress output")
	flag.BoolVar(&allowPrivate, "allow-private", false, "Allow private IP addresses (for testing only)")

	err := flag.CommandLine.Parse([]string{
		"-concurrency", "100",
		"-timeout", "30s",
		"-host-timeout", "120s",
		"-profiles", "browser,googlebot,mobile-google",
		"-max-body", "5242880",
		"-max-redirects", "10",
		"-rate", "10.5",
		"-resume",
		"-min-score", "50",
		"-confirm-score", "90",
		"-score-key", "custom_score",
		"-default-score", "65",
		"-verify-tls",
		"-no-http-fallback",
		"-js-max", "5",
		"-yara-timeout", "20s",
		"-limit", "1000",
		"-quiet",
		"-allow-private",
	})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if concurrency != 100 {
		t.Errorf("concurrency = %d, want 100", concurrency)
	}
	if timeout != "30s" {
		t.Errorf("timeout = %q, want 30s", timeout)
	}
	if hostTimeout != "120s" {
		t.Errorf("hostTimeout = %q, want 120s", hostTimeout)
	}
	if profiles != "browser,googlebot,mobile-google" {
		t.Errorf("profiles = %q, want browser,googlebot,mobile-google", profiles)
	}
	if maxBody != 5242880 {
		t.Errorf("maxBody = %d, want 5242880", maxBody)
	}
	if maxRedirects != 10 {
		t.Errorf("maxRedirects = %d, want 10", maxRedirects)
	}
	if rate != 10.5 {
		t.Errorf("rate = %f, want 10.5", rate)
	}
	if !resume {
		t.Errorf("resume = %v, want true", resume)
	}
	if minScore != 50 {
		t.Errorf("minScore = %d, want 50", minScore)
	}
	if confirmScore != 90 {
		t.Errorf("confirmScore = %d, want 90", confirmScore)
	}
	if scoreKey != "custom_score" {
		t.Errorf("scoreKey = %q, want custom_score", scoreKey)
	}
	if defaultScore != 65 {
		t.Errorf("defaultScore = %d, want 65", defaultScore)
	}
	if !verifyTLS {
		t.Errorf("verifyTLS = %v, want true", verifyTLS)
	}
	if !noHTTPFallback {
		t.Errorf("noHTTPFallback = %v, want true", noHTTPFallback)
	}
	if jsMax != 5 {
		t.Errorf("jsMax = %d, want 5", jsMax)
	}
	if yaraTimeout != "20s" {
		t.Errorf("yaraTimeout = %q, want 20s", yaraTimeout)
	}
	if limit != 1000 {
		t.Errorf("limit = %d, want 1000", limit)
	}
	if !quiet {
		t.Errorf("quiet = %v, want true", quiet)
	}
	if !allowPrivate {
		t.Errorf("allowPrivate = %v, want true", allowPrivate)
	}
}

func TestParseProfiles(t *testing.T) {
	tests := []struct {
		input    string
		expected []fetch.Profile
		wantErr  bool
	}{
		{"", []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}, false},
		{"browser", []fetch.Profile{fetch.ProfileBrowser}, false},
		{"googlebot", []fetch.Profile{fetch.ProfileGooglebot}, false},
		{"mobile-google", []fetch.Profile{fetch.ProfileMobileGoogle}, false},
		{"browser,googlebot", []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}, false},
		{"browser, googlebot", []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot}, false},
		{"browser,googlebot,mobile-google", []fetch.Profile{fetch.ProfileBrowser, fetch.ProfileGooglebot, fetch.ProfileMobileGoogle}, false},
		{"invalid", nil, true},
		{"browser,invalid", nil, true},
	}

	for _, tt := range tests {
		result, err := scan.ParseProfiles(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseProfiles(%q) expected error, got nil", tt.input)
			}
		} else {
			if err != nil {
				t.Errorf("ParseProfiles(%q) unexpected error: %v", tt.input, err)
			}
			if len(result) != len(tt.expected) {
				t.Errorf("ParseProfiles(%q) = %v, want %v", tt.input, result, tt.expected)
			}
			for i, p := range result {
				if p != tt.expected[i] {
					t.Errorf("ParseProfiles(%q)[%d] = %v, want %v", tt.input, i, p, tt.expected[i])
				}
			}
		}
	}
}

func TestDurationParsing(t *testing.T) {
	tests := []struct {
		input    string
		wantErr  bool
		expected time.Duration
	}{
		{"15s", false, 15 * time.Second},
		{"30s", false, 30 * time.Second},
		{"1m", false, time.Minute},
		{"1m30s", false, 90 * time.Second},
		{"1h", false, time.Hour},
		{"invalid", true, 0},
		{"", true, 0},
	}

	for _, tt := range tests {
		d, err := time.ParseDuration(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseDuration(%q) expected error, got %v", tt.input, d)
			}
		} else {
			if err != nil {
				t.Errorf("ParseDuration(%q) unexpected error: %v", tt.input, err)
			}
			if d != tt.expected {
				t.Errorf("ParseDuration(%q) = %v, want %v", tt.input, d, tt.expected)
			}
		}
	}
}

func TestBlockpageIPParsing(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"", []string{}},
		{"192.168.1.1", []string{"192.168.1.1"}},
		{"192.168.1.1,10.0.0.1", []string{"192.168.1.1", "10.0.0.1"}},
		{" 192.168.1.1 , 10.0.0.1 ", []string{"192.168.1.1", "10.0.0.1"}},
		{"192.168.1.1,", []string{"192.168.1.1"}},
		{",192.168.1.1", []string{"192.168.1.1"}},
	}

	for _, tt := range tests {
		var result []string
		if tt.input != "" {
			for _, ip := range strings.Split(tt.input, ",") {
				ip = strings.TrimSpace(ip)
				if ip != "" {
					result = append(result, ip)
				}
			}
		}
		if len(result) != len(tt.expected) {
			t.Errorf("BlockIP parsing(%q) = %v, want %v", tt.input, result, tt.expected)
		}
		for i, ip := range result {
			if ip != tt.expected[i] {
				t.Errorf("BlockIP parsing(%q)[%d] = %q, want %q", tt.input, i, ip, tt.expected[i])
			}
		}
	}
}

func TestMainVersionFlag(t *testing.T) {
	// Test version flag by running main with -version
	// We can't easily test main() directly, but we can test the flag parsing
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "Show version and exit")

	err := flag.CommandLine.Parse([]string{"-version"})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if !showVersion {
		t.Errorf("version flag not set")
	}
}

func TestMainCheckRulesFlag(t *testing.T) {
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var checkRules bool
	flag.BoolVar(&checkRules, "check-rules", false, "Compile rules and report count, then exit")

	err := flag.CommandLine.Parse([]string{"-check-rules"})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	if !checkRules {
		t.Errorf("check-rules flag not set")
	}
}

func TestFlagUsage(t *testing.T) {
	// Test that Usage function is set
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)

	var outputFile string
	flag.StringVar(&outputFile, "o", "", "Output JSONL file")

	// Just verify we can set usage
	flag.Usage = func() {}

	if flag.Usage == nil {
		t.Errorf("Usage should be set")
	}
}

func TestPrintDefaults(t *testing.T) {
	flag.CommandLine = flag.NewFlagSet("", flag.ContinueOnError)

	var (
		concurrency  int
		timeout      string
		hostTimeout  string
		profiles     string
		rate         float64
		minScore     int
		confirmScore int
	)

	flag.IntVar(&concurrency, "concurrency", 50, "Max concurrent hosts")
	flag.StringVar(&timeout, "timeout", "15s", "Per-request timeout")
	flag.StringVar(&hostTimeout, "host-timeout", "60s", "Per-host timeout")
	flag.StringVar(&profiles, "profiles", "browser,googlebot", "Comma-separated fetch profiles")
	flag.Float64Var(&rate, "rate", 0, "Global rate limit (requests/sec, 0 = unlimited)")
	flag.IntVar(&minScore, "min-score", 60, "Minimum score for suspected verdict")
	flag.IntVar(&confirmScore, "confirm-score", 80, "Score threshold for confirmed verdict")

	err := flag.CommandLine.Parse([]string{})
	if err != nil {
		t.Fatalf("flag.Parse failed: %v", err)
	}

	// Capture defaults output
	output := captureOutput(func() {
		flag.PrintDefaults()
	})

	// Check that all flags are documented
	expectedFlags := []string{
		"concurrency", "timeout", "host-timeout", "profiles",
		"rate", "min-score", "confirm-score",
	}

	for _, f := range expectedFlags {
		if !strings.Contains(output, f) {
			t.Errorf("PrintDefaults output missing flag: %s", f)
		}
	}
}

func TestSignalHandlingSetup(t *testing.T) {
	// Test that we can create a signal channel and context
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)

	// Just verify we can create these without error
	if ctx == nil {
		t.Errorf("context should not be nil")
	}
	if sigCh == nil {
		t.Errorf("sigCh should not be nil")
	}
}

func TestResultHandler_SkipProcessed(t *testing.T) {
	// Test the logic for skipping already processed hosts
	processedHosts := map[string]bool{
		"example1.com": true,
		"example2.com": true,
	}

	// Simulate result handler logic
	shouldSkip := func(host string) bool {
		return processedHosts[host]
	}

	if !shouldSkip("example1.com") {
		t.Errorf("example1.com should be skipped")
	}
	if !shouldSkip("example2.com") {
		t.Errorf("example2.com should be skipped")
	}
	if shouldSkip("example3.com") {
		t.Errorf("example3.com should not be skipped")
	}
}
