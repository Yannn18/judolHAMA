package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"time"

	"judolHAMA/internal/archive"
	"judolHAMA/internal/engine"
	"judolHAMA/internal/input"
	"judolHAMA/internal/output"
	"judolHAMA/internal/page"
	"judolHAMA/internal/rules"
	"judolHAMA/internal/scan"
)

const version = "0.1.0"

func main() {
	var (
		inputFile      string
		rulesPath      string
		outputFile     string
		csvFile        string
		concurrency    int
		timeout        string
		hostTimeout    string
		profiles       string
		maxBody        int64
		maxRedirects   int
		rate           float64
		resume         bool
		evidenceDir    string
		minScore       int
		confirmScore   int
		scoreKey       string
		defaultScore   int
		verifyTLS      bool
		noHTTPFallback bool
		blockpageIP    string
		markersFile    string
		jsMax          int
		yaraTimeout    string
		checkRules     bool
		limit          int
		quiet          bool
		debugFetch     bool
		showVersion    bool
		allowPrivate   bool
		archiveFB      bool
		archiveTimeout string
	)

	flag.StringVar(&inputFile, "i", "-", "Input file (use - for stdin)")
	flag.StringVar(&rulesPath, "r", "", "Path to YARA rules file or directory (required unless --check-rules)")
	flag.StringVar(&outputFile, "o", "", "Output JSONL file (required)")
	flag.StringVar(&csvFile, "csv", "", "Optional CSV output file")
	flag.IntVar(&concurrency, "concurrency", 50, "Max concurrent hosts")
	flag.StringVar(&timeout, "timeout", "15s", "Per-request timeout")
	flag.StringVar(&hostTimeout, "host-timeout", "60s", "Per-host timeout")
	flag.StringVar(&profiles, "profiles", "browser,googlebot", "Comma-separated fetch profiles")
	flag.Int64Var(&maxBody, "max-body", 2*1024*1024, "Max response body size (bytes)")
	flag.IntVar(&maxRedirects, "max-redirects", 5, "Max redirects per request")
	flag.Float64Var(&rate, "rate", 0, "Global rate limit (requests/sec, 0 = unlimited)")
	flag.BoolVar(&resume, "resume", false, "Resume from existing output file")
	flag.StringVar(&evidenceDir, "evidence-dir", "", "Directory to save evidence bodies for confirmed/suspected")
	flag.IntVar(&minScore, "min-score", 60, "Minimum score for suspected verdict")
	flag.IntVar(&confirmScore, "confirm-score", 80, "Score threshold for confirmed verdict")
	flag.StringVar(&scoreKey, "score-key", "score", "Meta key to parse score from rule source")
	flag.IntVar(&defaultScore, "default-score", 70, "Default score when meta key not found")
	flag.BoolVar(&verifyTLS, "verify-tls", false, "Enable TLS certificate verification")
	flag.BoolVar(&noHTTPFallback, "no-http-fallback", false, "Disable HTTP fallback after HTTPS")
	flag.StringVar(&blockpageIP, "blockpage-ip", "", "Comma-separated block page IP addresses to refuse")
	flag.StringVar(&markersFile, "markers", "", "File with custom markers for block/parked/challenge pages")
	flag.IntVar(&jsMax, "js-max", 0, "Max same-host script files to fetch and scan per page")
	flag.StringVar(&yaraTimeout, "yara-timeout", "10s", "Per-scan YARA timeout")
	flag.BoolVar(&checkRules, "check-rules", false, "Compile rules and report count, then exit")
	flag.IntVar(&limit, "limit", 0, "Limit number of hosts to scan (0 = unlimited)")
	flag.BoolVar(&quiet, "quiet", false, "Suppress progress output")
	flag.BoolVar(&debugFetch, "debug-fetch", false, "Print per-profile fetch status/size/final URL")
	flag.BoolVar(&showVersion, "version", false, "Show version and exit")
	flag.BoolVar(&allowPrivate, "allow-private", false, "Allow private IP addresses (for testing only)")
	flag.BoolVar(&archiveFB, "archive-fallback", false, "Check the latest Wayback snapshot for unreachable hosts (verdict confirmed_archive)")
	flag.StringVar(&archiveTimeout, "archive-timeout", "15s", "Per-request timeout for Wayback archive lookups")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags]\n", os.Args[0])
		fmt.Fprintf(flag.CommandLine.Output(), "\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(flag.CommandLine.Output(), "\nExample:\n  %s -i domains.txt -r rules/ -o results.jsonl\n", os.Args[0])
	}

	flag.Parse()

	if showVersion {
		fmt.Printf("judolHAMA %s\n", version)
		os.Exit(0)
	}

	if outputFile == "" && !checkRules {
		fmt.Fprintln(os.Stderr, "error: -o output file is required")
		flag.Usage()
		os.Exit(2)
	}

	if rulesPath == "" && !checkRules {
		fmt.Fprintln(os.Stderr, "error: -r rules path is required")
		flag.Usage()
		os.Exit(2)
	}

	// Parse durations
	_, err := time.ParseDuration(timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid timeout: %v\n", err)
		os.Exit(2)
	}

	hostTimeoutDur, err := time.ParseDuration(hostTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid host-timeout: %v\n", err)
		os.Exit(2)
	}

	yaraTimeoutDur, err := time.ParseDuration(yaraTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid yara-timeout: %v\n", err)
		os.Exit(2)
	}

	archiveTimeoutDur, err := time.ParseDuration(archiveTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid archive-timeout: %v\n", err)
		os.Exit(2)
	}

	// Parse profiles
	profileList, err := scan.ParseProfiles(profiles)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	// Parse blockpage IPs
	var blockIPs []string
	if blockpageIP != "" {
		for _, ip := range strings.Split(blockpageIP, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				blockIPs = append(blockIPs, ip)
			}
		}
	}

	// Load markers
	var markers *page.MarkerSet
	if markersFile != "" {
		ms, err := page.LoadMarkerSet(markersFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading markers: %v\n", err)
			os.Exit(2)
		}
		markers = ms
	} else {
		markers = page.DefaultMarkerSet()
	}

	// Load rules
	ruleSet, err := rules.Load([]string{rulesPath})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading rules: %v\n", err)
		os.Exit(2)
	}

	// Optional Wayback fallback for unreachable hosts.
	var archiveFetcher archive.Fetcher
	if archiveFB {
		archiveFetcher = archive.NewClient(archive.Config{
			Timeout: archiveTimeoutDur,
			MaxBody: maxBody,
		})
	}

	// Check rules mode
	if checkRules {
		// Convert rules.Family map to string map for output
		rulesByFamily := make(map[string]int)
		for fam, count := range ruleSet.CountByFamily() {
			rulesByFamily[string(fam)] = count
		}

		checkOutput := output.NewCheckRulesOutput(
			ruleSet.Count(),
			rulesByFamily,
			len(ruleSet.SourceFiles),
			scoreKey,
			defaultScore,
		)
		jsonOutput, err := output.WriteCheckRules(checkOutput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(jsonOutput)
		os.Exit(0)
	}

	// Create engine
	eng, err := engine.New([]string{rulesPath})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error creating engine: %v\n", err)
		os.Exit(2)
	}
	defer eng.Close()

	// Create fetcher
	fetcherConfig := scan.ScanConfig{
		MaxBody:        maxBody,
		MaxRedirects:   maxRedirects,
		HostTimeout:    hostTimeoutDur,
		RateLimit:      rate,
		Profiles:       profileList,
		AllowPrivate:   allowPrivate,
		BlockIPs:       blockIPs,
		VerifyTLS:      verifyTLS,
		NoHTTPFallback: noHTTPFallback,
	}
	fetcher := scan.NewFetcherFromConfig(fetcherConfig)

	// Parse input
	entries, stats, err := input.ParseFile(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing input: %v\n", err)
		os.Exit(2)
	}

	if !quiet {
		fmt.Fprintf(os.Stderr, "Input: lines=%d unique=%d skipped=%d invalid=%d duplicates=%d rejected=%d\n",
			stats.Lines, stats.Unique, stats.Skipped, stats.Invalid, stats.Duplicates, stats.Rejected)
		if stats.Rejected > 0 && len(stats.RejectedSamples) > 0 {
			fmt.Fprintf(os.Stderr, "Rejected samples: %s\n", strings.Join(stats.RejectedSamples, ", "))
		}
	}

	if len(entries) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no valid hosts to scan")
		os.Exit(0)
	}

	// Setup context with signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "\nInterrupted, shutting down...")
		cancel()
	}()

	// Setup output writer - use JSONLWriter and CSVWriter
	jsonlWriter, err := output.NewJSONLWriter(outputFile, resume)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error creating JSONL writer: %v\n", err)
		os.Exit(2)
	}
	defer jsonlWriter.Close()

	var csvWriter *output.CSVWriter
	if csvFile != "" {
		csvWriter, err = output.NewCSVWriter(csvFile, resume)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating CSV writer: %v\n", err)
			os.Exit(2)
		}
		defer csvWriter.Close()
	}

	// For resume, get already processed keys and filter entries BEFORE dispatching to worker pool
	var processedKeys map[string]bool
	if resume {
		processedKeys, err = output.ResumeReader(outputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading resume file: %v\n", err)
			os.Exit(2)
		}
		if !quiet && len(processedKeys) > 0 {
			fmt.Fprintf(os.Stderr, "Resuming: %d entries already processed\n", len(processedKeys))
		}

		// Filter out already processed entries BEFORE dispatching to worker pool
		// This avoids wasting resources fetching/scanning already-done entries
		// Uses scan.FilterProcessed which matches on entry.Key (full URL for explicit targets)
		filteredEntries, skipped := scan.FilterProcessed(entries, processedKeys)
		if skipped > 0 {
			if !quiet {
				fmt.Fprintf(os.Stderr, "Skipping %d already processed entries\n", skipped)
			}
			entries = filteredEntries
		}
	}

	// Progress tracking
	var scanned int64
	total := len(entries)
	startTime := time.Now()

	// Result handler (no resume filtering needed - already done before scan.Run)
	resultHandler := func(result *scan.Result) error {
		if result == nil || result.Verdict == nil {
			return nil
		}

		// Write JSONL
		if err := jsonlWriter.Write(result.Verdict); err != nil {
			return err
		}

		// Write CSV if enabled
		if csvWriter != nil {
			if err := csvWriter.Write(result.Verdict); err != nil {
				return err
			}
		}

		// Print progress if not quiet
		if !quiet {
			current := atomic.AddInt64(&scanned, 1)
			elapsed := time.Since(startTime)
			rate := float64(current) / elapsed.Seconds()
			fmt.Fprintf(os.Stderr, "\r[%d/%d] %s: %s (%.1f hosts/s)",
				current, total, result.Host, result.Verdict.State, rate)
		}

		return nil
	}

	// Run scan
	scanConfig := scan.ScanConfig{
		Concurrency:    concurrency,
		HostTimeout:    hostTimeoutDur,
		YARATimeout:    yaraTimeoutDur,
		MaxBody:        maxBody,
		MaxRedirects:   maxRedirects,
		RateLimit:      rate,
		Profiles:       profileList,
		AllowPrivate:   allowPrivate,
		BlockIPs:       blockIPs,
		VerifyTLS:      verifyTLS,
		NoHTTPFallback: noHTTPFallback,
		Markers:        markers,
		MinScore:       minScore,
		ConfirmScore:   confirmScore,
		ScoreKey:       scoreKey,
		DefaultScore:   defaultScore,
		JSMux:          jsMax,
		EvidenceDir:    evidenceDir,
		Limit:          limit,
		Quiet:          quiet,
		DebugFetch:     debugFetch,
		Archive:        archiveFetcher,
		Progress: func(scanned, total int) {
			// Progress callback if needed
		},
		ResultHandler: resultHandler,
	}

	if err := scan.Run(ctx, entries, fetcher, eng, ruleSet, scanConfig); err != nil {
		if err != context.Canceled && err != context.DeadlineExceeded {
			fmt.Fprintf(os.Stderr, "\nerror during scan: %v\n", err)
			os.Exit(1)
		}
	}

	if !quiet {
		fmt.Fprintln(os.Stderr) // New line after progress
		fmt.Fprintf(os.Stderr, "Done: scanned %d hosts in %v\n", atomic.LoadInt64(&scanned), time.Since(startTime).Round(time.Second))
	}
}
