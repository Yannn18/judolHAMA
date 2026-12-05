package output

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"judolHAMA/internal/fetch"
	"judolHAMA/internal/verdict"
)

// SaveEvidence saves the response body as evidence for confirmed/suspected hosts.
// Returns the path to the saved evidence file, or empty string on failure.
// Evidence files are named as: {host}_{sha256}_{profile}.body
func SaveEvidence(evidenceDir, host string, result *fetch.FetchResult) string {
	if evidenceDir == "" || result == nil || result.Body == "" {
		return ""
	}

	// Create evidence directory if it doesn't exist
	if err := os.MkdirAll(evidenceDir, 0755); err != nil {
		return ""
	}

	// Generate SHA256 of the body for uniqueness
	hash := sha256.Sum256([]byte(result.Body))
	hashStr := hex.EncodeToString(hash[:])[:16] // Use first 16 chars

	// Sanitize host for filename
	safeHost := sanitizeFilename(host)

	// Create filename: host_hash_profile.body
	profile := "default"
	if result.Profile != "" {
		profile = sanitizeFilename(string(result.Profile))
	}

	filename := fmt.Sprintf("%s_%s_%s.body", safeHost, hashStr, profile)
	filepath := filepath.Join(evidenceDir, filename)

	// Write the body to file
	if err := os.WriteFile(filepath, []byte(result.Body), 0644); err != nil {
		return ""
	}

	return filepath
}

// sanitizeFilename replaces characters that are not safe for filenames.
func sanitizeFilename(s string) string {
	// Replace problematic characters
	replacer := strings.NewReplacer(
		"/", "_",
		"\\", "_",
		":", "_",
		"*", "_",
		"?", "_",
		"\"", "_",
		"<", "_",
		">", "_",
		"|", "_",
		" ", "_",
		".", "_",
	)
	return replacer.Replace(s)
}

// JSONLWriter writes verdicts as JSON Lines.
type JSONLWriter struct {
	file *os.File
}

// NewJSONLWriter creates a new JSONLWriter for the given file path.
// If the file exists and resume is true, it will be opened in append mode.
func NewJSONLWriter(path string, resume bool) (*JSONLWriter, error) {
	var file *os.File
	var err error
	if resume {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	} else {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	}
	if err != nil {
		return nil, err
	}
	return &JSONLWriter{file: file}, nil
}

// Write writes a verdict as a JSONL line.
func (w *JSONLWriter) Write(v *verdict.Verdict) error {
	if w.file == nil {
		return fmt.Errorf("writer closed")
	}

	// Create a JSON-serializable struct
	output := JSONLVerdict{
		Key:               v.Key, // Use input entry key (full URL for explicit targets)
		Host:              v.Host,
		URL:               v.FetchURL,
		State:             string(v.State),
		Score:             v.Score,
		MaxScore:          v.MaxScore,
		NeedsReview:       v.State == verdict.StateSuspected,
		Cloaking:          v.Cloaking,
		RedirectedOffsite: false, // Would need additional logic
		FinalHost:         v.Host,
		Title:             "", // Would need to be passed from page analysis
		ScannedAt:         v.Timestamp,
		DurationMs:        0, // Would need to be tracked
		Rules:             convertMatches(v.Matches),
		Reason:            v.Reason, // Use the new Reason field
		Warnings:          nil,
		EvidencePath:      v.Evidence,
		// Observability fields
		HTTPStatus:  v.HTTPStatus,
		BodySize:    v.BodySize,
		ContentType: v.ContentType,
		FinalURL:    v.FinalURL,
		HopCount:    v.HopCount,
		// Blocked/Challenge observability
		Marker:     v.Marker,
		BodySHA256: v.BodySHA256,
		// Archive fallback evidence
		ArchiveSnapshot: v.ArchiveSnapshot,
		ArchiveURL:      v.ArchiveURL,
	}

	data, err := json.Marshal(output)
	if err != nil {
		return err
	}

	_, err = w.file.Write(append(data, '\n'))
	return err
}

// JSONLVerdict represents the JSONL output format per PRD section 6.
type JSONLVerdict struct {
	Key               string           `json:"key"`
	Input             string           `json:"input,omitempty"`
	Host              string           `json:"host"`
	URL               string           `json:"url"`
	State             string           `json:"state"`
	Score             int              `json:"score"`
	MaxScore          int              `json:"max_score,omitempty"`
	Band              string           `json:"band,omitempty"`
	NeedsReview       bool             `json:"needs_review,omitempty"`
	Cloaking          bool             `json:"cloaking,omitempty"`
	Rules             []JSONLRuleMatch `json:"rules,omitempty"`
	Reason            string           `json:"reason,omitempty"`
	FinalHost         string           `json:"final_host,omitempty"`
	RedirectedOffsite bool             `json:"redirected_offsite,omitempty"`
	Title             string           `json:"title,omitempty"`
	ScannedAt         string           `json:"scanned_at,omitempty"`
	DurationMs        int64            `json:"duration_ms,omitempty"`
	Warnings          []string         `json:"warnings,omitempty"`
	EvidencePath      string           `json:"evidence_path,omitempty"`

	// Observability fields
	HTTPStatus  int    `json:"http_status,omitempty"`
	BodySize    int    `json:"body_size,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	FinalURL    string `json:"final_url,omitempty"`
	HopCount    int    `json:"hop_count,omitempty"`

	// Blocked/Challenge observability
	Marker     string `json:"marker,omitempty"`      // heuristic pattern that triggered blocked/challenge
	BodySHA256 string `json:"body_sha256,omitempty"` // SHA256 of response body for forensic correlation

	// Archive fallback evidence (state confirmed_archive)
	ArchiveSnapshot string `json:"archive_snapshot,omitempty"` // Wayback snapshot timestamp (RFC3339 UTC)
	ArchiveURL      string `json:"archive_url,omitempty"`      // raw Wayback snapshot URL
}

// JSONLRuleMatch represents a rule match in JSONL output.
type JSONLRuleMatch struct {
	Rule      string `json:"rule"`
	Score     int    `json:"score"`
	Family    string `json:"family"`
	Source    string `json:"source"`
	PatternID string `json:"pattern_id,omitempty"`
	Profile   string `json:"profile,omitempty"`
}

// convertMatches converts engine matches to JSONL format.
func convertMatches(matches []verdict.MatchInfo) []JSONLRuleMatch {
	result := make([]JSONLRuleMatch, 0, len(matches))
	for _, m := range matches {
		result = append(result, JSONLRuleMatch{
			Rule:      m.Rule,
			Score:     m.Score,
			Family:    m.Family,
			Source:    m.Profile, // Using profile as source for now
			PatternID: m.PatternID,
			Profile:   m.Profile,
		})
	}
	return result
}

// Close closes the writer.
func (w *JSONLWriter) Close() error {
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}

// CSVWriter writes verdicts as CSV.
type CSVWriter struct {
	file   *os.File
	header bool
}

// NewCSVWriter creates a new CSVWriter for the given file path.
func NewCSVWriter(path string, resume bool) (*CSVWriter, error) {
	var file *os.File
	var err error
	if resume {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	} else {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	}
	if err != nil {
		return nil, err
	}
	w := &CSVWriter{file: file, header: resume} // header already written if !resume
	if !resume {
		// Write header
		_, err = file.WriteString("host,state,score,max_score,url,final_host,redirected_offsite,cloaking,title,scanned_at,evidence_path\n")
		if err != nil {
			file.Close()
			return nil, err
		}
	}
	return w, nil
}

// Write writes a verdict as a CSV line.
func (w *CSVWriter) Write(v *verdict.Verdict) error {
	if w.file == nil {
		return fmt.Errorf("writer closed")
	}

	// Write header if not written yet
	if w.header {
		_, err := w.file.WriteString("host,state,score,max_score,url,final_host,redirected_offsite,cloaking,title,scanned_at,evidence_path\n")
		if err != nil {
			return err
		}
		w.header = false
	}

	// Escape CSV fields
	host := escapeCSV(v.Host)
	state := escapeCSV(string(v.State))
	url := escapeCSV(v.FetchURL)
	finalHost := escapeCSV(v.Host) // placeholder
	title := escapeCSV("")         // placeholder
	scannedAt := escapeCSV(v.Timestamp)
	evidence := escapeCSV(v.Evidence)

	line := fmt.Sprintf("%s,%s,%d,%d,%s,%s,false,%v,%s,%s,%s\n",
		host, state, v.Score, v.MaxScore, url, finalHost, v.Cloaking, title, scannedAt, evidence)

	_, err := w.file.WriteString(line)
	return err
}

// escapeCSV escapes a string for CSV output.
func escapeCSV(s string) string {
	if strings.ContainsAny(s, ",\"\n\r") {
		return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
	}
	return s
}

// Close closes the CSV writer.
func (w *CSVWriter) Close() error {
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}

// ResumeReader reads existing JSONL output to determine which entries have already been processed.
// It handles truncated last lines gracefully.
// Returns a map keyed by entry.Key (full URL for explicit targets, host otherwise).
func ResumeReader(path string) (map[string]bool, error) {
	processed := make(map[string]bool)

	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return processed, nil
		}
		return nil, err
	}
	defer file.Close()

	// Read file line by line
	decoder := json.NewDecoder(file)
	for {
		var v JSONLVerdict
		if err := decoder.Decode(&v); err != nil {
			// Ignore errors (including truncated last line)
			break
		}
		if v.Key != "" {
			processed[v.Key] = true
		}
	}

	return processed, nil
}

// WriteSummary writes a summary of verdict counts to stderr.
func WriteSummary(counts map[string]int, quiet bool) {
	if quiet {
		return
	}
	// This would typically write to stderr
	// Implementation depends on how progress is reported
}

// CheckRulesOutput represents the output for --check-rules flag.
type CheckRulesOutput struct {
	RuleCount     int            `json:"rule_count"`
	RulesByFamily map[string]int `json:"rules_by_family"`
	SourceFiles   int            `json:"source_files"`
	CompiledAt    string         `json:"compiled_at"`
	ScoreKey      string         `json:"score_key"`
	DefaultScore  int            `json:"default_score"`
}

// NewCheckRulesOutput creates a check-rules output.
func NewCheckRulesOutput(ruleCount int, rulesByFamily map[string]int, sourceFiles int, scoreKey string, defaultScore int) *CheckRulesOutput {
	return &CheckRulesOutput{
		RuleCount:     ruleCount,
		RulesByFamily: rulesByFamily,
		SourceFiles:   sourceFiles,
		CompiledAt:    time.Now().UTC().Format(time.RFC3339),
		ScoreKey:      scoreKey,
		DefaultScore:  defaultScore,
	}
}

// WriteCheckRules writes the check-rules output as JSON.
func WriteCheckRules(output *CheckRulesOutput) (string, error) {
	bytes, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}
