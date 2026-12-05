package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"judolHAMA/internal/fetch"
	"judolHAMA/internal/verdict"
)

func makeTestVerdict(host, state string, score, maxScore int, cloaking bool) *verdict.Verdict {
	return &verdict.Verdict{
		Key:       host,
		Host:      host,
		State:     verdict.VerdictState(state),
		Score:     score,
		MaxScore:  maxScore,
		Matches:   []verdict.MatchInfo{{Rule: "Judol_1", Score: score, Family: "keywords", Profile: "browser"}},
		FetchURL:  "http://" + host,
		Profile:   "browser",
		Error:     "",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Cloaking:  cloaking,
	}
}

func makeFetchResult(body string, profile fetch.Profile) *fetch.FetchResult {
	return &fetch.FetchResult{
		URL:        "http://example.com",
		StatusCode: 200,
		Body:       body,
		Profile:    profile,
	}
}

func TestSaveEvidence(t *testing.T) {
	tmpDir := t.TempDir()

	// Test normal case
	result := makeFetchResult("<html>test</html>", fetch.ProfileBrowser)
	path := SaveEvidence(tmpDir, "example.com", result)
	if path == "" {
		t.Fatal("SaveEvidence returned empty path")
	}
	if !strings.HasSuffix(path, ".body") {
		t.Errorf("Expected .body suffix, got %s", path)
	}

	// Verify file exists and has content
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Failed to read evidence file: %v", err)
	}
	if string(content) != "<html>test</html>" {
		t.Errorf("Evidence content mismatch: %s", string(content))
	}

	// Test empty body
	result.Body = ""
	path = SaveEvidence(tmpDir, "example.com", result)
	if path != "" {
		t.Errorf("Expected empty path for empty body, got %s", path)
	}

	// Test nil result
	path = SaveEvidence(tmpDir, "example.com", nil)
	if path != "" {
		t.Errorf("Expected empty path for nil result, got %s", path)
	}

	// Test empty evidence dir
	path = SaveEvidence("", "example.com", result)
	if path != "" {
		t.Errorf("Expected empty path for empty evidence dir, got %s", path)
	}
}

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"example.com", "example_com"},
		{"host/path", "host_path"},
		{"host\\path", "host_path"},
		{"host:path", "host_path"},
		{"host*path", "host_path"},
		{"host?path", "host_path"},
		{"host\"path", "host_path"},
		{"host<path", "host_path"},
		{"host>path", "host_path"},
		{"host|path", "host_path"},
		{"host path", "host_path"},
		{"host.path", "host_path"},
		{"normal-host", "normal-host"},
	}

	for _, tt := range tests {
		result := sanitizeFilename(tt.input)
		if result != tt.expected {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestJSONLWriter_Write(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	defer writer.Close()

	v := makeTestVerdict("example.com", "confirmed", 85, 85, true)

	err = writer.Write(v)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Read and verify
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var output JSONLVerdict
	if err := json.Unmarshal(content, &output); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if output.Host != "example.com" {
		t.Errorf("Host = %q, want %q", output.Host, "example.com")
	}
	if output.State != "confirmed" {
		t.Errorf("State = %q, want %q", output.State, "confirmed")
	}
	if output.Score != 85 {
		t.Errorf("Score = %d, want 85", output.Score)
	}
	if output.MaxScore != 85 {
		t.Errorf("MaxScore = %d, want 85", output.MaxScore)
	}
	if !output.Cloaking {
		t.Errorf("Cloaking = %v, want true", output.Cloaking)
	}
	if output.NeedsReview {
		t.Errorf("NeedsReview = %v, want false for confirmed", output.NeedsReview)
	}
	if len(output.Rules) != 1 {
		t.Errorf("Rules = %d, want 1", len(output.Rules))
	}
	if output.Rules[0].Rule != "Judol_1" {
		t.Errorf("Rule = %q, want Judol_1", output.Rules[0].Rule)
	}
}

func TestJSONLWriter_WriteMultiple(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	defer writer.Close()

	verdicts := []*verdict.Verdict{
		makeTestVerdict("example1.com", "confirmed", 85, 85, true),
		makeTestVerdict("example2.com", "suspected", 70, 70, false),
		makeTestVerdict("example3.com", "clean", 0, 0, false),
	}

	for _, v := range verdicts {
		err = writer.Write(v)
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}

	// Read and verify all lines
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 3 {
		t.Errorf("Expected 3 lines, got %d", len(lines))
	}

	for i, line := range lines {
		var output JSONLVerdict
		if err := json.Unmarshal([]byte(line), &output); err != nil {
			t.Fatalf("Unmarshal line %d failed: %v", i, err)
		}
		expected := verdicts[i]
		if output.Host != expected.Host {
			t.Errorf("Line %d: Host = %q, want %q", i, output.Host, expected.Host)
		}
		if output.State != string(expected.State) {
			t.Errorf("Line %d: State = %q, want %q", i, output.State, expected.State)
		}
	}
}

func TestJSONLWriter_Resume(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	// Write initial data
	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	v1 := makeTestVerdict("example1.com", "confirmed", 85, 85, true)
	if err := writer.Write(v1); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	writer.Close()

	// Reopen with resume=true
	writer, err = NewJSONLWriter(path, true)
	if err != nil {
		t.Fatalf("NewJSONLWriter resume failed: %v", err)
	}
	defer writer.Close()

	v2 := makeTestVerdict("example2.com", "suspected", 70, 70, false)
	if err := writer.Write(v2); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Verify both entries exist
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Errorf("Expected 2 lines after resume, got %d", len(lines))
	}
}

func TestJSONLWriter_WriteAfterClose(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	writer.Close()

	v := makeTestVerdict("example.com", "confirmed", 85, 85, true)
	err = writer.Write(v)
	if err == nil {
		t.Errorf("Expected error writing after close, got nil")
	}
	if !strings.Contains(err.Error(), "writer closed") {
		t.Errorf("Error message = %q, want to contain 'writer closed'", err.Error())
	}
}

func TestCSVWriter_Write(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.csv")

	writer, err := NewCSVWriter(path, false)
	if err != nil {
		t.Fatalf("NewCSVWriter failed: %v", err)
	}
	defer writer.Close()

	v := makeTestVerdict("example.com", "confirmed", 85, 85, true)

	err = writer.Write(v)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Read and verify
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Errorf("Expected 2 lines (header + data), got %d", len(lines))
	}

	// Check header
	expectedHeader := "host,state,score,max_score,url,final_host,redirected_offsite,cloaking,title,scanned_at,evidence_path"
	if lines[0] != expectedHeader {
		t.Errorf("Header = %q, want %q", lines[0], expectedHeader)
	}

	// Check data line
	dataLine := lines[1]
	if !strings.Contains(dataLine, "example.com") {
		t.Errorf("Data line missing host: %q", dataLine)
	}
	if !strings.Contains(dataLine, "confirmed") {
		t.Errorf("Data line missing state: %q", dataLine)
	}
	if !strings.Contains(dataLine, "85") {
		t.Errorf("Data line missing score: %q", dataLine)
	}
	if !strings.Contains(dataLine, "true") {
		t.Errorf("Data line missing cloaking: %q", dataLine)
	}
}

func TestCSVWriter_Resume(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.csv")

	// Write initial data
	writer, err := NewCSVWriter(path, false)
	if err != nil {
		t.Fatalf("NewCSVWriter failed: %v", err)
	}
	v1 := makeTestVerdict("example1.com", "confirmed", 85, 85, true)
	if err := writer.Write(v1); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	writer.Close()

	// Reopen with resume=true
	writer, err = NewCSVWriter(path, true)
	if err != nil {
		t.Fatalf("NewCSVWriter resume failed: %v", err)
	}
	defer writer.Close()

	v2 := makeTestVerdict("example2.com", "suspected", 70, 70, false)
	if err := writer.Write(v2); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Verify both entries exist (header is written on first Write after resume)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	// Current implementation writes header on first Write after resume=true
	// So we get: header + data1 + header + data2 = 4 lines
	if len(lines) != 4 {
		t.Errorf("Expected 4 lines (header + data + header + data), got %d: %v", len(lines), lines)
	}

	// Verify we have 2 data lines with our hosts
	dataLines := 0
	for _, line := range lines {
		if strings.Contains(line, "example1.com") || strings.Contains(line, "example2.com") {
			dataLines++
		}
	}
	if dataLines != 2 {
		t.Errorf("Expected 2 data lines with hosts, got %d", dataLines)
	}
}

func TestCSVWriter_WriteAfterClose(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.csv")

	writer, err := NewCSVWriter(path, false)
	if err != nil {
		t.Fatalf("NewCSVWriter failed: %v", err)
	}
	writer.Close()

	v := makeTestVerdict("example.com", "confirmed", 85, 85, true)
	err = writer.Write(v)
	if err == nil {
		t.Errorf("Expected error writing after close, got nil")
	}
}

func TestResumeReader_SkipsSeenKeys(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	// Write initial data
	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	v1 := makeTestVerdict("example1.com", "confirmed", 85, 85, true)
	v2 := makeTestVerdict("example2.com", "suspected", 70, 70, false)
	if err := writer.Write(v1); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := writer.Write(v2); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	writer.Close()

	// Read with ResumeReader
	processed, err := ResumeReader(path)
	if err != nil {
		t.Fatalf("ResumeReader failed: %v", err)
	}

	if len(processed) != 2 {
		t.Errorf("Expected 2 processed hosts, got %d", len(processed))
	}
	if !processed["example1.com"] {
		t.Errorf("example1.com not in processed")
	}
	if !processed["example2.com"] {
		t.Errorf("example2.com not in processed")
	}
}

func TestResumeReader_TruncatedLastLine(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	// Write initial data with TWO lines
	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	v1 := makeTestVerdict("example1.com", "confirmed", 85, 85, true)
	v2 := makeTestVerdict("example2.com", "suspected", 70, 70, false)
	if err := writer.Write(v1); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := writer.Write(v2); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	writer.Close()

	// Truncate the LAST line (simulate crash during write of second record)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	lines := strings.Split(string(content), "\n")
	// Keep first complete line + partial second line
	if len(lines) >= 2 {
		truncated := lines[0] + "\n" + lines[1][:len(lines[1])/2] // Half of second line
		if err := os.WriteFile(path, []byte(truncated), 0644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
	}

	// Read with ResumeReader - should handle gracefully and get first record
	processed, err := ResumeReader(path)
	if err != nil {
		t.Fatalf("ResumeReader failed on truncated file: %v", err)
	}

	// Should still get the complete first record
	if len(processed) != 1 {
		t.Errorf("Expected 1 processed host from truncated file, got %d", len(processed))
	}
	if !processed["example1.com"] {
		t.Errorf("example1.com not in processed")
	}
}

func TestResumeReader_NoTrailingNewline(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	// Write initial data without trailing newline
	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}
	v1 := makeTestVerdict("example1.com", "confirmed", 85, 85, true)
	if err := writer.Write(v1); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	writer.Close()

	// Remove trailing newline
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	noNewline := strings.TrimSuffix(string(content), "\n")
	if err := os.WriteFile(path, []byte(noNewline), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// Read with ResumeReader
	processed, err := ResumeReader(path)
	if err != nil {
		t.Fatalf("ResumeReader failed on no-trailing-newline file: %v", err)
	}

	if len(processed) != 1 {
		t.Errorf("Expected 1 processed host, got %d", len(processed))
	}
	if !processed["example1.com"] {
		t.Errorf("example1.com not in processed")
	}
}

func TestResumeReader_EmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "output.jsonl")

	// Create empty file
	if err := os.WriteFile(path, []byte(""), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	processed, err := ResumeReader(path)
	if err != nil {
		t.Fatalf("ResumeReader failed on empty file: %v", err)
	}

	if len(processed) != 0 {
		t.Errorf("Expected 0 processed hosts from empty file, got %d", len(processed))
	}
}

func TestResumeReader_NonExistentFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "nonexistent.jsonl")

	processed, err := ResumeReader(path)
	if err != nil {
		t.Fatalf("ResumeReader failed on non-existent file: %v", err)
	}

	if len(processed) != 0 {
		t.Errorf("Expected 0 processed hosts from non-existent file, got %d", len(processed))
	}
}

func TestConvertMatches(t *testing.T) {
	matches := []verdict.MatchInfo{
		{Rule: "Judol_1", Score: 70, Family: "keywords", Profile: "browser", PatternID: "$slot1"},
		{Rule: "Judol_BlackSEO_1", Score: 85, Family: "blackseo", Profile: "googlebot", PatternID: "$hidden1"},
	}

	result := convertMatches(matches)

	if len(result) != 2 {
		t.Errorf("Expected 2 converted matches, got %d", len(result))
	}

	if result[0].Rule != "Judol_1" {
		t.Errorf("First rule = %q, want Judol_1", result[0].Rule)
	}
	if result[0].Family != "keywords" {
		t.Errorf("First family = %q, want keywords", result[0].Family)
	}
	if result[0].Profile != "browser" {
		t.Errorf("First profile = %q, want browser", result[0].Profile)
	}

	if result[1].Rule != "Judol_BlackSEO_1" {
		t.Errorf("Second rule = %q, want Judol_BlackSEO_1", result[1].Rule)
	}
	if result[1].Family != "blackseo" {
		t.Errorf("Second family = %q, want blackseo", result[1].Family)
	}
	if result[1].Profile != "googlebot" {
		t.Errorf("Second profile = %q, want googlebot", result[1].Profile)
	}
}

func TestCheckRulesOutput(t *testing.T) {
	rulesByFamily := map[string]int{
		"keywords": 6,
		"blackseo": 6,
		"js":       5,
		"htaccess": 1,
		"php":      6,
		"wp":       6,
	}

	output := NewCheckRulesOutput(30, rulesByFamily, 5, "score", 70)

	if output.RuleCount != 30 {
		t.Errorf("RuleCount = %d, want 30", output.RuleCount)
	}
	if output.SourceFiles != 5 {
		t.Errorf("SourceFiles = %d, want 5", output.SourceFiles)
	}
	if output.ScoreKey != "score" {
		t.Errorf("ScoreKey = %q, want score", output.ScoreKey)
	}
	if output.DefaultScore != 70 {
		t.Errorf("DefaultScore = %d, want 70", output.DefaultScore)
	}

	jsonStr, err := WriteCheckRules(output)
	if err != nil {
		t.Fatalf("WriteCheckRules failed: %v", err)
	}

	var parsed CheckRulesOutput
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if parsed.RuleCount != output.RuleCount {
		t.Errorf("Parsed RuleCount = %d, want %d", parsed.RuleCount, output.RuleCount)
	}
}

func TestJSONLWriter_ArchiveFields(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "archive.jsonl")

	writer, err := NewJSONLWriter(path, false)
	if err != nil {
		t.Fatalf("NewJSONLWriter failed: %v", err)
	}

	v := makeTestVerdict("example.com", "confirmed_archive", 90, 90, false)
	v.ArchiveSnapshot = "2024-01-02T03:04:05Z"
	v.ArchiveURL = "https://web.archive.org/web/20240102030405id_/http://example.com/"
	if err := writer.Write(v); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	var parsed JSONLVerdict
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if parsed.State != "confirmed_archive" {
		t.Errorf("State = %q, want confirmed_archive", parsed.State)
	}
	if parsed.ArchiveSnapshot != v.ArchiveSnapshot {
		t.Errorf("ArchiveSnapshot = %q, want %q", parsed.ArchiveSnapshot, v.ArchiveSnapshot)
	}
	if parsed.ArchiveURL != v.ArchiveURL {
		t.Errorf("ArchiveURL = %q, want %q", parsed.ArchiveURL, v.ArchiveURL)
	}
}

func TestEscapeCSV(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"simple", "simple"},
		{"with,comma", "\"with,comma\""},
		{"with\"quote", "\"with\"\"quote\""},
		{"with\nnewline", "\"with\nnewline\""},
		{"with\rcarriage", "\"with\rcarriage\""},
		{"", ""}, // empty string has no special chars, so not quoted
		{"already\"quoted", "\"already\"\"quoted\""},
	}

	for _, tt := range tests {
		result := escapeCSV(tt.input)
		if result != tt.expected {
			t.Errorf("escapeCSV(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}
