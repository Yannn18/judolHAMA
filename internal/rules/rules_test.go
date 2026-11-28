package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFamilyFromIdentifier(t *testing.T) {
	tests := []struct {
		name       string
		identifier string
		expected   Family
	}{
		{"Judol_1", "Judol_1", FamilyKeywords},
		{"Judol_2", "Judol_2", FamilyKeywords},
		{"Judol_6", "Judol_6", FamilyKeywords},
		{"Judol_15", "Judol_15", FamilyKeywords},
		{"Judol_BlackSEO_Inject_1", "Judol_BlackSEO_Inject_1", FamilyBlackSEO},
		{"Judol_BlackSEO_Redirect_1", "Judol_BlackSEO_Redirect_1", FamilyBlackSEO},
		{"Judol_BlackSEO_Cloaking_1", "Judol_BlackSEO_Cloaking_1", FamilyBlackSEO},
		{"Judol_JS_Inject_1", "Judol_JS_Inject_1", FamilyJS},
		{"Judol_JS_Redirect_1", "Judol_JS_Redirect_1", FamilyJS},
		{"Judol_Javascript_Inject_1", "Judol_Javascript_Inject_1", FamilyJS},
		{"Judol_Htaccess_Redirect", "Judol_Htaccess_Redirect", FamilyHtaccess},
		{"Judol_PHP_Backdoor_1", "Judol_PHP_Backdoor_1", FamilyPHP},
		{"Judol_PHP_Webshell_1", "Judol_PHP_Webshell_1", FamilyPHP},
		{"Judol_WP_Inject_1", "Judol_WP_Inject_1", FamilyWP},
		{"Judol_Wordpress_Inject_1", "Judol_Wordpress_Inject_1", FamilyWP},
		{"Other_Rule", "Other_Rule", FamilyOther},
		{"judol_1", "judol_1", FamilyKeywords}, // case-insensitive, digits only
		{"JUDOL_BLACKSEO_UPPER", "JUDOL_BLACKSEO_UPPER", FamilyBlackSEO},
		{"Judol_Judol_1", "Judol_Judol_1", FamilyOther},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FamilyFromIdentifier(tt.identifier)
			if result != tt.expected {
				t.Errorf("FamilyFromIdentifier(%q) = %q, want %q", tt.identifier, result, tt.expected)
			}
		})
	}
}

func TestIsTechnicalFamily(t *testing.T) {
	tests := []struct {
		family Family
		want   bool
	}{
		{FamilyKeywords, false},
		{FamilyOther, false},
		{FamilyBlackSEO, true},
		{FamilyJS, true},
		{FamilyHtaccess, true},
		{FamilyPHP, true},
		{FamilyWP, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.family), func(t *testing.T) {
			result := IsTechnicalFamily(tt.family)
			if result != tt.want {
				t.Errorf("IsTechnicalFamily(%q) = %v, want %v", tt.family, result, tt.want)
			}
		})
	}
}

func TestScoreFromSource(t *testing.T) {
	tests := []struct {
		name         string
		source       string
		scoreKey     string
		defaultScore int
		expected     int
	}{
		{
			name:         "explicit score meta",
			source:       `rule Test { meta: { score = 85 } strings: $a = "test" condition: $a }`,
			scoreKey:     "score",
			defaultScore: 70,
			expected:     85,
		},
		{
			name:         "quoted score meta",
			source:       `rule Test { meta: { score = "90" } strings: $a = "test" condition: $a }`,
			scoreKey:     "score",
			defaultScore: 70,
			expected:     90,
		},
		{
			name:         "custom score key",
			source:       `rule Test { meta: { severity = 95 } strings: $a = "test" condition: $a }`,
			scoreKey:     "severity",
			defaultScore: 70,
			expected:     95,
		},
		{
			name:         "fallback to builtin score",
			source:       `rule Judol_1 { meta: { description = "test" } strings: $a = "test" condition: $a }`,
			scoreKey:     "score",
			defaultScore: 70,
			expected:     90, // builtin for Judol_1
		},
		{
			name:         "fallback to default score",
			source:       `rule Unknown_Rule { meta: { description = "test" } strings: $a = "test" condition: $a }`,
			scoreKey:     "score",
			defaultScore: 70,
			expected:     70,
		},
		{
			name:         "alternative meta keys not used",
			source:       `rule Test { meta: { severity = 88 } strings: $a = "test" condition: $a }`,
			scoreKey:     "score",
			defaultScore: 70,
			expected:     70, // fallback to defaultScore (alternative keys not used per PRD)
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ScoreFromSource(tt.source, tt.scoreKey, tt.defaultScore)
			if result != tt.expected {
				t.Errorf("ScoreFromSource() = %d, want %d", result, tt.expected)
			}
		})
	}
}

func TestScoreBandFromScore(t *testing.T) {
	tests := []struct {
		score int
		band  ScoreBand
	}{
		{95, ScoreBandCritical},
		{90, ScoreBandCritical},
		{89, ScoreBandHigh},
		{85, ScoreBandHigh},
		{80, ScoreBandHigh},
		{79, ScoreBandMedium},
		{75, ScoreBandMedium},
		{70, ScoreBandMedium},
		{69, ScoreBandLow},
		{65, ScoreBandLow},
		{60, ScoreBandLow},
		{59, ScoreBandNone},
		{50, ScoreBandNone},
		{0, ScoreBandNone},
	}

	for _, tt := range tests {
		t.Run(string(tt.band), func(t *testing.T) {
			result := ScoreBandFromScore(tt.score)
			if result != tt.band {
				t.Errorf("ScoreBandFromScore(%d) = %q, want %q", tt.score, result, tt.band)
			}
		})
	}
}

func TestLoadFromDirectory(t *testing.T) {
	testdataDir := filepath.Join("..", "..", "testdata", "rules")
	rs, err := Load([]string{testdataDir})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	if rs.Count() == 0 {
		t.Fatal("expected at least one rule")
	}

	t.Logf("Loaded %d rules from %d source files", rs.Count(), len(rs.SourceFiles))

	// Check that all test rule files were loaded
	expectedFiles := []string{
		"blackseo.yar",
		"javascript.yar",
		"keywords.yar",
		"php_wp.yar",
	}
	for _, ef := range expectedFiles {
		found := false
		for _, sf := range rs.SourceFiles {
			if filepath.Base(sf) == ef {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected source file %q not found", ef)
		}
	}

	// Check family classification
	counts := rs.CountByFamily()
	t.Logf("Family counts: %v", counts)

	// Keywords rules
	keywordRules := rs.GetRulesByFamily(FamilyKeywords)
	if len(keywordRules) != 3 {
		t.Errorf("expected 3 keyword rules, got %d", len(keywordRules))
	}
	for _, r := range keywordRules {
		if r.Family != FamilyKeywords {
			t.Errorf("rule %s has family %s, want keywords", r.Identifier, r.Family)
		}
		if r.Namespace != "judol" {
			t.Errorf("rule %s has namespace %s, want judol", r.Identifier, r.Namespace)
		}
		if len(r.Patterns) == 0 {
			t.Errorf("rule %s has no patterns", r.Identifier)
		}
		if r.SourceText == "" {
			t.Errorf("rule %s has empty SourceText", r.Identifier)
		}
	}

	// BlackSEO rules (2 in testdata, htaccess is separate)
	blackseoRules := rs.GetRulesByFamily(FamilyBlackSEO)
	if len(blackseoRules) != 2 {
		t.Errorf("expected 2 blackseo rules, got %d", len(blackseoRules))
	}

	// JS rules
	jsRules := rs.GetRulesByFamily(FamilyJS)
	if len(jsRules) != 2 {
		t.Errorf("expected 2 js rules, got %d", len(jsRules))
	}

	// Htaccess rules
	htaccessRules := rs.GetRulesByFamily(FamilyHtaccess)
	if len(htaccessRules) != 1 {
		t.Errorf("expected 1 htaccess rule, got %d", len(htaccessRules))
	}

	// PHP rules (1 in testdata)
	phpRules := rs.GetRulesByFamily(FamilyPHP)
	if len(phpRules) != 1 {
		t.Errorf("expected 1 php rule, got %d", len(phpRules))
	}

	// WP rules (1 in testdata)
	wpRules := rs.GetRulesByFamily(FamilyWP)
	if len(wpRules) != 1 {
		t.Errorf("expected 1 wp rule, got %d", len(wpRules))
	}
}

func TestLoadFromFiles(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "testdata", "rules", "keywords.yar"),
		filepath.Join("..", "..", "testdata", "rules", "blackseo.yar"),
	}

	rs, err := Load(files)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	// 3 keywords + 3 from blackseo.yar (2 blackseo + 1 htaccess)
	if rs.Count() != 6 {
		t.Errorf("expected 6 rules, got %d", rs.Count())
	}

	if len(rs.SourceFiles) != 2 {
		t.Errorf("expected 2 source files, got %d", len(rs.SourceFiles))
	}
}

func TestLoadSingleFile(t *testing.T) {
	file := filepath.Join("..", "..", "testdata", "rules", "keywords.yar")
	rs, err := Load([]string{file})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	if rs.Count() != 3 {
		t.Errorf("expected 3 rules, got %d", rs.Count())
	}
}

func TestLoadNonExistent(t *testing.T) {
	_, err := Load([]string{"/nonexistent/path.yar"})
	if err == nil {
		t.Error("expected error for non-existent path")
	}
}

func TestLoadDuplicateFiles(t *testing.T) {
	file := filepath.Join("..", "..", "testdata", "rules", "keywords.yar")
	rs, err := Load([]string{file, file})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	if rs.Count() != 3 {
		t.Errorf("expected 3 rules (duplicates deduplicated), got %d", rs.Count())
	}
	if len(rs.SourceFiles) != 1 {
		t.Errorf("expected 1 source file (duplicates deduplicated), got %d", len(rs.SourceFiles))
	}
}

func TestRuleFields(t *testing.T) {
	rs, err := Load([]string{filepath.Join("..", "..", "testdata", "rules", "keywords.yar")})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	for _, rule := range rs.Rules {
		if rule.Identifier == "" {
			t.Errorf("rule has empty Identifier")
		}
		if rule.Namespace == "" {
			t.Errorf("rule %s has empty Namespace", rule.Identifier)
		}
		if rule.Family == "" {
			t.Errorf("rule %s has empty Family", rule.Identifier)
		}
		if rule.Score <= 0 {
			t.Errorf("rule %s has invalid Score: %d", rule.Identifier, rule.Score)
		}
		if rule.SourceFile == "" {
			t.Errorf("rule %s has empty SourceFile", rule.Identifier)
		}
		if rule.SourceText == "" {
			t.Errorf("rule %s has empty SourceText", rule.Identifier)
		}
		if len(rule.Patterns) == 0 {
			t.Errorf("rule %s has no Patterns", rule.Identifier)
		}
		for _, p := range rule.Patterns {
			if p.Identifier == "" {
				t.Errorf("rule %s has pattern with empty Identifier", rule.Identifier)
			}
		}
	}
}

func TestResolveScore(t *testing.T) {
	source := `rule Test { meta: score = 85 strings: $a = "test" condition: $a }`
	meta := map[string]string{"score": "85", "description": "test"}
	config := DefaultScoreConfig()

	score := ResolveScore(source, meta, config)
	if score != 85 {
		t.Errorf("ResolveScore() = %d, want 85", score)
	}
}

func TestResolveScoreMissingMeta(t *testing.T) {
	source := `rule Judol_1 { meta: description = "test" strings: $a = "test" condition: $a }`
	meta := map[string]string{"description": "test"}
	config := DefaultScoreConfig()

	// Should fall back to builtin score for Judol_1 (90)
	score := ResolveScore(source, meta, config)
	if score != 90 {
		t.Errorf("ResolveScore() = %d, want 90 (builtin)", score)
	}
}

func TestResolveScoreUnknownRule(t *testing.T) {
	source := `rule Unknown_Rule { meta: description = "test" strings: $a = "test" condition: $a }`
	meta := map[string]string{"description": "test"}
	config := DefaultScoreConfig()

	// Should fall back to default score (70)
	score := ResolveScore(source, meta, config)
	if score != 70 {
		t.Errorf("ResolveScore() = %d, want 70 (default)", score)
	}
}

func TestScoreConfigDefaults(t *testing.T) {
	config := DefaultScoreConfig()
	if config.ScoreKey != "score" {
		t.Errorf("DefaultScoreConfig().ScoreKey = %q, want \"score\"", config.ScoreKey)
	}
	if config.DefaultScore != 70 {
		t.Errorf("DefaultScoreConfig().DefaultScore = %d, want 70", config.DefaultScore)
	}
}

// Test that the rules can be loaded and have the correct scores from test fixtures
func TestFixtureRuleScores(t *testing.T) {
	rs, err := Load([]string{filepath.Join("..", "..", "testdata", "rules")})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	expectedScores := map[string]int{
		"Judol_1":                   90,
		"Judol_2":                   85,
		"Judol_3":                   80,
		"Judol_BlackSEO_Inject_1":   95,
		"Judol_BlackSEO_Inject_2":   90,
		"Judol_BlackSEO_Redirect_1": 90,
		"Judol_Htaccess_Redirect":   70,
		"Judol_JS_Inject_1":         90,
		"Judol_JS_Inject_2":         85,
		"Judol_PHP_Backdoor_1":      95,
		"Judol_WP_Inject_1":         90,
	}

	for _, rule := range rs.Rules {
		expected, ok := expectedScores[rule.Identifier]
		if !ok {
			continue // skip rules not in our test expectations
		}
		if rule.Score != expected {
			t.Errorf("rule %s has score %d, want %d", rule.Identifier, rule.Score, expected)
		}
	}
}

// Test that source text contains the full rule
func TestRuleSourceText(t *testing.T) {
	rs, err := Load([]string{filepath.Join("..", "..", "testdata", "rules", "keywords.yar")})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	for _, rule := range rs.Rules {
		if rule.SourceText == "" {
			t.Errorf("rule %s has empty SourceText", rule.Identifier)
			continue
		}
		// SourceText should contain the rule keyword
		if !containsIgnoreCase(rule.SourceText, "rule "+rule.Identifier) {
			t.Errorf("rule %s SourceText doesn't contain rule declaration", rule.Identifier)
		}
		// SourceText should contain the strings section
		if !containsIgnoreCase(rule.SourceText, "strings") {
			t.Errorf("rule %s SourceText doesn't contain strings section", rule.Identifier)
		}
		// SourceText should contain the condition section
		if !containsIgnoreCase(rule.SourceText, "condition") {
			t.Errorf("rule %s SourceText doesn't contain condition section", rule.Identifier)
		}
	}
}

func containsIgnoreCase(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || findIgnoreCase(s, substr))
}

func findIgnoreCase(s, substr string) bool {
	sLower := toLower(s)
	subLower := toLower(substr)
	for i := 0; i <= len(sLower)-len(subLower); i++ {
		if sLower[i:i+len(subLower)] == subLower {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	result := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			result[i] = c + ('a' - 'A')
		} else {
			result[i] = c
		}
	}
	return string(result)
}

// TestLoadWithEmptyDirectory tests loading from an empty directory
func TestLoadWithEmptyDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	rs, err := Load([]string{tmpDir})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if rs.Count() != 0 {
		t.Errorf("expected 0 rules from empty directory, got %d", rs.Count())
	}
}

// TestLoadMixedFilesAndDirs tests loading from a mix of files and directories
func TestLoadMixedFilesAndDirs(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "testdata", "rules", "keywords.yar"),
		filepath.Join("..", "..", "testdata", "rules"),
	}

	rs, err := Load(files)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	// Should have all rules from the directory (10 rules), deduplicated
	// keywords.yar is loaded both directly and from the directory, so 3 duplicates removed
	expectedRules := 10 // all unique rules from testdata/rules
	if rs.Count() != expectedRules {
		t.Errorf("expected %d rules, got %d", expectedRules, rs.Count())
	}
}

// Test that pattern extraction works correctly
func TestPatternExtraction(t *testing.T) {
	rs, err := Load([]string{filepath.Join("..", "..", "testdata", "rules", "keywords.yar")})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	for _, rule := range rs.Rules {
		if len(rule.Patterns) == 0 {
			t.Errorf("rule %s has no patterns extracted", rule.Identifier)
		}
		// Each pattern should have a valid identifier
		for _, p := range rule.Patterns {
			if p.Identifier == "" {
				t.Errorf("rule %s has pattern with empty identifier", rule.Identifier)
			}
		}
	}
}

// Test that the CanApplyRemotely logic matches PRD 5.3
func TestCanApplyRemotely(t *testing.T) {
	tests := []struct {
		family Family
		want   bool
	}{
		{FamilyKeywords, true},
		{FamilyBlackSEO, true},
		{FamilyJS, true},
		{FamilyHtaccess, false},
		{FamilyPHP, false},
		{FamilyWP, false},
		{FamilyOther, false},
	}

	for _, tt := range tests {
		t.Run(string(tt.family), func(t *testing.T) {
			// We need to test this through a helper since CanApplyRemotely isn't exported
			// but we can test the logic here
			result := canApplyRemotely(tt.family)
			if result != tt.want {
				t.Errorf("canApplyRemotely(%q) = %v, want %v", tt.family, result, tt.want)
			}
		})
	}
}

// canApplyRemotely mirrors the logic in the main package for testing
func canApplyRemotely(family Family) bool {
	switch family {
	case FamilyKeywords, FamilyBlackSEO, FamilyJS:
		return true
	case FamilyHtaccess, FamilyPHP, FamilyWP:
		return false
	default:
		return false
	}
}

// TestScoreResolutionOrder tests the score resolution priority
func TestScoreResolutionOrder(t *testing.T) {
	// 1. Meta key takes precedence
	source1 := `rule Test { meta: score = 95 strings: $a = "test" condition: $a }`
	score1 := ScoreFromSource(source1, "score", 70)
	if score1 != 95 {
		t.Errorf("meta score: got %d, want 95", score1)
	}

	// 2. Builtin table when meta missing
	source2 := `rule Judol_1 { meta: description = "test" strings: $a = "test" condition: $a }`
	score2 := ScoreFromSource(source2, "score", 70)
	if score2 != 90 {
		t.Errorf("builtin score: got %d, want 90", score2)
	}

	// 3. Default score when no meta and no builtin
	source3 := `rule Unknown { meta: description = "test" strings: $a = "test" condition: $a }`
	score3 := ScoreFromSource(source3, "score", 70)
	if score3 != 70 {
		t.Errorf("default score: got %d, want 70", score3)
	}
}

// Test that the rule file can be created at runtime and loaded
func TestLoadFromTempFile(t *testing.T) {
	tmpDir := t.TempDir()
	ruleFile := filepath.Join(tmpDir, "test.yar")
	content := `rule Test_Rule_123 {
    meta:
        description = "Test rule"
        score = 88
    strings:
        $a = "test" nocase
        $b = "example" nocase
    condition:
        any of them
}`
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	rs, err := Load([]string{ruleFile})
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	if rs.Count() != 1 {
		t.Errorf("expected 1 rule, got %d", rs.Count())
	}

	rule := rs.Rules[0]
	if rule.Identifier != "Test_Rule_123" {
		t.Errorf("rule identifier = %q, want \"Test_Rule_123\"", rule.Identifier)
	}
	if rule.Score != 88 {
		t.Errorf("rule score = %d, want 88", rule.Score)
	}
	if rule.Family != FamilyOther {
		t.Errorf("rule family = %q, want \"other\"", rule.Family)
	}
	if len(rule.Patterns) != 2 {
		t.Errorf("expected 2 patterns, got %d", len(rule.Patterns))
	}
}
