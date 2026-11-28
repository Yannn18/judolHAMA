package rules

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Rule represents a parsed YARA rule with its metadata and patterns.
type Rule struct {
	Identifier string
	Namespace  string
	Family     Family
	Score      int
	Patterns   []Pattern
	SourceFile string
	SourceText string
}

// Pattern represents a YARA pattern within a rule.
type Pattern struct {
	Identifier string
}

// RuleSet holds a collection of parsed rules and their source files.
type RuleSet struct {
	Rules       []Rule
	SourceFiles []string
}

// RuleInfo contains metadata about a compiled YARA rule (new API).
type RuleInfo struct {
	Name       string
	Namespace  string
	Score      int
	Family     string
	Meta       map[string]string
	Conditions []string
	Patterns   []string
}

// Loader loads and parses YARA rule files.
type Loader struct {
	ScoreKey      string
	DefaultScore  int
	ScoreTable    map[string]int
	ruleInfoCache map[string]*RuleInfo
}

// NewLoader creates a new rule loader.
func NewLoader(scoreKey string, defaultScore int) *Loader {
	return &Loader{
		ScoreKey:      scoreKey,
		DefaultScore:  defaultScore,
		ScoreTable:    builtinScoreTable(),
		ruleInfoCache: make(map[string]*RuleInfo),
	}
}

// LoadDirectory loads all .yar and .yara files from a directory recursively.
func (l *Loader) LoadDirectory(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(path, ".yar") || strings.HasSuffix(path, ".yara")) {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

// ParseFile parses a single .yar file and extracts rule metadata.
func (l *Loader) ParseFile(path string) ([]*RuleInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return l.ParseReader(path, f)
}

// ParseReader parses YARA rule source from a reader.
func (l *Loader) ParseReader(filename string, r io.Reader) ([]*RuleInfo, error) {
	var result []*RuleInfo
	scanner := bufio.NewScanner(r)

	var currentRule *RuleInfo
	inRule := false
	inMeta := false
	inStrings := false
	inCondition := false
	braceDepth := 0

	ruleNameRe := regexp.MustCompile(`^rule\s+(\w+)\s*\{`)
	metaRe := regexp.MustCompile(`^\s*(\w+)\s*=\s*(.+)`)
	stringRe := regexp.MustCompile(`^\s*\$(\w+)\s*=`)

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		// Skip comments
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}

		// Rule start
		if matches := ruleNameRe.FindStringSubmatch(trimmed); matches != nil {
			if currentRule != nil {
				l.finalizeRule(currentRule)
				result = append(result, currentRule)
			}
			currentRule = &RuleInfo{
				Name:      matches[1],
				Namespace: "default", // YARA-X uses default namespace
				Meta:      make(map[string]string),
			}
			inRule = true
			inMeta = false
			inStrings = false
			inCondition = false
			braceDepth = 1
			continue
		}

		if !inRule || currentRule == nil {
			continue
		}

		// Track braces
		for _, ch := range trimmed {
			if ch == '{' {
				braceDepth++
			} else if ch == '}' {
				braceDepth--
			}
		}

		// Section detection
		if strings.HasPrefix(trimmed, "meta:") {
			inMeta = true
			inStrings = false
			inCondition = false
			continue
		}
		if strings.HasPrefix(trimmed, "strings:") {
			inMeta = false
			inStrings = true
			inCondition = false
			continue
		}
		if strings.HasPrefix(trimmed, "condition:") {
			inMeta = false
			inStrings = false
			inCondition = true
			continue
		}

		// Parse meta
		if inMeta {
			if matches := metaRe.FindStringSubmatch(trimmed); matches != nil {
				key := matches[1]
				val := strings.Trim(matches[2], `"`)
				currentRule.Meta[key] = val
			}
		}

		// Parse strings
		if inStrings {
			if matches := stringRe.FindStringSubmatch(trimmed); matches != nil {
				currentRule.Patterns = append(currentRule.Patterns, matches[1])
			}
		}

		// Parse condition
		if inCondition {
			currentRule.Conditions = append(currentRule.Conditions, trimmed)
		}

		// Rule end
		if braceDepth == 0 {
			l.finalizeRule(currentRule)
			result = append(result, currentRule)
			currentRule = nil
			inRule = false
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func (l *Loader) finalizeRule(ri *RuleInfo) {
	// Determine family from rule name
	ri.Family = ClassifyFamily(ri.Name)

	// Resolve score
	ri.Score = l.resolveScore(ri)
}

func ClassifyFamily(name string) string {
	switch {
	case strings.HasPrefix(name, "Judol_") && len(name) > 6 && name[6] >= '0' && name[6] <= '9':
		return "keywords"
	case strings.HasPrefix(name, "Judol_BlackSEO_"):
		return "blackseo"
	case strings.HasPrefix(name, "Judol_JS_"):
		return "js"
	case strings.HasPrefix(name, "Judol_Htaccess_"):
		return "htaccess"
	case strings.HasPrefix(name, "Judol_PHP_"):
		return "php"
	case strings.HasPrefix(name, "Judol_WP_"):
		return "wp"
	default:
		return "other"
	}
}

func (l *Loader) resolveScore(ri *RuleInfo) int {
	// 1. Try meta key from rule source
	if scoreStr, ok := ri.Meta[l.ScoreKey]; ok {
		if score, err := parseScore(scoreStr); err == nil {
			return score
		}
	}
	// 2. Try built-in table
	if score, ok := l.ScoreTable[ri.Name]; ok {
		return score
	}
	// 3. Default
	return l.DefaultScore
}

func parseScore(s string) (int, error) {
	s = strings.TrimSpace(s)
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	return n, err
}

// builtinScoreTable contains scores from the rule README.
// This will be populated after fetching and examining the actual rules.
func builtinScoreTable() map[string]int {
	return map[string]int{
		// Placeholder - will be filled after examining real rules
	}
}

// GetRuleInfo returns cached rule info or parses it.
func (l *Loader) GetRuleInfo(ruleName string) *RuleInfo {
	return l.ruleInfoCache[ruleName]
}

// CacheRuleInfo caches parsed rule info.
func (l *Loader) CacheRuleInfo(ri *RuleInfo) {
	l.ruleInfoCache[ri.Name] = ri
}

// Load loads all .yar/.yara files from the given paths (files or directories).
// It returns a RuleSet containing all parsed rules.
func Load(paths []string) (*RuleSet, error) {
	loader := NewLoader("score", 70)
	var allRules []Rule
	var sourceFiles []string
	seenFiles := make(map[string]bool)

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}

		var files []string
		if info.IsDir() {
			dirFiles, err := loader.LoadDirectory(path)
			if err != nil {
				return nil, fmt.Errorf("walk %s: %w", path, err)
			}
			files = dirFiles
		} else {
			files = []string{path}
		}

		for _, file := range files {
			if seenFiles[file] {
				continue
			}
			seenFiles[file] = true
			sourceFiles = append(sourceFiles, file)

			// Read file content for SourceText
			content, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", file, err)
			}

			ruleInfos, err := loader.ParseFile(file)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", file, err)
			}

			for _, ri := range ruleInfos {
				// Convert RuleInfo to Rule
				rule := Rule{
					Identifier: ri.Name,
					Namespace:  "judol", // Override default namespace
					Family:     Family(ri.Family),
					Score:      ri.Score,
					SourceFile: file,
					SourceText: string(content),
				}
				// Convert patterns
				for _, p := range ri.Patterns {
					rule.Patterns = append(rule.Patterns, Pattern{Identifier: p})
				}
				allRules = append(allRules, rule)
			}
		}
	}

	return &RuleSet{
		Rules:       allRules,
		SourceFiles: sourceFiles,
	}, nil
}

// GetRules returns all rules in the set.
func (rs *RuleSet) GetRules() []Rule {
	return rs.Rules
}

// GetRulesByFamily returns rules filtered by family.
func (rs *RuleSet) GetRulesByFamily(family Family) []Rule {
	var filtered []Rule
	for _, r := range rs.Rules {
		if r.Family == family {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// Count returns the number of rules.
func (rs *RuleSet) Count() int {
	return len(rs.Rules)
}

// CountByFamily returns counts per family.
func (rs *RuleSet) CountByFamily() map[Family]int {
	counts := make(map[Family]int)
	for _, r := range rs.Rules {
		counts[r.Family]++
	}
	return counts
}
