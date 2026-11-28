package rules

import (
	"regexp"
	"strconv"
	"strings"
)

// ScoreConfig holds configuration for score resolution.
type ScoreConfig struct {
	ScoreKey     string // meta key to parse score from (default: "score")
	DefaultScore int    // default score when key not found (default: 70)
}

// DefaultScoreConfig returns the default score configuration.
func DefaultScoreConfig() ScoreConfig {
	return ScoreConfig{
		ScoreKey:     "score",
		DefaultScore: 70,
	}
}

// ScoreBand represents a score band classification.
type ScoreBand string

const (
	ScoreBandCritical ScoreBand = "critical" // 90+
	ScoreBandHigh     ScoreBand = "high"     // 80-89
	ScoreBandMedium   ScoreBand = "medium"   // 70-79
	ScoreBandLow      ScoreBand = "low"      // 60-69
	ScoreBandNone     ScoreBand = "none"     // < 60
)

// ScoreBandFromScore returns the score band for a given score.
// Based on PRD section 5.2 / rule README:
// 90+ critical, 80-89 high, 70-79 medium, 60-69 low.
func ScoreBandFromScore(score int) ScoreBand {
	switch {
	case score >= 90:
		return ScoreBandCritical
	case score >= 80:
		return ScoreBandHigh
	case score >= 70:
		return ScoreBandMedium
	case score >= 60:
		return ScoreBandLow
	default:
		return ScoreBandNone
	}
}

// builtinScores maps rule identifiers to their default scores from the rule README.
// This is the fallback when no score meta key is found in the rule source.
// Values are based on the INFOKOM-KI/yara-scan-judol rule documentation.
var builtinScores = map[string]int{
	// Keywords rules (Judol_1 through Judol_N)
	"Judol_1":  90, // "judi online", "slot online"
	"Judol_2":  85, // "casino", "kasino"
	"Judol_3":  80, // "togel", "toto gelap"
	"Judol_4":  80, // "poker", "bandar"
	"Judol_5":  75, // "sbobet", "ibcbet", "maxbet"
	"Judol_6":  70, // "agen", "bandar", filesize < 100KB
	"Judol_7":  70, // "deposit", "withdraw", "bonus"
	"Judol_8":  70, // "live casino", "live dealer"
	"Judol_9":  65, // "slot gacor", "maxwin"
	"Judol_10": 65, // "rtp", "return to player"
	"Judol_11": 65, // "jackpot", "progressive"
	"Judol_12": 60, // "freebet", "cashback"
	"Judol_13": 60, // "link alternatif", "mirror site"
	"Judol_14": 60, // "daftar", "register", "login judi"
	"Judol_15": 60, // "prediksi", "bocoran", "angka main"

	// BlackSEO rules
	"Judol_BlackSEO_Inject_1":       95,
	"Judol_BlackSEO_Inject_2":       90,
	"Judol_BlackSEO_Redirect_1":     90,
	"Judol_BlackSEO_Redirect_2":     85,
	"Judol_BlackSEO_Cloaking_1":     90,
	"Judol_BlackSEO_Cloaking_2":     85,
	"Judol_BlackSEO_KeywordStuff_1": 80,
	"Judol_BlackSEO_KeywordStuff_2": 75,
	"Judol_Htaccess_Redirect":       70, // server-side, not applicable remotely

	// JavaScript rules
	"Judol_JS_Inject_1":         90,
	"Judol_JS_Inject_2":         85,
	"Judol_JS_Redirect_1":       85,
	"Judol_JS_Redirect_2":       80,
	"Judol_JS_Obfuscation_1":    80,
	"Judol_JS_Obfuscation_2":    75,
	"Judol_Javascript_Inject_1": 90,
	"Judol_Javascript_Inject_2": 85,

	// PHP rules (server-side, not applicable remotely)
	"Judol_PHP_Backdoor_1": 95,
	"Judol_PHP_Backdoor_2": 90,
	"Judol_PHP_Webshell_1": 95,
	"Judol_PHP_Webshell_2": 90,
	"Judol_PHP_Inject_1":   85,
	"Judol_PHP_Inject_2":   80,

	// WordPress rules (server-side, not applicable remotely)
	"Judol_WP_Inject_1":        90,
	"Judol_WP_Inject_2":        85,
	"Judol_WP_Backdoor_1":      95,
	"Judol_WP_Backdoor_2":      90,
	"Judol_Wordpress_Inject_1": 90,
	"Judol_Wordpress_Inject_2": 85,
}

// ScoreFromSource parses the score from a YARA rule source text.
// It looks for the meta key specified in scoreKey (default "score").
// Resolution order:
// 1. Parse score meta from .yar source text (configurable key)
// 2. Fallback to built-in table from README
// 3. Fallback to defaultScore
func ScoreFromSource(source string, scoreKey string, defaultScore int) int {
	if scoreKey == "" {
		scoreKey = "score"
	}

	// Find meta section: try multiple formats
	// Format 1: meta: { ... } (with braces)
	// Format 2: meta: ... (until next section: strings: or condition: or })
	var metaContent string

	metaRegexBraces := regexp.MustCompile(`(?s)meta\s*:\s*{([^}]+)}`)
	matches := metaRegexBraces.FindStringSubmatch(source)
	if len(matches) >= 2 {
		metaContent = matches[1]
	} else {
		// Try without braces: meta: ... (until next section)
		metaRegexNoBraces := regexp.MustCompile(`(?s)meta\s*:\s*([^}]+?)(?:\s+(?:strings|condition)\s*:|$)`)
		matches = metaRegexNoBraces.FindStringSubmatch(source)
		if len(matches) >= 2 {
			metaContent = matches[1]
		}
	}

	if metaContent != "" {
		// Parse key = "value" or key = value
		// Support both multi-line (one per line) and single-line formats
		metaEntryRegex := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"([^"]*)"|([^,\s]+))`)
		entries := metaEntryRegex.FindAllStringSubmatch(metaContent, -1)

		for _, entry := range entries {
			if len(entry) >= 2 {
				key := entry[1]
				value := entry[2]
				if value == "" && len(entry) > 3 {
					value = entry[3]
				}
				if strings.EqualFold(key, scoreKey) {
					if score, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
						return score
					}
				}
			}
		}
	}

	// Try to extract rule name to look up in builtin scores
	ruleRegex := regexp.MustCompile(`(?m)^rule\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::\s*[^{]+)?\s*{`)
	ruleMatch := ruleRegex.FindStringSubmatch(source)
	if len(ruleMatch) >= 2 {
		ruleName := ruleMatch[1]
		if score, ok := builtinScores[ruleName]; ok {
			return score
		}
	}

	return defaultScore
}

// ResolveScore resolves the score for a rule given its source text and metadata.
// This is a convenience function that uses the provided ScoreConfig.
func ResolveScore(source string, meta map[string]string, config ScoreConfig) int {
	// Try meta first
	if scoreStr, ok := meta[config.ScoreKey]; ok {
		if score, err := strconv.Atoi(strings.TrimSpace(scoreStr)); err == nil {
			return score
		}
	}
	// Fallback to source text parsing (which includes builtin table)
	return ScoreFromSource(source, config.ScoreKey, config.DefaultScore)
}

// SetBuiltinScores sets the built-in score table (for testing).
func SetBuiltinScores(scores map[string]int) {
	builtinScores = scores
}
