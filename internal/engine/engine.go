// Package engine provides the YARA scanning engine interface and implementations.
package engine

import "errors"

// ErrYARANotAvailable is returned when the YARA engine is not available
// (built with the noyara build tag).
var ErrYARANotAvailable = errors.New("yara not available: build without noyara tag")

// Match represents a single rule match with its associated metadata.
type Match struct {
	// Rule is the rule that matched.
	Rule Rule
	// Score is the rule's score (from meta or defaults).
	Score int
	// Source indicates where the match came from: "html" or "js:<url>".
	Source string
	// Strings contains up to 5 matched strings with offset and snippet.
	Strings []MatchString
}

// Rule represents a compiled YARA rule.
type Rule struct {
	// Identifier is the rule's identifier (e.g., "Judol_1").
	Identifier string
	// Namespace is the rule's namespace.
	Namespace string
	// Family is the rule family derived from the identifier (keywords, blackseo, js, htaccess, php, wp, other).
	Family string
	// Score is the rule's score parsed from meta or defaults.
	Score int
	// Patterns is the list of patterns in this rule.
	Patterns []Pattern
}

// Pattern represents a YARA pattern within a rule.
type Pattern struct {
	// Identifier is the pattern's identifier (e.g., "$keyword1").
	Identifier string
}

// MatchString represents a matched string with its location and a snippet.
type MatchString struct {
	// Identifier is the pattern identifier that matched (e.g., "$keyword1").
	Identifier string
	// Offset is the byte offset of the match in the scanned data.
	Offset int
	// Length is the length of the matched string.
	Length int
	// Snippet is a bounded snippet of the matched data (max 64 bytes).
	Snippet string
}

// Engine is the interface for scanning data with YARA rules.
type Engine interface {
	// Scan scans the given data against compiled YARA rules.
	// Returns a slice of Match objects for each rule that matched.
	Scan(data []byte) ([]Match, error)

	// Close releases any resources held by the engine.
	Close() error
}

// CompileError represents an error during rule compilation.
type CompileError struct {
	File    string
	Message string
}

func (e *CompileError) Error() string {
	return "compile " + e.File + ": " + e.Message
}
