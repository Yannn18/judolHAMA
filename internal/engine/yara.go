//go:build !noyara
// +build !noyara

package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hillu/go-yara/v4"
)

// NewYARAEngine creates a new classic YARA engine with the given rule files.
func NewYARAEngine(rulePaths []string) (Engine, error) {
	compiler, err := yara.NewCompiler()
	if err != nil {
		return nil, fmt.Errorf("failed to create YARA compiler: %w", err)
	}
	defer compiler.Destroy()

	// Read and add each rule file (or directory)
	for _, path := range rulePaths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("failed to stat %s: %w", path, err)
		}

		if info.IsDir() {
			// Walk directory and add all .yar/.yara files
			err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && (strings.HasSuffix(p, ".yar") || strings.HasSuffix(p, ".yara")) {
					content, err := os.ReadFile(p)
					if err != nil {
						return fmt.Errorf("failed to read rule file %s: %w", p, err)
					}
					// Use "judol" namespace as per PRD
					err = compiler.AddString(string(content), "judol")
					if err != nil {
						// Check for compilation errors
						var errMsgs []string
						for _, e := range compiler.Errors {
							errMsgs = append(errMsgs, fmt.Sprintf("%s:%d: %s", e.Filename, e.Line, e.Text))
						}
						for _, w := range compiler.Warnings {
							errMsgs = append(errMsgs, fmt.Sprintf("%s:%d: warning: %s", w.Filename, w.Line, w.Text))
						}
						if len(errMsgs) > 0 {
							return fmt.Errorf("compilation errors in %s: %s", p, strings.Join(errMsgs, "; "))
						}
						return fmt.Errorf("failed to add rule file %s: %w", p, err)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			// Single file
			content, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("failed to read rule file %s: %w", path, err)
			}
			// Use "judol" namespace as per PRD
			err = compiler.AddString(string(content), "judol")
			if err != nil {
				// Check for compilation errors
				var errMsgs []string
				for _, e := range compiler.Errors {
					errMsgs = append(errMsgs, fmt.Sprintf("%s:%d: %s", e.Filename, e.Line, e.Text))
				}
				for _, w := range compiler.Warnings {
					errMsgs = append(errMsgs, fmt.Sprintf("%s:%d: warning: %s", w.Filename, w.Line, w.Text))
				}
				if len(errMsgs) > 0 {
					return nil, fmt.Errorf("compilation errors in %s: %s", path, strings.Join(errMsgs, "; "))
				}
				return nil, fmt.Errorf("failed to add rule file %s: %w", path, err)
			}
		}
	}

	rules, err := compiler.GetRules()
	if err != nil {
		return nil, fmt.Errorf("failed to get compiled rules: %w", err)
	}

	e := &yaraEngine{
		rules: rules,
	}
	runtime.SetFinalizer(e, (*yaraEngine).Close)
	return e, nil
}

type yaraEngine struct {
	rules *yara.Rules
}

func (e *yaraEngine) Scan(data []byte) ([]Match, error) {
	if e.rules == nil {
		return nil, errors.New("rules not initialized")
	}

	// Use MatchRules to collect matches via callback
	var matchRules yara.MatchRules
	err := e.rules.ScanMem(data, 0, 10*time.Second, &matchRules)
	if err != nil {
		return nil, err
	}

	result := make([]Match, 0, len(matchRules))

	for _, m := range matchRules {
		// Get rule metadata
		identifier := m.Rule
		namespace := m.Namespace

		// Get score from metadata
		score := 0
		if len(m.Metas) > 0 {
			for _, meta := range m.Metas {
				if meta.Identifier == "score" {
					switch v := meta.Value.(type) {
					case int:
						score = v
					case float64:
						score = int(v)
					case string:
						fmt.Sscanf(v, "%d", &score)
					}
					break
				}
			}
		}

		// Determine family from rule name
		family := classifyFamily(identifier)

		// Get patterns
		var patterns []Pattern
		for _, s := range m.Strings {
			patterns = append(patterns, Pattern{Identifier: s.Name})
		}

		ruleObj := Rule{
			Identifier: identifier,
			Namespace:  namespace,
			Family:     family,
			Score:      score,
			Patterns:   patterns,
		}

		// Get string matches
		var matchStrings []MatchString
		for _, s := range m.Strings {
			actualOffset := int(s.Offset)
			actualLength := len(s.Data)

			snippet := ""
			if actualOffset >= 0 && actualOffset < len(data) {
				end := actualOffset + actualLength
				if end > len(data) {
					end = len(data)
				}
				snippet = string(data[actualOffset:end])
				// Bound snippet to 64 bytes per PRD
				if len(snippet) > 64 {
					snippet = snippet[:64]
				}
			}

			matchStrings = append(matchStrings, MatchString{
				Identifier: s.Name,
				Offset:     actualOffset,
				Length:     actualLength,
				Snippet:    snippet,
			})
		}

		// Limit to 5 matched strings per rule (per PRD)
		if len(matchStrings) > 5 {
			matchStrings = matchStrings[:5]
		}

		result = append(result, Match{
			Rule:    ruleObj,
			Score:   score,
			Source:  "html", // Will be overridden by caller
			Strings: matchStrings,
		})
	}

	return result, nil
}

func (e *yaraEngine) Close() error {
	if e.rules != nil {
		e.rules.Destroy()
		e.rules = nil
	}
	return nil
}

// classifyFamily determines the rule family from the rule identifier.
func classifyFamily(name string) string {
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

// New creates a new classic YARA engine with the given rule files.
// This is the main entry point for creating an engine.
func New(rulePaths []string) (Engine, error) {
	return NewYARAEngine(rulePaths)
}
