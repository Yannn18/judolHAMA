package engine

import (
	"testing"
)

func TestFakeEngine_WithMatches(t *testing.T) {
	matches := map[string][]Match{
		"test data": {
			{
				Rule: Rule{
					Identifier: "Judol_1",
					Namespace:  "judol",
					Family:     "keywords",
					Score:      80,
					Patterns:   []Pattern{{Identifier: "$gambling"}},
				},
				Score:  80,
				Source: "html",
				Strings: []MatchString{
					{Offset: 10, Length: 8, Snippet: "gambling"},
				},
			},
		},
	}

	engine := NewFake(WithMatches(matches))
	defer engine.Close()

	result, err := engine.Scan([]byte("test data"))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("expected 1 match, got %d", len(result))
	}

	if result[0].Rule.Identifier != "Judol_1" {
		t.Errorf("expected rule Judol_1, got %s", result[0].Rule.Identifier)
	}

	if result[0].Score != 80 {
		t.Errorf("expected score 80, got %d", result[0].Score)
	}

	if result[0].Source != "html" {
		t.Errorf("expected source html, got %s", result[0].Source)
	}

	if len(result[0].Strings) != 1 {
		t.Errorf("expected 1 matched string, got %d", len(result[0].Strings))
	}
}

func TestFakeEngine_NoMatch(t *testing.T) {
	engine := NewFake()
	defer engine.Close()

	result, err := engine.Scan([]byte("unknown data"))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if result != nil && len(result) > 0 {
		t.Errorf("expected no matches, got %d", len(result))
	}
}

func TestFakeEngine_WithScanFunc(t *testing.T) {
	engine := NewFake(WithScanFunc(func(data []byte) ([]Match, error) {
		if len(data) > 100 {
			return []Match{{
				Rule:   Rule{Identifier: "LargeContent", Family: "other", Score: 50},
				Score:  50,
				Source: "html",
			}}, nil
		}
		return nil, nil
	}))
	defer engine.Close()

	// Small data - no match
	result, err := engine.Scan([]byte("small"))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if result != nil && len(result) > 0 {
		t.Errorf("expected no match for small data")
	}

	// Large data - match
	largeData := make([]byte, 200)
	result, err = engine.Scan(largeData)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 match for large data, got %d", len(result))
	}
	if result[0].Rule.Identifier != "LargeContent" {
		t.Errorf("expected LargeContent, got %s", result[0].Rule.Identifier)
	}
}

func TestFakeEngine_Close(t *testing.T) {
	engine := NewFake()
	if err := engine.Close(); err != nil {
		t.Errorf("Close returned error: %v", err)
	}
	// Multiple closes should be safe
	if err := engine.Close(); err != nil {
		t.Errorf("Second Close returned error: %v", err)
	}
}

func TestMatchString_SnippetBounded(t *testing.T) {
	// Verify that snippets are bounded (max 64 bytes as per PRD)
	// This is more of a documentation test - the fake engine doesn't enforce it,
	// but the real YARA-X backend should.
	snippet := makeSnippet("a", 64)
	match := Match{
		Strings: []MatchString{
			{Offset: 0, Length: 100, Snippet: snippet},
		},
	}
	if len(match.Strings[0].Snippet) > 64 {
		t.Errorf("snippet should be bounded to 64 bytes, got %d", len(match.Strings[0].Snippet))
	}
}

func makeSnippet(s string, n int) string {
	result := ""
	for i := 0; i < n; i++ {
		result += s
	}
	return result
}
