//go:build !noyara
// +build !noyara

package engine

import (
	"os"
	"testing"
)

// TestRealEngineSmokeTest is a real-engine smoke test that verifies the YARA engine
// correctly matches gambling content and doesn't match benign content.
// This test requires the classic YARA library (libyara >= 4.3) to be installed
// and the INFOKOM rules to be fetched via: run scripts/fetch-rules.sh
func TestRealEngineSmokeTest(t *testing.T) {
	// Skip if rules/combined is not available (not fetched yet)
	// This test requires the real INFOKOM rules from https://github.com/INFOKOM-KI/yara-scan-judol
	// Run: make fetch-rules  OR  ./scripts/fetch-rules.sh
	if _, err := os.Stat("../../rules/combined"); os.IsNotExist(err) {
		t.Skip("Skipping real engine smoke test: INFOKOM rules not found at ../../rules/combined. Run 'make fetch-rules' or './scripts/fetch-rules.sh' to fetch them.")
	}

	// Create a synthetic gambling page that should match keyword rules
	gamblingPage := []byte(`<!DOCTYPE html>
<html>
<head>
    <title>Situs Judi Online Terpercaya</title>
    <meta name="keywords" content="slot gacor, bocoran rtp, judi online, situs judi, deposit pulsa">
</head>
<body>
    <h1>Selamat Datang di Situs Slot Gacor Terpercaya</h1>
    <p>Daftar sekarang dan dapatkan bonus new member 100%</p>
    <p>Slot gacor hari ini: Gates of Olympus, Sweet Bonanza, Mahjong Ways</p>
    <p>Deposit pulsa tanpa potongan via Dana, GoPay, OVO</p>
    <p>Link alternatif slot gacor maxwin anti navir</p>
    <p>Bocoran RTP live pragmatic play pg soft habanero</p>
    <p>Agen slot terpercaya situs judi online resmi</p>
    <p>Bandar togel online deposit pulsa 10rb</p>
</body>
</html>`)

	// Create a benign page that should NOT match any gambling rules
	benignPage := []byte(`<!DOCTYPE html>
<html>
<head>
    <title>Example Benign Page</title>
    <meta name="keywords" content="technology, programming, software, development">
</head>
<body>
    <h1>Welcome to Our Technology Blog</h1>
    <p>This is a benign page about software development.</p>
    <p>We discuss programming languages like Go, Python, and JavaScript.</p>
    <p>Learn about best practices for building web applications.</p>
    <p>Contact us for more information about our services.</p>
</body>
</html>`)

	// Create engine with the rules
	rulePaths := []string{"../../rules/combined"}
	eng, err := New(rulePaths)
	if err != nil {
		t.Fatalf("Failed to create engine: %v", err)
	}
	defer eng.Close()

	// Test 1: Scan gambling page - should match
	t.Run("GamblingPage", func(t *testing.T) {
		matches, err := eng.Scan(gamblingPage)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}

		if len(matches) == 0 {
			t.Fatalf("Expected matches for gambling page, got none")
		}

		t.Logf("Gambling page matched %d rules:", len(matches))
		for _, m := range matches {
			t.Logf("  Rule: %s, Family: %s, Score: %d, Strings: %d",
				m.Rule.Identifier, m.Rule.Family, m.Score, len(m.Strings))
			for _, s := range m.Strings {
				t.Logf("    String: %s at offset %d (len=%d): %q",
					s.Identifier, s.Offset, s.Length, s.Snippet)
			}
		}

		// Verify at least one keyword rule matched
		keywordMatch := false
		for _, m := range matches {
			if m.Rule.Family == "keywords" {
				keywordMatch = true
				break
			}
		}
		if !keywordMatch {
			t.Errorf("Expected at least one keyword rule match")
		}
	})

	// Test 2: Scan benign page - should NOT match
	t.Run("BenignPage", func(t *testing.T) {
		matches, err := eng.Scan(benignPage)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}

		if len(matches) > 0 {
			t.Logf("Benign page unexpectedly matched %d rules:", len(matches))
			for _, m := range matches {
				t.Logf("  Rule: %s, Family: %s, Score: %d",
					m.Rule.Identifier, m.Rule.Family, m.Score)
			}
			t.Errorf("Expected no matches for benign page, got %d", len(matches))
		}
	})
}
