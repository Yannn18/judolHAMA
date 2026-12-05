package verdict

import (
	"strings"
	"testing"
)

func keywordMatch(rule string, score int) MatchInfo {
	return MatchInfo{
		Rule:      rule,
		Matched:   true,
		Profile:   "archive",
		PatternID: "$a",
		Score:     score,
		Family:    "keywords",
	}
}

func TestDetermineArchiveVerdict(t *testing.T) {
	config := DefaultVerdictConfig()
	evidence := ArchiveEvidence{
		SnapshotTime: "2024-01-02T03:04:05Z",
		SnapshotURL:  "https://web.archive.org/web/20240102030405id_/http://example.com/",
		Body:         "<html>slot gacor</html>",
	}

	t.Run("confirmed by score", func(t *testing.T) {
		v := DetermineArchiveVerdict("example.com", "example.com", []MatchInfo{keywordMatch("Judol_1", 90)}, evidence, config)
		if v == nil {
			t.Fatal("expected confirmed_archive verdict, got nil")
		}
		if v.State != StateConfirmedArchive {
			t.Errorf("State = %q, want %q", v.State, StateConfirmedArchive)
		}
		if v.Score != 90 || v.MaxScore != 90 {
			t.Errorf("Score/MaxScore = %d/%d, want 90/90", v.Score, v.MaxScore)
		}
		if v.ArchiveSnapshot != evidence.SnapshotTime {
			t.Errorf("ArchiveSnapshot = %q, want %q", v.ArchiveSnapshot, evidence.SnapshotTime)
		}
		if v.ArchiveURL != evidence.SnapshotURL {
			t.Errorf("ArchiveURL = %q, want %q", v.ArchiveURL, evidence.SnapshotURL)
		}
		if v.BodySHA256 == "" {
			t.Error("BodySHA256 is empty")
		}
		if !strings.HasPrefix(v.Reason, "archive_") {
			t.Errorf("Reason = %q, want archive_* prefix", v.Reason)
		}
	})

	t.Run("three keyword rules", func(t *testing.T) {
		matches := []MatchInfo{
			keywordMatch("Judol_1", 70),
			keywordMatch("Judol_2", 70),
			keywordMatch("Judol_3", 70),
		}
		v := DetermineArchiveVerdict("example.com", "example.com", matches, evidence, config)
		if v == nil || v.State != StateConfirmedArchive {
			t.Fatalf("expected confirmed_archive, got %+v", v)
		}
		if v.Reason != "archive_three_keyword_rules" {
			t.Errorf("Reason = %q", v.Reason)
		}
	})

	t.Run("technical plus keyword", func(t *testing.T) {
		tech := MatchInfo{Rule: "Judol_JS_1", Score: 70, Family: "js", Profile: "archive"}
		v := DetermineArchiveVerdict("example.com", "example.com", []MatchInfo{tech, keywordMatch("Judol_1", 70)}, evidence, config)
		if v == nil || v.State != StateConfirmedArchive {
			t.Fatalf("expected confirmed_archive, got %+v", v)
		}
		if v.Reason != "archive_technical_plus_keyword" {
			t.Errorf("Reason = %q", v.Reason)
		}
	})

	t.Run("insufficient evidence keeps unreachable", func(t *testing.T) {
		v := DetermineArchiveVerdict("example.com", "example.com", []MatchInfo{keywordMatch("Judol_1", 70)}, evidence, config)
		if v != nil {
			t.Fatalf("expected nil for keyword-only score %d, got %+v", 70, v)
		}
	})

	t.Run("below min score", func(t *testing.T) {
		v := DetermineArchiveVerdict("example.com", "example.com", []MatchInfo{keywordMatch("Judol_1", 50)}, evidence, config)
		if v != nil {
			t.Fatalf("expected nil for below-min score, got %+v", v)
		}
	})

	t.Run("non remote family ignored", func(t *testing.T) {
		php := MatchInfo{Rule: "Judol_PHP_1", Score: 99, Family: "php", Profile: "archive"}
		v := DetermineArchiveVerdict("example.com", "example.com", []MatchInfo{php}, evidence, config)
		if v != nil {
			t.Fatalf("expected nil for server-side-only rule, got %+v", v)
		}
	})

	t.Run("no matches", func(t *testing.T) {
		v := DetermineArchiveVerdict("example.com", "example.com", nil, evidence, config)
		if v != nil {
			t.Fatalf("expected nil with no matches, got %+v", v)
		}
	})
}
