package scan

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"judolHAMA/internal/archive"
	"judolHAMA/internal/engine"
	"judolHAMA/internal/fetch"
	"judolHAMA/internal/verdict"
)

type fakeArchive struct {
	mu    sync.Mutex
	snap  *archive.Snapshot
	err   error
	calls int
}

func (f *fakeArchive) Latest(ctx context.Context, host string) (*archive.Snapshot, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return f.snap, f.err
}

func (f *fakeArchive) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newArchiveSnapshot(body string) *archive.Snapshot {
	ts, _ := time.ParseInLocation("20060102150405", "20240102030405", time.UTC)
	return &archive.Snapshot{
		Timestamp:   "20240102030405",
		Original:    "http://unreachable.example.com/",
		URL:         "https://web.archive.org/web/20240102030405id_/http://unreachable.example.com/",
		Body:        []byte(body),
		ContentType: "text/html",
		Time:        ts,
	}
}

func newArchiveEngine(score int) *engine.FakeEngine {
	return engine.NewFake(engine.WithScanFunc(func(data []byte) ([]engine.Match, error) {
		if !strings.Contains(string(data), "slot gacor") {
			return nil, nil
		}
		return []engine.Match{{
			Rule: engine.Rule{
				Identifier: "Judol_1",
				Namespace:  "judol",
				Family:     "keywords",
				Score:      score,
			},
			Score:  score,
			Source: "archive",
			Strings: []engine.MatchString{
				{Identifier: "$a", Offset: 1, Length: 10, Snippet: "slot gacor"},
			},
		}}, nil
	}))
}

func TestScanHost_ArchiveFallback(t *testing.T) {
	tests := []struct {
		name         string
		liveErr      error
		liveBody     string
		snap         *archive.Snapshot
		snapErr      error
		engine       *engine.FakeEngine
		wantState    verdict.VerdictState
		wantCalls    int
		wantSnap     bool
		wantEvidence bool
		withClient   bool
	}{
		{
			name:         "unreachable with archived gambling evidence",
			liveErr:      errors.New("dial tcp: connection refused"),
			snap:         newArchiveSnapshot("<html>slot gacor archive</html>"),
			engine:       newArchiveEngine(90),
			wantState:    verdict.StateConfirmedArchive,
			wantCalls:    1,
			wantSnap:     true,
			wantEvidence: true,
			withClient:   true,
		},
		{
			name:       "unreachable with archived content below threshold",
			liveErr:    errors.New("dial tcp: connection refused"),
			snap:       newArchiveSnapshot("<html>slot gacor archive</html>"),
			engine:     newArchiveEngine(70),
			wantState:  verdict.StateUnreachable,
			wantCalls:  1,
			withClient: true,
		},
		{
			name:       "unreachable with archived clean content",
			liveErr:    errors.New("dial tcp: connection refused"),
			snap:       newArchiveSnapshot("<html>benign archived page</html>"),
			engine:     newArchiveEngine(90),
			wantState:  verdict.StateUnreachable,
			wantCalls:  1,
			withClient: true,
		},
		{
			name:       "unreachable with no snapshot",
			liveErr:    errors.New("dial tcp: connection refused"),
			snapErr:    archive.ErrNoSnapshot,
			engine:     newArchiveEngine(90),
			wantState:  verdict.StateUnreachable,
			wantCalls:  1,
			withClient: true,
		},
		{
			name:       "reachable clean host never consults archive",
			liveBody:   benignHTML,
			snap:       newArchiveSnapshot("<html>slot gacor archive</html>"),
			engine:     newArchiveEngine(90),
			wantState:  verdict.StateClean,
			wantCalls:  0,
			withClient: true,
		},
		{
			name:       "fallback disabled keeps unreachable",
			liveErr:    errors.New("dial tcp: connection refused"),
			snap:       newArchiveSnapshot("<html>slot gacor archive</html>"),
			engine:     newArchiveEngine(90),
			wantState:  verdict.StateUnreachable,
			wantCalls:  0,
			withClient: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := newTestConfig()
			config.Profiles = []fetch.Profile{fetch.ProfileBrowser}
			config.Concurrency = 1
			if tt.wantEvidence {
				config.EvidenceDir = t.TempDir()
			}

			fake := newFakeFetcher(config.Profiles, tt.liveBody)
			fake.responseError = tt.liveErr

			var arch *fakeArchive
			if tt.withClient {
				arch = &fakeArchive{snap: tt.snap, err: tt.snapErr}
				config.Archive = arch
			}

			eng := tt.engine
			defer eng.Close()

			result := ScanHost(context.Background(), "unreachable.example.com", "unreachable.example.com", "", fake, eng, newTestRuleSet(), config.Markers, config)
			if result == nil || result.Verdict == nil {
				t.Fatal("expected a verdict")
			}

			if result.Verdict.State != tt.wantState {
				t.Errorf("State = %q, want %q (error=%q)", result.Verdict.State, tt.wantState, result.Verdict.Error)
			}

			if arch != nil {
				if got := arch.callCount(); got != tt.wantCalls {
					t.Errorf("archive calls = %d, want %d", got, tt.wantCalls)
				}
			}

			if tt.wantSnap {
				if result.Verdict.ArchiveSnapshot == "" {
					t.Error("ArchiveSnapshot is empty")
				}
				if result.Verdict.ArchiveURL == "" {
					t.Error("ArchiveURL is empty")
				}
				if result.Verdict.BodySHA256 == "" {
					t.Error("BodySHA256 is empty")
				}
				if len(result.Verdict.Matches) == 0 {
					t.Error("expected matched rules from archive")
				}
				for _, m := range result.Verdict.Matches {
					if m.Profile != "archive" {
						t.Errorf("match profile = %q, want archive", m.Profile)
					}
				}
				if !result.Verdict.State.IsPositive() {
					t.Error("confirmed_archive should be a positive verdict")
				}
				if tt.wantEvidence {
					if result.Verdict.Evidence == "" {
						t.Error("Evidence path is empty")
					} else if _, err := os.Stat(result.Verdict.Evidence); err != nil {
						t.Errorf("evidence file not found: %v", err)
					}
				}
			}
		})
	}
}
