//go:build noyara
// +build noyara

package engine

import "errors"

// ErrNoYARA is returned when YARA-X is not available (built with noyara tag).
var ErrNoYARA = errors.New("YARA-X not available (build with noyara tag)")

// New creates a new stub engine for builds without YARA-X.
// This is a no-op engine that returns no matches.
func New(rulePaths []string) (Engine, error) {
	return &stubEngine{}, nil
}

type stubEngine struct{}

func (s *stubEngine) Scan(data []byte) ([]Match, error) {
	return nil, nil
}

func (s *stubEngine) Close() error {
	return nil
}

// NewFakeEngine creates a fake engine for testing that uses the provided function.
// This is available in noyara builds for testing without cgo.
func NewFakeEngine(scanFunc func([]byte) ([]Match, error)) Engine {
	return &fakeEngine{scanFunc: scanFunc}
}

type fakeEngine struct {
	scanFunc func([]byte) ([]Match, error)
}

func (f *fakeEngine) Scan(data []byte) ([]Match, error) {
	if f.scanFunc != nil {
		return f.scanFunc(data)
	}
	return nil, nil
}

func (f *fakeEngine) Close() error {
	return nil
}
