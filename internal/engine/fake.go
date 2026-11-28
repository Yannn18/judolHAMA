package engine

// FakeEngine is a test-only engine that returns pre-configured matches.
// It does not require cgo and works with the noyara build tag.
type FakeEngine struct {
	matches  map[string][]Match
	scanFunc func([]byte) ([]Match, error)
}

// FakeOption configures a FakeEngine.
type FakeOption func(*FakeEngine)

// WithMatches sets the matches to return for specific input keys.
// The key is a string that must match the scanned data exactly (or use WithScanFunc for custom logic).
func WithMatches(matches map[string][]Match) FakeOption {
	return func(f *FakeEngine) {
		f.matches = matches
	}
}

// WithScanFunc sets a custom scan function for dynamic matching.
func WithScanFunc(fn func([]byte) ([]Match, error)) FakeOption {
	return func(f *FakeEngine) {
		f.scanFunc = fn
	}
}

// NewFake creates a new FakeEngine with the given options.
func NewFake(opts ...FakeOption) *FakeEngine {
	f := &FakeEngine{
		matches: make(map[string][]Match),
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// Scan implements the Engine interface.
// It looks up the input data in the matches map (by string representation),
// or uses the custom scan function if provided.
func (f *FakeEngine) Scan(data []byte) ([]Match, error) {
	if f.scanFunc != nil {
		return f.scanFunc(data)
	}
	key := string(data)
	if matches, ok := f.matches[key]; ok {
		return matches, nil
	}
	return nil, nil
}

// Close implements the Engine interface (no-op for fake).
func (f *FakeEngine) Close() error {
	return nil
}
