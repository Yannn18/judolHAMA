package archive

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T, cdxBody, snapshotBody string) (*httptest.Server, *string, *string) {
	t.Helper()
	var cdxQuery, snapshotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/cdx/search/cdx":
			cdxQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, cdxBody)
		case strings.HasPrefix(r.URL.Path, "/web/"):
			snapshotPath = r.URL.Path
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, snapshotBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, &cdxQuery, &snapshotPath
}

func TestClientLatest(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],["20240102030405","http://example.com/","200"]]`
	server, cdxQuery, snapshotPath := newTestServer(t, cdx, "<html>archived gambling page</html>")

	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second, MaxBody: 1024})
	snap, err := client.Latest(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Latest returned error: %v", err)
	}

	if snap.Timestamp != "20240102030405" {
		t.Errorf("Timestamp = %q, want 20240102030405", snap.Timestamp)
	}
	if got, want := snap.Date(), "2024-01-02T03:04:05Z"; got != want {
		t.Errorf("Date() = %q, want %q", got, want)
	}
	if snap.Original != "http://example.com/" {
		t.Errorf("Original = %q", snap.Original)
	}
	if string(snap.Body) != "<html>archived gambling page</html>" {
		t.Errorf("Body = %q", string(snap.Body))
	}
	if !strings.Contains(*cdxQuery, "url=example.com") {
		t.Errorf("CDX query missing url parameter: %s", *cdxQuery)
	}
	if !strings.Contains(*cdxQuery, "limit=-1") || !strings.Contains(*cdxQuery, "fastLatest=true") {
		t.Errorf("CDX query missing latest-capture parameters: %s", *cdxQuery)
	}
	if !strings.HasPrefix(*snapshotPath, "/web/20240102030405id_/http://example.com/") {
		t.Errorf("snapshot path = %q", *snapshotPath)
	}
}

func TestClientLatestPicksNewestRow(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],
		["20200101000000","http://example.com/old","200"],
		["20250101000000","http://example.com/new","200"]]`
	server, _, _ := newTestServer(t, cdx, "newest")

	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second})
	snap, err := client.Latest(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Latest returned error: %v", err)
	}
	if snap.Timestamp != "20250101000000" {
		t.Errorf("Timestamp = %q, want newest 20250101000000", snap.Timestamp)
	}
}

func TestClientLatestNoSnapshot(t *testing.T) {
	tests := []struct {
		name string
		cdx  string
	}{
		{name: "empty array", cdx: `[]`},
		{name: "header only", cdx: `[["timestamp","original","statuscode"]]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, _, _ := newTestServer(t, tt.cdx, "")
			client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second})
			_, err := client.Latest(context.Background(), "example.com")
			if !errors.Is(err, ErrNoSnapshot) {
				t.Fatalf("err = %v, want ErrNoSnapshot", err)
			}
		})
	}
}

func TestClientLatestInvalidMetadata(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],["not-a-timestamp","http://example.com/","200"]]`
	server, _, _ := newTestServer(t, cdx, "body")
	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second})
	_, err := client.Latest(context.Background(), "example.com")
	if !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("err = %v, want ErrInvalidSnapshot", err)
	}
}

func TestClientLatestBodyTooLarge(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],["20240102030405","http://example.com/","200"]]`
	server, _, _ := newTestServer(t, cdx, strings.Repeat("x", 64))
	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second, MaxBody: 16})
	_, err := client.Latest(context.Background(), "example.com")
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err = %v, want ErrBodyTooLarge", err)
	}
}

func TestClientLatestNonText(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],["20240102030405","http://example.com/","200"]]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdx/search/cdx" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, cdx)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write([]byte{0x89, 0x50, 0x4e, 0x47})
	}))
	defer server.Close()

	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second})
	_, err := client.Latest(context.Background(), "example.com")
	if !errors.Is(err, ErrNonText) {
		t.Fatalf("err = %v, want ErrNonText", err)
	}
}

func TestClientLatestRejectsOffsiteRedirect(t *testing.T) {
	const cdx = `[["timestamp","original","statuscode"],["20240102030405","http://example.com/","200"]]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdx/search/cdx" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, cdx)
			return
		}
		http.Redirect(w, r, "http://evil.invalid/", http.StatusFound)
	}))
	defer server.Close()

	client := NewClient(Config{BaseURL: server.URL, Timeout: 5 * time.Second})
	_, err := client.Latest(context.Background(), "example.com")
	if !errors.Is(err, ErrUnsafeRedirect) {
		t.Fatalf("err = %v, want ErrUnsafeRedirect", err)
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := map[string]string{
		"example.com":                  "example.com",
		"https://example.com/path?q=1": "example.com",
		" example.com. ":               "example.com",
		"":                             "",
	}
	for in, want := range tests {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
