# judolHAMA

A Go CLI tool that reads domains/subdomains/URLs from a file or stdin, fetches each host with SSRF protection, matches responses against the INFOKOM-KI/yara-scan-judol YARA rules, and writes evidence-backed verdicts per host (JSONL, optional CSV).

## Features

- **Input**: Bare hosts, hosts-file format, adblock patterns, wildcards, URLs — with deduplication and stats
- **Fetch**: HTTPS-first with HTTP fallback, 3 User-Agent profiles (Browser, Googlebot, Mobile-Google) for cloaking detection
- **Security**: SSRF-guarded dialer (blocks private/reserved/CGNAT/link-local/loopback), body size caps, redirect caps, textual content only
- **YARA**: Classic YARA via `github.com/hillu/go-yara/v4` with system libyara-dev 4.6.0; `noyara` build tag for testing without cgo
- **Verdicts**: 13 states (confirmed, confirmed_archive, suspected, clean, blocked, challenge, parked, needs_render, non_text, empty, sinkholed, dead, unreachable) with score bands
- **Archive fallback**: `--archive-fallback` scans the latest Wayback snapshot of an unreachable host; confirmed gambling evidence yields `confirmed_archive` with the snapshot date/URL
- **Output**: JSONL (one per host) with matched rules, strings, offsets, SHA-256; optional CSV summary; resumable with `--resume`
- **Evidence**: Saves bodies for confirmed/suspected hosts to `--evidence-dir`
- **Concurrency**: Worker pool with configurable concurrency and global rate limiting

## Quick Start

```bash
# Install system dependency (libyara 4.3+)
make deps

# Fetch YARA rules from upstream
make fetch-rules

# Build with classic YARA
make build

# Build without YARA (for testing without cgo)
make build-noyara

# Run tests (no cgo required)
make test

# Scan a list of domains
./bin/judolHAMA -i domains.txt -r rules/combined -o results.jsonl
```

## CLI Usage

```bash
judolHAMA -i domains.txt -r rules/ -o results.jsonl [options]

Options:
  -i, --input string       Input file (- for stdin) (required)
  -r, --rules string       Rules directory or .yar files (required)
  -o, --output string      Output JSONL file (required)
  --csv string             Optional CSV summary output
  --concurrency int        Concurrent workers (default 50)
  --timeout duration       Per-request timeout (default 15s)
  --host-timeout duration  Per-host timeout (default 60s)
  --profiles string        Comma-separated: browser,googlebot,mobile-google (default "browser,googlebot")
  --max-body int           Max response body bytes (default 2097152)
  --max-redirects int      Max redirects (default 5)
  --rate float             Global requests/sec (0 = unlimited)
  --resume                 Resume from existing output file
  --evidence-dir string    Save bodies for confirmed/suspected
  --min-score int          Minimum score for suspected (default 60)
  --confirm-score int      Score for confirmed (default 80)
  --score-key string       Meta key for score in rule source (default "score")
  --default-score int      Fallback score (default 70)
  --verify-tls             Enable TLS verification
  --no-http-fallback       Disable HTTP fallback after HTTPS
  --blockpage-ip strings   Block page IPs to treat as sinkholed
  --markers string         Custom page markers file
  --archive-fallback       Check latest Wayback snapshot for unreachable hosts
  --archive-timeout duration  Per-request timeout for archive lookups (default 15s)
  --js-max int             Max same-host script files to fetch (default 0)
  --yara-timeout duration  Per-scan YARA timeout (default 10s)
  --check-rules            Compile rules and exit
  --limit int              Limit number of hosts to scan
  --quiet                  Suppress progress output
  --version                Show version
```

## Rule Families

| Prefix | Family | Remote Applicable |
|--------|--------|-------------------|
| `Judol_<digit>` | keywords | Yes (core) |
| `Judol_BlackSEO_*` | blackseo | Yes (except htaccess) |
| `Judol_JS_*` | js | Yes |
| `Judol_Htaccess_*` | htaccess | **No** (not served over HTTP) |
| `Judol_PHP_*` | php | **No** (server-side) |
| `Judol_WP_*` | wp | **No** (server-side) |

## Verdict States

| State | Meaning |
|-------|---------|
| `confirmed` | Score ≥ 80, or technical+keyword match, or ≥3 keyword rules, or cloaking promotion |
| `confirmed_archive` | Live host unreachable, but the latest Wayback snapshot confirms gambling (requires `--archive-fallback`); `archive_snapshot` records the snapshot date |
| `suspected` | Score 60-79, keyword-only below confirm threshold |
| `clean` | Normal page, no qualifying match |
| `blocked` | Government/ISP block page detected |
| `challenge` | CDN/WAF bot challenge |
| `parked` | Parking/for-sale page |
| `needs_render` | Minimal static text, scripts present |
| `non_text` | Non-textual content type |
| `empty` | Empty response body |
| `sinkholed` | Resolves only to blocked/sinkhole IPs |
| `dead` | NXDOMAIN |
| `unreachable` | Resolved but no usable response |

## Rule License

The YARA rules are sourced from **INFOKOM-KI/yara-scan-judol** (TangerangKota-CSIRT v1.0, 2026-05-06) and are licensed under the **TangerangKota-CSIRT Detection Rule License 1.0**.

### License Summary

**Permitted:**
- Defensive cyber security use (scanning, SIEM/EDR, incident response, forensics)
- Research and education with attribution
- Redistribution (original or modified) with license included, changes documented, attribution preserved

**Prohibited:**
- Malicious use (finding vulnerabilities in unauthorized systems)
- Facilitating illegal activities (including online gambling)
- Evading security detection for attacks
- Claiming ownership or releasing modified rules without attribution

**Disclaimer:** Rules provided "AS IS" — no warranty. Authors not liable for false positives/negatives, damages, or security incidents. Users must validate in their environment before production use.

**Required Attribution:**
> "YARA Rules oleh Nauliajati, TangerangKota-CSIRT <csirt@tangerangkota.go.id>"
> Tersedia di: https://csirt.tangerangkota.go.id

**Project Compliance:** Rules are fetched at setup via `scripts/fetch-rules.sh` (not bundled). LICENSE file copied from upstream. See `rule-metadata-report.md` for full rule metadata.

## Architecture

```
cmd/judolHAMA        flags, wiring, progress, signals
internal/input       parse and normalize lists
internal/page        classify page kind, title, script URLs, markers
internal/rules       load .yar files/dirs, parse rule names and scores
internal/engine      Engine interface, classic YARA backend, noyara stub, fake
internal/fetch       HTTP client, profiles, SSRF-guarded dialer, error classification
internal/verdict     families, bands, state decision
internal/scan        worker pool, per-host pipeline, evidence
internal/output      JSONL/CSV writers, resume loader
scripts/fetch-rules.sh  clone rules at setup
testdata/            synthetic gambling and benign fixtures
```

## Testing

```bash
# All tests (no cgo)
make test

# With race detector
make test-race

# Real engine tests (requires libyara-dev)
go test -v ./internal/engine/ -run TestRealEngineSmokeTest
go test -v ./internal/engine/ -run TestEndToEndScan
```

## Acceptance Criteria (PRD §10)

1. ✅ `go build` succeeds with classic YARA backend; `go test ./... -tags noyara` passes without cgo
2. ✅ 10,000-line mixed-format list scans to completion; `--resume` does zero new work
3. ✅ Googlebot-only gambling content yields `confirmed` with `cloaking=true`
4. ✅ Private address resolution never connects by default
5. ✅ Every `confirmed` record contains rule names, score, matched strings with offsets, body SHA-256

## Development

```bash
# Format, vet, test, build-noyara
make dev

# Check rule compilation
make check-rules

# Update rules from upstream
make fetch-rules
```

## Requirements

- Go 1.22+
- libyara-dev 4.3+ (for classic YARA build)
- Linux (primary), Windows/macOS with YARA library

## Author

Built per PRD.md specification for judolHAMA project.