.PHONY: build test build-noyara clean fmt vet lint check-rules fetch-rules deps check-deps

# Default target
all: build

# Build with classic YARA (requires cgo and libyara-dev >= 4.3)
build:
	go build -o bin/judolHAMA ./cmd/judolHAMA

# Build without YARA (noyara build tag) - for testing without cgo
build-noyara:
	go build -tags noyara -o bin/judolHAMA-noyara ./cmd/judolHAMA

# Run tests without YARA
test:
	go test -tags noyara -v -timeout 60s ./...

# Run tests with race detector
test-race:
	go test -tags noyara -race -timeout 60s ./...

# Run tests with race detector and multiple iterations (for flakiness detection)
test-race-iter:
	go test -tags noyara -race -timeout 60s -count=20 ./...

# Run real engine smoke test (requires INFOKOM rules via 'make fetch-rules')
# This target FAILS if rules are not available, instead of skipping
test-real:
	@if [ ! -d "rules/combined" ]; then \
		echo "ERROR: INFOKOM rules not found at rules/combined"; \
		echo "Run 'make fetch-rules' to fetch them first"; \
		exit 1; \
	fi
	go test -v -run "TestRealEngineSmokeTest" ./internal/engine/

# Format code
fmt:
	gofmt -w .

# Check formatting (exits non-zero if files need formatting)
fmt-check:
	@gofmt -l . | grep -q . && echo "Files need formatting:" && gofmt -l . && exit 1 || echo "All files formatted"

# Vet code
vet:
	go vet ./...

# Lint (fmt + vet)
lint: fmt vet

# Clean build artifacts
clean:
	rm -rf bin/

# Check rules compilation (requires classic YARA)
check-rules: build
	./bin/judolHAMA --check-rules -r rules/

# Fetch YARA rules from upstream
fetch-rules:
	./scripts/fetch-rules.sh

# Development workflow: fmt, vet, test, build-noyara
dev: lint test build-noyara

# Development workflow with format check
dev-check: fmt-check vet test build-noyara

# Check if classic YARA dependencies are available
check-deps:
	@echo "Checking libyara..."
	@pkg-config --modversion yara || (echo "libyara not found. Run 'make deps' to install." && exit 1)
	@echo "libyara found: OK"

# Install libyara-dev (system package - requires YARA 4.3+)
deps:
	@echo "Installing libyara-dev from system package..."
	@sudo apt update && sudo apt install -y libyara-dev
	@echo "Verifying installation..."
	@pkg-config --modversion yara