.PHONY: test test-race vet build build-ui build-all build-darwin build-android clean

GO ?= go
BINARY := omnipulse
VERSION ?= 1.0.0
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_TIME := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildTime=$(BUILD_TIME)

test:
	$(GO) test -v ./...

test-race:
	$(GO) test -v -race ./...

vet:
	$(GO) vet ./...

build-ui:
	cd web-terminal && npm run build

build:
	mkdir -p dist
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY) ./cmd/omnipulse

build-darwin:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64 ./cmd/omnipulse
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 ./cmd/omnipulse

build-android:
	mkdir -p dist
	@NDK="$${ANDROID_NDK_HOME:-$${ANDROID_NDK_LATEST_HOME:-}}"; \
	CC_BIN="$$(command -v aarch64-linux-android24-clang 2>/dev/null || true)"; \
	if [ -z "$$CC_BIN" ] && [ -n "$$NDK" ]; then \
		CC_BIN="$$(ls "$$NDK"/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android24-clang 2>/dev/null | head -n 1 || true)"; \
	fi; \
	if [ -n "$$CC_BIN" ]; then \
		echo "Building $(BINARY)-android-arm64 using NDK $$CC_BIN"; \
		CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$$CC_BIN" $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-android-arm64 ./cmd/omnipulse; \
	else \
		echo "⚠️  Android NDK clang not found (set ANDROID_NDK_HOME); skipping $(BINARY)-android-arm64" >&2; \
	fi

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/omnipulse
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/omnipulse
	$(MAKE) build-darwin
	$(MAKE) build-android
	cd dist && sha256sum $(BINARY)-* > checksums.sha256

clean:
	rm -rf dist
