# ──────────────────────────────────────────────────────────────
# Raccoon's Den — Build System
# ──────────────────────────────────────────────────────────────
#
# Usage:
#   make init                Install OS prerequisites (Go, Python, Docker, keys)
#   make kitgen              Build kitgen (downloads toolchain + vendors deps)
#   make controller          Build the controller
#   make GARBLE=1 controller Build with garble obfuscation
#   make clean               Remove build artifacts
#
# Requirements:
#   - Go toolchain (for building kitgen itself)
#   - curl (for downloading the Go toolchain to embed)
#   - tar  (for creating source archives)
#   - garble (optional, install: go install mvdan.cc/garble@latest)
# ──────────────────────────────────────────────────────────────

.DEFAULT_GOAL := help

ifneq ($(filter-out init quickstart help,$(or $(MAKECMDGOALS),default)),)
GO_VERSION   := 1.27.4
# Target OS/Arch for the embedded toolchain and the kitgen binary itself.
# These can be overridden: make kitgen HOST_OS=windows HOST_ARCH=amd64
HOST_OS      ?= $(shell go env GOOS)
HOST_ARCH    ?= $(shell go env GOARCH)
GO_DL_EXT    := $(if $(filter windows,$(HOST_OS)),zip,tar.gz)
GO_DL_URL    := https://go.dev/dl/go$(GO_VERSION).$(HOST_OS)-$(HOST_ARCH).$(GO_DL_EXT)

KITGEN_ASSETS  := kitgen/assets
BIN_DIR      := bin

# Garble obfuscation (set GARBLE=1 to enable).
#
# MEASURED (windows/amd64, rascal, `minimal` capset): plain 33.8 MB ·
# `-tiny` 31.8 MB · `-literals -tiny` **87.5 MB**. `-literals` encrypts every
# string literal and emits a decryptor per site; against this codebase's string
# corpus that is a 2.6x blow-up, which defeats the point of a scoped build and
# makes in-memory delivery impractical. It was the default here — it is now
# OPT-IN.
#
# What -literals does buy: it removes the residual Win32 API-name strings that
# golang.org/x/sys/windows contributes and a capability profile therefore cannot
# drop (OpenProcess, WriteProcessMemory, GetClipboardData, ImpersonateLoggedOnUser,
# CreateRemoteThread all go 1-2 -> 0; BitBlt survives). Enable it only when that
# specific static-surface win is worth three times the image:
#   make GARBLE=1 GARBLE_LITERALS=1 …
ifdef GARBLE
  GARBLE_FLAGS := -tiny -seed=random
  ifdef GARBLE_LITERALS
    GARBLE_FLAGS := -literals $(GARBLE_FLAGS)
  endif
  GO_BUILD := garble $(GARBLE_FLAGS) build
else
  GO_BUILD := go build
endif

# Operator signing key: bake the PUBLIC key (RD_OPERATOR_PUBKEY) into binaries.
# No default key ships in source; without it builds are fail-closed. Set with:
#   RD_OPERATOR_PUBKEY=$$(go run ./cmd/morphkey gen | awk '/^PUB/{print $$2}')
SIGN_PKG := internal/sync-mesh/pkg/signing
LDFLAGS  := -s -w
ifdef RD_OPERATOR_PUBKEY
  LDFLAGS := $(LDFLAGS) -X $(SIGN_PKG).publicKeyB64=$(RD_OPERATOR_PUBKEY)
endif

.PHONY: kitgen controller clean

# ──────────────────────────────────────────────────────────────
# kitgen — Agent Generator
# ──────────────────────────────────────────────────────────────

# Determine binary name and path
KITGEN_BIN_NAME := kitgen$(if $(filter windows,$(HOST_OS)),.exe,)
KITGEN_BIN_PATH := $(BIN_DIR)/$(HOST_OS)/$(KITGEN_BIN_NAME)

CTRL_BIN_NAME := controller$(if $(filter windows,$(HOST_OS)),.exe,)
CTRL_BIN_PATH := $(BIN_DIR)/$(HOST_OS)/$(CTRL_BIN_NAME)

kitgen: kitgen-toolchain $(KITGEN_ASSETS)/source.tar.gz ## Build kitgen with embedded toolchain + source
	@mkdir -p $(BIN_DIR)/$(HOST_OS)
	@echo "[*] Building kitgen for $(HOST_OS)/$(HOST_ARCH)...$(if $(KITGEN_TAGS), (tags: $(KITGEN_TAGS)),)"
	CGO_ENABLED=0 GOOS=$(HOST_OS) GOARCH=$(HOST_ARCH) $(GO_BUILD) -trimpath $(if $(KITGEN_TAGS),-tags $(KITGEN_TAGS),) -ldflags="$(LDFLAGS)" -o $(KITGEN_BIN_PATH) ./kitgen
	@echo "[✓] kitgen built: $(KITGEN_BIN_PATH)"

# Install the Go toolchain for HOST_OS/HOST_ARCH as the embedded one.
#
# This used to be a plain file target on assets/toolchain.tar.gz, which made it
# IMPOSSIBLE to cross-build kitgen: the file already existed from the last build,
# so `make kitgen HOST_OS=linux HOST_ARCH=arm64` on a Mac skipped the download and
# embedded a DARWIN toolchain into a Linux binary. Nothing said so — the archive's
# name carries no platform — and the symptom arrived much later as an exec-format
# error from the extracted compiler, deep inside somebody's build.
#
# So: per-platform tarballs are cached (switching platforms is a copy, not a
# 70 MB download), exactly one archive is ever present, and a stamp file records
# which platform it is for. kitgen checks that stamp against itself at runtime —
# see checkToolchainPlatform in kitgen/toolchain.go.
GO_DL_PLATFORM := $(HOST_OS)-$(HOST_ARCH)
TC_CACHE       := $(KITGEN_ASSETS)/toolchain-cache

.PHONY: kitgen-toolchain
kitgen-toolchain:
	@mkdir -p $(TC_CACHE)
	@if [ "$$(cat $(KITGEN_ASSETS)/toolchain.platform 2>/dev/null)" = "$(GO_DL_PLATFORM)" ] \
	    && [ -s "$(KITGEN_ASSETS)/toolchain.$(GO_DL_EXT)" ]; then \
	    echo "[=] Embedded Go toolchain is already $(GO_DL_PLATFORM)"; \
	else \
	    if [ ! -s "$(TC_CACHE)/go-$(GO_DL_PLATFORM).$(GO_DL_EXT)" ]; then \
	        echo "[*] Downloading Go $(GO_VERSION) for $(GO_DL_PLATFORM)..."; \
	        curl -fSL -o "$(TC_CACHE)/go-$(GO_DL_PLATFORM).$(GO_DL_EXT)" "$(GO_DL_URL)"; \
	    else \
	        echo "[=] Using cached Go $(GO_VERSION) for $(GO_DL_PLATFORM)"; \
	    fi; \
	    rm -f "$(KITGEN_ASSETS)/toolchain.tar.gz" "$(KITGEN_ASSETS)/toolchain.zip"; \
	    cp "$(TC_CACHE)/go-$(GO_DL_PLATFORM).$(GO_DL_EXT)" "$(KITGEN_ASSETS)/toolchain.$(GO_DL_EXT)"; \
	    printf '%s' '$(GO_DL_PLATFORM)' > "$(KITGEN_ASSETS)/toolchain.platform"; \
	    echo "[✓] Embedded Go toolchain is now $(GO_DL_PLATFORM)"; \
	fi

# ──────────────────────────────────────────────────────────────
# kitgen-rust-toolchain — the Task-2 Rust toolchain embed gate
# ──────────────────────────────────────────────────────────────
#
# Assembles ONE archive (assets/rust-toolchain.tar.gz) holding every tool a
# cross-build of BoringSSL for x86_64-pc-windows-gnu needs beyond `cargo`
# itself: mingw-w64 (the cross linker), nasm (BoringSSL's assembly), cmake
# (boring-sys's build system) and libclang (what bindgen's clang-sys talks to,
# to parse BoringSSL's headers for the target). `rustup target add` is the
# fifth. See spike-rust-mesh/README.md, "The real cost is the build, not the
# bytes", for where this list of five came from, and
# scripts/gate-rust-toolchain-embed.sh for the measurement this feeds.
#
# This archive is NOT embedded by a plain `make kitgen` — kitgen/embed_rust.go
# puts //go:embed assets/rust-toolchain.* behind `-tags rustembed`, because an
# embed pattern matching no file is a Go COMPILE ERROR, and this gate's own
# verdict is FAIL (the archive alone is over the 250 MiB budget). Making it
# unconditional would have made a 480+ MiB asset nothing in this tree produces
# by default a standing build dependency of ./kitgen. Embed it explicitly:
#   make kitgen-rust-toolchain
#   make kitgen KITGEN_TAGS=rustembed

# Same lesson kitgen-toolchain above already survived, doubled: a plain file
# target on assets/rust-toolchain.tar.gz would let a stale CROSS-HOST archive
# survive a `make kitgen HOST_OS=... HOST_ARCH=...` switch silently — and here
# there are two ways to be wrong instead of one, because the archive is pinned
# to a TARGET as well as a host. assets/rust-toolchain.platform carries both;
# see checkRustToolchainPlatform in kitgen/toolchain.go.
#
# Only x86_64-pc-windows-gnu is assembled here: it is the one target
# spike-rust-mesh actually proved linking BoringSSL for, from a darwin host
# (docs/RUST_BUILD_TARGETS.md). Darwin build hosts only, for the same reason —
# scripts/assemble-rust-toolchain.sh refuses anything else rather than
# pretending to cover it.
RUST_TARGET      := x86_64-pc-windows-gnu
RUST_PLATFORM    := host=$(HOST_OS)-$(HOST_ARCH) target=$(RUST_TARGET)
RUST_TC_CACHE    := $(KITGEN_ASSETS)/rust-toolchain-cache
RUST_TC_BUILD    := $(RUST_TC_CACHE)/_build-$(HOST_OS)-$(HOST_ARCH)
RUST_BUNDLE_NAME := rust-$(HOST_OS)-$(HOST_ARCH)-for-$(RUST_TARGET).tar.gz

.PHONY: kitgen-rust-toolchain
kitgen-rust-toolchain:
	@mkdir -p "$(RUST_TC_CACHE)"
	@if [ "$$(cat $(KITGEN_ASSETS)/rust-toolchain.platform 2>/dev/null)" = "$(RUST_PLATFORM)" ] \
	    && [ -s "$(KITGEN_ASSETS)/rust-toolchain.tar.gz" ]; then \
	    echo "[=] Embedded Rust toolchain is already $(RUST_PLATFORM)"; \
	else \
	    if [ ! -s "$(RUST_TC_CACHE)/$(RUST_BUNDLE_NAME)" ]; then \
	        echo "[*] Assembling Rust toolchain bundle for $(RUST_PLATFORM) (the expensive half — see spike-rust-mesh/README.md)..."; \
	        bash scripts/assemble-rust-toolchain.sh \
	            "$(HOST_OS)" "$(HOST_ARCH)" "$(RUST_TARGET)" "$(RUST_TC_BUILD)" "$(RUST_TC_CACHE)/$(RUST_BUNDLE_NAME)"; \
	    else \
	        echo "[=] Using cached Rust toolchain bundle for $(RUST_PLATFORM)"; \
	    fi; \
	    rm -f "$(KITGEN_ASSETS)/rust-toolchain.tar.gz"; \
	    cp "$(RUST_TC_CACHE)/$(RUST_BUNDLE_NAME)" "$(KITGEN_ASSETS)/rust-toolchain.tar.gz"; \
	    printf '%s' '$(RUST_PLATFORM)' > "$(KITGEN_ASSETS)/rust-toolchain.platform"; \
	    echo "[✓] Embedded Rust toolchain is now $(RUST_PLATFORM)"; \
	fi

# Every Go file that ends up INSIDE the archive. Without these as prerequisites
# the archive is never rebuilt after a source change, and kitgen then silently
# compiles a stale snapshot: new `-tags` are ignored (unknown build tags are not an
# error) and `-ldflags -X` on symbols the snapshot lacks is dropped by the linker —
# producing, for example, a "scoped" rascal that is secretly full. See
# docs/BUILD_PROFILES_BLUEPRINT.md and CLAUDE.md pitfall 9.
RASCAL_SRC := $(shell find pkg rascal cmd/stub cmd/capmod-recon -name '*.go' -type f 2>/dev/null)

# Create a source archive with everything needed to build the rascal.
$(KITGEN_ASSETS)/source.tar.gz: vendor go.mod go.sum $(RASCAL_SRC) loader/nim/rd_loader.nim loader/nim/payload.nim loader/nim/rc4.nim loader/nim/winexec.nim
	@mkdir -p $(KITGEN_ASSETS)
	@echo "[*] Creating rascal source archive..."
	tar czf $(KITGEN_ASSETS)/source.tar.gz \
		go.mod go.sum vendor/ rascal/ pkg/ cmd/stub/ cmd/capmod-recon/ \
		loader/nim/rd_loader.nim loader/nim/payload.nim loader/nim/rc4.nim loader/nim/winexec.nim
	@echo "[✓] Source archive created"

# Vendor dependencies (only runs if vendor/ doesn't exist).
vendor: go.mod go.sum
	@echo "[*] Vendoring dependencies..."
	go mod vendor
	@touch vendor

# ──────────────────────────────────────────────────────────────
# Controller
# ──────────────────────────────────────────────────────────────

controller: ## Build the controller
	@mkdir -p $(BIN_DIR)/$(HOST_OS)
	@echo "[*] Building controller for $(HOST_OS)/$(HOST_ARCH)..."
	CGO_ENABLED=0 $(GO_BUILD) -trimpath -ldflags="$(LDFLAGS)" -o $(CTRL_BIN_PATH) ./controller
	@echo "[✓] controller built: $(CTRL_BIN_PATH)"

# ──────────────────────────────────────────────────────────────
# Cleanup
# ──────────────────────────────────────────────────────────────

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR)
	rm -rf $(KITGEN_ASSETS)/toolchain.*
	rm -rf $(KITGEN_ASSETS)/source.tar.gz
	rm -rf $(KITGEN_ASSETS)/rust-toolchain.*
	rm -rf vendor/

endif

# Prepare the workstation for building/running the controller and demos.
# OS-aware: PowerShell on Windows, bash on Linux/macOS (including Git Bash).
.PHONY: init
init: ## Install OS prerequisites (Go, Python venv, Docker, keys, ...)
ifeq ($(OS),Windows_NT)
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/init.ps1
else
	@bash scripts/init.sh
endif

.PHONY: quickstart
quickstart: init ## Run init, then verify the detection rule dependencies
	@echo "Quick check: Sigma structure and YARA compilation"
	@if test -x detection/.venv/bin/python; then detection/.venv/bin/python scripts/check-detection.py; else detection/.venv/Scripts/python.exe scripts/check-detection.py; fi

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-15s %s\n", $$1, $$2}'
