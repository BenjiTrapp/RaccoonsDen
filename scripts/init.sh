#!/usr/bin/env bash
# scripts/init.sh — prepare a workstation for building and running Raccoon's Den.
#
# Detects the OS (Linux, macOS, or Windows via Git Bash/MSYS) and installs the
# prerequisites needed to build the controller/rascal/kitgen and run the local
# demos:
#   - core build tools (git, curl, tar, unzip, make, C compiler, Python 3 + venv)
#   - the Go toolchain pinned in go.mod (downloaded locally if missing/outdated)
#   - Go module cache (`go mod download`)
#   - optional garble (pinned from CI) and Docker (for the demos)
#   - Python venv for the Sigma/YARA detection checks
#   - an operator signing keypair + mesh PSK in bin/operator-key.env (if absent)
#
# Usage:
#   bash scripts/init.sh       # or: make init
#
# Environment overrides:
#   INIT_SKIP_PACKAGES=1       # never call apt/dnf/brew/etc.; use local downloads only
#   INIT_SKIP_MODULES=1        # skip `go mod download`
#   INIT_SKIP_DETECTION=1      # skip the detection/.venv setup
#   INIT_SKIP_GARBLE=1         # skip installing garble
#   INIT_SKIP_KEYS=1           # do not generate bin/operator-key.env
#   INIT_SKIP_DOCKER=1         # never install Docker
#   INIT_INSTALL_DOCKER=1      # install Docker even on macOS/Windows (heavy)
#   INIT_NO_PATH_EDIT=1        # do not add ~/.local/bin to your shell rc
#   GO_INSTALL_DIR=...         # where to install a missing Go (default: ~/.local/go)
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SKIP_PACKAGES="${INIT_SKIP_PACKAGES:-0}"
SKIP_MODULES="${INIT_SKIP_MODULES:-0}"
SKIP_DETECTION="${INIT_SKIP_DETECTION:-0}"
SKIP_GARBLE="${INIT_SKIP_GARBLE:-0}"
SKIP_KEYS="${INIT_SKIP_KEYS:-0}"
SKIP_DOCKER="${INIT_SKIP_DOCKER:-0}"
INSTALL_DOCKER="${INIT_INSTALL_DOCKER:-auto}"
NO_PATH_EDIT="${INIT_NO_PATH_EDIT:-0}"

if [ -t 1 ]; then
    C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'
    C_YELLOW='\033[33m'; C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'
else
    C_GRAY=''; C_CYAN=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_BOLD=''; C_RESET=''
fi

step() { printf "\n${C_BOLD}${C_CYAN}── %s${C_RESET}\n" "$*"; }
ok()   { printf "  ${C_GREEN}✓${C_RESET} %s\n" "$*"; }
info() { printf "  ${C_GRAY}·${C_RESET} %s\n" "$*"; }
warn() { printf "  ${C_YELLOW}!${C_RESET} %s\n" "$*"; }
fail() { printf "  ${C_RED}✗${C_RESET} %s\n" "$*" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

OS_RAW="$(uname -s)"
case "$OS_RAW" in
    Linux) OS=linux ;;
    Darwin) OS=darwin ;;
    MINGW*|MSYS*|CYGWIN*) OS=windows ;;
    *) echo "unsupported OS: $OS_RAW" >&2; exit 1 ;;
esac

# Native Windows should use the PowerShell bootstrap; delegate when invoked from
# Git Bash / MSYS so both entry points share the same behaviour.
if [ "$OS" = windows ] && have powershell.exe; then
    ps1="$ROOT/scripts/init.ps1"
    if have cygpath; then ps1="$(cygpath -w "$ps1")"; fi
    exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$ps1"
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    386|i386|i686) ARCH=386 ;;
    *) echo "unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

GO_REQ="$(awk '/^go /{print $2; exit}' go.mod)"
if [ -z "$GO_REQ" ]; then
    echo "could not read the Go version from go.mod" >&2
    exit 1
fi

printf "\n${C_BOLD}Raccoon's Den — init${C_RESET}  (${OS}/${ARCH}, Go ${GO_REQ})\n"

# ── helpers ─────────────────────────────────────────────────────────────────

ver_ge() { # ver_ge <have> <required>
    awk -v a="$1" -v b="$2" 'BEGIN {
        n=split(a,A,"."); m=split(b,B,".");
        for (i=1; i<=3; i++) {
            ai=A[i]+0; bi=B[i]+0;
            if (ai > bi) exit 0;
            if (ai < bi) exit 1;
        }
        exit 0;
    }'
}

go_version_of() { # go_version_of <go-binary>
    "$1" version 2>/dev/null | awk '{print $3}' | sed 's/^go//; s/[^0-9.].*$//'
}

ensure_path_dir() {
    local dir="$1"
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) export PATH="$dir:$PATH" ;;
    esac
}

add_to_shell_rc() {
    local dir="$1"
    [ "$NO_PATH_EDIT" = 1 ] && return 0
    local rc="$HOME/.profile"
    case "${SHELL:-}" in
        */zsh) rc="$HOME/.zshrc" ;;
        */bash) [ -f "$HOME/.bashrc" ] && rc="$HOME/.bashrc" ;;
    esac
    local marker="# raccoons-den: ensure $dir is on PATH"
    if [ -f "$rc" ] && grep -Fq "$marker" "$rc" 2>/dev/null; then return 0; fi
    printf '\n%s\nexport PATH="%s:$PATH"\n' "$marker" "$dir" >> "$rc"
    info "Added $dir to PATH in $rc"
}

SUDO=""
if [ "$(id -u)" -ne 0 ] 2>/dev/null; then
    if have sudo; then SUDO="sudo"; fi
fi

linux_pm() {
    if have apt-get; then echo apt
    elif have dnf; then echo dnf
    elif have yum; then echo yum
    elif have pacman; then echo pacman
    elif have zypper; then echo zypper
    elif have apk; then echo apk
    else echo ""
    fi
}

run_pm() { # run_pm <pm> <packages...>
    local pm="$1"; shift
    [ "$#" -gt 0 ] || return 1
    if [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then
        warn "need root/sudo to install packages"
        return 1
    fi
    case "$pm" in
        apt)
            $SUDO apt-get update -qq
            $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
            ;;
        dnf) $SUDO dnf install -y -q "$@" ;;
        yum) $SUDO yum install -y -q "$@" ;;
        pacman) $SUDO pacman -Sy --noconfirm --needed "$@" ;;
        zypper) $SUDO zypper --non-interactive install "$@" ;;
        apk) $SUDO apk add --no-cache "$@" ;;
        *) return 1 ;;
    esac
}

core_packages_for() {
    case "$1" in
        apt) echo "git curl tar unzip make build-essential python3 python3-venv python3-pip ca-certificates" ;;
        dnf|yum) echo "git curl tar unzip make gcc python3 python3-pip ca-certificates" ;;
        pacman) echo "git curl tar unzip make base-devel python python-pip ca-certificates" ;;
        zypper) echo "git curl tar unzip make gcc python3 python3-pip ca-certificates" ;;
        apk) echo "git curl tar unzip make build-base python3 py3-pip ca-certificates" ;;
        *) echo "" ;;
    esac
}

# ── 1. system packages ──────────────────────────────────────────────────────

step "System prerequisites"
if [ "$SKIP_PACKAGES" = 1 ]; then
    warn "package installation skipped (INIT_SKIP_PACKAGES=1)"
elif [ "$OS" = linux ]; then
    pm="$(linux_pm)"
    if [ -z "$pm" ]; then
        warn "no supported package manager found; install git, curl, tar, make, a C compiler and Python 3 manually"
    else
        need=0
        for tool in git curl tar unzip make python3; do
            have "$tool" || need=1
        done
        { have gcc || have cc || have clang; } || need=1
        if have python3 && ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
            need=1
        fi
        if [ "$need" = 1 ]; then
            info "installing missing packages via $pm..."
            # shellcheck disable=SC2046
            if run_pm "$pm" $(core_packages_for "$pm"); then
                ok "system packages installed"
            else
                warn "package installation via $pm failed; continuing with what is available"
            fi
        else
            ok "core build tools already present"
        fi
    fi
elif [ "$OS" = darwin ]; then
    if ! have brew; then
        if [ -x /opt/homebrew/bin/brew ]; then
            eval "$(/opt/homebrew/bin/brew shellenv)"
        elif [ -x /usr/local/bin/brew ]; then
            eval "$(/usr/local/bin/brew shellenv)"
        elif have curl; then
            info "installing Homebrew (non-interactive)..."
            if NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"; then
                ok "Homebrew installed"
            else
                warn "Homebrew install failed; continuing with built-in tools and a local Go download"
            fi
        else
            warn "Homebrew missing and curl unavailable; install both manually"
        fi
    fi
    if ! have brew; then
        if [ -x /opt/homebrew/bin/brew ]; then
            eval "$(/opt/homebrew/bin/brew shellenv)"
        elif [ -x /usr/local/bin/brew ]; then
            eval "$(/usr/local/bin/brew shellenv)"
        fi
    fi
    if have brew; then
        brew_missing=()
        for tool in git curl unzip make; do
            have "$tool" || brew_missing+=("$tool")
        done
        have python3 || brew_missing+=("python")
        if [ "${#brew_missing[@]}" -gt 0 ]; then
            info "installing missing Homebrew packages: ${brew_missing[*]}"
            if brew install "${brew_missing[@]}"; then
                ok "Homebrew packages installed"
            else
                warn "some Homebrew packages failed to install"
            fi
        else
            ok "core build tools already present"
        fi
    fi
    if ! have cc && ! have clang; then
        warn "no C compiler found; install Xcode Command Line Tools (xcode-select --install) for cgo rascals/BOFs"
    fi
fi

# ── 2. Go toolchain ─────────────────────────────────────────────────────────

step "Go toolchain ($GO_REQ)"
ensure_go_local() {
    local dest="${GO_INSTALL_DIR:-$HOME/.local/go}"
    if [ -x "$dest/bin/go" ]; then
        local existing
        existing="$(go_version_of "$dest/bin/go")"
        if [ -n "$existing" ] && ver_ge "$existing" "$GO_REQ"; then
            ensure_path_dir "$dest/bin"
            ok "using local Go $existing at $dest"
            return 0
        fi
    fi

    local ext="tar.gz"
    local url="https://go.dev/dl/go${GO_REQ}.${OS}-${ARCH}.${ext}"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/raccoons-den"
    local archive="$cache/go${GO_REQ}.${OS}-${ARCH}.${ext}"
    mkdir -p "$cache" "$(dirname "$dest")"
    if [ ! -s "$archive" ]; then
        info "downloading $url"
        if have curl; then
            curl -fSL --retry 3 -o "$archive.part" "$url" || { rm -f "$archive.part"; fail "download failed"; return 1; }
        elif have wget; then
            wget -O "$archive.part" "$url" || { rm -f "$archive.part"; fail "download failed"; return 1; }
        else
            fail "need curl or wget to download Go"; return 1
        fi
        mv "$archive.part" "$archive"
    fi

    local tmp
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/rd-go.XXXXXX")"
    if ! tar -C "$tmp" -xzf "$archive"; then
        rm -rf "$tmp"; fail "could not extract $archive"; return 1
    fi
    rm -rf "$dest"
    mkdir -p "$(dirname "$dest")"
    mv "$tmp/go" "$dest"
    rm -rf "$tmp"

    ensure_path_dir "$dest/bin"
    mkdir -p "$HOME/.local/bin"
    ln -sf "$dest/bin/go" "$HOME/.local/bin/go"
    ln -sf "$dest/bin/gofmt" "$HOME/.local/bin/gofmt"
    ensure_path_dir "$HOME/.local/bin"
    add_to_shell_rc "$HOME/.local/bin"
    ok "installed Go $GO_REQ to $dest"
}

if have go; then
    cur_go="$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' | sed 's/^go//; s/[^0-9.].*$//' || true)"
    if [ -n "$cur_go" ] && ver_ge "$cur_go" "$GO_REQ"; then
        ok "Go $cur_go installed"
    else
        info "Go ${cur_go:-unknown} is older than $GO_REQ; fetching the pinned toolchain via GOTOOLCHAIN=auto"
        if GOTOOLCHAIN=auto go version >/dev/null 2>&1; then
            ok "Go $GO_REQ available via GOTOOLCHAIN=auto"
        else
            warn "automatic toolchain fetch failed; installing Go $GO_REQ locally"
            ensure_go_local
        fi
    fi
elif [ -x "${GO_INSTALL_DIR:-$HOME/.local/go}/bin/go" ]; then
    ensure_go_local
else
    ensure_go_local
fi
export PATH="$HOME/.local/bin:$PATH"
ok "go: $(go version | awk '{print $3}') ($(go env GOOS)/$(go env GOARCH))"

# ── 3. Go modules ───────────────────────────────────────────────────────────

step "Go module dependencies"
if [ "$SKIP_MODULES" = 1 ]; then
    warn "module download skipped (INIT_SKIP_MODULES=1)"
else
    if go mod download; then
        ok "Go module cache ready"
    else
        fail "go mod download failed"
        exit 1
    fi
fi

# ── 4. optional: garble ─────────────────────────────────────────────────────

step "Obfuscation tool (optional)"
if [ "$SKIP_GARBLE" = 1 ]; then
    warn "garble installation skipped (INIT_SKIP_GARBLE=1)"
elif have garble; then
    ok "garble already installed"
else
    garble_pin="$(grep -oE 'garble@v[0-9.]+' .github/workflows/ci.yml 2>/dev/null | head -1 || true)"
    [ -n "$garble_pin" ] || garble_pin="garble@latest"
    info "installing mvdan.cc/${garble_pin}..."
    if GOTOOLCHAIN=auto go install "mvdan.cc/${garble_pin}" >/dev/null 2>&1; then
        gopath_bin="$(go env GOPATH)/bin"
        ensure_path_dir "$gopath_bin"
        if [ -x "$gopath_bin/garble" ]; then
            mkdir -p "$HOME/.local/bin"
            ln -sf "$gopath_bin/garble" "$HOME/.local/bin/garble"
        fi
        ok "garble installed"
    else
        warn "garble install failed (optional — only needed for make GARBLE=1)"
    fi
fi

# ── 5. optional: Docker ─────────────────────────────────────────────────────

step "Docker (for the demos)"
if have docker; then
    ok "docker present"
elif [ "$SKIP_DOCKER" = 1 ]; then
    warn "docker missing (installation skipped)"
else
    install_docker=0
    if [ "$INSTALL_DOCKER" = 1 ]; then
        install_docker=1
    elif [ "$INSTALL_DOCKER" = auto ] && [ "$OS" = linux ]; then
        install_docker=1
    fi
    if [ "$install_docker" = 1 ]; then
        if [ "$OS" = linux ]; then
            pm="$(linux_pm)"
            case "$pm" in
                apt) docker_pkgs=(docker.io) ;;
                dnf|yum) docker_pkgs=(docker) ;;
                pacman) docker_pkgs=(docker) ;;
                zypper) docker_pkgs=(docker) ;;
                apk) docker_pkgs=(docker) ;;
                *) docker_pkgs=() ;;
            esac
            if [ "${#docker_pkgs[@]}" -gt 0 ]; then
                info "installing Docker via $pm..."
                if run_pm "$pm" "${docker_pkgs[@]}" && have docker; then
                    $SUDO systemctl enable --now docker >/dev/null 2>&1 || $SUDO service docker start >/dev/null 2>&1 || true
                    if [ -n "$SUDO" ] && id -un >/dev/null 2>&1; then
                        $SUDO usermod -aG docker "$(id -un)" >/dev/null 2>&1 || true
                    fi
                    ok "Docker installed (log out/in if group membership was added)"
                else
                    warn "Docker installation failed — install Docker Engine/Desktop manually"
                fi
            else
                warn "Docker missing — install Docker Engine/Desktop manually"
            fi
        elif [ "$OS" = darwin ] && have brew; then
            info "installing Docker Desktop via Homebrew (large download)..."
            if brew install --cask docker; then ok "Docker Desktop installed"; else warn "Docker Desktop install failed"; fi
        else
            warn "Docker missing — install Docker Desktop/Engine manually"
        fi
    else
        warn "docker not found — needed for the local demos; install Docker Desktop/Engine (or rerun with INIT_INSTALL_DOCKER=1)"
    fi
fi

# ── 6. Python / detection environment ───────────────────────────────────────

step "Detection rule dependencies (Python venv)"
if [ "$SKIP_DETECTION" = 1 ]; then
    warn "detection environment skipped (INIT_SKIP_DETECTION=1)"
else
    if bash scripts/init-detection.sh; then
        ok "detection environment ready"
    else
        fail "detection environment setup failed"
        exit 1
    fi
fi

# ── 7. operator keypair + mesh PSK ──────────────────────────────────────────

step "Operator keypair + mesh PSK"
keyfile="$ROOT/bin/operator-key.env"
if [ -f "$keyfile" ]; then
    ok "keeping existing bin/operator-key.env"
elif [ "$SKIP_KEYS" = 1 ]; then
    warn "key generation skipped (INIT_SKIP_KEYS=1)"
elif [ -n "${APP_SYNC_KEY:-}" ] && [ -n "${RD_OPERATOR_PUBKEY:-}" ]; then
    ok "operator keys supplied via environment; not generating bin/operator-key.env"
else
    mkdir -p "$ROOT/bin"
    if key_out="$(go run ./cmd/morphkey gen 2>/dev/null)"; then
        pub="$(printf '%s\n' "$key_out" | awk '/^PUB /{print $2}')"
        priv="$(printf '%s\n' "$key_out" | awk '/^PRIV /{print $2}')"
        if [ -n "$pub" ] && [ -n "$priv" ]; then
            if have openssl; then
                psk="$(openssl rand -base64 32 | tr -d '\r\n')"
            else
                psk="$(head -c 32 /dev/urandom | base64 | tr -d '\r\n')"
            fi
            old_umask="$(umask)"
            umask 077
            cat > "$keyfile" <<EOF
# Generated by make init — keep private, never commit (bin/ is gitignored).
# bash:       set -a; . bin/operator-key.env; set +a
# PowerShell: Get-Content bin/operator-key.env | ForEach-Object { if (\$_ -match '^([A-Z_]+)=(.*)\$') { Set-Item "Env:\$(\$Matches[1])" \$Matches[2] } }
RD_OPERATOR_PUBKEY=$pub
APP_SYNC_KEY=$priv
MESH_PSK=$psk
EOF
            chmod 600 "$keyfile"
            umask "$old_umask"
            ok "generated operator keypair + mesh PSK in bin/operator-key.env"
            info "public key: $pub"
        else
            warn "morphkey returned no keypair"
        fi
    else
        warn "could not generate operator keys with go run ./cmd/morphkey gen"
    fi
fi

# ── summary ─────────────────────────────────────────────────────────────────

printf "\n${C_BOLD}${C_GREEN}Prerequisites ready${C_RESET}  (${OS}/${ARCH})\n"
echo "  Next steps:"
echo "    make controller                       # build the controller"
echo "    make kitgen                           # build kitgen (embeds Go + sources)"
if [ -f "$keyfile" ]; then
    echo "    set -a; . bin/operator-key.env; set +a"
    echo "    ./scripts/start/start-controller.sh --graph"
else
    echo "    export RD_OPERATOR_PUBKEY=... APP_SYNC_KEY=... MESH_PSK=..."
    echo "    ./scripts/start/start-controller.sh --graph"
fi
echo ""
