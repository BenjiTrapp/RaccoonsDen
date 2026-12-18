#!/usr/bin/env bash
#
# Refresh the two self-contained Initial-Access generator pages that the
# controller embeds (go:embed) and serves under /tools/raccshells and
# /tools/raccdrop.
#
# These are single-file, offline HTML tools. They are CHECKED IN under static/
# as the build-time fallback, so the build never depends on the network. This
# script only *refreshes* them from upstream when reachable; on any failure it
# leaves the committed copy untouched and exits 0 (NON-FATAL by design — a
# vanished repo/URL must not break the build).
#
# Usage:  scripts/build/fetch-initial-access-assets.sh
#
set -u

# Resolve the repo's static/ dir relative to this script (works from anywhere).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATIC_DIR="$(cd "$SCRIPT_DIR/../../static" && pwd)"

# name  local-file  "repo"
ASSETS=(
  "RaccShells raccshells.html BenjiTrapp/RaccShells"
  "RaccDrop   raccdrop.html   BenjiTrapp/RaccDrop"
)

fetch_one() {
  local name="$1" file="$2" repo="$3"
  local dest="$STATIC_DIR/$file"
  local tmp
  tmp="$(mktemp)"
  local ok=0
  # Try main, then master (the source may live on either branch).
  for br in main master; do
    local url="https://raw.githubusercontent.com/$repo/$br/index.html"
    if curl -fsSL --max-time 20 -o "$tmp" "$url" 2>/dev/null; then
      # Sanity: a real self-contained page, not a 404/redirect stub.
      if [ -s "$tmp" ] && grep -qi "<html" "$tmp"; then
        ok=1
        break
      fi
    fi
  done
  if [ "$ok" = "1" ]; then
    if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then
      echo "[=] $name: already up to date ($(wc -c <"$dest" | tr -d ' ') bytes)"
    else
      mv "$tmp" "$dest"
      echo "[+] $name: refreshed -> static/$file ($(wc -c <"$dest" | tr -d ' ') bytes)"
    fi
  else
    rm -f "$tmp"
    if [ -f "$dest" ]; then
      echo "[!] $name: upstream unreachable — keeping checked-in fallback static/$file"
    else
      echo "[!] $name: upstream unreachable AND no fallback present (static/$file) — build will fail go:embed" >&2
    fi
  fi
}

for row in "${ASSETS[@]}"; do
  # shellcheck disable=SC2086
  set -- $row
  fetch_one "$1" "$2" "$3"
done

# Always succeed: a network failure must never break the build.
exit 0
