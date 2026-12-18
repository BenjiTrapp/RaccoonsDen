#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  nxc_test.sh — live Docker verification of the External-Tool-Integration
#                SOCKS5 routing (the `nxc` / `!` runner in controller/external.go)
#
#  WHAT THIS PROVES
#  ----------------
#  The controller can launch NetExec (nxc) on the operator host and route it
#  through the mesh SOCKS5 proxy. The runner picks the mechanism per tool; this
#  script validates — against REAL containers — that the mechanism the runner
#  uses is the correct one:
#
#    Probe A  nxc direct (no proxy)                  -> baseline: target works
#    Probe B  nxc + ALL_PROXY=<dead>, target direct  -> nxc STILL connects,
#             i.e. nxc IGNORES proxy env vars. This is exactly why env injection
#             ALONE cannot proxy nxc — it would leak straight off the host.
#    Probe C1 nxc via proxychains -> LIVE socks       -> routed through SOCKS  ✅
#    Probe C2 nxc via proxychains -> DEAD socks       -> correctly FAILS       ✅
#
#  Probe C1 uses the SAME proxychains config template the runner writes
#  (controller/external.go: writeProxychainsConf → strict_chain / proxy_dns /
#  socks5 127.0.0.1 <port>), so a green C1/C2 means the runner's wrapping works
#  end-to-end. Probe B documents, in a reproducible way, the honesty finding
#  that env-var injection is a no-op for raw-socket tools like nxc/CME.
#
#  The offline Go equivalents live in controller/external_test.go and
#  controller/external_run_unix_test.go (incl. TestRunExternalWrapsWithProxychains,
#  which drives the real runExternal through a fake proxychains). This script is
#  the LIVE counterpart with a real nxc + real SOCKS5 + real SMB target.
#
#  USAGE
#     ./scripts/test/nxc_test.sh                # build (first run) + run all probes
#     KEEP=1 ./scripts/test/nxc_test.sh         # leave containers up for inspection
#     DOCKER=/opt/homebrew/bin/docker ...  # bypass a `docker`→`sudo docker` alias
#
#  Requirements: Docker. First run builds a NetExec image from source
#  (Pennyw0rth/NetExec — the GHCR image is auth-gated), ~5-10 min; cached after.
#  No AD lab needed — a dperson/samba container is the target.
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail

DOCKER="${DOCKER:-/opt/homebrew/bin/docker}"
command -v "$DOCKER" >/dev/null 2>&1 || DOCKER="docker"

NET="rd-nxc-test-net"
SMB="rd-nxc-test-smb"
SOCKS="rd-nxc-test-socks"
NXC_IMG="rd-nxc:local"            # nxc only
NXCPC_IMG="rd-nxc-pc:local"       # nxc + proxychains4
SOCKS_IMG="serjs/go-socks5-proxy:latest"
SMB_IMG="dperson/samba"

USER_NAME="raccoon"
PASS="Passw0rd!"
SHARE="loot"

pass=0; fail=0
ok()   { echo "  ✅ PASS: $*"; pass=$((pass+1)); }
bad()  { echo "  ❌ FAIL: $*"; fail=$((fail+1)); }
info() { echo ">> $*"; }

if ! command -v "$DOCKER" >/dev/null 2>&1; then
	echo "docker not found (set DOCKER=/path/to/docker). Skipping." >&2
	exit 0
fi
if ! "$DOCKER" info >/dev/null 2>&1; then
	echo "docker daemon not reachable. Skipping." >&2
	exit 0
fi

cleanup() {
	if [ "${KEEP:-0}" = "1" ]; then
		echo ">> KEEP=1 — leaving $SMB / $SOCKS / network $NET up"
		return
	fi
	"$DOCKER" rm -f "$SMB" "$SOCKS" >/dev/null 2>&1 || true
	"$DOCKER" network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ── build the NetExec images once (cached thereafter) ───────────────────────
build_images() {
	local tmp
	if ! "$DOCKER" image inspect "$NXC_IMG" >/dev/null 2>&1; then
		info "building $NXC_IMG from source (one-time, ~5-10 min)…"
		tmp="$(mktemp -d)"
		cat > "$tmp/Dockerfile" <<'DF'
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      git gcc g++ make libssl-dev libffi-dev python3-dev cargo rustc \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir git+https://github.com/Pennyw0rth/NetExec.git
ENTRYPOINT ["nxc"]
DF
		"$DOCKER" build -t "$NXC_IMG" "$tmp" || { echo "nxc image build failed" >&2; exit 1; }
		rm -rf "$tmp"
	fi
	if ! "$DOCKER" image inspect "$NXCPC_IMG" >/dev/null 2>&1; then
		info "building $NXCPC_IMG (nxc + proxychains4)…"
		tmp="$(mktemp -d)"
		cat > "$tmp/Dockerfile" <<DF
FROM $NXC_IMG
USER root
RUN apt-get update && apt-get install -y --no-install-recommends proxychains4 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
DF
		"$DOCKER" build -t "$NXCPC_IMG" "$tmp" || { echo "nxc+proxychains image build failed" >&2; exit 1; }
		rm -rf "$tmp"
	fi
}

# ── target + proxy fixtures ─────────────────────────────────────────────────
start_fixtures() {
	"$DOCKER" rm -f "$SMB" "$SOCKS" >/dev/null 2>&1 || true
	"$DOCKER" network rm "$NET" >/dev/null 2>&1 || true
	"$DOCKER" network create "$NET" >/dev/null

	info "starting SMB target ($SMB_IMG)"
	"$DOCKER" run -d --name "$SMB" --network "$NET" "$SMB_IMG" \
		-u "$USER_NAME;$PASS" \
		-s "$SHARE;/share;yes;no;no;$USER_NAME" \
		-g "server min protocol = SMB2" >/dev/null
	"$DOCKER" exec "$SMB" sh -c 'mkdir -p /share && echo top-secret > /share/readme.txt && chmod -R 0777 /share' >/dev/null 2>&1 || true

	info "starting SOCKS5 proxy ($SOCKS_IMG, auth off)"
	"$DOCKER" run -d --name "$SOCKS" --network "$NET" -e REQUIRE_AUTH=false "$SOCKS_IMG" >/dev/null

	# wait for samba to accept authenticated SMB sessions
	info "waiting for the SMB target to become ready…"
	local i
	for i in $(seq 1 30); do
		if "$DOCKER" run --rm --network "$NET" "$NXC_IMG" smb "$SMB" -u "$USER_NAME" -p "$PASS" --local-auth 2>/dev/null | grep -q "\[+\]"; then
			return 0
		fi
		sleep 2
	done
	echo "SMB target never became ready" >&2
	"$DOCKER" logs "$SMB" 2>&1 | tail -20 >&2
	exit 1
}

nxc_direct() {   # args passed to nxc
	"$DOCKER" run --rm --network "$NET" "$NXC_IMG" smb "$SMB" -u "$USER_NAME" -p "$PASS" --local-auth "$@" 2>&1
}
nxc_env() {      # $1 = ALL_PROXY value ; rest = nxc args
	local proxy="$1"; shift
	"$DOCKER" run --rm --network "$NET" \
		-e ALL_PROXY="$proxy" -e HTTP_PROXY="$proxy" -e HTTPS_PROXY="$proxy" \
		"$NXC_IMG" smb "$SMB" -u "$USER_NAME" -p "$PASS" --local-auth "$@" 2>&1
}
nxc_proxychains() {  # $1 = "host port" of the socks proxy ; rest = nxc args
	local sp="$1"; shift
	# Mirrors controller/external.go: writeProxychainsConf()
	"$DOCKER" run --rm --network "$NET" "$NXCPC_IMG" \
		sh -c "printf 'strict_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n[ProxyList]\nsocks5 $sp\n' > /tmp/pc.conf; proxychains4 -f /tmp/pc.conf nxc smb $SMB -u $USER_NAME -p '$PASS' --local-auth $*" 2>&1
}

# ── run ──────────────────────────────────────────────────────────────────────
build_images
start_fixtures
SOCKS_IP="$("$DOCKER" inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$SOCKS")"
info "SOCKS5 proxy is at ${SOCKS_IP}:1080 on network $NET"
echo

echo "================ PROBE A — nxc direct (baseline, no proxy) ================"
outA="$(nxc_direct --shares)"
echo "$outA" | grep -E "SMB .*(\[\+\]|$SHARE)" || true
if echo "$outA" | grep -q "\[+\]" && echo "$outA" | grep -q "$SHARE"; then
	ok "nxc authenticates and enumerates the '$SHARE' share directly"
else
	bad "baseline failed — target/creds broken, later probes are meaningless"
fi
echo

echo "========= PROBE B — nxc + ALL_PROXY=<dead>, target directly reachable ========="
echo "         (if shares STILL enumerate, nxc ignored the proxy env vars)"
outB="$(nxc_env "socks5h://127.0.0.1:1" --shares)"
echo "$outB" | grep -E "SMB .*(\[\+\]|$SHARE)" || true
if echo "$outB" | grep -q "$SHARE"; then
	ok "nxc IGNORES ALL_PROXY (connected directly despite a dead proxy) — env injection alone would LEAK off-host; the runner must use proxychains"
else
	bad "unexpected: nxc appears to honor ALL_PROXY here — revisit the runner's assumptions"
fi
echo

echo "============ PROBE C1 — nxc via proxychains -> LIVE socks ($SOCKS_IP:1080) ============"
echo "         (uses the runner's proxychains config template)"
outC1="$(nxc_proxychains "$SOCKS_IP 1080" --shares)"
echo "$outC1" | grep -E "proxychains.*OK|SMB .*(\[\+\]|$SHARE)" | tail -6 || true
if echo "$outC1" | grep -q "$SHARE" && echo "$outC1" | grep -qi "OK"; then
	ok "nxc routed through the SOCKS5 proxy (proxychains chain … :1080 … :445 OK) and enumerated '$SHARE'"
else
	bad "nxc did not route through the SOCKS5 proxy"
fi
echo

echo "============ PROBE C2 — nxc via proxychains -> DEAD socks (127.0.0.1:1) ============"
echo "         (must FAIL: proxychains forces all TCP through the dead proxy)"
outC2="$(nxc_proxychains "127.0.0.1 1" --shares)"
echo "$outC2" | grep -Ei "timeout|denied|refused|cannot|error" | tail -4 || true
if echo "$outC2" | grep -q "$SHARE"; then
	bad "nxc reached the target despite a dead proxy — proxychains is NOT intercepting"
else
	ok "nxc correctly failed to reach the target (traffic was forced through the dead proxy)"
fi
echo

echo "──────────────────────────────────────────────────────────────────────────"
echo "  RESULT: $pass passed, $fail failed"
echo "  Conclusion: raw-socket tools (nxc/CME) require proxychains — env injection"
echo "  alone does NOT proxy them. controller/external.go wraps them accordingly."
echo "──────────────────────────────────────────────────────────────────────────"
[ "$fail" -eq 0 ]
