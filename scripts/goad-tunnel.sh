#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  goad-tunnel.sh — reach the GOAD lab's LDAPS port from the demo mesh
#
#  WHY A SCRIPT. The path is four hops and every one of them is easy to get
#  subtly wrong, in ways that look like a different problem:
#
#    container --> the Mac's LAN address --> the jump host --> the Ludus VM --> DC01:636
#
#  The implant is a container on a Docker bridge. It cannot reach the jump
#  host, and it resolves names over DoH so Docker-internal and AD names do not
#  resolve at all — so the address it dials has to be the MAC'S OWN LAN
#  ADDRESS, and the Mac-side forward has to bind 0.0.0.0 rather than loopback.
#  Bind loopback and the container gets "connection refused" from an address
#  that answers perfectly from the Mac.
#
#  The jump host is hardened: AllowTcpForwarding is off globally and a
#  Match block names the permitted ports one by one. A port that is not in
#  PermitOpen is not refused at connect time — the channel is torn down when
#  DATA flows. So `nc -z` says the tunnel is fine and the first real query
#  fails. This script verifies with a TLS handshake and checks WHICH host
#  answered.
#
#  Usage:  ./scripts/goad-tunnel.sh [up|down|status]
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail

JUMP="${JUMP:-benjamintrapp@10.104.20.142}"
LUDUS="${LUDUS:-ludus@192.168.122.51}"
LUDUS_KEY="${LUDUS_KEY:-/var/lib/ludusvm/id_vm}"
DC="${DC:-10.1.10.10}"          # kingslanding, sevenkingdoms.local
LPORT="${LPORT:-13636}"         # must appear in the jump host's PermitOpen
EXPECT_CN="${EXPECT_CN:-kingslanding.sevenkingdoms.local}"

C_GRAY='\033[90m'; C_GREEN='\033[32m'; C_RED='\033[31m'; C_YEL='\033[33m'; C_OFF='\033[0m'
say() { echo -e "  ${C_GRAY}$*${C_OFF}"; }
ok()  { echo -e "  ${C_GREEN}✓${C_OFF} $*"; }
bad() { echo -e "  ${C_RED}✗${C_OFF} $*"; }
warn(){ echo -e "  ${C_YEL}!${C_OFF} $*"; }

mac_ip() { ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null; }

# verify_tls does the one check that means anything: a real handshake, and the
# certificate's subject to prove WHICH host answered. A forward that is set up
# but not permitted, or pointed at the wrong host, passes every other test.
verify_tls() { # verify_tls <host:port> <label>
    local out
    out="$(echo | timeout 20 openssl s_client -connect "$1" 2>/dev/null \
           | grep -m1 '^subject=')"
    if [ -z "$out" ]; then
        bad "$2: no TLS handshake on $1"
        return 1
    fi
    if echo "$out" | grep -q "$EXPECT_CN"; then
        ok "$2: $out"
        return 0
    fi
    warn "$2: something answered on $1, but not the expected host — $out"
    return 1
}

cmd_status() {
    say "jump host"
    if ! timeout 20 ssh -o ConnectTimeout=8 -o BatchMode=yes "$JUMP" \
         'true' >/dev/null 2>&1; then
        bad "cannot reach $JUMP"
        return 1
    fi
    ok "$JUMP reachable"

    local permit
    permit="$(timeout 20 ssh -o BatchMode=yes "$JUMP" \
              'grep -h PermitOpen /etc/ssh/sshd_config.d/*.conf 2>/dev/null' 2>/dev/null)"
    if echo "$permit" | grep -q "127.0.0.1:${LPORT}"; then
        ok "PermitOpen allows 127.0.0.1:${LPORT}"
    else
        bad "PermitOpen does NOT list 127.0.0.1:${LPORT} — the forward will be set up"
        say "   and then torn down the moment data flows. Add the port to"
        say "   /etc/ssh/sshd_config.d/99-goad-rdp.conf and reload sshd."
        say "   current: $(echo "$permit" | tr -s ' ')"
    fi

    if timeout 20 ssh -o BatchMode=yes "$JUMP" \
       "ss -ltn | grep -q '127.0.0.1:${LPORT}'" 2>/dev/null; then
        ok "the inner tunnel listens on the jump host"
    else
        bad "nothing listens on 127.0.0.1:${LPORT} on the jump host"
    fi

    say "the Mac's side"
    local ip; ip="$(mac_ip)"
    if lsof -nP -iTCP:"$LPORT" -sTCP:LISTEN 2>/dev/null | grep -q LISTEN; then
        local bindaddr
        bindaddr="$(lsof -nP -iTCP:"$LPORT" -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $9}')"
        ok "listening on ${bindaddr}"
        case "$bindaddr" in
            127.0.0.1*|localhost*)
                bad "bound to LOOPBACK. A container cannot reach it — it must be 0.0.0.0." ;;
        esac
    else
        bad "nothing listens on port ${LPORT} on this machine"
    fi
    verify_tls "127.0.0.1:${LPORT}" "from this machine" || true
    [ -n "$ip" ] && verify_tls "${ip}:${LPORT}" "via the LAN address a container uses" || true

    echo
    say "put this in the AD Breaker card:"
    echo "    DC host    ${ip:-the LAN address of this machine}"
    echo "    Port       ${LPORT}"
    echo "    tick       LDAPS · skip cert check · simple bind"
    echo "    bind user  <user>@sevenkingdoms.local"
    echo "    Base DN    DC=sevenkingdoms,DC=local"
    say "LDAPS, not StartTLS: port 636 is TLS from the first byte, and Active"
    say "Directory refuses a simple bind on an unencrypted channel."
    say "skip cert check: the certificate names kingslanding.sevenkingdoms.local"
    say "and the implant dials an IP, so the name cannot match."
}

cmd_up() {
    if ! timeout 20 ssh -o ConnectTimeout=8 -o BatchMode=yes "$JUMP" 'true' >/dev/null 2>&1; then
        bad "cannot reach $JUMP"
        return 1
    fi

    # The inner hop: jump host -> Ludus VM -> DC. ExitOnForwardFailure matters;
    # without it the ssh stays up with no forward and everything downstream
    # fails with a misleading error.
    if timeout 20 ssh -o BatchMode=yes "$JUMP" \
       "ss -ltn | grep -q '127.0.0.1:${LPORT}'" 2>/dev/null; then
        say "the inner tunnel is already up"
    else
        timeout 60 ssh -tt "$JUMP" \
          "sudo nohup /usr/bin/ssh -o StrictHostKeyChecking=no \
             -o UserKnownHostsFile=/dev/null -o ExitOnForwardFailure=yes \
             -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
             -i ${LUDUS_KEY} -N -L 127.0.0.1:${LPORT}:${DC}:636 ${LUDUS} \
             > /tmp/tun${LPORT}.log 2>&1 & sleep 6; true" >/dev/null 2>&1
        if timeout 20 ssh -o BatchMode=yes "$JUMP" \
           "ss -ltn | grep -q '127.0.0.1:${LPORT}'" 2>/dev/null; then
            ok "inner tunnel up: jump host:${LPORT} -> ${DC}:636"
        else
            bad "the inner tunnel did not come up; see /tmp/tun${LPORT}.log on the jump host"
            return 1
        fi
    fi

    # The outer hop, bound to 0.0.0.0 so the containers can reach it.
    pkill -f "${LPORT}:127.0.0.1:${LPORT}" 2>/dev/null
    sleep 1
    nohup ssh -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
        -o StrictHostKeyChecking=no -N \
        -L "0.0.0.0:${LPORT}:127.0.0.1:${LPORT}" "$JUMP" \
        > "/tmp/goad-tunnel-${LPORT}.log" 2>&1 &
    sleep 7
    if lsof -nP -iTCP:"$LPORT" -sTCP:LISTEN 2>/dev/null | grep -q LISTEN; then
        ok "outer tunnel up on 0.0.0.0:${LPORT}"
    else
        bad "the outer tunnel did not come up; see /tmp/goad-tunnel-${LPORT}.log"
        return 1
    fi
    echo
    cmd_status
}

cmd_down() {
    pkill -f "${LPORT}:127.0.0.1:${LPORT}" 2>/dev/null && ok "outer tunnel stopped" \
        || say "no outer tunnel was running"
    # The inner tunnel is left alone on purpose: it is shared with the RDP
    # forwards and tearing it down would cut someone else's session.
    say "the inner tunnel on the jump host is left running (shared with the RDP forwards)"
    say "to remove it:  ssh ${JUMP} \"sudo pkill -f 'L 127.0.0.1:${LPORT}'\""
}

case "${1:-status}" in
    up)     cmd_up ;;
    down)   cmd_down ;;
    status) cmd_status ;;
    *) echo "usage: $0 [up|down|status]"; exit 2 ;;
esac
