#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  ad-demo.sh — a throwaway LDAP directory to measure the AD tooling against
#
#  WHY THIS EXISTS. pkg/recon's LDAP code had no directory to answer it. The
#  unit tests pin the mapping from a scope NAME to the protocol's constant; they
#  cannot show what the difference is worth, and that is the entire reason the
#  scope parameter exists — a tree browser that expands one level must not pull
#  the subtree below it.
#
#  So: a real LDAP server with a real multi-level tree, seeded the same way every
#  time, and pkg/recon's live test points at it by default.
#
#  NOT ACTIVE DIRECTORY. This is OpenLDAP: the scope semantics are the
#  protocol's and are identical, but there is no Kerberos, no NTLM bind, no
#  objectCategory and no msDS-* attributes — so the delegation/RBCD/LAPS presets
#  have nothing to find here and must not be "verified" against it. Those need a
#  Samba AD DC or a real domain; this server exists for browsing and scope.
#
#  Usage:  ./scripts/ad-demo.sh [start|stop|status|measure|breaker]
#
#  `breaker` seeds what the AD Breaker card needs and prints the values to paste.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail
# ──────────────────────────────────────────────────────────────────────────
#  pmatch — grep for the END of a pipeline, where `grep -q` is a trap.
#
#  With `set -o pipefail` above, `grep -q` exits on the FIRST match and closes
#  the pipe. An upstream with more to write gets EPIPE, dies on SIGPIPE, and the
#  pipeline returns 141 — so a FOUND match is reported as a FAILURE.
#
#  Measured 2026-11-25 in scripts/test/join-windows-rascal.sh (commit e6866a34):
#  a 163-line body matched on line 13, and the self-check reported the opposite
#  of the truth — green on macOS and red in golang:1.27.4 for the identical
#  input, because whether the upstream finishes before the reader closes is
#  TIMING, not platform. A synthetic 10001-line body returns 141 on both.
#
#  `grep -c` reads to EOF, so nothing closes early, and its exit status carries
#  the same truth: 0 when the count is non-zero, 1 when it is zero. The count
#  itself is discarded. The redirect lives in here so no call site has to place
#  it after a variable argument list.
#
#  Only pipeline-ENDING greps need this. A `grep -q PATTERN file` reads a file,
#  has no upstream to kill, and is left alone on purpose.
# ──────────────────────────────────────────────────────────────────────────
pmatch() { grep -c "$@" >/dev/null; }


ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER="${DOCKER:-docker}"
NAME="${NAME:-rd-ldap}"
PORT="${PORT:-3890}"
IMG="${IMG:-osixia/openldap:1.5.0}"
BASE="dc=corp,dc=test"
BIND="cn=admin,${BASE}"
PASS="DemoOnly123"          # throwaway, for a container that holds nothing real

C_GRAY='\033[90m'; C_GREEN='\033[32m'; C_RED='\033[31m'; C_OFF='\033[0m'
say() { echo -e "  ${C_GRAY}$*${C_OFF}"; }
ok()  { echo -e "  ${C_GREEN}✓${C_OFF} $*"; }
bad() { echo -e "  ${C_RED}✗${C_OFF} $*"; }

ldap_in() { "$DOCKER" exec "$NAME" "$@"; }

seed() {
    local f; f="$(mktemp)"
    {
        cat <<EOF
dn: ou=Corp,${BASE}
objectClass: organizationalUnit
ou: Corp

dn: ou=Users,ou=Corp,${BASE}
objectClass: organizationalUnit
ou: Users

dn: ou=Workstations,ou=Corp,${BASE}
objectClass: organizationalUnit
ou: Workstations

dn: ou=Servers,ou=Corp,${BASE}
objectClass: organizationalUnit
ou: Servers
EOF
        local i
        for i in 1 2 3 4 5; do
            printf '\ndn: cn=user%s,ou=Users,ou=Corp,%s\nobjectClass: inetOrgPerson\ncn: user%s\nsn: Demo%s\n' \
                "$i" "$BASE" "$i" "$i"
        done
        for i in 1 2 3 4 5 6; do
            printf '\ndn: cn=WS0%s,ou=Workstations,ou=Corp,%s\nobjectClass: device\ncn: WS0%s\n' \
                "$i" "$BASE" "$i"
        done
        for i in 1 2 3; do
            printf '\ndn: cn=SRV0%s,ou=Servers,ou=Corp,%s\nobjectClass: device\ncn: SRV0%s\n' \
                "$i" "$BASE" "$i"
        done
    } > "$f"
    "$DOCKER" cp "$f" "${NAME}:/tmp/seed.ldif" >/dev/null
    rm -f "$f"
    # Idempotent: an already-seeded directory answers "Already exists", which is
    # not a failure here.
    ldap_in ldapadd -x -H ldap://localhost -D "$BIND" -w "$PASS" -f /tmp/seed.ldif >/dev/null 2>&1 || true
}

count() {  # count <scope> <base>
    ldap_in ldapsearch -x -H ldap://localhost -b "$2" -s "$1" \
        -D "$BIND" -w "$PASS" -LLL dn 2>/dev/null | grep -c '^dn:' || true
}

cmd_start() {
    command -v "$DOCKER" >/dev/null || { bad "docker not found"; exit 1; }
    if ! "$DOCKER" inspect "$NAME" >/dev/null 2>&1; then
        say "starting $IMG as $NAME on 127.0.0.1:${PORT}…"
        "$DOCKER" run -d --name "$NAME" -p "127.0.0.1:${PORT}:389" \
            -e LDAP_ORGANISATION="Raccoon Demo" -e LDAP_DOMAIN="corp.test" \
            -e LDAP_ADMIN_PASSWORD="$PASS" "$IMG" >/dev/null
        local i
        for i in $(seq 1 30); do
            ldap_in ldapsearch -x -H ldap://localhost -b "$BASE" -D "$BIND" -w "$PASS" -LLL dn >/dev/null 2>&1 && break
            sleep 1
        done
    fi
    ldap_in ldapsearch -x -H ldap://localhost -b "$BASE" -D "$BIND" -w "$PASS" -LLL dn >/dev/null 2>&1 || {
        bad "the directory never answered"; exit 1; }
    ok "directory up: ldap://127.0.0.1:${PORT}  base ${BASE}  bind ${BIND}"
    seed
    ok "$(count sub "$BASE") objects seeded"
    echo ""
    say "the live scope test points here by default:"
    say "  go test -run TestOneLevelIsNotTheSubtree -v ./pkg/recon/"
}

cmd_measure() {
    "$DOCKER" inspect "$NAME" >/dev/null 2>&1 || { bad "not running — $0 start"; exit 1; }
    echo "  scope      base                                  objects"
    printf "  %-10s %-37s %s\n" base "$BASE"            "$(count base "$BASE")"
    printf "  %-10s %-37s %s\n" one  "$BASE"            "$(count one  "$BASE")"
    printf "  %-10s %-37s %s\n" sub  "$BASE"            "$(count sub  "$BASE")"
    printf "  %-10s %-37s %s\n" one  "ou=Corp,$BASE"    "$(count one  "ou=Corp,$BASE")"
    printf "  %-10s %-37s %s\n" sub  "ou=Corp,$BASE"    "$(count sub  "ou=Corp,$BASE")"
    echo ""
    say "one level is what a browser asks for; the subtree is what a hunt asks for."
}

cmd_status() {
    if "$DOCKER" inspect "$NAME" >/dev/null 2>&1; then
        ok "$NAME up — $(count sub "$BASE") objects under ${BASE}"
    else
        bad "no $NAME container"
    fi
}

cmd_stop() { "$DOCKER" rm -f "$NAME" >/dev/null 2>&1 && ok "$NAME removed" || say "nothing to remove"; }

# ──────────────────────────────────────────────────────────────────────────
#  breaker — seed what the AD Breaker card needs, and print the values to paste
#
#  TWO ATTRIBUTES ARE DEFINED HERE THAT OPENLDAP DOES NOT HAVE:
#  nTSecurityDescriptor and siteObject. They are stand-ins, named the same as
#  Active Directory's, so the Permissions and Segments tabs can be exercised
#  against a directory anyone can run in ten seconds.
#
#  WHAT THAT PROVES AND WHAT IT DOES NOT. The bytes are real: a genuine
#  self-relative SECURITY_DESCRIPTOR, written by the generator below, which
#  shares no code with the parser in pkg/adgraph — if the two disagreed that
#  would be a real signal rather than two copies of one misunderstanding. So the
#  whole chain is exercised for real: binary attribute -> base64 at the implant
#  -> JSON -> parser -> findings.
#
#  What it does NOT prove is that a Windows domain controller hands back what
#  this directory hands back. That needs a domain.
# ──────────────────────────────────────────────────────────────────────────

# schema_extras defines the two AD attribute names. Idempotent: a second run
# reports "already defined" rather than failing.
schema_extras() {
    local f; f="$(mktemp)"
    cat > "$f" <<'EOF'
dn: cn=schema,cn=config
changetype: modify
add: olcAttributeTypes
olcAttributeTypes: ( 1.2.840.113556.1.4.1337 NAME 'nTSecurityDescriptor'
  DESC 'test-only stand-in for the AD attribute of the same name'
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
EOF
    "$DOCKER" cp "$f" "$NAME":/tmp/sd.ldif >/dev/null
    if ldap_in ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/sd.ldif >/dev/null 2>&1; then
        ok "nTSecurityDescriptor defined"
    else
        say "nTSecurityDescriptor already defined"
    fi
    cat > "$f" <<'EOF'
dn: cn=schema,cn=config
changetype: modify
add: olcAttributeTypes
olcAttributeTypes: ( 1.2.840.113556.1.4.1338 NAME 'siteObject'
  DESC 'test-only stand-in for the AD attribute of the same name'
  EQUALITY distinguishedNameMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 SINGLE-VALUE )
EOF
    "$DOCKER" cp "$f" "$NAME":/tmp/site.ldif >/dev/null
    if ldap_in ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/site.ldif >/dev/null 2>&1; then
        ok "siteObject defined"
    else
        say "siteObject already defined"
    fi
    rm -f "$f"
}

# gen_descriptors writes four base64 SECURITY_DESCRIPTORs to stdout, one per
# line as "NAME <base64>".
#
# INDEPENDENT ON PURPOSE. Every offset, every endianness and every mask is
# written out here from the protocol description. It imports nothing from this
# repository, so a disagreement between it and pkg/adgraph is information.
gen_descriptors() {
    local d; d="$(mktemp -d)"
    cat > "$d/main.go" <<'GOF'
package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// A binary SID: revision, sub-authority count, then the identifier authority
// as SIX bytes BIG-endian, then each sub-authority as four bytes LITTLE-endian.
// The mixed endianness is the whole trap.
func sid(ia uint64, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs))}
	for i := 5; i >= 0; i-- {
		b = append(b, byte(ia>>(8*uint(i))))
	}
	for _, s := range subs {
		var f [4]byte
		binary.LittleEndian.PutUint32(f[:], s)
		b = append(b, f[:]...)
	}
	return b
}

func dom(rid uint32) []byte { return sid(5, 21, 1111111111, 2222222222, 3333333333, rid) }

// A Microsoft in-memory GUID: the first three fields LITTLE-endian, the last
// eight bytes verbatim.
func guid(d1 uint32, d2, d3 uint16, tail [8]byte) []byte {
	out := make([]byte, 0, 16)
	var f [4]byte
	binary.LittleEndian.PutUint32(f[:], d1)
	out = append(out, f[:]...)
	var t [2]byte
	binary.LittleEndian.PutUint16(t[:], d2)
	out = append(out, t[:]...)
	binary.LittleEndian.PutUint16(t[:], d3)
	out = append(out, t[:]...)
	return append(out, tail[:]...)
}

func plainACE(typ, flags byte, mask uint32, s []byte) []byte {
	n := 8 + len(s)
	b := []byte{typ, flags, byte(n), byte(n >> 8)}
	var f [4]byte
	binary.LittleEndian.PutUint32(f[:], mask)
	return append(append(b, f[:]...), s...)
}

func objACE(typ, flags byte, mask uint32, g, s []byte) []byte {
	n := 12 + 16 + len(s)
	b := []byte{typ, flags, byte(n), byte(n >> 8)}
	var f [4]byte
	binary.LittleEndian.PutUint32(f[:], mask)
	b = append(b, f[:]...)
	binary.LittleEndian.PutUint32(f[:], 1) // ACE_OBJECT_TYPE_PRESENT
	b = append(b, f[:]...)
	return append(append(b, g...), s...)
}

func build(aces [][]byte) string {
	var body []byte
	for _, a := range aces {
		body = append(body, a...)
	}
	size := 8 + len(body)
	acl := []byte{4, 0, byte(size), byte(size >> 8),
		byte(len(aces)), byte(len(aces) >> 8), 0, 0}
	acl = append(acl, body...)

	owner := dom(512)
	sd := make([]byte, 20)
	sd[0] = 1                                      // revision
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004) // SE_DACL_PRESENT|SE_SELF_RELATIVE
	binary.LittleEndian.PutUint32(sd[4:8], 20)     // owner offset
	binary.LittleEndian.PutUint32(sd[16:20], 20+uint32(len(owner)))
	return base64.StdEncoding.EncodeToString(append(append(sd, owner...), acl...))
}

func main() {
	dcsync := guid(0x1131f6aa, 0x9c07, 0x11d1, [8]byte{0xf7, 0x9f, 0, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2})
	keycred := guid(0x5b47d60f, 0x6090, 0x40b2, [8]byte{0x9f, 0x37, 0x2a, 0x4d, 0xe8, 0x8f, 0x30, 0x63})
	member := guid(0xbf9679c0, 0x0de6, 0x11d0, [8]byte{0xa2, 0x85, 0, 0xaa, 0, 0x30, 0x49, 0xe2})
	forcepw := guid(0x00299570, 0x246d, 0x11d0, [8]byte{0xa7, 0x68, 0, 0xaa, 0, 0x6e, 0x05, 0x29})

	// The domain object. The three by-design ACEs must NOT be reported; the
	// DENY must not be read as a grant; the ReadProperty is harmless.
	fmt.Println("DOMAIN " + build([][]byte{
		plainACE(0, 0, 0x10000000, sid(5, 18)),      // SYSTEM
		plainACE(0, 0, 0x10000000, dom(512)),        // Domain Admins
		plainACE(0, 0, 0x10000000, sid(5, 32, 544)), // BUILTIN\Administrators
		plainACE(1, 0, 0x10000000, sid(1, 0)),       // DENY Everyone
		plainACE(0, 0, 0x00000010, sid(1, 0)),       // Everyone ReadProperty
		objACE(5, 0, 0x00000100, dcsync, dom(513)),  // Domain Users: DCSync
		objACE(5, 0, 0x00000100, dcsync, dom(1337)), // one account: DCSync
	}))
	fmt.Println("GROUP " + build([][]byte{
		plainACE(0, 0, 0x10000000, sid(5, 18)),
		objACE(5, 0, 0x00000020, member, sid(5, 11)),  // Auth Users: write member
		plainACE(0, 0x10, 0x00040000, dom(1337)),      // WriteDacl, inherited
	}))
	fmt.Println("COMPUTER " + build([][]byte{
		plainACE(0, 0, 0x10000000, dom(516)),               // Domain Controllers
		objACE(5, 0, 0x00000020, keycred, dom(515)),        // Domain Computers: shadow creds
		objACE(5, 0, 0x00000100, forcepw, sid(5, 32, 548)), // Account Operators: reset
		plainACE(0, 0, 0x00080000, dom(1337)),              // WriteOwner
	}))
	// Nothing unusual: a negative that has to be visible as a negative.
	fmt.Println("SSO " + build([][]byte{
		plainACE(0, 0, 0x10000000, sid(5, 18)),
		plainACE(0, 0, 0x10000000, dom(512)),
	}))
}
GOF
    ( cd "$d" && go mod init sdgen >/dev/null 2>&1 && go run main.go )
    rm -rf "$d"
}

seed_breaker() {
    schema_extras
    local sds; sds="$(gen_descriptors)"
    local D G C S
    D="$(echo "$sds" | awk '/^DOMAIN /{print $2}')"
    G="$(echo "$sds" | awk '/^GROUP /{print $2}')"
    C="$(echo "$sds" | awk '/^COMPUTER /{print $2}')"
    S="$(echo "$sds" | awk '/^SSO /{print $2}')"
    [ -n "$D" ] || { bad "the descriptor generator produced nothing"; return 1; }

    local f; f="$(mktemp)"
    cat > "$f" <<EOF
dn: ou=Sites,${BASE}
objectClass: organizationalUnit
ou: Sites

dn: cn=172.23.0.0/24,ou=Sites,${BASE}
objectClass: device
objectClass: extensibleObject
cn: 172.23.0.0/24
description: the demo mesh's own segment
l: Frankfurt
siteObject: cn=Frankfurt,cn=Sites,cn=Configuration,${BASE}

dn: cn=172.23.0.240/30,ou=Sites,${BASE}
objectClass: device
objectClass: extensibleObject
cn: 172.23.0.240/30
description: declared, and nobody lives there
l: Frankfurt
siteObject: cn=Frankfurt,cn=Sites,cn=Configuration,${BASE}

dn: cn=10.1.10.0/24,ou=Sites,${BASE}
objectClass: device
objectClass: extensibleObject
cn: 10.1.10.0/24
description: a segment with no peer in it
l: Kingslanding
siteObject: cn=Kingslanding,cn=Sites,cn=Configuration,${BASE}

dn: cn=192.168.56.0/24,ou=Sites,${BASE}
objectClass: device
objectClass: extensibleObject
cn: 192.168.56.0/24
description: another dark segment
l: Winterfell
siteObject: cn=Winterfell,cn=Sites,cn=Configuration,${BASE}

dn: cn=not-a-cidr,ou=Sites,${BASE}
objectClass: device
cn: not-a-cidr
description: a malformed subnet object, shown rather than dropped

dn: ou=Perms,${BASE}
objectClass: organizationalUnit
ou: Perms

dn: cn=corp.test,ou=Perms,${BASE}
objectClass: device
objectClass: extensibleObject
cn: corp.test
description: stands in for the domain object
nTSecurityDescriptor:: ${D}

dn: cn=Domain Admins,ou=Perms,${BASE}
objectClass: device
objectClass: extensibleObject
cn: Domain Admins
description: stands in for a privileged group
nTSecurityDescriptor:: ${G}

dn: cn=KINGSLANDING,ou=Perms,${BASE}
objectClass: device
objectClass: extensibleObject
cn: KINGSLANDING
description: stands in for a domain controller's computer account
nTSecurityDescriptor:: ${C}

dn: cn=AZUREADSSOACC\$,ou=Perms,${BASE}
objectClass: device
objectClass: extensibleObject
cn: AZUREADSSOACC\$
description: stands in for the Entra Seamless SSO account
nTSecurityDescriptor:: ${S}
EOF
    "$DOCKER" cp "$f" "$NAME":/tmp/breaker.ldif >/dev/null
    rm -f "$f"

    # REPLACED, NOT TOPPED UP. ldapadd leaves an existing entry alone and says
    # "Already exists"; the old content would silently survive a re-run with a
    # changed descriptor, so a second run of this command would not give the
    # same directory as the first. Both subtrees are this script's own, so they
    # are removed first.
    for ou in "ou=Sites,${BASE}" "ou=Perms,${BASE}"; do
        ldap_in ldapdelete -r -x -H ldap://localhost -D "$BIND" -w "$PASS" "$ou" \
            >/dev/null 2>&1 || true
    done
    ldap_in ldapadd -c -x -H ldap://localhost -D "$BIND" -w "$PASS" \
        -f /tmp/breaker.ldif >/tmp/breaker.out 2>&1 || true

    # COUNTED BY LOOKING, NOT BY READING ldapadd's CHATTER. ldapadd prints
    # "adding new entry" BEFORE it knows whether the add worked, so counting
    # those lines reports every failure as a success — which is exactly what the
    # first version of this did: eleven rejections became "seeded 11 entries".
    local subnets descriptors rejected
    subnets="$(ldap_in ldapsearch -x -LLL -H ldap://localhost -D "$BIND" -w "$PASS" \
        -b "ou=Sites,${BASE}" -s one '(objectClass=device)' dn 2>/dev/null \
        | grep -c '^dn:' || true)"
    descriptors="$(ldap_in ldapsearch -x -LLL -H ldap://localhost -D "$BIND" -w "$PASS" \
        -b "ou=Perms,${BASE}" '(nTSecurityDescriptor=*)' dn 2>/dev/null \
        | grep -c '^dn:' || true)"
    rejected="$(ldap_in sh -c "grep -c 'ldap_add:' /tmp/breaker.out || true" 2>/dev/null | tr -d '\r')"

    if [ "${subnets:-0}" -eq 5 ] && [ "${descriptors:-0}" -eq 4 ]; then
        ok "seeded: ${subnets} subnet objects, ${descriptors} security descriptors"
    else
        bad "seeded ${subnets} subnet objects (want 5) and ${descriptors} descriptors (want 4)"
        ldap_in sh -c 'grep "ldap_add:" /tmp/breaker.out | head -5' 2>/dev/null \
            | while read -r l; do say "$l"; done
        return 1
    fi
    [ "${rejected:-0}" -eq 0 ] || say "${rejected} add(s) rejected; see /tmp/breaker.out in ${NAME}"
}

cmd_breaker() {
    if ! "$DOCKER" ps --format '{{.Names}}' | pmatch -x "$NAME"; then
        bad "$NAME is not running — run ./scripts/ad-demo.sh start first"
        return 1
    fi
    seed_breaker || return 1

    # The address the IMPLANT must dial. Not localhost: the LDAP server is a
    # container and the rascal reaches it over the mesh network, so the value
    # that belongs in the card is the container's address on that network.
    local lip=""
    for net in $("$DOCKER" inspect "$NAME" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}'); do
        case "$net" in
            *mesh*) lip="$("$DOCKER" inspect "$NAME" --format "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}")" ;;
        esac
    done
    [ -n "$lip" ] || lip="$("$DOCKER" inspect "$NAME" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' | awk '{print $1}')"

    echo
    echo "  ── paste these into the AD Breaker card ─────────────────────────────"
    echo "  Target tab"
    echo "    DC / host     ${lip}"
    echo "    bind DN       ${BIND}"
    echo "    password      ${PASS}"
    echo "    base DN       ${BASE}"
    echo "    tick          StartTLS · insecure · simple bind"
    echo "    peer          one of the mesh peers below"
    echo
    echo "  Permissions tab"
    echo "    base DN       ou=Perms,${BASE}"
    echo "    filter        (nTSecurityDescriptor=*)"
    echo "    expect        4 objects · 4 descriptors · 7 findings · 3 critical"
    echo
    echo "  Segments tab"
    echo "    base DN       ou=Sites,${BASE}"
    echo "    filter        (objectClass=device)"
    echo "    expect        5 segments · 1 with a foothold · 3 dark · 1 unreadable"
    echo
    local topo="${TOPOLOGY:-http://127.0.0.1:8676/api/topology}"
    # 20s, not 5. /api/topology is answered by the local rascal over the mesh
    # control channel, and the first call after a controller restart has been
    # measured at well over five seconds — a 5s probe reported the controller as
    # ABSENT when it was merely slow, which sends the reader after the wrong
    # problem.
    if command -v curl >/dev/null 2>&1 && curl -s -m 20 -o /dev/null "$topo" 2>/dev/null; then
        echo "  mesh peers that can reach ${lip}"
        curl -s -m 30 "$topo" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for n in (d.get("nodes") or []):
    ip=n.get("ip") or ""
    if ip.startswith("172."):
        print("    %s   %s" % (n["id"], ip))
' 2>/dev/null || say "could not read the topology"
    else
        say "controller not reachable at ${topo} — set TOPOLOGY= to point elsewhere"
    fi
    echo "  ─────────────────────────────────────────────────────────────────────"
}

case "${1:-start}" in
    start)   cmd_start ;;
    stop)    cmd_stop ;;
    status)  cmd_status ;;
    measure) cmd_measure ;;
    breaker) cmd_breaker ;;
    *) echo "usage: $0 [start|stop|status|measure]"; exit 1 ;;
esac
