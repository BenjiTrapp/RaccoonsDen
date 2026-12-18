package socks

// Exit-side target resolution.
//
// THE FAULT THIS FIXES. Two documented intentions in this repository were in
// direct conflict, and one silently defeated the other:
//
//   - pkg/socks resolves a target hostname AT THE EXIT, never at the entry.
//     FixedTargetPayload says why in its own comment: "the exit peer resolves
//     it, on the target network, where the name may well mean something
//     different. A forward that resolved the name on the operator's machine
//     would both leak the query and risk pointing at the wrong host."
//   - the rascal installs a DNS-over-HTTPS resolver as Go's GLOBAL
//     net.DefaultResolver, and `--doh` defaults to Cloudflare rather than being
//     opt-in (rascal/main.go). That is a real OpSec win for the implant's own
//     lookups: no plaintext DNS IOCs for C2 domains.
//
// Applied globally, however, it also captured the exit's resolution of the
// OPERATOR'S TARGET NAME — and an internal name is exactly what a public
// resolver cannot answer. `forward start dc01.corp.local:3389 <peer>` asked
// Cloudflare for dc01.corp.local, which returns NXDOMAIN on a reachable
// internet and times out on a segment with no egress. Either way the exit
// replies 0x01, the operator's listener resets the connection, and the byte
// counter sits at 0 with no reason given anywhere.
//
// Measured in demos/rdp-mesh, where the target is reachable only through the
// pivot: `forward start desk-target:3389 <pivot>` transferred 0 bytes over
// three attempts while the same forward to the target's IP carried 41 KB.
// Instrumenting the exit produced the one line that explains it:
//
//	socks exit dial "desk-target:3389": dial tcp: lookup desk-target: i/o
//	timeout | resolver: preferGo=true customDial=true
//
// The custom dial is the DoH resolver, installed by default.
//
// WHY THE SYSTEM RESOLVER IS THE RIGHT ANSWER HERE, and not a weaker one. This
// lookup is not the implant's own traffic — it is a question about the target
// network, asked from a host inside it. A plaintext query from that host to its
// own configured DNS server is the most ordinary packet on that segment; a DoH
// query to Cloudflare from the same host is the anomaly a defender would notice.
// So resolving the operator's target names locally is better OpSec on this path,
// not worse, as well as being the only way it works at all.
//
// The implant's own lookups are untouched: this resolver is used ONLY for
// exit-side target names, and net.DefaultResolver keeps whatever the rascal
// installed.

import (
	"context"
	"net"
)

// systemResolver reads the host's own DNS configuration (/etc/resolv.conf on
// Unix) and asks the servers listed there, bypassing any globally installed
// override. PreferGo keeps it cgo-free, which matters because the implant is
// built CGO_ENABLED=0 and a cgo resolver would not be available anyway.
var systemResolver = &net.Resolver{PreferGo: true}

// exitDialer dials with the system resolver instead of net.DefaultResolver.
var exitDialer = &net.Dialer{
	Timeout:  dialTimeout,
	Resolver: systemResolver,
}

// dialExitTarget connects to a target host:port from the exit's own network
// position, resolving any hostname with the target network's DNS.
func dialExitTarget(target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	return exitDialer.DialContext(ctx, "tcp", target)
}
