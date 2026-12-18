package node

// THE FOUR PLACES, FROM THE TEST SIDE.
//
// rly.go enforces a relay-only node's exclusivity in four places and says why
// there. These are the assertions for places 2, 3 and 4 plus the validation
// refusals, in the build that has no relay transport. Place 1 — the transport
// set itself — and the positive half of places 2-4 need a relay multiaddr,
// which cannot exist here: rlymesh.Register answers ErrNotCompiled untagged,
// so the flag protocol is not in go-multiaddr's table and no address of ours
// parses. Those live in rly_alt_test.go, behind the tag.
//
// What that means for the negatives below is worth stating rather than
// leaving to be discovered: untagged, transport.IsRlyAddr returns false for
// EVERY address, so a test that only checked "a TCP address is refused" would
// pass against a predicate that refuses everything. Each negative here is
// therefore paired with its positive in rly_alt_test.go, and neither file's
// half is the whole assertion.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/rlymesh"
)

// rlyTestPSK is the one PSK every relay node in this package's tests uses: the
// multiaddr protocol is registered once per process, under one name.
const rlyTestPSK = "node-test-rly-psk"

var relayModes = []TransportMode{TransportRly, TransportRlyTCP}

// rlyCfg is a relay NodeConfig that passes validation, so a test that wants to
// break exactly one thing can say which.
func rlyCfg(mode TransportMode) NodeConfig {
	return NodeConfig{Transport: mode, PSK: rlyTestPSK, RlyMeshFunc: zeroRlyMesh}
}

// zeroRlyMesh is the mesh builder every relay test in this package passes.
// NodeConfig carries a BUILDER rather than a mesh (rly.go says why: the mesh's
// key has to be the node's identity key, and the node owns that), so the
// fixture is a function returning the zero *rlymesh.Mesh this file's header
// describes rather than the value itself. It ignores the identity it is
// handed, which is the one thing a real builder must not do; nothing a zero
// Mesh answers depends on a key.
func zeroRlyMesh(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) {
	return &rlymesh.Mesh{}, nil
}

func mustAddr(t *testing.T, s string) multiaddr.Multiaddr {
	t.Helper()
	a, err := multiaddr.NewMultiaddr(s)
	if err != nil {
		t.Fatalf("fixture %s: %v", s, err)
	}
	return a
}

// Without a PSK there is no pnet, no rendezvous label and no derived protocol
// name: three different things, which is why the error says so.
func TestRlyWithoutPSKIsRefused(t *testing.T) {
	for _, mode := range relayModes {
		cfg := rlyCfg(mode)
		cfg.PSK = ""
		err := validateTransport(cfg)
		if !errors.Is(err, errRelayNoPSK) {
			t.Errorf("mode %s: err = %v, want errRelayNoPSK", transportNames[mode], err)
		}
	}
}

// -tls-mimic takes the WHOLE transport set: its branch in NewNode appends
// libp2p.NoTransports and then the uTLS transport alone, so a relay transport
// named before it is wiped and one named after it wipes the uTLS transport.
// Neither is what the operator asked for, so the combination is refused rather
// than warned about.
func TestRlyWithTLSMimicIsRefused(t *testing.T) {
	for _, mode := range relayModes {
		cfg := rlyCfg(mode)
		cfg.TLSSni = "www.example.com"
		err := validateTransport(cfg)
		if !errors.Is(err, errRelayTLSMimic) {
			t.Errorf("mode %s: err = %v, want errRelayTLSMimic", transportNames[mode], err)
			continue
		}
		// The refusal has to say what to do instead, or an operator reads it
		// as "this transport does not work".
		if msg := err.Error(); !strings.Contains(msg, "443") {
			t.Errorf("error %q does not say that the relay already rides 443", msg)
		}
	}
}

// The DHT cannot reach a peer whose only address is a relay allocation nobody
// has signalled: there is no global table that holds one. Only the exclusive
// mode is refused — the bridge keeps its TCP leg and the DHT can run over it,
// exactly as ovl+tcp does.
func TestRlyWithDHTDiscoveryIsRefused(t *testing.T) {
	for _, d := range []DiscoveryMode{DiscoveryDHT, DiscoveryBoth} {
		cfg := rlyCfg(TransportRly)
		cfg.Discovery = d
		if err := validateTransport(cfg); !errors.Is(err, errRelayDiscovery) {
			t.Errorf("discovery %d: err = %v, want errRelayDiscovery", d, err)
		}
		bridge := rlyCfg(TransportRlyTCP)
		bridge.Discovery = d
		if err := validateTransport(bridge); errors.Is(err, errRelayDiscovery) {
			t.Errorf("discovery %d: rly+tcp refused DHT discovery: %v", d, err)
		}
	}
}

// The mesh is the caller's, so "no mesh" is a wiring mistake and has to be
// caught where the operator can read it rather than as a nil dereference in
// the first dial.
func TestRlyWithoutAMeshIsRefused(t *testing.T) {
	for _, mode := range relayModes {
		cfg := rlyCfg(mode)
		cfg.RlyMeshFunc = nil
		if err := validateTransport(cfg); !errors.Is(err, errRelayNoMesh) {
			t.Errorf("mode %s: err = %v, want errRelayNoMesh", transportNames[mode], err)
		}
	}
}

// A valid relay config must pass, or every refusal above could be satisfied by
// a validator that refuses relay modes outright.
func TestAValidRlyConfigPassesValidation(t *testing.T) {
	for _, mode := range relayModes {
		if err := validateTransport(rlyCfg(mode)); err != nil {
			t.Errorf("mode %s: validateTransport refused a valid config: %v", transportNames[mode], err)
		}
	}
}

// Place 2, the negative half. A relay-only node that can still dial TCP
// defeats the point of being relay-only, and the gater is where a dial the
// filters never saw is stopped.
func TestRlyOnlyCannotDialTCP(t *testing.T) {
	g := newConnGater(HighWater, NewPeerManager(HighWater))
	g.rlyOnly = true

	for _, s := range []string{
		"/ip4/127.0.0.1/tcp/4001",
		"/ip4/127.0.0.1/tcp/443/ws",
		"/ip6/::1/tcp/4001",
		"/dns4/example.invalid/tcp/443/wss",
		// UDP, but somebody else's: the relay flag is what marks ours, and a
		// bare QUIC address does not carry it.
		"/ip4/10.0.0.1/udp/4001/quic-v1",
	} {
		if g.InterceptAddrDial("", mustAddr(t, s)) {
			t.Errorf("relay-only gater allowed a dial to %s", s)
		}
	}
}

// The bridge keeps both roads, unfiltered: that is the whole of what rly+tcp
// is for, and a gater that filtered it would make it the exclusive mode under
// another name.
func TestRlyTCPBridgeCanDialBoth(t *testing.T) {
	g := newConnGater(HighWater, NewPeerManager(HighWater))
	// rlyOnly is set from cfg.Transport == TransportRly, so the bridge leaves
	// it false. Asserted through the gater rather than by reading the field,
	// because the field is not the behaviour.
	if !g.InterceptAddrDial("", mustAddr(t, "/ip4/127.0.0.1/tcp/4001")) {
		t.Error("a bridge gater refused a TCP dial")
	}
	if !g.InterceptAddrDial("", mustAddr(t, "/ip4/127.0.0.1/tcp/443/ws")) {
		t.Error("a bridge gater refused a WebSocket dial")
	}
}

// Place 3, the negative half. Peer exchange, a dead drop, -bootstrap and the
// handoff broadcast all hand over address STRINGS from a peer, and none of
// them is trusted to have filtered.
func TestFilterRlyPeerAddrsStripsNonRelay(t *testing.T) {
	n := &Node{cfg: rlyCfg(TransportRly)}
	in := []string{
		"/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW",
		"/ip4/127.0.0.1/tcp/443/ws",
		"not-a-multiaddr",
		"",
	}
	if got := n.FilterRlyPeerAddrs(in); len(got) != 0 {
		t.Errorf("FilterRlyPeerAddrs kept %v on a relay-only node", got)
	}

	// Every other mode is passed through untouched, including the bridge:
	// filtering there would silently remove the TCP leg it exists to have.
	for _, mode := range []TransportMode{TransportTCP, TransportBoth, TransportYgg, TransportRlyTCP} {
		b := &Node{cfg: NodeConfig{Transport: mode}}
		got := b.FilterRlyPeerAddrs(in)
		if len(got) != len(in) {
			t.Errorf("mode %s: FilterRlyPeerAddrs dropped %d of %d addresses",
				transportNames[mode], len(in)-len(got), len(in))
		}
	}
}

// Connect is the same refusal one layer up, for any caller that does not
// filter, and it must not echo the address: go-multiaddr quotes its whole
// input into its parse errors and every caller of this logs what comes back.
func TestValidationErrorsOmitTheAddress(t *testing.T) {
	n := &Node{cfg: rlyCfg(TransportRly)}
	for _, addr := range []string{
		"/ip4/203.0.113.9/tcp/4001/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW",
		"/dns4/c2.operator.invalid/tcp/443/wss",
		"not-a-multiaddr-at-all",
		"/ip4/203.0.113.9/tcp/not-a-port",
	} {
		err := n.Connect(t.Context(), addr)
		if err == nil {
			t.Errorf("Connect(%q) on a relay-only node returned nil", addr)
			continue
		}
		// Not the address, and not any substring of it that would identify a
		// host: the two sentinels are deliberately bare and wrap nothing.
		for _, leak := range []string{addr, "203.0.113.9", "c2.operator.invalid", "not-a-multiaddr-at-all"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("Connect(%q) leaked %q into its error: %q", addr, leak, err)
			}
		}
	}
}

// Place 4, the negative half: identify hands over a peer's whole listen set,
// and no caller filters that.
func TestRlyPeerstoreStripsNonRelayAddrs(t *testing.T) {
	ps, err := newRlyPeerstore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ps.Close() })

	const id = "12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW"
	p, err := peer.Decode(id)
	if err != nil {
		t.Fatal(err)
	}
	ps.AddAddrs(p, []multiaddr.Multiaddr{
		mustAddr(t, "/ip4/127.0.0.1/tcp/4001"),
		mustAddr(t, "/ip4/127.0.0.1/tcp/443/ws"),
	}, peerstore.PermanentAddrTTL)
	if got := ps.Addrs(p); len(got) != 0 {
		t.Errorf("the relay peerstore kept %v", got)
	}
	ps.SetAddrs(p, []multiaddr.Multiaddr{mustAddr(t, "/ip4/10.0.0.1/udp/4001/quic-v1")}, peerstore.PermanentAddrTTL)
	if got := ps.Addrs(p); len(got) != 0 {
		t.Errorf("the relay peerstore kept %v after SetAddrs", got)
	}
}

// PLACE 3 AT ITS OTHER CALL SITE. The handoff broadcast is a departing
// neighbour's whole connection set, which on a mixed mesh includes the TCP
// addresses of peers this node must not reach. handle is reached directly
// rather than through GossipSub: the property is the filtering, not the
// delivery.
func TestHandoffDropsNonRelayPeersOnARelayOnlyNode(t *testing.T) {
	var got []string
	r := &ResilienceGossip{
		node:    &Node{cfg: rlyCfg(TransportRly)},
		onPeers: func(p []string) { got = append(got, p...) },
	}
	msg, err := json.Marshal(handoffMsg{Type: handoffTypeBye, Peers: []string{
		"/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW",
		"/ip4/127.0.0.1/tcp/443/ws",
	}})
	if err != nil {
		t.Fatal(err)
	}
	r.handle(msg)
	if len(got) != 0 {
		t.Errorf("a relay-only node took %v from a departing neighbour", got)
	}
}

// THE REGISTER CALL SITE. go-multiaddr's protocol table is an unsynchronised
// package global that its parser reads lock-free, so a Register racing a parse
// anywhere in the process is a data race and not a lost registration. The
// contract is therefore "exactly once, at startup, before any multiaddr is
// parsed", and this is what holds NewNode to it.
//
// IT IS A SOURCE-STRUCTURE ASSERTION AND NOT A RUNTIME ONE, which is the
// honest limit of it. There is no hook to count calls to a package function,
// and the race it guards against is precisely the one a test cannot reliably
// provoke. So this reads the package's own AST: exactly one call to
// rlymesh.Register in the whole package, and inside NewNode it comes before
// anything that parses or builds a multiaddr. The runtime half — that the call
// is actually reached — is TestNewNodeRegistersTheRelayProtocol in
// rly_alt_test.go, which asks the table afterwards.
//
// Falsified three ways, all tried: moving the Register block below the
// ListenAddrStrings option fails the ordering check, adding a second call in
// rly.go fails the count, and — because the first version of this test did not
// catch it — moving the Register block below the `rlyListenAddrs(cfg)` line,
// which is a parse ONE FRAME DOWN (rly.go:134 calls rlymesh.Multiaddr) and so
// was invisible to a walk that only recognised the parse itself.
//
// THE PARSE SET IS THEREFORE TRANSITIVE WITHIN THIS PACKAGE: directParsers
// below names the calls outside it that touch the table, and a package-level
// function of pkg/node counts as a parse when it reaches one of them through
// any number of local frames. NewNode had three such callees when this was
// written — startOverlay, rlyListenAddrs and parseAddrInfos — so a list of
// direct calls was not a weaker version of the assertion, it was a hole in it.
//
// Two limits remain, named rather than left to be discovered:
//   - directParsers is still a list, so a call to something OUTSIDE this
//     package that parses is uncovered until it is added here.
//   - only package-level functions are followed. A method call's receiver type
//     cannot be resolved from the AST alone, so a parse reached through one is
//     not seen. NewNode calls no such method today.
func TestRegisterIsCalledOnceBeforeAnyParse(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse pkg/node: %v", err)
	}
	pkg, ok := pkgs["node"]
	if !ok {
		t.Fatal("package node not found in .")
	}

	// Anything OUTSIDE pkg/node that reads or writes go-multiaddr's protocol
	// table. The libp2p option is in the list because ListenAddrStrings parses
	// its arguments eagerly, inside the call.
	directParsers := map[string]bool{
		"multiaddr.NewMultiaddr":       true,
		"multiaddr.StringCast":         true,
		"libp2p.ListenAddrStrings":     true,
		"rlymesh.Multiaddr":            true,
		"rlymesh.FullMultiaddr":        true,
		"rlymesh.RelayedFromMultiaddr": true,
		"yggmesh.Multiaddr":            true,
		"yggmesh.FullMultiaddr":        true,
	}
	// localParses[f] is the next hop by which pkg/node's own function f
	// reaches one of those — a directParsers key, or another local function
	// that does. Rendered as a chain in the failure, so the message says which
	// frame actually touches the table.
	localParses := localParseChains(pkg, directParsers)
	parses := func(qual string) bool {
		if directParsers[qual] {
			return true
		}
		_, ok := localParses[qual]
		return ok
	}

	calls := 0
	var registerPos, firstParsePos token.Pos
	var firstParseName string
	for name, f := range pkg.Files {
		ast.Inspect(f, func(n ast.Node) bool {
			fn, isFn := n.(*ast.FuncDecl)
			if !isFn {
				return true
			}
			inNewNode := fn.Recv == nil && fn.Name.Name == "NewNode"
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}
				qual := callName(call.Fun)
				if qual == "rlymesh.Register" {
					calls++
					if inNewNode && registerPos == 0 {
						registerPos = call.Pos()
					}
				}
				if inNewNode && parses(qual) && (firstParsePos == 0 || call.Pos() < firstParsePos) {
					firstParsePos, firstParseName = call.Pos(), renderChain(qual, localParses)
				}
				return true
			})
			_ = name
			return false
		})
	}

	if calls != 1 {
		t.Errorf("pkg/node calls rlymesh.Register %d times, want exactly 1: the table cannot be "+
			"unregistered from and a second call is a second startup path believing it owns registration", calls)
	}
	if registerPos == 0 {
		t.Fatal("NewNode does not call rlymesh.Register; every relay dial would fail on an unparseable multiaddr")
	}
	if firstParsePos == 0 {
		t.Fatal("NewNode parses no multiaddr at all, so this test cannot tell an ordering from an absence")
	}
	if registerPos > firstParsePos {
		t.Errorf("NewNode calls rlymesh.Register at %s, AFTER %s at %s: a registration racing a parse "+
			"is a map race in go-multiaddr's unsynchronised protocol table",
			fset.Position(registerPos), firstParseName, fset.Position(firstParsePos))
	}
}

// localParseChains maps each package-level function of pkg that reaches one of
// directParsers to the next hop on the way there, following only calls to this
// package's own package-level functions. The fixpoint is what makes the parse
// set transitive; names are walked in sorted order so a failure message is the
// same on every run.
func localParseChains(pkg *ast.Package, directParsers map[string]bool) map[string]string {
	funcs := map[string]*ast.FuncDecl{}
	for _, f := range pkg.Files {
		for _, d := range f.Decls {
			// Methods are deliberately skipped; see the test's doc comment.
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				funcs[fn.Name.Name] = fn
			}
		}
	}
	names := make([]string, 0, len(funcs))
	for name := range funcs {
		names = append(names, name)
	}
	sort.Strings(names)

	via := map[string]string{}
	for changed := true; changed; {
		changed = false
		for _, name := range names {
			if _, done := via[name]; done {
				continue
			}
			ast.Inspect(funcs[name].Body, func(n ast.Node) bool {
				if _, done := via[name]; done {
					// ast.Inspect only prunes a subtree when the
					// visitor says false; it keeps walking siblings.
					// Without this the LAST hop would win and the
					// chain would name a parse that is not the first.
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				hop := callName(call.Fun)
				if _, reaches := via[hop]; directParsers[hop] || (reaches && hop != name) {
					via[name] = hop
					changed = true
					return false
				}
				return true
			})
		}
	}
	return via
}

// renderChain names the frame that actually touches the protocol table, as
// "rlyListenAddrs → rlymesh.Multiaddr", so a failure points at the parse and
// not only at the local call that hides it.
func renderChain(qual string, via map[string]string) string {
	out := qual
	for seen := map[string]bool{qual: true}; ; {
		hop, ok := via[qual]
		if !ok || seen[hop] {
			return out
		}
		out, qual, seen[hop] = out+" → "+hop, hop, true
	}
}

// callName renders a call's function as "pkg.Func" for a package-qualified or
// method call and as "Func" for a call to a function in this package, which is
// what makes the parse set above able to follow a local frame. Anything else
// (a call through a variable, an immediately applied literal) is "".
func callName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if ident, ok := f.X.(*ast.Ident); ok {
			return ident.Name + "." + f.Sel.Name
		}
	}
	return ""
}

// THE RELAY TRANSPORT IS REGISTERED AFTER THE -tls-mimic BRANCH, and this is a
// source-position assertion because nothing else can reach it.
//
// libp2p.NoTransports CLEARS every transport named before it, and the TLSSni
// branch appends one. A relay transport named in the switch above that branch
// would therefore be silently wiped, and the node would come up carrying uTLS
// alone — a working host on the wrong transport, which is the worst shape a
// failure can take here.
//
// No runtime test can discriminate it, and saying so is the point of this
// comment rather than a caveat on it: validateRlyTransport refuses a relay mode
// with a TLSSni outright, so the branch whose ordering matters cannot be
// entered in a relay mode at all. The ordering is therefore defence in depth
// behind a refusal, and the only way to hold it is to assert where the code is.
//
// Falsified by moving the relay switch above the `if cfg.TLSSni != ""` block,
// and — because the first version of this test did not catch it — by SPLITTING
// the switch: a `case TransportRly` clause added to the switch at the top of
// NewNode's option assembly while the one below the TLSSni branch stays put.
// THE EXTREMES ARE TAKEN FROM OPPOSITE ENDS and that is the whole mechanism:
// the EARLIEST switch naming a relay mode has to come after the LAST TLSSni
// branch ends, because every relay-naming switch above NoTransports is a
// transport that gets wiped, and recording the last match instead let a wiped
// one hide behind a correctly placed one. ast.Inspect visits in source order,
// so "earliest" is the first match, but the comparison is written as a minimum
// rather than resting on that.
//
// Both relay modes are matched, not only TransportRly: the TransportRlyTCP
// clause names a transport too and is wiped by exactly the same line if the
// switch is ever split along mode lines.
func TestTheRelayTransportIsRegisteredAfterTheTLSMimicBranch(t *testing.T) {
	fset, decl := newNodeDecl(t)

	var tlsEnd, rlySwitch token.Pos
	var rlyMode string
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.IfStmt:
			be, ok := s.Cond.(*ast.BinaryExpr)
			if !ok {
				return true
			}
			if sel, ok := be.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "TLSSni" && s.End() > tlsEnd {
				tlsEnd = s.End()
			}
		case *ast.SwitchStmt:
			for _, cl := range s.Body.List {
				cc, ok := cl.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, e := range cc.List {
					id, ok := e.(*ast.Ident)
					if !ok || (id.Name != "TransportRly" && id.Name != "TransportRlyTCP") {
						continue
					}
					if rlySwitch == 0 || s.Pos() < rlySwitch {
						rlySwitch, rlyMode = s.Pos(), id.Name
					}
				}
			}
		}
		return true
	})

	if tlsEnd == 0 {
		t.Fatal("NewNode no longer has an `if cfg.TLSSni != \"\"` branch, so this test cannot tell an ordering from an absence")
	}
	if rlySwitch == 0 {
		t.Fatal("NewNode has no switch with a `case TransportRly`/`case TransportRlyTCP` clause: the relay transport is not registered at all")
	}
	if rlySwitch < tlsEnd {
		t.Errorf("the FIRST switch naming a relay mode (case %s) is at %s, BEFORE the cfg.TLSSni branch ends at %s: "+
			"libp2p.NoTransports in that branch would clear the relay transport and the node would "+
			"come up carrying uTLS alone", rlyMode, fset.Position(rlySwitch), fset.Position(tlsEnd))
	}
}

// newNodeDecl is NewNode's declaration, parsed from this package's own source.
func newNodeDecl(t *testing.T) (*token.FileSet, *ast.FuncDecl) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "node.go", nil, 0)
	if err != nil {
		t.Fatalf("parse node.go: %v", err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == "NewNode" {
			return fset, fn
		}
	}
	t.Fatal("node.go declares no NewNode")
	return nil, nil
}

// The AST walk above must actually be looking at this package's source. A
// wrong working directory would make every assertion in it vacuous.
func TestTheRegisterOrderingTestReadsThisPackage(t *testing.T) {
	if _, err := os.Stat(filepath.Join(".", "node.go")); err != nil {
		t.Fatalf("TestRegisterIsCalledOnceBeforeAnyParse parses %q, which does not hold node.go: %v", ".", err)
	}
}
