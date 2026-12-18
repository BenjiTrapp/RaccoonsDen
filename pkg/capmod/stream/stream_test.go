package capmodstream_test

// The client half of the delivery stream. The serving half lives in
// pkg/capmod/plan (R4) and is tested there against this client; the servers in
// this file are hand-written stand-ins, because the misbehaving ones a real
// server would never produce (oversize header, cut-off body, a redirect to
// another peer) are exactly what the client has to survive.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/capmod"
	capmodstream "internal/sync-mesh/pkg/capmod/stream"
	"internal/sync-mesh/pkg/node"
)

const streamPSK = "stream-test-psk"

func newStreamHost(t *testing.T) host.Host {
	t.Helper()
	h, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.DisableRelay(),
	)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// introduce lets from dial to by ID alone, the way the node's peer manager does.
func introduce(from, to host.Host) {
	from.Peerstore().AddAddrs(to.ID(), to.Addrs(), peerstore.TempAddrTTL)
}

// serveWith registers fn as the handler for the PSK-derived protocol on h.
func serveWith(h host.Host, psk string, fn func(network.Stream)) {
	h.SetStreamHandler(protocol.ID(capmodstream.ProtocolID(psk)), fn)
}

func TestProtocolIDIsPSKDerived(t *testing.T) {
	if capmodstream.ProtocolID(streamPSK) == capmodstream.DefaultProtocolID {
		t.Error("a PSK was set but the literal protocol id was used — every deployment would share one fixed, attributable string")
	}
	if capmodstream.ProtocolID("") != capmodstream.DefaultProtocolID {
		t.Error("no-PSK fallback changed — a dev build with no key could no longer find its operator")
	}
	if capmodstream.ProtocolID("a") == capmodstream.ProtocolID("b") {
		t.Error("two different PSKs derived the same protocol id — deployments would be correlatable")
	}
}

func TestProtocolIDIsDomainSeparatedFromOtherChannels(t *testing.T) {
	if capmodstream.ProtocolID(streamPSK) == node.DeriveProtocolID(streamPSK, "file", "/app/file/1.0.0") {
		t.Error("the module channel and the file channel collapsed onto one protocol id — a file handler would answer module requests")
	}
}

func TestFetchReturnsTheServedBytesUntouched(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	want := []byte("sealed blob \x00\xff not for the transport to interpret")

	var gotReq capmodstream.StreamRequest
	serveWith(op, streamPSK, func(s network.Stream) {
		defer s.Close()
		_ = json.NewDecoder(s).Decode(&gotReq)
		_ = capmod.WriteFrame(s, want)
	})

	got, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(context.Background(), "mod-a")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the transport altered the blob (%q) — the cache verifies it, so a changed byte is a refused module", got)
	}
	if gotReq.ID != "mod-a" {
		t.Errorf("server was asked for %q, want %q — the wrong module would be delivered", gotReq.ID, "mod-a")
	}
}

func TestFetchCarriesAnEmptyFrameThrough(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	serveWith(op, streamPSK, func(s network.Stream) {
		defer s.Close()
		_ = capmod.WriteFrame(s, nil)
	})
	got, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(context.Background(), "m")
	if err != nil || len(got) != 0 {
		t.Errorf("empty frame: got %d bytes, err %v — a validly signed empty module must reach the cache, which refuses it by name", len(got), err)
	}
}

// taxonomy are the errors that distinguish a wrong PSK, a bad signature and so
// on. The stream layer never opens a blob, so none may come out of it.
var taxonomy = map[string]error{
	"ErrSealOpen":     capmod.ErrSealOpen,
	"ErrBadSignature": capmod.ErrBadSignature,
	"ErrNotEnveloped": capmod.ErrNotEnveloped,
	"ErrWrongSigner":  capmod.ErrWrongSigner,
	"ErrEmptyModule":  capmod.ErrEmptyModule,
}

func assertNotDelivered(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: Fetch succeeded — a module that should have been refused would be handed to the cache", what)
	}
	if !errors.Is(err, capmodstream.ErrNotDelivered) {
		t.Errorf("%s: error %q is not ErrNotDelivered — callers cannot treat all delivery failures alike", what, err)
	}
	for name, tax := range taxonomy {
		if errors.Is(err, tax) {
			t.Errorf("%s: delivery error matches %s — the envelope taxonomy is a PSK-correctness oracle and must not leave this layer", what, name)
		}
	}
}

func TestOversizeModuleIsRefusedMidStream(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)

	// A hostile or buggy operator declares one byte over the cap and then
	// starts sending. The client must refuse on the header alone.
	serveWith(op, streamPSK, func(s network.Stream) {
		defer s.Close()
		var hdr [4]byte
		n := uint32(capmod.MaxFrame + 1)
		hdr[0], hdr[1], hdr[2], hdr[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
		_, _ = s.Write(hdr[:])
		_, _ = s.Write(bytes.Repeat([]byte{0xAA}, 64<<10))
	})

	got, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(context.Background(), "m")
	assertNotDelivered(t, err, "oversize header")
	if !errors.Is(err, capmod.ErrFrameTooLarge) {
		t.Errorf("oversize refusal does not report ErrFrameTooLarge (%v) — the frame cap is not what stopped it", err)
	}
	if got != nil {
		t.Errorf("Fetch returned %d bytes alongside an error — a partial module must never escape", len(got))
	}
}

func TestTruncatedModuleIsRefused(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	serveWith(op, streamPSK, func(s network.Stream) {
		defer s.Close()
		_, _ = s.Write([]byte{0, 0, 0, 100}) // promises 100 bytes
		_, _ = s.Write([]byte("only ten b"))
	})
	got, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(context.Background(), "m")
	assertNotDelivered(t, err, "truncated body")
	if got != nil {
		t.Errorf("Fetch returned %d bytes of a cut-off module", len(got))
	}
}

// A server that has nothing for the id says nothing: it closes. The client
// must read that as a refusal and not as an empty module.
func TestSilentCloseIsARefusalNotAnEmptyModule(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	serveWith(op, streamPSK, func(s network.Stream) { _ = s.Close() })

	got, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(context.Background(), "missing")
	assertNotDelivered(t, err, "silent close")
	if got != nil {
		t.Errorf("a refusal returned %d bytes", len(got))
	}
}

// redirectHost dials a different peer than the one it was asked for. libp2p
// authenticates the remote on every connection, so a real NewStream cannot be
// made to land on the wrong peer by accident; this stands in for the cases
// that could (an address book entry hijacked, a relay mixing up circuits), so
// the client's own check is exercised and not just assumed.
type redirectHost struct {
	host.Host
	to peer.ID
}

func (r redirectHost) NewStream(ctx context.Context, _ peer.ID, pids ...protocol.ID) (network.Stream, error) {
	return r.Host.NewStream(ctx, r.to, pids...)
}

func TestFetchFromAnUnexpectedPeerIsRefused(t *testing.T) {
	operator, impostor, agent := newStreamHost(t), newStreamHost(t), newStreamHost(t)
	introduce(agent, operator)
	introduce(agent, impostor)

	served := make(chan struct{}, 1)
	serveWith(impostor, streamPSK, func(s network.Stream) {
		defer s.Close()
		served <- struct{}{}
		_ = capmod.WriteFrame(s, []byte("a perfectly well-formed module from the wrong peer"))
	})

	src := capmodstream.NewStreamSource(redirectHost{Host: agent, to: impostor.ID()}, streamPSK, operator.ID())
	got, err := src.Fetch(context.Background(), "m")
	assertNotDelivered(t, err, "stream landed on a peer other than the operator")
	if got != nil {
		t.Errorf("module bytes (%d) from an untrusted peer were returned — only the configured operator may deliver code", len(got))
	}
}

func TestFetchNeverSendsTheRequestToAnUnexpectedPeer(t *testing.T) {
	operator, impostor, agent := newStreamHost(t), newStreamHost(t), newStreamHost(t)
	introduce(agent, operator)
	introduce(agent, impostor)

	asked := make(chan string, 1)
	serveWith(impostor, streamPSK, func(s network.Stream) {
		defer s.Close()
		b, _ := io.ReadAll(io.LimitReader(s, 256))
		asked <- string(b)
	})
	src := capmodstream.NewStreamSource(redirectHost{Host: agent, to: impostor.ID()}, streamPSK, operator.ID())
	_, _ = src.Fetch(context.Background(), "secret-module-name")

	select {
	case got := <-asked:
		if got != "" {
			t.Errorf("the impostor was sent %q — the client leaked which module it wants to a peer it does not trust", got)
		}
	case <-time.After(500 * time.Millisecond):
		// The impostor's handler never read anything: acceptable.
	}
}

func TestFetchHonoursContextCancellation(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	serveWith(op, streamPSK, func(s network.Stream) {
		defer s.Close()
		<-release // never answers
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(ctx, "m")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Fetch succeeded against a server that never answered")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v does not carry the context's deadline — callers cannot tell a timeout from a refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Fetch ignored its context and hung on a silent server — one unresponsive operator would stall the capability forever")
	}
}

func TestFetchRefusesAnEmptyID(t *testing.T) {
	agent := newStreamHost(t)
	asked := false
	serveWith(agent, streamPSK, func(s network.Stream) { asked = true; _ = s.Close() })
	_, err := capmodstream.NewStreamSource(agent, streamPSK, agent.ID()).Fetch(context.Background(), "")
	if !errors.Is(err, capmodstream.ErrNoModuleID) {
		t.Errorf("empty id: err = %v, want ErrNoModuleID — a caller's own bug must stay distinguishable from the operator declining", err)
	}
	if errors.Is(err, capmodstream.ErrNotDelivered) {
		t.Error("an empty id matched ErrNotDelivered — a caller that retries on 'operator did not deliver' would retry a request that was never valid")
	}
	if asked {
		t.Error("an empty module id reached the wire")
	}
}

// A context that is already done is the same event as one that ends mid-fetch,
// and must read the same way, or a caller testing ErrNotDelivered would miss it
// depending on the timing.
func TestFetchWithAnAlreadyDoneContextIsNotDelivered(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := capmodstream.NewStreamSource(agent, streamPSK, op.ID()).Fetch(ctx, "m")
	if !errors.Is(err, capmodstream.ErrNotDelivered) || !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want ErrNotDelivered that also carries context.Canceled", err)
	}
}

func TestFetchWithAWrongPSKFindsNoHandler(t *testing.T) {
	op, agent := newStreamHost(t), newStreamHost(t)
	introduce(agent, op)
	serveWith(op, "operator-psk", func(s network.Stream) {
		defer s.Close()
		_ = capmod.WriteFrame(s, []byte("m"))
	})
	_, err := capmodstream.NewStreamSource(agent, "other-psk", op.ID()).Fetch(context.Background(), "m")
	assertNotDelivered(t, err, "client and operator disagree on the PSK")
}

// THE ANTI-GOAL. Delivery is operator-to-agent. A module channel that any peer
// can also serve is a lingering second control plane: one compromised agent
// could push code to its neighbours. So the agent side must register nothing,
// and the test says so about the host itself, not about a fetch failing.
func TestPlainAgentRegistersNoServerHandler(t *testing.T) {
	agent, neighbour := newStreamHost(t), newStreamHost(t)
	introduce(neighbour, agent)
	pid := protocol.ID(capmodstream.ProtocolID(streamPSK))

	before := agent.Mux().Protocols()
	_ = capmodstream.NewStreamSource(agent, streamPSK, neighbour.ID())

	for _, p := range agent.Mux().Protocols() {
		if p == pid {
			t.Fatalf("a plain agent registered a handler for %s — a peer could pull a module from another peer", pid)
		}
	}
	if got, want := len(agent.Mux().Protocols()), len(before); got != want {
		t.Errorf("constructing the agent-side source changed the host's protocol table (%d -> %d entries) — it must register nothing", want, got)
	}

	// Behavioural cross-check of the same fact, from the neighbour's side.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if s, err := neighbour.NewStream(ctx, agent.ID(), pid); err == nil {
		_ = s.Reset()
		t.Error("a neighbour opened a module stream to a plain agent — the agent is serving modules")
	}
}

// The agent binary links pkg/capmod and this package. Nothing in either may even
// be capable of registering the handler: R4 put the serving half in pkg/capmod/plan so the
// code is not in the agent at all, which is a stronger property than "the agent
// does not call it". Parsed, not grepped, so a comment cannot trip it.
func TestAgentLinkedPackagesCannotRegisterAStreamHandler(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if more, merr := filepath.Glob("../*.go"); err == nil && merr == nil {
		files = append(files, more...)
	}
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources found (%v) — the scan would pass vacuously", err)
	}
	scanned := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		ast.Inspect(af, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, "SetStreamHandler") {
				t.Errorf("%s calls %s — the agent links this package; the serving half belongs in pkg/capmod/plan", f, sel.Sel.Name)
			}
			return true
		})
	}
	if scanned < 5 {
		t.Errorf("scanned only %d non-test files — the glob is wrong, not the package", scanned)
	}
}
