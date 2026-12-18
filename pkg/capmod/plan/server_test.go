package capmodplan_test

// The serving half of the delivery stream, tested against the real client in
// pkg/capmod. The properties pinned here are the operator side of the same
// design: only the operator serves, and every refusal looks the same on the
// wire.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/capmod"
	capmodplan "internal/sync-mesh/pkg/capmod/plan"
	capmodstream "internal/sync-mesh/pkg/capmod/stream"
)

const srvPSK = "server-test-psk"

func newHost(t *testing.T) host.Host {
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

func introduce(from, to host.Host) {
	from.Peerstore().AddAddrs(to.ID(), to.Addrs(), peerstore.TempAddrTTL)
}

func hasProtocol(h host.Host, pid string) bool {
	for _, p := range h.Mux().Protocols() {
		if string(p) == pid {
			return true
		}
	}
	return false
}

func TestServerRegistersTheHandlerAndCloseRemovesIt(t *testing.T) {
	op := newHost(t)
	pid := capmodstream.ProtocolID(srvPSK)
	if hasProtocol(op, pid) {
		t.Fatal("handler present before NewServer — the control below would prove nothing")
	}
	srv := capmodplan.NewServer(op, srvPSK, nil)
	if !hasProtocol(op, pid) {
		t.Fatal("NewServer did not register the handler — the operator would serve nothing")
	}
	srv.Close()
	if hasProtocol(op, pid) {
		t.Error("Close left the handler registered — a delivery channel that lingers is a second control plane")
	}
}

func TestFetchOverTwoHosts(t *testing.T) {
	op, agent := newHost(t), newHost(t)
	introduce(agent, op)
	atCap := bytes.Repeat([]byte{0x5A}, capmod.MaxFrame)
	capmodplan.NewServer(op, srvPSK, map[capmod.ModuleID][]byte{
		"small": []byte("sealed-small"),
		"empty": {},
		"atcap": atCap,
	})
	src := capmodstream.NewStreamSource(agent, srvPSK, op.ID())

	for id, want := range map[capmod.ModuleID][]byte{
		"small": []byte("sealed-small"),
		"empty": {},
		"atcap": atCap,
	} {
		got, err := src.Fetch(context.Background(), id)
		if err != nil {
			t.Errorf("Fetch(%q): %v — the operator's module did not arrive", id, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("Fetch(%q): %d bytes differ from the %d served — the cache would refuse a corrupted blob", id, len(got), len(want))
		}
	}
}

// rawAsk speaks the wire by hand and returns every byte the server sent back.
func rawAsk(t *testing.T, from, to host.Host, header string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := from.NewStream(ctx, to.ID(), protocol.ID(capmodstream.ProtocolID(srvPSK)))
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(s, header); err != nil {
		t.Fatalf("write header: %v", err)
	}
	_ = s.CloseWrite()
	b, err := io.ReadAll(s)
	if err != nil && !errors.Is(err, network.ErrReset) {
		t.Fatalf("read reply: %v", err)
	}
	return b
}

// Every way the server can say no must be byte-for-byte the same on the wire:
// nothing. Any difference — an error string, a status byte, a different close —
// would let a peer tell "no such module" from "too big" from "I did not parse
// that", and R11 forbids handing a peer any such distinction.
func TestEveryRefusalLooksTheSameOnTheWire(t *testing.T) {
	op, agent := newHost(t), newHost(t)
	introduce(agent, op)
	capmodplan.NewServer(op, srvPSK, map[capmod.ModuleID][]byte{
		"present":  []byte("sealed"),
		"toolarge": bytes.Repeat([]byte{1}, capmod.MaxFrame+1),
	})

	if got := rawAsk(t, agent, op, `{"id":"present"}`+"\n"); len(got) == 0 {
		t.Fatal("control failed: a present module returned nothing — the refusal cases below prove nothing")
	}

	cases := map[string]string{
		"unknown id":          `{"id":"nope"}` + "\n",
		"empty id":            `{"id":""}` + "\n",
		"entry over the cap":  `{"id":"toolarge"}` + "\n",
		"not json":            "GET / HTTP/1.1\r\n\r\n",
		"wrong shape":         `{"cmd":"fetch","path":"/etc/passwd"}` + "\n",
		"oversize header":     `{"id":"` + string(bytes.Repeat([]byte("a"), 64<<10)) + `"}` + "\n",
		"empty request":       "",
		"truncated json":      `{"id":"pres`,
		"id with path in it":  `{"id":"../../etc/passwd"}` + "\n",
		"case-different name": `{"id":"PRESENT"}` + "\n",
	}
	for name, hdr := range cases {
		if got := rawAsk(t, agent, op, hdr); len(got) != 0 {
			t.Errorf("%s: the server answered %q — refusals must be silent so they cannot be told apart", name, got)
		}
	}
}

func TestClientSeesOneErrorForEveryRefusal(t *testing.T) {
	op, agent := newHost(t), newHost(t)
	introduce(agent, op)
	capmodplan.NewServer(op, srvPSK, map[capmod.ModuleID][]byte{
		"toolarge": bytes.Repeat([]byte{1}, capmod.MaxFrame+1),
	})
	src := capmodstream.NewStreamSource(agent, srvPSK, op.ID())

	var msgs []string
	for _, id := range []capmod.ModuleID{"unknown", "toolarge"} {
		got, err := src.Fetch(context.Background(), id)
		if got != nil || !errors.Is(err, capmodstream.ErrNotDelivered) {
			t.Fatalf("Fetch(%q) = %d bytes, %v; want ErrNotDelivered", id, len(got), err)
		}
		for name, tax := range map[string]error{
			"ErrSealOpen": capmod.ErrSealOpen, "ErrBadSignature": capmod.ErrBadSignature,
			"ErrNotEnveloped": capmod.ErrNotEnveloped, "ErrWrongSigner": capmod.ErrWrongSigner,
			"ErrEmptyModule": capmod.ErrEmptyModule,
		} {
			if errors.Is(err, tax) {
				t.Errorf("Fetch(%q) error matches %s — the taxonomy reached a caller a peer can observe", id, name)
			}
		}
		msgs = append(msgs, err.Error())
	}
	// The ids differ in the message prefix only if the code put them there; the
	// text after the id must not depend on WHY the operator refused.
	if len(msgs) == 2 && trimID(msgs[0], "unknown") != trimID(msgs[1], "toolarge") {
		t.Errorf("refusal text differs by cause (%q vs %q) — a peer could tell absent from oversize", msgs[0], msgs[1])
	}
}

func trimID(s, id string) string { return string(bytes.ReplaceAll([]byte(s), []byte(id), nil)) }

// THE ANTI-GOAL, end to end: three nodes. The operator serves; agent A holds
// the module's trust relationship with the operator and nothing else; agent B
// is a neighbour of A and tries to pull from it.
func TestAPeerCannotPullAModuleFromAnotherPeer(t *testing.T) {
	op, a, b := newHost(t), newHost(t), newHost(t)
	introduce(a, op)
	introduce(b, a)
	introduce(b, op)
	capmodplan.NewServer(op, srvPSK, map[capmod.ModuleID][]byte{"m": []byte("sealed")})

	// A fetches from the operator, so A really does have the module.
	if _, err := capmodstream.NewStreamSource(a, srvPSK, op.ID()).Fetch(context.Background(), "m"); err != nil {
		t.Fatalf("control failed: A could not fetch from the operator: %v", err)
	}

	if hasProtocol(a, capmodstream.ProtocolID(srvPSK)) {
		t.Fatal("agent A registered a module-serving handler after fetching — B could now pull from A")
	}
	got, err := capmodstream.NewStreamSource(b, srvPSK, a.ID()).Fetch(context.Background(), "m")
	if err == nil || got != nil {
		t.Errorf("B pulled %d bytes from agent A (err %v) — delivery must be operator-to-agent only", len(got), err)
	}
}

func TestServerDoesNotFollowLaterChangesToTheCallersMap(t *testing.T) {
	op, agent := newHost(t), newHost(t)
	introduce(agent, op)
	mods := map[capmod.ModuleID][]byte{"m": []byte("sealed")}
	capmodplan.NewServer(op, srvPSK, mods)
	mods["added-later"] = []byte("x")
	delete(mods, "m")

	src := capmodstream.NewStreamSource(agent, srvPSK, op.ID())
	if _, err := src.Fetch(context.Background(), "added-later"); err == nil {
		t.Error("a module added to the caller's map after NewServer was served — the served set is not what was handed over")
	}
	if _, err := src.Fetch(context.Background(), "m"); err != nil {
		t.Errorf("a module removed from the caller's map after NewServer vanished: %v", err)
	}
}
