package protocol

import (
	"context"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
)

// A command addressed to a node's OWN peer ID must execute and answer.
//
// WHY THIS TEST EXISTS. The GossipSub receive loop drops anything the node
// published itself — correct, it is what stops a broadcast mesh from looping —
// and `Send` fell through to GossipSub for any target that is not an
// established peer, which one's own ID never is. So a self-addressed command was
// signed, published and silently discarded.
//
// The operator-local commands are precisely this shape: `socks` and `forward`
// run on the operator's own rascal, so the controller sends them to the local
// node's ID. Nothing executed and nothing answered, and because both the REPL
// and the web console fall back to "[cmd:…] command sent" when no reply arrives
// in time, the failure looked like a slow success. It was found by driving
// `forward start` from the console and seeing nothing listen on the port the
// console had just confirmed.

// recordingHandler stands in for pkg/command's handler: it captures executed
// commands and routes responses the way the controller's callback does.
type recordingHandler struct {
	mu        sync.Mutex
	commands  []string
	responses []string
	proto     *Protocol
	selfID    string
}

func (h *recordingHandler) Handle(msg *Message) error {
	h.mu.Lock()
	switch msg.Type {
	case MsgTypeResponse:
		h.responses = append(h.responses, msg.Payload)
		h.mu.Unlock()
		return nil
	default:
		h.commands = append(h.commands, msg.Payload)
		h.mu.Unlock()
	}
	// Answer the way the real handler does, with the originating command ID.
	if h.proto != nil {
		h.proto.SendResponseWithCmdID(msg.Source, "ran: "+msg.Payload, msg.ID)
	}
	return nil
}

func (h *recordingHandler) snapshot() ([]string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string{}, h.commands...), append([]string{}, h.responses...)
}

func mkProtoNode(t *testing.T) (*node.Node, *recordingHandler, *Protocol) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{})
	if err != nil {
		cancel()
		t.Skipf("cannot create a libp2p node here: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Host().Close()
		cancel()
	})
	h := &recordingHandler{selfID: n.ID().String()}
	p := NewProtocol(n, h)
	h.proto = p
	return n, h, p
}

func TestSelfAddressedCommandExecutesAndAnswers(t *testing.T) {
	priv := testOperatorKey(t)
	n, h, p := mkProtoNode(t)
	p.SetPrivateKey(priv)

	id := p.SendCommand(n.ID().String(), "forward status")
	if id == "" {
		t.Fatal("SendCommand returned no message ID")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cmds, resps := h.snapshot()
		if len(cmds) > 0 && len(resps) > 0 {
			if cmds[0] != "forward status" {
				t.Errorf("executed %q, want %q", cmds[0], "forward status")
			}
			if resps[0] != "ran: forward status" {
				t.Errorf("response %q, want the command's output", resps[0])
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	cmds, resps := h.snapshot()
	t.Errorf("a command addressed to the node's own ID was neither executed nor "+
		"answered within 5s (executed=%v, responses=%v); the operator-local "+
		"commands `socks` and `forward` are sent exactly this way, so they would "+
		"report \"command sent\" and do nothing", cmds, resps)
}

// The return leg matters on its own: an executed command whose answer is lost
// still shows as a timeout to the operator, which is indistinguishable from the
// command never running.
func TestSelfAddressedResponseIsDelivered(t *testing.T) {
	_ = testOperatorKey(t)
	n, h, p := mkProtoNode(t)

	p.SendResponseWithCmdID(n.ID().String(), "output-from-a-local-command", "cmd-1")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, resps := h.snapshot(); len(resps) > 0 {
			if resps[0] != "output-from-a-local-command" {
				t.Errorf("delivered %q, want the payload sent", resps[0])
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("a self-addressed response was never delivered, so a local command's " +
		"output never reaches the operator and the console times out on work that " +
		"actually ran")
}

// Fail-closed must still apply. An UNSIGNED self-addressed command has to be
// refused: the loopback bypasses the wire, so if it also bypassed verification,
// a binary with no operator key baked in would execute local commands that no
// remote peer would accept.
func TestUnsignedSelfAddressedCommandIsRefused(t *testing.T) {
	_ = testOperatorKey(t)
	n, h, p := mkProtoNode(t)

	// No SetPrivateKey, so Send refuses to send a command at all — that is the
	// first line of defence. Drive deliverSelf directly to check the second.
	if id := p.SendCommand(n.ID().String(), "forward status"); id != "" {
		t.Error("an unsigned command was accepted for sending")
	}

	unsigned := NewMessage(MsgTypeCommand, n.ID().String(), n.ID().String(), "forward status")
	p.deliverSelf(unsigned)

	time.Sleep(200 * time.Millisecond)
	if cmds, _ := h.snapshot(); len(cmds) > 0 {
		t.Errorf("an unsigned self-addressed command was executed (%v); the loopback "+
			"must apply the same fail-closed rule a remote command gets", cmds)
	}
}
