package rdpview

// Tests for the input sender. They exist because the first falsification run of
// this package caught only ONE of four deliberate faults: the batch limit. The
// other three — collapsing every event kind instead of only moves, dropping the
// positioning move before a click, and never attempting the BOF at all — all
// left the suite green, which means the suite was not yet testing them.
//
// The faults they pin are the ones that are INVISIBLE to the operator. A click
// that lands at the wrong place looks like a mis-aim; a second click that was
// swallowed looks like a slow target; a key release that was coalesced away
// leaves a modifier stuck down. None of them produce an error anywhere.

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/bof/rdpinputbof"
)

// eventsFromBofRun decodes a whole batch out of a `bof-run <id> go <b64>`
// command, so a test reads exactly what the target will read.
func eventsFromBofRun(cmd string) ([]rdpinputbof.Event, bool) {
	f := strings.Fields(cmd)
	if len(f) != 4 || f[0] != "bof-run" || f[2] != "go" {
		return nil, false
	}
	args, err := base64.StdEncoding.DecodeString(f[3])
	if err != nil || len(args) < 8 {
		return nil, false
	}
	// PackArgs: total length, then this argument's length, then the records.
	blob := args[8:]
	var out []rdpinputbof.Event
	for off := 0; off+8 <= len(blob); off += 8 {
		out = append(out, rdpinputbof.Event{
			Kind: blob[off],
			Arg:  blob[off+1],
			Code: binary.LittleEndian.Uint16(blob[off+2 : off+4]),
			X:    binary.LittleEndian.Uint16(blob[off+4 : off+6]),
			Y:    binary.LittleEndian.Uint16(blob[off+6 : off+8]),
		})
	}
	return out, len(out) > 0
}

// bofPeer is an exec fake that answers bof-preload the way a rascal does, and
// records every command. Collect() waits for the first bof-run batch.
type bofPeer struct {
	cmds chan string
}

func newBofPeer() *bofPeer { return &bofPeer{cmds: make(chan string, 32)} }

func (p *bofPeer) exec(peerID, command string, timeout time.Duration) (string, error) {
	p.cmds <- command
	if strings.HasPrefix(command, "bof-preload ") {
		return "cached 2115 bytes as deadbeefcafe1234 (unsigned)", nil
	}
	return "", nil
}

// batch waits for the next bof-run and returns the events it carries.
func (p *bofPeer) batch(t *testing.T) []rdpinputbof.Event {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case cmd := <-p.cmds:
			if strings.HasPrefix(cmd, "powershell ") {
				t.Fatalf("the sender fell back to PowerShell although the preload "+
					"was answered: %.60q", cmd)
			}
			if ev, ok := eventsFromBofRun(cmd); ok {
				return ev
			}
		case <-deadline:
			t.Fatal("no bof-run batch reached the peer")
			return nil
		}
	}
}

// A click must carry the position it was aimed at, IN THAT ORDER. The old
// PowerShell path set the cursor position inside the same script as the button
// event; dropping that move makes every click land wherever the pointer last
// happened to be, which looks like the operator mis-aimed.
func TestAClickCarriesThePositionItWasAimedAt(t *testing.T) {
	for _, ev := range []string{"down", "up"} {
		peer := newBofPeer()
		s := &rdpSession{input: newInputSender(peer.exec, "12D3KooWtarget", nil)}
		s.handleMouse(clientMsg{Type: "mouse", Event: ev, X: 640, Y: 480})
		batch := peer.batch(t)
		s.input.close()

		if len(batch) < 2 {
			t.Fatalf("%s produced %d event(s): %+v — want a move and a button",
				ev, len(batch), batch)
		}
		if batch[0].Kind != rdpinputbof.KindMove {
			t.Errorf("%s: first event is kind %d, want a positioning move first — "+
				"a button without it clicks wherever the pointer already was",
				ev, batch[0].Kind)
		}
		if batch[0].X != 640 || batch[0].Y != 480 {
			t.Errorf("%s: the move carries (%d,%d), want (640,480)",
				ev, batch[0].X, batch[0].Y)
		}
		if batch[1].Kind != rdpinputbof.KindButton {
			t.Errorf("%s: second event is kind %d, want the button", ev, batch[1].Kind)
		}
		wantPress := ev == "down"
		if gotPress := batch[1].Arg&0x80 != 0; gotPress != wantPress {
			t.Errorf("%s: button arg %#x reads as press=%v, want press=%v",
				ev, batch[1].Arg, gotPress, wantPress)
		}
		if batch[1].Arg&0x7f != 0 {
			t.Errorf("%s: button arg %#x is not the left button", ev, batch[1].Arg)
		}
	}
}

// Coalescing collapses consecutive MOVES and nothing else. Two clicks at the
// same spot are two clicks; a key repeat is a key repeat; a press followed by a
// release is not one event. This is a unit test on the function rather than on
// a batch, because the fault it pins — widening the rule to every kind — is one
// character of code and silently eats half the operator's input.
func TestCoalescingCollapsesMovesAndNothingElse(t *testing.T) {
	move := func(x, y uint16) rdpinputbof.Event {
		return rdpinputbof.Event{Kind: rdpinputbof.KindMove, X: x, Y: y}
	}
	click := func(press bool) rdpinputbof.Event {
		var arg byte
		if press {
			arg = 0x80
		}
		return rdpinputbof.Event{Kind: rdpinputbof.KindButton, Arg: arg}
	}
	key := func(code uint16, press bool) rdpinputbof.Event {
		var arg byte
		if press {
			arg = 1
		}
		return rdpinputbof.Event{Kind: rdpinputbof.KindKey, Arg: arg, Code: code}
	}
	wheel := func(d int16) rdpinputbof.Event {
		return rdpinputbof.Event{Kind: rdpinputbof.KindWheel, X: uint16(d)}
	}

	cases := []struct {
		name string
		in   []rdpinputbof.Event
		want []rdpinputbof.Event
	}{{
		name: "a run of moves keeps only the last position",
		in:   []rdpinputbof.Event{move(1, 1), move(2, 2), move(3, 3)},
		want: []rdpinputbof.Event{move(3, 3)},
	}, {
		name: "two clicks at the same spot are two clicks",
		in:   []rdpinputbof.Event{click(true), click(false), click(true), click(false)},
		want: []rdpinputbof.Event{click(true), click(false), click(true), click(false)},
	}, {
		name: "a key repeat is a key repeat",
		in:   []rdpinputbof.Event{key(0x41, true), key(0x41, true), key(0x41, false)},
		want: []rdpinputbof.Event{key(0x41, true), key(0x41, true), key(0x41, false)},
	}, {
		name: "wheel notches accumulate, they do not replace each other",
		in:   []rdpinputbof.Event{wheel(120), wheel(120), wheel(120)},
		want: []rdpinputbof.Event{wheel(120), wheel(120), wheel(120)},
	}, {
		name: "moves separated by a click are two separate positions",
		in:   []rdpinputbof.Event{move(1, 1), click(true), move(9, 9)},
		want: []rdpinputbof.Event{move(1, 1), click(true), move(9, 9)},
	}}

	for _, c := range cases {
		var batch []rdpinputbof.Event
		for _, e := range c.in {
			batch = appendCoalescing(batch, e)
		}
		if len(batch) != len(c.want) {
			t.Errorf("%s: %d event(s) survived, want %d\n got: %+v\nwant: %+v",
				c.name, len(batch), len(c.want), batch, c.want)
			continue
		}
		for i := range batch {
			if batch[i] != c.want[i] {
				t.Errorf("%s: event %d is %+v, want %+v", c.name, i, batch[i], c.want[i])
			}
		}
	}
}

// A full queue drops MOVES ONLY. A lost move is a cursor that catches up on the
// next one; a lost key release is a modifier stuck down on the target that the
// operator can neither see nor clear.
func TestQueueOverflowDropsMovesAndKeepsKeys(t *testing.T) {
	// No sender goroutine: the queue is filled by hand so the overflow is
	// deterministic rather than a race against the 12ms flush. done stays OPEN,
	// because closing it makes the blocking branch return at once and so makes
	// "waited for a slot" indistinguishable from "dropped it" — which is how the
	// first version of this test would have passed with keys being dropped too.
	s := &inputSender{
		queue: make(chan rdpinputbof.Event, 2),
		done:  make(chan struct{}),
	}
	defer close(s.done)

	s.enqueue(rdpinputbof.Event{Kind: rdpinputbof.KindMove, X: 1})
	s.enqueue(rdpinputbof.Event{Kind: rdpinputbof.KindMove, X: 2})

	// Full. A further MOVE is dropped, and dropped PROMPTLY: a viewer that
	// floods moves during a drag must not stall the session.
	start := time.Now()
	s.enqueue(rdpinputbof.Event{Kind: rdpinputbof.KindMove, X: 3})
	if waited := time.Since(start); waited > 100*time.Millisecond {
		t.Errorf("enqueue waited %v for a move on a full queue; a move is the one "+
			"event that is cheap to lose and must not block", waited)
	}
	if len(s.queue) != 2 {
		t.Errorf("queue holds %d event(s) after the dropped move, want 2", len(s.queue))
	}

	// A KEY RELEASE on a full queue is NOT dropped: it waits for a slot. Checked
	// by freeing one and then looking for the key in the queue, rather than by
	// timing — a dropped key returns from enqueue just as fast as a queued one.
	freed := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		<-s.queue
		close(freed)
	}()
	s.enqueue(rdpinputbof.Event{Kind: rdpinputbof.KindKey, Code: 0x10}) // shift up
	<-freed

	var left []rdpinputbof.Event
	for len(s.queue) > 0 {
		left = append(left, <-s.queue)
	}
	var sawKey bool
	for _, e := range left {
		if e.Kind == rdpinputbof.KindKey && e.Code == 0x10 {
			sawKey = true
		}
	}
	if !sawKey {
		t.Errorf("the key release was dropped on a full queue (queue held %+v); it "+
			"leaves shift stuck down on the target and the operator cannot see it", left)
	}
}

// A DRAG MUST NOT BE ONE COMMAND PER EVENT. This is the whole point of the
// change, so it is a test and not a note: the old path sent one
// `powershell -NoProfile -c "… Add-Type … mouse_event(…)"` per mousemove, which
// is a process spawn and a C# compile for each of the dozens of events a single
// drag produces.
//
// It also pins what must NOT be lost to the batching: the final position and
// the click itself. Coalescing that ate the last move would leave the click at
// a stale position, which is indistinguishable from a mis-aim.
func TestADragBecomesOneCommandNotOnePerEvent(t *testing.T) {
	peer := newBofPeer()
	s := &rdpSession{input: newInputSender(peer.exec, "12D3KooWtarget", nil)}

	const moves = 60
	for i := 0; i < moves; i++ {
		s.handleMouse(clientMsg{Type: "mouse", Event: "move", X: i * 10, Y: i * 5})
	}
	s.handleMouse(clientMsg{Type: "mouse", Event: "down", X: 600, Y: 300})

	// Give the sender time to flush, then stop it so the count is final.
	time.Sleep(300 * time.Millisecond)
	s.input.close()
	time.Sleep(100 * time.Millisecond)

	var runs, shells int
	var delivered []rdpinputbof.Event
	for len(peer.cmds) > 0 {
		cmd := <-peer.cmds
		switch {
		case strings.HasPrefix(cmd, "powershell "):
			shells++
		case strings.HasPrefix(cmd, "bof-run "):
			runs++
			ev, _ := eventsFromBofRun(cmd)
			delivered = append(delivered, ev...)
		}
	}
	// The produced count is moves + the click's own positioning move + the button.
	produced := moves + 2
	t.Logf("%d input events produced -> %d command(s), %d event record(s) on the wire "+
		"(the old path sent %d commands, each spawning powershell and compiling C#)",
		produced, runs, len(delivered), produced)

	if shells != 0 {
		t.Errorf("%d PowerShell command(s) were sent although the peer answered the "+
			"preload", shells)
	}
	if runs == 0 {
		t.Fatal("the drag reached the peer as no bof-run at all")
	}
	if runs > 5 {
		t.Errorf("%d events became %d commands; batching is not collapsing the drag",
			produced, runs)
	}
	if len(delivered) >= produced {
		t.Errorf("%d event records on the wire for %d events; consecutive moves are "+
			"not being coalesced", len(delivered), produced)
	}

	// The click survives the collapse, at the position it was aimed at, with the
	// positioning move still in front of it.
	if n := len(delivered); n < 2 {
		t.Fatalf("only %d event(s) survived the batch: %+v", n, delivered)
	}
	last, prev := delivered[len(delivered)-1], delivered[len(delivered)-2]
	if last.Kind != rdpinputbof.KindButton || last.Arg&0x80 == 0 {
		t.Errorf("the batch does not end with a button press: %+v", last)
	}
	if prev.Kind != rdpinputbof.KindMove || prev.X != 600 || prev.Y != 300 {
		t.Errorf("the press is not preceded by a move to (600,300): %+v", prev)
	}
}
