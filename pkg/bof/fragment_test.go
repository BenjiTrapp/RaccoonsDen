package bof

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestSplitAssemble_RoundTrip(t *testing.T) {
	payload := make([]byte, 10*1024+7) // not a multiple of chunk size
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	frags, err := Split(payload, 1024)
	if err != nil {
		t.Fatal(err)
	}
	want := (len(payload) + 1023) / 1024
	if len(frags) != want {
		t.Fatalf("expected %d fragments, got %d", want, len(frags))
	}

	// Reassemble through marshal/unmarshal to exercise the wire path, and add
	// fragments out of order to prove ordering is by Index, not arrival.
	asm := NewAssembler()
	var done []byte
	order := []int{}
	for i := range frags {
		order = append(order, i)
	}
	// reverse
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}
	for _, idx := range order {
		wire := frags[idx].Marshal()
		f, err := UnmarshalFragment(wire)
		if err != nil {
			t.Fatal(err)
		}
		out, complete, err := asm.Add(f)
		if err != nil {
			t.Fatal(err)
		}
		if complete {
			done = out
		}
	}
	if done == nil {
		t.Fatal("transfer never completed")
	}
	if !bytes.Equal(done, payload) {
		t.Error("reassembled payload differs from original")
	}
	if asm.Pending() != 0 {
		t.Errorf("assembler still has %d pending after completion", asm.Pending())
	}
}

func TestSplit_DefaultSizeAndSingleChunk(t *testing.T) {
	frags, err := Split([]byte("tiny"), 0) // 0 -> FragmentMaxSize
	if err != nil {
		t.Fatal(err)
	}
	if len(frags) != 1 {
		t.Fatalf("small payload should be one fragment, got %d", len(frags))
	}
	if frags[0].Total != 1 || frags[0].Index != 0 {
		t.Errorf("bad single-fragment header: idx=%d total=%d", frags[0].Index, frags[0].Total)
	}
}

func TestSplit_Empty(t *testing.T) {
	if _, err := Split(nil, 100); err == nil {
		t.Error("splitting empty payload should error")
	}
}

func TestAssembler_DuplicateFragmentsIgnored(t *testing.T) {
	frags, _ := Split([]byte("hello world this is two chunks"), 8)
	asm := NewAssembler()
	// Feed the first fragment twice; must not double-count toward completion.
	asm.Add(frags[0])
	asm.Add(frags[0])
	if asm.Pending() != 1 {
		t.Fatalf("expected 1 pending transfer, got %d", asm.Pending())
	}
	var done bool
	for i := 1; i < len(frags); i++ {
		_, c, err := asm.Add(frags[i])
		if err != nil {
			t.Fatal(err)
		}
		done = done || c
	}
	if !done {
		t.Error("transfer did not complete after all unique fragments")
	}
}

func TestUnmarshalFragment_Bad(t *testing.T) {
	if _, err := UnmarshalFragment([]byte{1, 2, 3}); err == nil {
		t.Error("short buffer should error")
	}
	// index >= total
	f := &Fragment{Index: 5, Total: 3, Data: []byte("x")}
	if _, err := UnmarshalFragment(f.Marshal()); err == nil {
		t.Error("index out of range should error")
	}
}

func TestAssembler_InconsistentTotal(t *testing.T) {
	var id [16]byte
	asm := NewAssembler()
	asm.Add(&Fragment{TransferID: id, Index: 0, Total: 3, Data: []byte("a")})
	if _, _, err := asm.Add(&Fragment{TransferID: id, Index: 1, Total: 4, Data: []byte("b")}); err == nil {
		t.Error("mismatched total should error")
	}
}
