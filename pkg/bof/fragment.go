package bof

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
)

// Module S.2 — Transfer fragmentation. Large BOF payloads are split into small
// chunks that look like ordinary command output on the wire (~3 KB each),
// spread over time by the caller's send jitter, so a bulk transfer does not
// present as a single conspicuous spike. Reassembly is content-verified by
// total-count and per-index bookkeeping.

const (
	// FragmentMaxSize is the default chunk payload size. ~3 KB resembles a
	// normal command-output message rather than a bulk file transfer.
	FragmentMaxSize = 3072

	// fragmentHeaderSize is TransferID(16) + Index(2) + Total(2).
	fragmentHeaderSize = 16 + 2 + 2
)

// Fragment is one chunk of a fragmented transfer.
type Fragment struct {
	TransferID [16]byte
	Index      uint16
	Total      uint16
	Data       []byte
}

// Marshal serializes a fragment for the wire: [16B id][2B index][2B total][data].
func (f *Fragment) Marshal() []byte {
	out := make([]byte, fragmentHeaderSize+len(f.Data))
	copy(out[0:16], f.TransferID[:])
	binary.BigEndian.PutUint16(out[16:18], f.Index)
	binary.BigEndian.PutUint16(out[18:20], f.Total)
	copy(out[20:], f.Data)
	return out
}

// UnmarshalFragment parses a wire-encoded fragment.
func UnmarshalFragment(b []byte) (*Fragment, error) {
	if len(b) < fragmentHeaderSize {
		return nil, fmt.Errorf("fragment too short: %d bytes", len(b))
	}
	f := &Fragment{
		Index: binary.BigEndian.Uint16(b[16:18]),
		Total: binary.BigEndian.Uint16(b[18:20]),
	}
	copy(f.TransferID[:], b[0:16])
	f.Data = append([]byte(nil), b[20:]...)
	if f.Total == 0 || f.Index >= f.Total {
		return nil, fmt.Errorf("fragment index %d out of range (total %d)", f.Index, f.Total)
	}
	return f, nil
}

// Split breaks a payload into fragments of at most maxSize bytes each. A random
// transfer ID ties the fragments together. maxSize <= 0 uses FragmentMaxSize.
func Split(data []byte, maxSize int) ([]*Fragment, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("cannot fragment empty payload")
	}
	if maxSize <= 0 {
		maxSize = FragmentMaxSize
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}

	total := (len(data) + maxSize - 1) / maxSize
	if total > 0xffff {
		return nil, fmt.Errorf("payload too large: %d fragments exceeds uint16", total)
	}
	frags := make([]*Fragment, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxSize
		end := start + maxSize
		if end > len(data) {
			end = len(data)
		}
		frags = append(frags, &Fragment{
			TransferID: id,
			Index:      uint16(i),
			Total:      uint16(total),
			Data:       append([]byte(nil), data[start:end]...),
		})
	}
	return frags, nil
}

// Assembler reassembles fragmented transfers. It is safe for concurrent use.
type Assembler struct {
	mu        sync.Mutex
	transfers map[[16]byte]*transferState
}

type transferState struct {
	fragments map[uint16][]byte
	total     uint16
	got       int
}

// NewAssembler creates an empty assembler.
//
// THE CALLER OWNS EXPIRY, and nothing here enforces it. An Assembler holds one
// transferState per TransferID it has seen and only releases it when the last
// fragment arrives or Drop is called, so a peer that sends ONE fragment under
// each of many random transfer IDs grows the map without bound — up to
// 65535 x FragmentMaxSize (~200 MB) per incomplete transfer, times however many
// it starts.
//
// That is latent rather than live: at the time of writing nothing outside tests
// constructs an Assembler, so there is no path a peer can reach. Deliberately
// left unhardened instead of given a speculative cap, because the right limit
// depends on the transport that ends up using it. Whoever wires it up owes it a
// bound on Pending() and a timeout that calls Drop.
func NewAssembler() *Assembler {
	return &Assembler{transfers: make(map[[16]byte]*transferState)}
}

// Add ingests one fragment. When the final missing fragment arrives it returns
// the reassembled payload and done=true, and drops the transfer state. For any
// earlier fragment it returns (nil, false, nil).
func (a *Assembler) Add(f *Fragment) (payload []byte, done bool, err error) {
	if f == nil {
		return nil, false, fmt.Errorf("nil fragment")
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	st, ok := a.transfers[f.TransferID]
	if !ok {
		st = &transferState{fragments: make(map[uint16][]byte), total: f.Total}
		a.transfers[f.TransferID] = st
	}
	if st.total != f.Total {
		return nil, false, fmt.Errorf("inconsistent total for transfer: %d vs %d", st.total, f.Total)
	}
	if _, dup := st.fragments[f.Index]; !dup {
		st.fragments[f.Index] = f.Data
		st.got++
	}
	if st.got < int(st.total) {
		return nil, false, nil
	}

	// Complete: concatenate in index order.
	var out []byte
	for i := uint16(0); i < st.total; i++ {
		chunk, ok := st.fragments[i]
		if !ok {
			return nil, false, fmt.Errorf("missing fragment %d despite complete count", i)
		}
		out = append(out, chunk...)
	}
	delete(a.transfers, f.TransferID)
	return out, true, nil
}

// Pending returns the number of in-flight (incomplete) transfers.
func (a *Assembler) Pending() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.transfers)
}

// Drop discards state for a transfer ID (e.g. on timeout).
func (a *Assembler) Drop(id [16]byte) {
	a.mu.Lock()
	delete(a.transfers, id)
	a.mu.Unlock()
}
