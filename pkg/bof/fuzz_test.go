package bof

import "testing"

// FuzzUnmarshalFragment feeds arbitrary bytes to the fragment decoder. Fragments
// arrive from the wire, so malformed/hostile input must yield an error — never a
// panic or an out-of-range slice (blueprint 8.2 / 8.4). When a fragment does
// decode, Marshal must reproduce a header consistent with the parsed fields.
func FuzzUnmarshalFragment(f *testing.F) {
	// Seed with a valid fragment and short/degenerate inputs.
	if frags, err := Split([]byte("seed payload that spans"), 8); err == nil {
		for _, fr := range frags {
			f.Add(fr.Marshal())
		}
	}
	f.Add([]byte{})
	f.Add(make([]byte, fragmentHeaderSize)) // header-only, total==0 -> must error
	f.Add(make([]byte, fragmentHeaderSize+4))

	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := UnmarshalFragment(data)
		if err != nil {
			return
		}
		if fr == nil {
			t.Fatal("UnmarshalFragment returned nil fragment with nil error")
		}
		// Invariant the decoder guarantees.
		if fr.Total == 0 || fr.Index >= fr.Total {
			t.Fatalf("decoded fragment violates index/total invariant: index=%d total=%d", fr.Index, fr.Total)
		}
		// Re-marshalling must not panic and must round-trip the header.
		re := fr.Marshal()
		fr2, err := UnmarshalFragment(re)
		if err != nil {
			t.Fatalf("re-marshalled fragment failed to parse: %v", err)
		}
		if fr2.Index != fr.Index || fr2.Total != fr.Total || fr2.TransferID != fr.TransferID {
			t.Fatal("fragment header did not round-trip")
		}
	})
}

// FuzzOpenSigned feeds arbitrary bytes to the signed-envelope parser. A rascal
// runs OpenSigned on attacker-influenced blobs before deciding whether to execute
// a BOF, so it must never panic and must never report signed=true for input a
// verifier rejected (blueprint 8.4 verify-before-execute).
func FuzzOpenSigned(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not-an-envelope"))
	f.Add(make([]byte, 128))

	f.Fuzz(func(t *testing.T, data []byte) {
		// IsSigned must be a total function (no panic) on any input.
		_ = IsSigned(data)

		// A verifier that rejects everything: OpenSigned must never claim a
		// successful signed-open when verification fails.
		rejectAll := func(payload, sig []byte) bool { return false }
		payload, signed, err := OpenSigned(data, rejectAll)
		if signed && err == nil {
			t.Fatalf("OpenSigned reported signed=true with a reject-all verifier (payload %d bytes)", len(payload))
		}
	})
}
