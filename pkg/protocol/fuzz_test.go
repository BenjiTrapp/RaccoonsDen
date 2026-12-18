package protocol

import "testing"

// FuzzUnmarshalMessage feeds arbitrary bytes to the wire decoder (blueprint 8.2):
// a hostile or corrupt peer can send anything, so UnmarshalMessage must never
// panic — it must return an error or a well-formed *Message. When it does decode,
// re-Marshal must also not panic (the decoder must not produce a Message the
// encoder chokes on).
func FuzzUnmarshalMessage(f *testing.F) {
	// Seed corpus: a couple of valid encodings plus degenerate inputs.
	for _, mt := range []MessageType{MsgTypeCommand, MsgTypeResponse, MsgTypePing} {
		m := NewMessage(mt, "seed-source", "seed-target", "seed-payload")
		if b, err := m.Marshal(); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := UnmarshalMessage(data)
		if err != nil {
			return // rejecting malformed input is the correct behaviour
		}
		if msg == nil {
			t.Fatal("UnmarshalMessage returned nil message with nil error")
		}
		// A successfully-decoded message must survive re-encoding without panic.
		if _, err := msg.Marshal(); err != nil {
			// An error is acceptable; a panic is not. Nothing to assert.
			_ = err
		}
	})
}
