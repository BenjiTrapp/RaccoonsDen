package dpapi

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseCredentialBlob(t *testing.T) {
	wide := func(s string) []byte {
		b := utf16le(s)
		out := make([]byte, 4+len(b))
		binary.LittleEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}

	var b bytes.Buffer
	b.Write(make([]byte, 12))                         // Version/Size/Unknown0
	binary.Write(&b, binary.LittleEndian, uint32(1))  // Type
	binary.Write(&b, binary.LittleEndian, uint32(0))  // Flags
	binary.Write(&b, binary.LittleEndian, uint64(99)) // LastWritten
	binary.Write(&b, binary.LittleEndian, uint32(0))  // Unknown1
	binary.Write(&b, binary.LittleEndian, uint32(2))  // Persist
	binary.Write(&b, binary.LittleEndian, uint32(0))  // AttributeCount
	b.Write(make([]byte, 8))                          // Unknown2/3
	b.Write(wide("LegacyGeneric:target=example"))
	b.Write(wide(""))          // Alias
	b.Write(wide("a comment")) // Comment
	b.Write(wide(""))          // TargetAlias
	b.Write(wide("DOMAIN\\alice"))
	b.Write(utf16le("P@ssw0rd!")) // trailing secret (no length prefix)

	c, err := ParseCredentialBlob(b.Bytes())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.Target != "LegacyGeneric:target=example" {
		t.Errorf("target = %q", c.Target)
	}
	if c.Username != "DOMAIN\\alice" {
		t.Errorf("username = %q", c.Username)
	}
	if c.Comment != "a comment" {
		t.Errorf("comment = %q", c.Comment)
	}
	if c.Persist != 2 || c.Type != 1 || c.LastWritten != 99 {
		t.Errorf("header fields: type=%d persist=%d lw=%d", c.Type, c.Persist, c.LastWritten)
	}
	if c.SecretString() != "P@ssw0rd!" {
		t.Errorf("secret = %q", c.SecretString())
	}
}

func TestCredentialFileBlob(t *testing.T) {
	blob := bytes.Repeat([]byte{0xEE}, 40)
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(0))         // Version
	binary.Write(&b, binary.LittleEndian, uint32(len(blob))) // Size
	binary.Write(&b, binary.LittleEndian, uint32(0))         // Unknown
	b.Write(blob)

	got, err := CredentialFileBlob(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) {
		t.Error("wrapper strip mismatch")
	}
}
