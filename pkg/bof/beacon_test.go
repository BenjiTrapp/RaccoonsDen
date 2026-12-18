package bof

import (
	"encoding/binary"
	"testing"
)

func TestBeaconOutput_ResetAndGet(t *testing.T) {
	ResetOutput()
	if got := GetOutput(); got != "" {
		t.Errorf("after reset, GetOutput() = %q, want empty", got)
	}
}

func TestBeaconOutput_AppendAndGet(t *testing.T) {
	ResetOutput()
	appendOutput([]byte("hello"))
	appendOutputString(" world")
	got := GetOutput()
	if got != "hello world" {
		t.Errorf("GetOutput() = %q, want %q", got, "hello world")
	}
	ResetOutput()
}

func TestDataParser_Empty(t *testing.T) {
	dp := NewDataParser(nil)
	if dp.Length() != 0 {
		t.Errorf("Length() = %d, want 0", dp.Length())
	}
	if dp.Int() != 0 {
		t.Error("Int() on empty parser should return 0")
	}
	if dp.Short() != 0 {
		t.Error("Short() on empty parser should return 0")
	}
}

func TestDataParser_TooSmall(t *testing.T) {
	dp := NewDataParser([]byte{1, 2})
	if dp.Length() != 0 {
		t.Errorf("Length() = %d, want 0 for data < 4 bytes", dp.Length())
	}
}

func TestDataParser_Int(t *testing.T) {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint32(buf[0:4], 99) // size prefix (skipped)
	binary.LittleEndian.PutUint32(buf[4:8], 42)

	dp := NewDataParser(buf)
	v := dp.Int()
	if v != 42 {
		t.Errorf("Int() = %d, want 42", v)
	}
}

func TestDataParser_Short(t *testing.T) {
	buf := make([]byte, 6)
	binary.LittleEndian.PutUint32(buf[0:4], 99)
	binary.LittleEndian.PutUint16(buf[4:6], 7)

	dp := NewDataParser(buf)
	v := dp.Short()
	if v != 7 {
		t.Errorf("Short() = %d, want 7", v)
	}
}

func TestDataParser_Extract(t *testing.T) {
	// 4 bytes size prefix (skipped by NewDataParser)
	// then: 4 bytes length (3) + 3 bytes data ("abc")
	buf := make([]byte, 11)
	binary.LittleEndian.PutUint32(buf[0:4], 99) // size prefix
	binary.LittleEndian.PutUint32(buf[4:8], 3)  // length of data
	copy(buf[8:11], "abc")

	dp := NewDataParser(buf)
	data, n := dp.Extract()
	if n != 3 {
		t.Errorf("Extract length = %d, want 3", n)
	}
	if string(data) != "abc" {
		t.Errorf("Extract data = %q, want %q", string(data), "abc")
	}
}

func TestDataParser_Extract_Empty(t *testing.T) {
	dp := NewDataParser(nil)
	data, n := dp.Extract()
	if data != nil || n != 0 {
		t.Errorf("Extract on empty = (%v, %d), want (nil, 0)", data, n)
	}
}

func TestFormatBuffer_Printf(t *testing.T) {
	fb := NewFormatBuffer(1024)
	fb.Printf("hello %d", 42)
	s, n := fb.String()
	if s != "hello 42" {
		t.Errorf("String() = %q, want %q", s, "hello 42")
	}
	if n != 8 {
		t.Errorf("Len() = %d, want 8", n)
	}
}

func TestFormatBuffer_Reset(t *testing.T) {
	fb := NewFormatBuffer(1024)
	fb.Printf("data")
	fb.Reset()
	s, n := fb.String()
	if s != "" || n != 0 {
		t.Errorf("after Reset: (%q, %d), want empty", s, n)
	}
}

func TestFormatBuffer_Append(t *testing.T) {
	fb := NewFormatBuffer(1024)
	fb.Append([]byte("hello"))
	s, _ := fb.String()
	if s != "hello" {
		t.Errorf("Append: %q, want %q", s, "hello")
	}
}

func TestFormatBuffer_Int(t *testing.T) {
	fb := NewFormatBuffer(1024)
	fb.Int(0x01020304)
	_, n := fb.String()
	if n != 4 {
		t.Errorf("Int wrote %d bytes, want 4", n)
	}
}

func TestPackArgs_Int32(t *testing.T) {
	result := PackArgs(int32(42))
	// CS-standard: int is 4 raw bytes, no length prefix. Total payload = 4.
	if len(result) != 8 {
		t.Fatalf("PackArgs(int32) = %d bytes, want 8 (4 total-prefix + 4 raw int)", len(result))
	}
	totalLen := int(binary.LittleEndian.Uint32(result[0:4]))
	if totalLen != 4 {
		t.Errorf("total payload length = %d, want 4", totalLen)
	}
	val := int32(binary.LittleEndian.Uint32(result[4:8]))
	if val != 42 {
		t.Errorf("arg value = %d, want 42", val)
	}
}

func TestPackArgs_String(t *testing.T) {
	result := PackArgs("hi")
	if len(result) < 4 {
		t.Fatal("PackArgs(string) too short")
	}
	totalLen := int(binary.LittleEndian.Uint32(result[0:4]))
	// string "hi" + null terminator = 3 bytes, + 4 bytes length prefix = 7
	if totalLen != 7 {
		t.Errorf("total payload length = %d, want 7", totalLen)
	}
}

func TestPackArgs_Bytes(t *testing.T) {
	data := []byte{0xDE, 0xAD}
	result := PackArgs(data)
	totalLen := int(binary.LittleEndian.Uint32(result[0:4]))
	// 4 bytes length + 2 bytes data = 6
	if totalLen != 6 {
		t.Errorf("total payload length = %d, want 6", totalLen)
	}
}

func TestPackArgs_Multiple(t *testing.T) {
	result := PackArgs(int32(1), "x", int16(2))
	if len(result) < 4 {
		t.Fatal("too short")
	}
	totalLen := int(binary.LittleEndian.Uint32(result[0:4]))
	// int32: 4 raw, string "x\0": 4+2=6, int16: 2 raw → total=12
	if totalLen != 12 {
		t.Errorf("total payload = %d, want 12", totalLen)
	}
}

// TestPackArgs_RoundTrip ties PackArgs to the parser both loaders use: a packed
// int must read back via DataParser.Int (raw 4 bytes), not as a length prefix.
// This is the regression guard for the ppid-spoof "OpenProcess(4)" bug, where a
// length-prefixed int made BeaconDataInt return 4 instead of the real PID.
func TestPackArgs_RoundTrip(t *testing.T) {
	packed := PackArgs(int32(11444), "cmd.exe /c echo hi", int16(7), []byte{0xDE, 0xAD})
	p := NewDataParser(packed)
	if got := p.Int(); got != 11444 {
		t.Errorf("Int() = %d, want 11444", got)
	}
	if got, _ := p.Extract(); string(got) != "cmd.exe /c echo hi\x00" {
		t.Errorf("Extract() = %q, want the command string with NUL", got)
	}
	if got := p.Short(); got != 7 {
		t.Errorf("Short() = %d, want 7", got)
	}
	if got, n := p.Extract(); n != 2 || got[0] != 0xDE || got[1] != 0xAD {
		t.Errorf("Extract() blob = %v (n=%d), want [DE AD]", got, n)
	}
}

func TestPackArgs_Empty(t *testing.T) {
	result := PackArgs()
	if len(result) != 4 {
		t.Fatalf("PackArgs() length = %d, want 4", len(result))
	}
	totalLen := int(binary.LittleEndian.Uint32(result[0:4]))
	if totalLen != 0 {
		t.Errorf("empty PackArgs total = %d, want 0", totalLen)
	}
}
