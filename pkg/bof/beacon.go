package bof

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
)

type BeaconOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

var globalOutput = &BeaconOutput{}

func ResetOutput() {
	globalOutput.mu.Lock()
	globalOutput.buf.Reset()
	globalOutput.mu.Unlock()
}

func GetOutput() string {
	globalOutput.mu.Lock()
	defer globalOutput.mu.Unlock()
	return globalOutput.buf.String()
}

func appendOutput(data []byte) {
	globalOutput.mu.Lock()
	globalOutput.buf.Write(data)
	globalOutput.mu.Unlock()
}

func appendOutputString(s string) {
	globalOutput.mu.Lock()
	globalOutput.buf.WriteString(s)
	globalOutput.mu.Unlock()
}

type DataParser struct {
	data   []byte
	offset int
}

func NewDataParser(data []byte) *DataParser {
	if len(data) < 4 {
		return &DataParser{data: nil, offset: 0}
	}
	return &DataParser{data: data[4:], offset: 0}
}

func (d *DataParser) Int() int32 {
	if d.data == nil || d.offset+4 > len(d.data) {
		return 0
	}
	v := int32(binary.LittleEndian.Uint32(d.data[d.offset:]))
	d.offset += 4
	return v
}

func (d *DataParser) Short() int16 {
	if d.data == nil || d.offset+2 > len(d.data) {
		return 0
	}
	v := int16(binary.LittleEndian.Uint16(d.data[d.offset:]))
	d.offset += 2
	return v
}

func (d *DataParser) Length() int {
	if d.data == nil {
		return 0
	}
	return len(d.data) - d.offset
}

func (d *DataParser) Extract() ([]byte, int) {
	if d.data == nil || d.offset+4 > len(d.data) {
		return nil, 0
	}
	length := int(binary.LittleEndian.Uint32(d.data[d.offset:]))
	d.offset += 4
	if d.offset+length > len(d.data) {
		return nil, 0
	}
	out := d.data[d.offset : d.offset+length]
	d.offset += length
	return out, length
}

type FormatBuffer struct {
	buf bytes.Buffer
}

func NewFormatBuffer(maxSize int) *FormatBuffer {
	return &FormatBuffer{}
}

func (f *FormatBuffer) Reset() {
	f.buf.Reset()
}

func (f *FormatBuffer) Append(data []byte) {
	f.buf.Write(data)
}

func (f *FormatBuffer) Printf(format string, args ...interface{}) {
	f.buf.WriteString(fmt.Sprintf(format, args...))
}

func (f *FormatBuffer) Int(v int32) {
	var b [4]byte
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
	f.buf.Write(b[:])
}

func (f *FormatBuffer) String() (string, int) {
	return f.buf.String(), f.buf.Len()
}

func PackArgs(args ...interface{}) []byte {
	var buf bytes.Buffer
	var payload bytes.Buffer

	for _, arg := range args {
		switch v := arg.(type) {
		case int32:
			// CS-standard: ints are raw little-endian bytes with NO length
			// prefix. BeaconDataInt / DataParser.Int read exactly 4 bytes at the
			// cursor — a length prefix here would be mis-read as the value.
			binary.Write(&payload, binary.LittleEndian, v)
		case int16:
			// raw 2 bytes, no length prefix (matches BeaconDataShort/Short).
			binary.Write(&payload, binary.LittleEndian, v)
		case string:
			b := append([]byte(v), 0)
			binary.Write(&payload, binary.LittleEndian, int32(len(b)))
			payload.Write(b)
		case []byte:
			binary.Write(&payload, binary.LittleEndian, int32(len(v)))
			payload.Write(v)
		}
	}

	binary.Write(&buf, binary.LittleEndian, int32(payload.Len()))
	buf.Write(payload.Bytes())
	return buf.Bytes()
}
