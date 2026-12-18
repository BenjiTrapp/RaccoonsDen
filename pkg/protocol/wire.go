package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const wireVersion byte = 1

var errShortRead = errors.New("wire: short read")

func marshalBinary(m *Message) ([]byte, error) {
	flags := byte(0)
	if m.Signature != "" {
		flags |= 0x01
	}
	if m.CmdID != "" {
		flags |= 0x02
	}

	buf := make([]byte, 0, 256)

	buf = append(buf, wireVersion)
	buf = append(buf, msgTypeToWire(m.Type))
	buf = append(buf, flags)

	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(m.Timestamp))
	buf = append(buf, ts...)

	buf = append(buf, byte(m.TTL))

	buf = appendField16(buf, []byte(m.Source))
	buf = appendField16(buf, []byte(m.Target))
	buf = appendField16(buf, []byte(m.ID))

	if flags&0x02 != 0 {
		buf = appendField16(buf, []byte(m.CmdID))
	}

	buf = appendField32(buf, []byte(m.Payload))

	if flags&0x01 != 0 {
		buf = appendField16(buf, []byte(m.Signature))
	}

	if len(m.Visited) > 255 {
		return nil, fmt.Errorf("wire: too many visited nodes (%d)", len(m.Visited))
	}
	buf = append(buf, byte(len(m.Visited)))
	for _, v := range m.Visited {
		buf = appendField16(buf, []byte(v))
	}

	return buf, nil
}

func unmarshalBinary(data []byte) (*Message, error) {
	if len(data) < 12 {
		return nil, errShortRead
	}

	if data[0] != wireVersion {
		return nil, fmt.Errorf("wire: unsupported version %d", data[0])
	}

	m := &Message{}
	m.Type = wireToMsgType(data[1])
	flags := data[2]
	m.Timestamp = int64(binary.BigEndian.Uint64(data[3:11]))
	m.TTL = int(data[11])

	off := 12
	var err error
	var field []byte

	field, off, err = readField16(data, off)
	if err != nil {
		return nil, err
	}
	m.Source = string(field)

	field, off, err = readField16(data, off)
	if err != nil {
		return nil, err
	}
	m.Target = string(field)

	field, off, err = readField16(data, off)
	if err != nil {
		return nil, err
	}
	m.ID = string(field)

	if flags&0x02 != 0 {
		field, off, err = readField16(data, off)
		if err != nil {
			return nil, err
		}
		m.CmdID = string(field)
	}

	field, off, err = readField32(data, off)
	if err != nil {
		return nil, err
	}
	m.Payload = string(field)

	if flags&0x01 != 0 {
		field, off, err = readField16(data, off)
		if err != nil {
			return nil, err
		}
		m.Signature = string(field)
	}

	if off >= len(data) {
		return nil, errShortRead
	}

	visitedCount := int(data[off])
	off++

	m.Visited = make([]string, visitedCount)
	for i := 0; i < visitedCount; i++ {
		field, off, err = readField16(data, off)
		if err != nil {
			return nil, err
		}
		m.Visited[i] = string(field)
	}

	return m, nil
}

func appendField16(buf, data []byte) []byte {
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(len(data)))
	buf = append(buf, l...)
	return append(buf, data...)
}

func appendField32(buf, data []byte) []byte {
	l := make([]byte, 4)
	binary.BigEndian.PutUint32(l, uint32(len(data)))
	buf = append(buf, l...)
	return append(buf, data...)
}

func readField16(data []byte, off int) ([]byte, int, error) {
	if off+2 > len(data) {
		return nil, off, errShortRead
	}
	l := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if off+l > len(data) {
		return nil, off, errShortRead
	}
	return data[off : off+l], off + l, nil
}

func readField32(data []byte, off int) ([]byte, int, error) {
	if off+4 > len(data) {
		return nil, off, errShortRead
	}
	l := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	if off+l > len(data) {
		return nil, off, errShortRead
	}
	return data[off : off+l], off + l, nil
}

func msgTypeToWire(mt MessageType) byte {
	switch mt {
	case MsgTypeCommand:
		return 0
	case MsgTypeResponse:
		return 1
	case MsgTypePing:
		return 2
	case MsgTypePong:
		return 3
	case MsgTypeTopoReq:
		return 4
	case MsgTypeTopoRes:
		return 5
	case MsgTypeRotate:
		return 6
	default:
		return 0xFF
	}
}

func wireToMsgType(b byte) MessageType {
	switch b {
	case 0:
		return MsgTypeCommand
	case 1:
		return MsgTypeResponse
	case 2:
		return MsgTypePing
	case 3:
		return MsgTypePong
	case 4:
		return MsgTypeTopoReq
	case 5:
		return MsgTypeTopoRes
	case 6:
		return MsgTypeRotate
	default:
		return MsgTypeCommand
	}
}
