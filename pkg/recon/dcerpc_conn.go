package recon

// Shared connection-oriented DCE/RPC conversation state.
//
// SAMR (samr.go) predates this and carries its own copy of the bind/call/
// fragment-reassembly loop; rather than refactor a working, tested client, the
// LSARPC and SRVSVC clients added for the SAMR/SRVSVC opnum work share this small helper.
// It is the same framing SAMR uses (buildBindPDU / buildRequestPDU / readOnePDU
// in dcerpc.go), so the two paths agree on the wire format.
//
// HONESTY CONTRACT: like everything in the SAMR/SRVSVC layer, the framing is verified against
// an in-memory pipe (see the package tests) but the live bind/response handshake
// against a real Windows service is NOT — treat it as UNVERIFIED.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// rpcConn is one DCE/RPC connection over an injected named-pipe stream. The
// pipe is supplied by the caller (e.g. smb2.Session.Mount("IPC$") + OpenFile),
// keeping the framing and NDR marshaling offline-testable.
type rpcConn struct {
	pipe   io.ReadWriteCloser
	callID uint32
}

func newRPCConn(pipe io.ReadWriteCloser) *rpcConn { return &rpcConn{pipe: pipe, callID: 1} }

// bind performs the DCE/RPC BIND for the given abstract syntax over NDR v2.0.
func (c *rpcConn) bind(abstract rpcSyntax) error {
	pdu, err := buildBindPDU(c.callID, abstract)
	if err != nil {
		return err
	}
	if _, err := c.pipe.Write(pdu); err != nil {
		return err
	}
	hdr, body, err := readOnePDU(c.pipe)
	if err != nil {
		return err
	}
	ok, err := bindAccepted(append(hdr[:], body...))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("recon: bind not accepted")
	}
	return nil
}

// call marshals a REQUEST PDU for opnum with the given NDR stub, transmits it,
// and returns a decoder positioned at the start of the reassembled response
// stub. A FAULT is surfaced as an error carrying the fault status.
func (c *rpcConn) call(opnum uint16, stub []byte) (*ndrDec, error) {
	c.callID++
	if _, err := c.pipe.Write(buildRequestPDU(c.callID, opnum, stub)); err != nil {
		return nil, err
	}
	body, err := readRPCResponseStub(c.pipe)
	if err != nil {
		return nil, err
	}
	return newNDRDec(body), nil
}

func (c *rpcConn) Close() error { return c.pipe.Close() }

// readRPCResponseStub reads and reassembles (across fragments) the NDR stub of a
// RESPONSE PDU sequence. Mirrors SAMRClient.readResponseStub; kept as a package
// function so both the SAMR client and the shared rpcConn use identical logic.
func readRPCResponseStub(r io.Reader) ([]byte, error) {
	var stub []byte
	for i := 0; i < maxEnumIterations; i++ {
		hdr, body, err := readOnePDU(r)
		if err != nil {
			return nil, err
		}
		switch hdr[2] {
		case pduTypeResponse:
			// body: alloc_hint(4) p_cont_id(2) cancel_count(1) reserved(1) = 8, then stub.
			if len(body) < 8 {
				return nil, errors.New("recon: short RESPONSE PDU")
			}
			stub = append(stub, body[8:]...)
			if hdr[3]&pfcLastFrag != 0 {
				return stub, nil
			}
		case pduTypeFault:
			var status uint32
			if len(body) >= 12 {
				status = binary.LittleEndian.Uint32(body[8:12])
			}
			return nil, fmt.Errorf("recon: DCE/RPC FAULT (status 0x%08x)", status)
		default:
			return nil, fmt.Errorf("recon: unexpected PDU type 0x%02x in response", hdr[2])
		}
	}
	return nil, errors.New("recon: too many response fragments")
}
