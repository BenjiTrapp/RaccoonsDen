package rdp

// The MCS connect sequence proper (MS-RDPBCGR 1.3.1.1): connect, erect the
// domain, attach a user, join the channels.
//
// Each step is its own method so a failure names the step. That is not cosmetic:
// every one of these exchanges can fail for a different reason, and an RDP
// client that reports "connection failed" after six invisible round trips is
// impossible to work with.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"time"
)

// MCS PDU types live in the TOP SIX BITS of the first byte: the value is the
// T.125 choice index shifted left by two, and the low bits carry optional-field
// presence. So an Attach-User-Confirm arrives as 0x2E (0x2C | the "initiator
// present" bit) and must be compared under a 0xFC mask against 0x2C.
//
// Writing the observed byte as the constant instead — 0x2E — is the mistake this
// comment exists to prevent: it compares equal to nothing under the mask, and
// the error message then reports the very byte it was looking for, which is as
// confusing as diagnostics get.
const (
	mcsErectDomainRequest  = 1 << 2  // 0x04
	mcsAttachUserRequest   = 10 << 2 // 0x28
	mcsAttachUserConfirm   = 11 << 2 // 0x2C
	mcsChannelJoinRequest  = 14 << 2 // 0x38
	mcsChannelJoinConfirm  = 15 << 2 // 0x3C
	mcsSendDataRequest     = 25 << 2 // 0x64
	mcsSendDataIndication  = 26 << 2 // 0x68
	mcsDisconnectUltimatum = 8 << 2  // 0x20

	// The user-channel base: an Attach User Confirm carries the initiator as an
	// offset from 1001 (T.125 "minimum user id").
	mcsUserChannelBase = 1001
)

// Connect runs everything after authentication up to the point where the
// session is ready for capability exchange.
func (c *Client) Connect() error {
	if c.selectedProtocol&protocolHybrid != 0 && !c.authenticated {
		return fmt.Errorf("rdp: the server selected CredSSP but Authenticate has not run; " +
			"connecting now would send the client's identity to an unauthenticated session")
	}

	// Everything from here on reads through the buffer, so the receive loop can
	// tell a TPKT byte from a fast-path header.
	c.r = bufio.NewReaderSize(c.conn, 64*1024)

	if err := c.mcsConnect(); err != nil {
		return err
	}
	if err := c.mcsErectDomain(); err != nil {
		return err
	}
	if err := c.mcsAttachUser(); err != nil {
		return err
	}
	if err := c.mcsJoinChannels(); err != nil {
		return err
	}
	return nil
}

// touch refreshes the connect-phase deadline.
//
// IT IS PER-OPERATION, not per-session. An absolute deadline set once at dial
// time is a bug that only shows up later: the session dies mid-use at whatever
// the connect timeout was, which for a remote desktop is indistinguishable from
// the server hanging up.
func (c *Client) touch() {
	_ = c.conn.SetDeadline(time.Now().Add(c.cfg.Timeout))
}

// touchSession is the deadline for the ACTIVE session, which by default has
// none. See Config.IdleTimeout for why the two are not the same number.
func (c *Client) touchSession() {
	if c.cfg.IdleTimeout > 0 {
		_ = c.conn.SetDeadline(time.Now().Add(c.cfg.IdleTimeout))
		return
	}
	_ = c.conn.SetDeadline(time.Time{})
}

func (c *Client) mcsConnect() error {
	c.touch()
	if err := writeX224Data(c.conn, c.mcsConnectInitial()); err != nil {
		return fmt.Errorf("rdp: send MCS Connect-Initial: %w", err)
	}
	c.touch()
	resp, err := readX224Data(c.r)
	if err != nil {
		return fmt.Errorf("rdp: read MCS Connect-Response: %w", err)
	}
	if err := c.parseConnectResponse(resp); err != nil {
		return err
	}
	if debugNLA {
		fmt.Printf("  [mcs] Connect-Response ok, I/O-Kanal=%d, weitere Kanäle=%v\n",
			c.ioChannelID, c.channelIDs)
	}
	return nil
}

func (c *Client) mcsErectDomain() error {
	// subHeight = 0, subInterval = 0, each as a one-byte PER integer.
	c.touch()
	return writeX224Data(c.conn, []byte{mcsErectDomainRequest, 0x01, 0x00, 0x01, 0x00})
}

func (c *Client) mcsAttachUser() error {
	c.touch()
	if err := writeX224Data(c.conn, []byte{mcsAttachUserRequest}); err != nil {
		return fmt.Errorf("rdp: send Attach-User-Request: %w", err)
	}
	c.touch()
	resp, err := readX224Data(c.r)
	if err != nil {
		return fmt.Errorf("rdp: read Attach-User-Confirm: %w", err)
	}
	if len(resp) < 2 || resp[0]&0xFC != mcsAttachUserConfirm {
		return fmt.Errorf("rdp: expected an Attach-User-Confirm (%#x), got % x",
			mcsAttachUserConfirm, resp[:min(len(resp), 4)])
	}
	// result is the top 4 bits of the second byte; anything non-zero is a refusal.
	if resp[1]>>4 != 0 {
		return fmt.Errorf("rdp: the server refused to attach a user (MCS result %d)", resp[1]>>4)
	}
	if len(resp) < 4 {
		return fmt.Errorf("rdp: Attach-User-Confirm carried no user id")
	}
	c.userID = binary.BigEndian.Uint16(resp[2:4]) + mcsUserChannelBase
	if debugNLA {
		fmt.Printf("  [mcs] Attach-User-Confirm: userID=%d\n", c.userID)
	}
	return nil
}

func (c *Client) mcsJoinChannels() error {
	// The user's own channel first, then the I/O channel, then any virtual
	// channels the server announced. The order is the one Windows uses; joining
	// the I/O channel before the user channel is refused.
	want := append([]uint16{c.userID, c.ioChannelID}, c.channelIDs...)
	for _, ch := range want {
		req := make([]byte, 5)
		req[0] = mcsChannelJoinRequest
		// The initiator is the user id as T.125 counts it: an offset from 1001.
		binary.BigEndian.PutUint16(req[1:], c.userID-mcsUserChannelBase)
		binary.BigEndian.PutUint16(req[3:], ch)
		c.touch()
		if err := writeX224Data(c.conn, req); err != nil {
			return fmt.Errorf("rdp: send Channel-Join-Request for %d: %w", ch, err)
		}
		c.touch()
		resp, err := readX224Data(c.r)
		if err != nil {
			return fmt.Errorf("rdp: read Channel-Join-Confirm for %d: %w", ch, err)
		}
		if len(resp) < 2 || resp[0]&0xFC != mcsChannelJoinConfirm {
			return fmt.Errorf("rdp: expected a Channel-Join-Confirm for %d, got % x",
				ch, resp[:min(len(resp), 4)])
		}
		if resp[1]>>4 != 0 {
			return fmt.Errorf("rdp: the server refused the join of channel %d (MCS result %d)",
				ch, resp[1]>>4)
		}
		c.joined = append(c.joined, ch)
	}
	if debugNLA {
		fmt.Printf("  [mcs] Kanäle verbunden: %v\n", c.joined)
	}
	return nil
}

// sendOnIOChannel wraps payload in an MCS Send-Data-Request on the I/O channel.
func (c *Client) sendOnIOChannel(payload []byte) error {
	hdr := make([]byte, 0, 8)
	hdr = append(hdr, mcsSendDataRequest)
	hdr = binary.BigEndian.AppendUint16(hdr, c.userID-mcsUserChannelBase)
	hdr = binary.BigEndian.AppendUint16(hdr, c.ioChannelID)
	hdr = append(hdr, 0x70) // dataPriority high | segmentation begin+end
	if len(payload) >= 0x80 {
		hdr = append(hdr, byte(0x80|len(payload)>>8), byte(len(payload)))
	} else {
		hdr = append(hdr, byte(len(payload)))
	}
	c.touch()
	return writeX224Data(c.conn, append(hdr, payload...))
}

// recvOnIOChannel reads the next MCS Send-Data-Indication payload.
//
// A Disconnect-Provider-Ultimatum is translated, because it is what the server
// sends when it gives up and the raw bytes say nothing about why.
func (c *Client) recvOnIOChannel() ([]byte, error) {
	if c.active {
		c.touchSession()
	} else {
		c.touch()
	}
	pdu, err := readX224Data(c.r)
	if err != nil {
		return nil, err
	}
	if len(pdu) == 0 {
		return nil, fmt.Errorf("rdp: empty MCS PDU")
	}
	switch pdu[0] & 0xFC {
	case mcsSendDataIndication:
		if len(pdu) < 8 {
			return nil, fmt.Errorf("rdp: Send-Data-Indication is %d bytes, too short", len(pdu))
		}
		// initiator(2) channelId(2) flags(1) then a PER length.
		i := 6
		if pdu[i]&0x80 != 0 {
			i += 2
		} else {
			i++
		}
		if i > len(pdu) {
			return nil, fmt.Errorf("rdp: Send-Data-Indication length runs past the PDU")
		}
		return pdu[i:], nil
	case mcsDisconnectUltimatum:
		return nil, fmt.Errorf("rdp: the server sent an MCS Disconnect-Provider-Ultimatum — " +
			"it ended the session itself, which after a successful logon usually means the " +
			"capability exchange was not acceptable")
	default:
		return nil, fmt.Errorf("rdp: unexpected MCS PDU type %#x", pdu[0]&0xFC)
	}
}
