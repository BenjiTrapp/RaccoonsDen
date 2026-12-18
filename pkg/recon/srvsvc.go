package recon

// SRVSVC (MS-SRVS) enumeration client.
//
// Two recon primitives over the \srvsvc named pipe:
//
//   - EnumerateShares: NetrShareEnum level 1 → share name / type / remark. This
//     is the RPC counterpart to the SMB tree-connect share probe the orchestrated recon does;
//     it also returns hidden ($) shares and their remarks.
//   - EnumerateSessions: NetrSessionEnum level 10 → who is logged on / connected
//     (client host + user), the "who's here right now" primitive that closes the
//     active-sessions rest-gap called out in recon.go. This is the marquee
//     NetSessEnum opnum of the SAMR/SRVSVC roadmap item.
//
// HONESTY CONTRACT — identical in spirit to samr.go / lsarpc.go:
//
//	The BIND framing is verified against an in-memory pipe. The opnum chain here
//	is IMPLEMENTED TO SPEC (MS-SRVS 3.1.4, MS-RPCE, DCE 1.1 NDR) and its request
//	byte-layouts and response parsing are UNIT-TESTED for INTERNAL CONSISTENCY
//	ONLY (request stubs vs. literal bytes; response decoders vs. buffers this
//	package's own encoder produced). It has NEVER been run against a live Server
//	service. Treat every value it returns as UNVERIFIED. The load-bearing, live-
//	unverified assumptions are (1) the SHARE_ENUM_STRUCT / SESSION_ENUM_STRUCT
//	non-encapsulated-union layout — this encoder emits the switch level a second
//	time as the union discriminant, matching observed captures — and (2) the
//	deferred string ordering within the info containers.
//
// Not wired into the ReconSMB orchestration (recon.go) for the same honesty
// reason as SAMR/LSARPC: it must not present capability it cannot verify.

import (
	"fmt"
	"io"
)

// SRVSVC opnums (MS-SRVS 3.1.4).
const (
	opNetrSessionEnum = 12
	opNetrShareEnum   = 15
)

// Info levels this client requests.
const (
	shareInfoLevel1    = 1
	sessionInfoLevel10 = 10
)

// NET_API_STATUS values relevant to enumeration paging (MS-ERREF).
const (
	nerrSuccess   = 0x00000000
	errorMoreData = 0x000000EA // 234 — more entries remain; resume with ResumeHandle
)

// maxPreferredLength asks the service to return everything in one buffer.
const maxPreferredLength = 0xFFFFFFFF

// ShareInfo is one SHARE_INFO_1 record. UNVERIFIED (see file header).
type ShareInfo struct {
	Name   string `json:"name"`
	Type   uint32 `json:"type"`
	Remark string `json:"remark,omitempty"`
}

// SessionInfo is one SESSION_INFO_10 record. UNVERIFIED (see file header).
type SessionInfo struct {
	Client     string `json:"client"`
	User       string `json:"user"`
	ActiveSecs uint32 `json:"active_secs"`
	IdleSecs   uint32 `json:"idle_secs"`
}

// SRVSVCClient speaks SRVSVC over an injected DCE/RPC-capable pipe.
type SRVSVCClient struct {
	c *rpcConn
}

// NewSRVSVCClient wraps an already-open \srvsvc named-pipe stream.
func NewSRVSVCClient(pipe io.ReadWriteCloser) *SRVSVCClient {
	return &SRVSVCClient{c: newRPCConn(pipe)}
}

// Bind performs the DCE/RPC bind for the SRVSVC abstract syntax (v3.0).
func (s *SRVSVCClient) Bind() error {
	return s.c.bind(rpcSyntax{uuid: SRVSVCInterfaceUUID, major: 3, minor: 0})
}

// Close closes the underlying pipe.
func (s *SRVSVCClient) Close() error { return s.c.Close() }

// netErr wraps a non-success NET_API_STATUS.
func netErr(op string, status uint32) error {
	return fmt.Errorf("recon: %s failed (NET_API_STATUS %d / 0x%08x)", op, status, status)
}

// EnumerateShares issues NetrShareEnum (level 1), paging on ERROR_MORE_DATA via
// the resume handle. server is usually "" (local) or "\\host". UNVERIFIED.
func (s *SRVSVCClient) EnumerateShares(server string) ([]ShareInfo, error) {
	var shares []ShareInfo
	resume := uint32(0)
	for i := 0; i < maxEnumIterations; i++ {
		e := newNDREnc()
		e.ptrWideStringZ(server) // ServerName [in, unique, string]
		// SHARE_ENUM_STRUCT { DWORD Level; [switch_is(Level)] union; }. The union
		// switch (Level) is emitted a second time as the union discriminant, then
		// the Level1 container pointer (empty on input).
		e.u32(shareInfoLevel1) // Level
		e.u32(shareInfoLevel1) // union discriminant
		e.u32(e.newRef())      // SHARE_INFO_1_CONTAINER referent
		e.deferred = append(e.deferred, func() {
			e.u32(0) // EntriesRead (input)
			e.u32(0) // Buffer (NULL on input)
		})
		e.u32(maxPreferredLength)
		e.u32(e.newRef()) // ResumeHandle [in, out, unique] referent
		rh := resume
		e.deferred = append(e.deferred, func() { e.u32(rh) })
		e.flushDeferred()

		dec, err := s.c.call(opNetrShareEnum, e.buf)
		if err != nil {
			return shares, err
		}
		batch, nextResume, status, err := decShareEnumResponse(dec)
		if err != nil {
			return shares, err
		}
		shares = append(shares, batch...)
		if status == errorMoreData {
			resume = nextResume
			continue
		}
		if status != nerrSuccess {
			return shares, netErr("NetrShareEnum", status)
		}
		break
	}
	return shares, nil
}

// decShareEnumResponse decodes a NetrShareEnum response: the [in,out]
// SHARE_ENUM_STRUCT, TotalEntries, the [in,out] ResumeHandle, and the trailing
// NET_API_STATUS.
func decShareEnumResponse(d *ndrDec) (shares []ShareInfo, resume uint32, status uint32, err error) {
	if _, err = d.u32(); err != nil { // Level
		return
	}
	if _, err = d.u32(); err != nil { // union discriminant
		return
	}
	ctrRef, err := d.u32() // container referent
	if err != nil {
		return
	}
	if ctrRef != 0 {
		var entriesRead, bufRef uint32
		if entriesRead, err = d.u32(); err != nil {
			return
		}
		if bufRef, err = d.u32(); err != nil {
			return
		}
		if bufRef != 0 {
			if entriesRead > maxEntriesPerBuffer {
				err = fmt.Errorf("recon: implausible share count %d", entriesRead)
				return
			}
			if _, err = d.u32(); err != nil { // conformant array MaximumCount
				return
			}
			type head struct{ nameRef, typ, remRef uint32 }
			heads := make([]head, entriesRead)
			for i := range heads {
				if heads[i].nameRef, err = d.u32(); err != nil {
					return
				}
				if heads[i].typ, err = d.u32(); err != nil {
					return
				}
				if heads[i].remRef, err = d.u32(); err != nil {
					return
				}
			}
			shares = make([]ShareInfo, 0, entriesRead)
			for _, h := range heads {
				si := ShareInfo{Type: h.typ}
				if h.nameRef != 0 {
					if si.Name, err = d.deferredWideStringZ(); err != nil {
						return
					}
				}
				if h.remRef != 0 {
					if si.Remark, err = d.deferredWideStringZ(); err != nil {
						return
					}
				}
				shares = append(shares, si)
			}
		}
	}
	if _, err = d.u32(); err != nil { // TotalEntries
		return
	}
	resumeRef, err := d.u32() // ResumeHandle referent
	if err != nil {
		return
	}
	if resumeRef != 0 {
		if resume, err = d.u32(); err != nil {
			return
		}
	}
	status, err = d.u32() // NET_API_STATUS
	return
}

// EnumerateSessions issues NetrSessionEnum (level 10), paging on ERROR_MORE_DATA.
// ClientName / UserName filters are left NULL (all sessions). UNVERIFIED.
func (s *SRVSVCClient) EnumerateSessions(server string) ([]SessionInfo, error) {
	var sessions []SessionInfo
	resume := uint32(0)
	for i := 0; i < maxEnumIterations; i++ {
		e := newNDREnc()
		e.ptrWideStringZ(server) // ServerName [in, unique, string]
		e.ptrWideStringZ("")     // ClientName (NULL — no filter)
		e.ptrWideStringZ("")     // UserName (NULL — no filter)
		// SESSION_ENUM_STRUCT { DWORD Level; [switch_is(Level)] union; }.
		e.u32(sessionInfoLevel10) // Level
		e.u32(sessionInfoLevel10) // union discriminant
		e.u32(e.newRef())         // SESSION_INFO_10_CONTAINER referent
		e.deferred = append(e.deferred, func() {
			e.u32(0) // EntriesRead (input)
			e.u32(0) // Buffer (NULL on input)
		})
		e.u32(maxPreferredLength)
		e.u32(e.newRef()) // ResumeHandle [in, out, unique] referent
		rh := resume
		e.deferred = append(e.deferred, func() { e.u32(rh) })
		e.flushDeferred()

		dec, err := s.c.call(opNetrSessionEnum, e.buf)
		if err != nil {
			return sessions, err
		}
		batch, nextResume, status, err := decSessionEnumResponse(dec)
		if err != nil {
			return sessions, err
		}
		sessions = append(sessions, batch...)
		if status == errorMoreData {
			resume = nextResume
			continue
		}
		if status != nerrSuccess {
			return sessions, netErr("NetrSessionEnum", status)
		}
		break
	}
	return sessions, nil
}

// decSessionEnumResponse decodes a NetrSessionEnum response.
func decSessionEnumResponse(d *ndrDec) (sessions []SessionInfo, resume uint32, status uint32, err error) {
	if _, err = d.u32(); err != nil { // Level
		return
	}
	if _, err = d.u32(); err != nil { // union discriminant
		return
	}
	ctrRef, err := d.u32()
	if err != nil {
		return
	}
	if ctrRef != 0 {
		var entriesRead, bufRef uint32
		if entriesRead, err = d.u32(); err != nil {
			return
		}
		if bufRef, err = d.u32(); err != nil {
			return
		}
		if bufRef != 0 {
			if entriesRead > maxEntriesPerBuffer {
				err = fmt.Errorf("recon: implausible session count %d", entriesRead)
				return
			}
			if _, err = d.u32(); err != nil { // conformant array MaximumCount
				return
			}
			// SESSION_INFO_10 { [string] Cname; [string] Uname; DWORD Time; DWORD IdleTime; }
			type head struct {
				cnameRef, unameRef, active, idle uint32
			}
			heads := make([]head, entriesRead)
			for i := range heads {
				if heads[i].cnameRef, err = d.u32(); err != nil {
					return
				}
				if heads[i].unameRef, err = d.u32(); err != nil {
					return
				}
				if heads[i].active, err = d.u32(); err != nil {
					return
				}
				if heads[i].idle, err = d.u32(); err != nil {
					return
				}
			}
			sessions = make([]SessionInfo, 0, entriesRead)
			for _, h := range heads {
				se := SessionInfo{ActiveSecs: h.active, IdleSecs: h.idle}
				if h.cnameRef != 0 {
					if se.Client, err = d.deferredWideStringZ(); err != nil {
						return
					}
				}
				if h.unameRef != 0 {
					if se.User, err = d.deferredWideStringZ(); err != nil {
						return
					}
				}
				sessions = append(sessions, se)
			}
		}
	}
	if _, err = d.u32(); err != nil { // TotalEntries
		return
	}
	resumeRef, err := d.u32()
	if err != nil {
		return
	}
	if resumeRef != 0 {
		if resume, err = d.u32(); err != nil {
			return
		}
	}
	status, err = d.u32() // NET_API_STATUS
	return
}
