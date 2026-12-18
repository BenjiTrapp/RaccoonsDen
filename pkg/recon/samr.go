package recon

// SAMR (MS-SAMR) enumeration client.
//
// This drives the call chain the orchestrated recon command would use to read the domain password
// policy and enumerate domain users over the \samr named pipe, riding the
// DCE/RPC codec in dcerpc.go and the NDR marshaling in ndr.go.
//
// HONESTY CONTRACT — the single most important thing to understand here:
//
//	The DCE/RPC bind framing (Bind) is verified against an in-memory pipe.
//	The opnum call chain below (SamrConnect → SamrLookupDomainInSamServer →
//	SamrOpenDomain → SamrQueryInformationDomain / SamrEnumerateUsersInDomain)
//	is IMPLEMENTED TO SPEC (MS-SAMR 3.1.5, MS-RPCE, DCE 1.1 NDR) and its request
//	byte-layouts and response parsing are UNIT-TESTED — but ONLY for INTERNAL
//	CONSISTENCY (request layouts vs. literal bytes; response decoders vs. buffers
//	this package's own encoder produced). It has NEVER been run against a live
//	Windows domain controller, because none is reachable in this environment.
//	Treat every value it returns as UNVERIFIED. In particular the deferred-
//	referent ordering of the enumeration-buffer response (ndr.go decEnumBuffer)
//	is the load-bearing assumption a real DC could contradict.
//
// Consequently this client feeds the password-spray lockout guard only as an
// ADVISORY signal (see spray.go): a spec-parsed lockout threshold tightens the
// operator's warning, it does NOT replace the reactive abort-on-lockout that
// remains the actual safety control.
//
// The transport (an *smb2.Session opening IPC$ + the \samr pipe) is injected as
// an io.ReadWriteCloser so the framing and NDR are testable in isolation.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// ErrNotImplemented is retained for the opnums that remain a rest-gap — the
// explicit handle-close cleanup (SamrCloseHandle / LsarClose) across the
// SAMR/LSARPC/SRVSVC clients — so callers can still distinguish a deliberate non-implementation
// from a runtime failure. (SAMR, LSARPC and SRVSVC enumeration are now
// spec-implemented; see samr.go / lsarpc.go / srvsvc.go.)
var ErrNotImplemented = errors.New("recon: SAMR opnum not implemented (documented rest-gap)")

// SAMR opnums (MS-SAMR 3.1.5).
const (
	opSamrConnect                     = 0
	opSamrCloseHandle                 = 1
	opSamrLookupDomainInSamServer     = 5
	opSamrEnumerateDomainsInSamServer = 6
	opSamrOpenDomain                  = 7
	opSamrQueryInformationDomain      = 8
	opSamrEnumerateUsersInDomain      = 13
)

// SAMR access masks and DOMAIN_INFORMATION_CLASS values (MS-SAMR 2.2).
const (
	accessMaximumAllowed = 0x02000000 // MAXIMUM_ALLOWED — negotiated down by the DC
	domainInfoPassword   = 1          // DomainPasswordInformation
	domainInfoLockout    = 12         // DomainLockoutInformation
	passwordComplex      = 0x00000001 // DOMAIN_PASSWORD_COMPLEX
	userNormalAccount    = 0x00000010 // USER_NORMAL_ACCOUNT filter
)

// NTSTATUS values that are NOT failures for enumeration.
const (
	ntStatusSuccess     = 0x00000000
	ntStatusMoreEntries = 0x00000105 // STATUS_MORE_ENTRIES
	ntStatusNoMoreItems = 0x8000001A // STATUS_NO_MORE_ENTRIES
	hundredNsPerDay     = int64(864000000000)
	maxEnumIterations   = 4096
	maxEntriesPerBuffer = 100000
)

// SAMRUser is a user account (or, for EnumerateDomains, a domain) enumerated
// from the SAM database.
type SAMRUser struct {
	RID  uint32 `json:"rid"`
	Name string `json:"name"`
}

// PasswordPolicy is the domain password policy assembled from
// DomainPasswordInformation (class 1) and DomainLockoutInformation (class 12).
//
// Unverified: parsed per MS-SAMR but never validated against a live DC.
type PasswordPolicy struct {
	MinLength     uint16 `json:"min_length"`
	HistoryLength uint16 `json:"history_length"`
	Complexity    bool   `json:"complexity"`
	LockoutThresh uint16 `json:"lockout_threshold"`
	MaxAgeDays    int    `json:"max_age_days"`
	MinAgeDays    int    `json:"min_age_days"`
}

// samrHandle is a 20-byte SAMPR_HANDLE context handle.
type samrHandle [20]byte

// SAMRClient speaks SAMR over an injected DCE/RPC-capable pipe.
type SAMRClient struct {
	pipe   io.ReadWriteCloser
	callID uint32
}

// NewSAMRClient wraps an already-open \samr named-pipe stream (e.g. from
// smb2.Session.Mount("IPC$") + OpenFile(`samr`)).
func NewSAMRClient(pipe io.ReadWriteCloser) *SAMRClient {
	return &SAMRClient{pipe: pipe, callID: 1}
}

// Bind performs the DCE/RPC bind for the SAMR abstract syntax over NDR v2.0. It
// is framing-verified (see package tests) but not verified against a live DC.
func (c *SAMRClient) Bind() error {
	pdu, err := buildBindPDU(c.callID, rpcSyntax{uuid: SAMRInterfaceUUID, major: 1, minor: 0})
	if err != nil {
		return err
	}
	if _, err := c.pipe.Write(pdu); err != nil {
		return err
	}
	resp, err := c.readPDU()
	if err != nil {
		return err
	}
	ok, err := bindAccepted(resp)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("SAMR bind not accepted")
	}
	return nil
}

// readPDU reads a single response PDU (header + body) for Bind.
func (c *SAMRClient) readPDU() ([]byte, error) {
	hdr, body, err := readOnePDU(c.pipe)
	if err != nil {
		return nil, err
	}
	return append(hdr[:], body...), nil
}

// readOnePDU reads exactly one connection-oriented PDU using its frag_length,
// so it works over a stream that does not preserve PDU boundaries.
func readOnePDU(r io.Reader) (hdr [16]byte, body []byte, err error) {
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 5 {
		err = fmt.Errorf("recon: unexpected RPC version %d", hdr[0])
		return
	}
	fragLen := binary.LittleEndian.Uint16(hdr[8:10])
	if fragLen < 16 {
		err = errors.New("recon: PDU frag_length < 16")
		return
	}
	body = make([]byte, int(fragLen)-16)
	if _, err = io.ReadFull(r, body); err != nil {
		return
	}
	return
}

// readResponseStub reads (and reassembles, across fragments) the NDR stub of a
// RESPONSE PDU sequence, resolving the fragmentation rest-gap noted previously.
// A FAULT PDU is surfaced as an error carrying the fault status.
func (c *SAMRClient) readResponseStub() ([]byte, error) {
	var stub []byte
	for i := 0; i < maxEnumIterations; i++ {
		hdr, body, err := readOnePDU(c.pipe)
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

// call marshals a REQUEST PDU for opnum with the given NDR stub, transmits it,
// and returns a decoder positioned at the start of the response stub.
func (c *SAMRClient) call(opnum uint16, stub []byte) (*ndrDec, error) {
	c.callID++
	if _, err := c.pipe.Write(buildRequestPDU(c.callID, opnum, stub)); err != nil {
		return nil, err
	}
	body, err := c.readResponseStub()
	if err != nil {
		return nil, err
	}
	return newNDRDec(body), nil
}

// ntErr wraps a non-success NTSTATUS from a SAMR call.
func ntErr(op string, status uint32) error {
	return fmt.Errorf("recon: %s failed (NTSTATUS 0x%08x)", op, status)
}

// decHandle reads a 20-byte context handle.
func decHandle(d *ndrDec) (samrHandle, error) {
	d.align(4)
	b, err := d.take(20)
	var h samrHandle
	if err != nil {
		return h, err
	}
	copy(h[:], b)
	return h, nil
}

// connect issues SamrConnect (NULL server name, MAXIMUM_ALLOWED) → server handle.
func (c *SAMRClient) connect() (samrHandle, error) {
	e := newNDREnc()
	e.u32(0) // ServerName: NULL [unique] pointer
	e.u32(accessMaximumAllowed)
	e.flushDeferred()

	dec, err := c.call(opSamrConnect, e.buf)
	if err != nil {
		return samrHandle{}, err
	}
	h, err := decHandle(dec)
	if err != nil {
		return h, err
	}
	status, err := dec.u32()
	if err != nil {
		return h, err
	}
	if status != ntStatusSuccess {
		return h, ntErr("SamrConnect", status)
	}
	return h, nil
}

// lookupDomain issues SamrLookupDomainInSamServer to resolve a NetBIOS domain
// name to its RPC_SID.
func (c *SAMRClient) lookupDomain(server samrHandle, name string) (rpcSID, error) {
	e := newNDREnc()
	e.handle(server)
	e.unicodeStringValue(name)
	e.flushDeferred()

	dec, err := c.call(opSamrLookupDomainInSamServer, e.buf)
	if err != nil {
		return rpcSID{}, err
	}
	ref, err := dec.u32() // inner unique pointer to RPC_SID
	if err != nil {
		return rpcSID{}, err
	}
	var sid rpcSID
	if ref != 0 {
		if sid, err = dec.sid(); err != nil {
			return rpcSID{}, err
		}
	}
	status, err := dec.u32()
	if err != nil {
		return rpcSID{}, err
	}
	if status != ntStatusSuccess {
		return rpcSID{}, ntErr("SamrLookupDomainInSamServer", status)
	}
	if ref == 0 {
		return rpcSID{}, fmt.Errorf("recon: domain %q not found (no SID returned)", name)
	}
	return sid, nil
}

// openDomain issues SamrOpenDomain for the given SID → domain handle.
func (c *SAMRClient) openDomain(server samrHandle, sid rpcSID) (samrHandle, error) {
	e := newNDREnc()
	e.handle(server)
	e.u32(accessMaximumAllowed)
	e.sid(sid)
	e.flushDeferred()

	dec, err := c.call(opSamrOpenDomain, e.buf)
	if err != nil {
		return samrHandle{}, err
	}
	h, err := decHandle(dec)
	if err != nil {
		return h, err
	}
	status, err := dec.u32()
	if err != nil {
		return h, err
	}
	if status != ntStatusSuccess {
		return h, ntErr("SamrOpenDomain", status)
	}
	return h, nil
}

// dialDomain runs Connect → Lookup → OpenDomain, the common prefix of both
// public operations.
func (c *SAMRClient) dialDomain(domain string) (samrHandle, error) {
	server, err := c.connect()
	if err != nil {
		return samrHandle{}, err
	}
	sid, err := c.lookupDomain(server, domain)
	if err != nil {
		return samrHandle{}, err
	}
	return c.openDomain(server, sid)
}

// EnumerateDomains issues SamrConnect + SamrEnumerateDomainsInSamServer and
// returns the SAM server's domain names. UNVERIFIED (see file header).
func (c *SAMRClient) EnumerateDomains() ([]string, error) {
	server, err := c.connect()
	if err != nil {
		return nil, err
	}
	var names []string
	enumCtx := uint32(0)
	for i := 0; i < maxEnumIterations; i++ {
		e := newNDREnc()
		e.handle(server)
		e.u32(enumCtx) // EnumerationContext
		e.u32(0x10000) // PreferedMaximumLength
		e.flushDeferred()

		dec, err := c.call(opSamrEnumerateDomainsInSamServer, e.buf)
		if err != nil {
			return names, err
		}
		if enumCtx, err = dec.u32(); err != nil {
			return names, err
		}
		entries, err := decEnumBuffer(dec)
		if err != nil {
			return names, err
		}
		if _, err = dec.u32(); err != nil { // CountReturned
			return names, err
		}
		status, err := dec.u32()
		if err != nil {
			return names, err
		}
		for _, en := range entries {
			names = append(names, en.Name)
		}
		if status == ntStatusMoreEntries {
			continue
		}
		if status != ntStatusSuccess && status != ntStatusNoMoreItems {
			return names, ntErr("SamrEnumerateDomainsInSamServer", status)
		}
		break
	}
	return names, nil
}

// EnumerateUsers issues the Connect→Lookup→OpenDomain→EnumerateUsersInDomain
// chain and returns the domain's user accounts. UNVERIFIED (see file header).
func (c *SAMRClient) EnumerateUsers(domain string) ([]SAMRUser, error) {
	dom, err := c.dialDomain(domain)
	if err != nil {
		return nil, err
	}
	var users []SAMRUser
	enumCtx := uint32(0)
	for i := 0; i < maxEnumIterations; i++ {
		e := newNDREnc()
		e.handle(dom)
		e.u32(enumCtx)           // EnumerationContext
		e.u32(userNormalAccount) // UserAccountControl filter
		e.u32(0x10000)           // PreferedMaximumLength
		e.flushDeferred()

		dec, err := c.call(opSamrEnumerateUsersInDomain, e.buf)
		if err != nil {
			return users, err
		}
		if enumCtx, err = dec.u32(); err != nil {
			return users, err
		}
		entries, err := decEnumBuffer(dec)
		if err != nil {
			return users, err
		}
		if _, err = dec.u32(); err != nil { // CountReturned
			return users, err
		}
		status, err := dec.u32()
		if err != nil {
			return users, err
		}
		users = append(users, entries...)
		if status == ntStatusMoreEntries {
			continue
		}
		if status != ntStatusSuccess && status != ntStatusNoMoreItems {
			return users, ntErr("SamrEnumerateUsersInDomain", status)
		}
		break
	}
	return users, nil
}

// QueryPasswordPolicy reads DomainPasswordInformation (class 1) +
// DomainLockoutInformation (class 12) and merges them. UNVERIFIED (see header):
// consumed by the spray guard only as an advisory signal.
func (c *SAMRClient) QueryPasswordPolicy(domain string) (*PasswordPolicy, error) {
	dom, err := c.dialDomain(domain)
	if err != nil {
		return nil, err
	}
	pol := &PasswordPolicy{}
	if err := c.queryDomainPassword(dom, pol); err != nil {
		return nil, err
	}
	if err := c.queryDomainLockout(dom, pol); err != nil {
		return nil, err
	}
	return pol, nil
}

// queryDomainPassword fills the DomainPasswordInformation fields.
func (c *SAMRClient) queryDomainPassword(dom samrHandle, pol *PasswordPolicy) error {
	dec, tag, err := c.queryDomainInfo(dom, domainInfoPassword)
	if err != nil {
		return err
	}
	if tag != domainInfoPassword {
		return fmt.Errorf("recon: unexpected DomainInformationClass tag %d (want %d)", tag, domainInfoPassword)
	}
	// DOMAIN_PASSWORD_INFORMATION: MinPasswordLength(u16), PasswordHistoryLength(u16),
	// PasswordProperties(u32), MaxPasswordAge(OLD_LARGE_INTEGER), MinPasswordAge(OLD_LARGE_INTEGER).
	minLen, err := dec.u16()
	if err != nil {
		return err
	}
	histLen, err := dec.u16()
	if err != nil {
		return err
	}
	props, err := dec.u32()
	if err != nil {
		return err
	}
	maxAge, err := decOldLargeInt(dec)
	if err != nil {
		return err
	}
	minAge, err := decOldLargeInt(dec)
	if err != nil {
		return err
	}
	status, err := dec.u32()
	if err != nil {
		return err
	}
	if status != ntStatusSuccess {
		return ntErr("SamrQueryInformationDomain(password)", status)
	}
	pol.MinLength = minLen
	pol.HistoryLength = histLen
	pol.Complexity = props&passwordComplex != 0
	pol.MaxAgeDays = deltaTimeToDays(maxAge)
	pol.MinAgeDays = deltaTimeToDays(minAge)
	return nil
}

// queryDomainLockout fills the LockoutThreshold from DomainLockoutInformation.
func (c *SAMRClient) queryDomainLockout(dom samrHandle, pol *PasswordPolicy) error {
	dec, tag, err := c.queryDomainInfo(dom, domainInfoLockout)
	if err != nil {
		return err
	}
	if tag != domainInfoLockout {
		return fmt.Errorf("recon: unexpected DomainInformationClass tag %d (want %d)", tag, domainInfoLockout)
	}
	// SAMPR_DOMAIN_LOCKOUT_INFORMATION: LockoutDuration(LARGE_INTEGER, 8-align),
	// LockoutObservationWindow(LARGE_INTEGER), LockoutThreshold(u16).
	if _, err := dec.i64(); err != nil { // LockoutDuration (not surfaced today)
		return err
	}
	if _, err := dec.i64(); err != nil { // LockoutObservationWindow
		return err
	}
	thr, err := dec.u16()
	if err != nil {
		return err
	}
	status, err := dec.u32()
	if err != nil {
		return err
	}
	if status != ntStatusSuccess {
		return ntErr("SamrQueryInformationDomain(lockout)", status)
	}
	pol.LockoutThresh = thr
	return nil
}

// queryDomainInfo issues SamrQueryInformationDomain and returns a decoder
// positioned just past the union discriminant, plus the discriminant tag.
func (c *SAMRClient) queryDomainInfo(dom samrHandle, class uint16) (*ndrDec, uint16, error) {
	e := newNDREnc()
	e.handle(dom)
	e.u16(class) // DomainInformationClass (enum, u16)
	e.flushDeferred()

	dec, err := c.call(opSamrQueryInformationDomain, e.buf)
	if err != nil {
		return nil, 0, err
	}
	ref, err := dec.u32() // inner unique pointer to the union buffer
	if err != nil {
		return nil, 0, err
	}
	if ref == 0 {
		return nil, 0, errors.New("recon: SamrQueryInformationDomain returned a NULL buffer")
	}
	tag, err := dec.u16() // union discriminant (DOMAIN_INFORMATION_CLASS)
	if err != nil {
		return nil, 0, err
	}
	return dec, tag, nil
}

// decEnumBuffer decodes a SAMPR_ENUMERATION_BUFFER (shared by the domain and
// user enumerations) into RID+Name entries. The deferred-referent ordering here
// is the load-bearing, live-unverified assumption called out in the file header.
func decEnumBuffer(d *ndrDec) ([]SAMRUser, error) {
	bufRef, err := d.u32()
	if err != nil {
		return nil, err
	}
	if bufRef == 0 {
		return nil, nil
	}
	entriesRead, err := d.u32()
	if err != nil {
		return nil, err
	}
	arrayRef, err := d.u32()
	if err != nil {
		return nil, err
	}
	if arrayRef == 0 || entriesRead == 0 {
		return nil, nil
	}
	if entriesRead > maxEntriesPerBuffer {
		return nil, fmt.Errorf("recon: implausible entry count %d", entriesRead)
	}
	if _, err := d.u32(); err != nil { // conformant array MaximumCount
		return nil, err
	}
	// Primary: N inline SAMPR_RID_ENUMERATION records (RID + RPC_UNICODE_STRING
	// header). The string buffers are DEFERRED and read afterwards, in order.
	type head struct {
		rid uint32
		ref uint32
	}
	heads := make([]head, entriesRead)
	for i := range heads {
		rid, err := d.u32()
		if err != nil {
			return nil, err
		}
		if _, err := d.u16(); err != nil { // Name.Length
			return nil, err
		}
		if _, err := d.u16(); err != nil { // Name.MaximumLength
			return nil, err
		}
		ref, err := d.u32() // Name.Buffer referent
		if err != nil {
			return nil, err
		}
		heads[i] = head{rid: rid, ref: ref}
	}
	users := make([]SAMRUser, 0, entriesRead)
	for _, h := range heads {
		name := ""
		if h.ref != 0 {
			if name, err = d.deferredUnicodeString(); err != nil {
				return nil, err
			}
		}
		users = append(users, SAMRUser{RID: h.rid, Name: name})
	}
	return users, nil
}

// decOldLargeInt reads an OLD_LARGE_INTEGER (LowPart u32 + HighPart i32,
// 4-aligned) as a signed 64-bit value.
func decOldLargeInt(d *ndrDec) (int64, error) {
	low, err := d.u32()
	if err != nil {
		return 0, err
	}
	high, err := d.u32()
	if err != nil {
		return 0, err
	}
	return int64(int32(high))<<32 | int64(low), nil
}

// deltaTimeToDays converts a SAMR age (a negative count of 100ns intervals) to
// whole days. The "never" sentinel (math.MinInt64 / 0x8000...) maps to 0.
func deltaTimeToDays(v int64) int {
	if v == math.MinInt64 || v == 0 {
		return 0
	}
	days := -v / hundredNsPerDay
	if days < 0 {
		return 0
	}
	return int(days)
}

// Close closes the underlying pipe. NOTE (rest-gap): open SAMR context handles
// are not explicitly SamrCloseHandle'd — the DC reclaims them when the pipe
// closes; explicit close is deferred.
func (c *SAMRClient) Close() error { return c.pipe.Close() }
