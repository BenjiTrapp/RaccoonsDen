package recon

// LSARPC (MS-LSAD) enumeration client.
//
// Two recon primitives over the \lsarpc named pipe:
//
//   - QueryAccountDomain: LsarOpenPolicy2 → LsarQueryInformationPolicy with
//     PolicyAccountDomainInformation, yielding the account domain NAME and SID.
//     This is the classic "lsaquery" — it hands SAMR (samr.go) the domain SID it
//     needs, and works with an unauthenticated/anonymous bind on many hosts.
//   - EnumerateAccounts: LsarOpenPolicy2 → LsarEnumerateAccounts loop, returning
//     the SIDs of accounts that hold an LSA policy right/privilege.
//
// HONESTY CONTRACT — identical in spirit to samr.go, do not skip:
//
//	The BIND framing is verified against an in-memory pipe. The opnum chain here
//	is IMPLEMENTED TO SPEC (MS-LSAD 3.1.4, MS-RPCE, DCE 1.1 NDR) and its request
//	byte-layouts and response parsing are UNIT-TESTED for INTERNAL CONSISTENCY
//	ONLY (request stubs vs. literal bytes; response decoders vs. buffers this
//	package's own encoder produced). It has NEVER been run against a live LSA
//	service. Treat every value it returns as UNVERIFIED. The load-bearing, live-
//	unverified assumptions are the union-arm layout of the policy-information
//	response and the top-level-pointer deferral noted in ndr.go.
//
// Not wired into the ReconSMB orchestration (recon.go) for exactly that reason —
// it must not present capability it cannot verify. Callers invoke it directly
// and treat the result as advisory.

import (
	"errors"
	"fmt"
	"io"
)

// LSARPC opnums (MS-LSAD 3.1.5). Only the ones this client drives are named.
const (
	opLsarClose                  = 0
	opLsarQueryInformationPolicy = 7
	opLsarEnumerateAccounts      = 8
	opLsarOpenPolicy2            = 44
)

// POLICY_INFORMATION_CLASS values (MS-LSAD 2.2.4.1) — only the account-domain
// class is consumed here.
const policyAccountDomainInformation = 5

// lsaHandle is a 20-byte LSAPR_HANDLE context handle (same wire shape as the
// SAMR handle).
type lsaHandle [20]byte

// LSADomainInfo is the account domain identity from
// PolicyAccountDomainInformation. UNVERIFIED (see file header).
type LSADomainInfo struct {
	Name string `json:"name"`
	SID  string `json:"sid"`
}

// LSARPCClient speaks LSARPC over an injected DCE/RPC-capable pipe.
type LSARPCClient struct {
	c *rpcConn
}

// NewLSARPCClient wraps an already-open \lsarpc named-pipe stream.
func NewLSARPCClient(pipe io.ReadWriteCloser) *LSARPCClient {
	return &LSARPCClient{c: newRPCConn(pipe)}
}

// Bind performs the DCE/RPC bind for the LSARPC abstract syntax (v0.0).
func (l *LSARPCClient) Bind() error {
	return l.c.bind(rpcSyntax{uuid: LSARPCInterfaceUUID, major: 0, minor: 0})
}

// Close closes the underlying pipe. Rest-gap: the open policy handle is not
// explicitly LsarClose'd — the service reclaims it when the pipe closes.
func (l *LSARPCClient) Close() error { return l.c.Close() }

// openPolicy issues LsarOpenPolicy2 and returns the policy handle. systemName
// is usually "" (the local host); a non-empty value targets "\\host".
func (l *LSARPCClient) openPolicy(systemName string, access uint32) (lsaHandle, error) {
	e := newNDREnc()
	e.ptrWideStringZ(systemName) // SystemName [in, unique, string]
	// ObjectAttributes: a top-level reference pointer to LSAPR_OBJECT_ATTRIBUTES,
	// marshaled inline. Every embedded pointer is a NULL unique pointer — the
	// standard "no root dir / no name / no SD / no QoS" open.
	e.u32(24) // Length (sizeof on the reference client; ignored by the service)
	e.u32(0)  // RootDirectory (unique ptr, NULL)
	e.u32(0)  // ObjectName (unique ptr, NULL)
	e.u32(0)  // Attributes
	e.u32(0)  // SecurityDescriptor (unique ptr, NULL)
	e.u32(0)  // SecurityQualityOfService (unique ptr, NULL)
	e.u32(access)
	e.flushDeferred()

	dec, err := l.c.call(opLsarOpenPolicy2, e.buf)
	if err != nil {
		return lsaHandle{}, err
	}
	h, err := decHandle(dec)
	if err != nil {
		return lsaHandle{}, err
	}
	status, err := dec.u32()
	if err != nil {
		return lsaHandle{}, err
	}
	if status != ntStatusSuccess {
		return lsaHandle{}, ntErr("LsarOpenPolicy2", status)
	}
	return lsaHandle(h), nil
}

// QueryAccountDomain runs LsarOpenPolicy2 → LsarQueryInformationPolicy
// (PolicyAccountDomainInformation) and returns the account domain name + SID.
// UNVERIFIED (see file header).
func (l *LSARPCClient) QueryAccountDomain(systemName string) (LSADomainInfo, error) {
	pol, err := l.openPolicy(systemName, accessMaximumAllowed)
	if err != nil {
		return LSADomainInfo{}, err
	}

	e := newNDREnc()
	e.handle(pol)
	e.u16(policyAccountDomainInformation) // POLICY_INFORMATION_CLASS
	e.flushDeferred()

	dec, err := l.c.call(opLsarQueryInformationPolicy, e.buf)
	if err != nil {
		return LSADomainInfo{}, err
	}
	ref, err := dec.u32() // unique pointer to LSAPR_POLICY_INFORMATION union
	if err != nil {
		return LSADomainInfo{}, err
	}
	if ref == 0 {
		return LSADomainInfo{}, errors.New("recon: LsarQueryInformationPolicy returned a NULL buffer")
	}
	tag, err := dec.u16() // union discriminant
	if err != nil {
		return LSADomainInfo{}, err
	}
	if tag != policyAccountDomainInformation {
		return LSADomainInfo{}, fmt.Errorf("recon: unexpected POLICY_INFORMATION_CLASS tag %d (want %d)", tag, policyAccountDomainInformation)
	}
	// LSAPR_POLICY_ACCOUNT_DOM_INFO: RPC_UNICODE_STRING DomainName; PLSAPR_SID DomainSid.
	nameLen, err := dec.u16() // DomainName.Length
	if err != nil {
		return LSADomainInfo{}, err
	}
	if _, err := dec.u16(); err != nil { // DomainName.MaximumLength
		return LSADomainInfo{}, err
	}
	nameRef, err := dec.u32() // DomainName.Buffer referent
	if err != nil {
		return LSADomainInfo{}, err
	}
	sidRef, err := dec.u32() // DomainSid referent
	if err != nil {
		return LSADomainInfo{}, err
	}
	var info LSADomainInfo
	if nameRef != 0 && nameLen > 0 {
		if info.Name, err = dec.deferredUnicodeString(); err != nil {
			return LSADomainInfo{}, err
		}
	}
	if sidRef != 0 {
		sid, err := dec.sid()
		if err != nil {
			return LSADomainInfo{}, err
		}
		info.SID = sidString(sid)
	}
	status, err := dec.u32()
	if err != nil {
		return LSADomainInfo{}, err
	}
	if status != ntStatusSuccess {
		return LSADomainInfo{}, ntErr("LsarQueryInformationPolicy", status)
	}
	return info, nil
}

// EnumerateAccounts runs LsarOpenPolicy2 → LsarEnumerateAccounts, paging via the
// enumeration context, and returns the SIDs of accounts holding an LSA right.
// UNVERIFIED (see file header).
func (l *LSARPCClient) EnumerateAccounts(systemName string) ([]string, error) {
	pol, err := l.openPolicy(systemName, accessMaximumAllowed)
	if err != nil {
		return nil, err
	}

	var sids []string
	enumCtx := uint32(0)
	for i := 0; i < maxEnumIterations; i++ {
		e := newNDREnc()
		e.handle(pol)
		e.u32(enumCtx) // EnumerationContext [in, out]
		e.u32(0x8000)  // PreferedMaximumLength
		e.flushDeferred()

		dec, err := l.c.call(opLsarEnumerateAccounts, e.buf)
		if err != nil {
			return sids, err
		}
		if enumCtx, err = dec.u32(); err != nil { // EnumerationContext [out]
			return sids, err
		}
		batch, err := decAccountEnumBuffer(dec)
		if err != nil {
			return sids, err
		}
		status, err := dec.u32()
		if err != nil {
			return sids, err
		}
		sids = append(sids, batch...)
		if status == ntStatusMoreEntries {
			continue
		}
		if status != ntStatusSuccess && status != ntStatusNoMoreItems {
			return sids, ntErr("LsarEnumerateAccounts", status)
		}
		break
	}
	return sids, nil
}

// decAccountEnumBuffer decodes an LSAPR_ACCOUNT_ENUM_BUFFER:
//
//	{ unsigned long EntriesRead; [size_is(EntriesRead)] PLSAPR_ACCOUNT_INFORMATION Information; }
//
// where each LSAPR_ACCOUNT_INFORMATION is a lone PLSAPR_SID. The array's fixed
// part is N SID referents; the RPC_SID bodies are DEFERRED and read afterward,
// in order. This deferred ordering is the load-bearing, live-unverified
// assumption (see file header).
func decAccountEnumBuffer(d *ndrDec) ([]string, error) {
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
		return nil, fmt.Errorf("recon: implausible account count %d", entriesRead)
	}
	if _, err := d.u32(); err != nil { // conformant array MaximumCount
		return nil, err
	}
	refs := make([]uint32, entriesRead)
	for i := range refs {
		if refs[i], err = d.u32(); err != nil { // per-entry Sid referent
			return nil, err
		}
	}
	sids := make([]string, 0, entriesRead)
	for _, ref := range refs {
		if ref == 0 {
			continue
		}
		sid, err := d.sid()
		if err != nil {
			return nil, err
		}
		sids = append(sids, sidString(sid))
	}
	return sids, nil
}
