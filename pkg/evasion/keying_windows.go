//go:build windows

package evasion

import (
	"syscall"
	"unsafe"
)

// domainJoined reports whether this Windows host is joined to an Active
// Directory domain, using NetGetJoinInformation (netapi32.dll). This is the
// authoritative Win32 answer, so ok is true whenever the call succeeds:
//
//	NetSetupDomainName (3)   => domain-joined  -> (true,  true)
//	NetSetupWorkgroupName(2) / NetSetupUnjoined(1) / NetSetupUnknownStatus(0)
//	                         => not domain-joined -> (false, true)
//
// A failed call (unexpected on a live host) degrades to (false, false) so the
// caller records it as "skipped:" rather than fail closed.
//
// totalMemoryMB / debuggerPresent stay in keying_other.go (build tag !linux) —
// this file only adds the domain-join answer for Windows.
func domainJoined() (bool, bool) {
	status, ok := netJoinStatus()
	if !ok {
		return false, false
	}
	return status == netSetupDomainName, true
}

const netSetupDomainName = 3 // NETSETUP_JOIN_STATUS.NetSetupDomainName

// dsRolePrimaryDomainInfoBasic mirrors DSROLE_PRIMARY_DOMAIN_INFO_BASIC. It is
// a Go struct, not hand-computed byte offsets, so the compiler's layout gives
// the right alignment on both 32- and 64-bit Windows.
type dsRolePrimaryDomainInfoBasic struct {
	MachineRole      uint32
	Flags            uint32
	DomainNameFlat   *uint16 // NetBIOS name — deliberately never used
	DomainNameDns    *uint16 // DNS name; may be NULL
	DomainForestName *uint16
	DomainGuid       [16]byte
}

const dsRolePrimaryDomainInfoBasicLevel = 1 // DsRolePrimaryDomainInfoBasic

// readDomainName returns the DNS name of the domain this host is joined to,
// with how "netapi32". Two calls into the one netapi32.dll, in this order:
//
//  1. NetGetJoinInformation answers WHETHER the host is domain-joined (status
//     3, NetSetupDomainName). It is the gate. Its name buffer is NOT used: it
//     holds the NetBIOS name ("CORP") for a domain and a workgroup or machine
//     name ("WORKGROUP") otherwise, and a single label is not what the console
//     needs.
//  2. Only at status 3, DsRoleGetPrimaryDomainInformation supplies the DNS
//     name (DomainNameDns).
//
// There is deliberately NO fallback to the flat name: a NULL or empty
// DomainNameDns means no name, because DomainNameFlat is exactly the NetBIOS
// label the shared dot rule exists to reject, and a workgroup host never even
// reaches step 2, so WORKGROUP cannot become an authoritative-looking node.
func readDomainName() (name, how string, ok bool) {
	status, called := netJoinStatus()
	if !called {
		return "", "netapi32", false
	}
	n := domainFromJoinStatus(status, dsRoleDNSName)
	return n, "netapi32", n != ""
}

// netJoinStatus calls NetGetJoinInformation and returns only the join status;
// ok is false when the call itself failed. The name buffer it fills is freed
// unread.
func netJoinStatus() (status uint32, ok bool) {
	dll := syscall.NewLazyDLL("netapi32.dll")
	getJoin := dll.NewProc("NetGetJoinInformation")
	freeBuf := dll.NewProc("NetApiBufferFree")

	var namePtr *uint16
	// NET_API_STATUS NetGetJoinInformation(LPCWSTR lpServer=NULL,
	//   LPWSTR *lpNameBuffer, PNETSETUP_JOIN_STATUS BufferType)
	ret, _, _ := getJoin.Call(
		0, // local machine
		uintptr(unsafe.Pointer(&namePtr)),
		uintptr(unsafe.Pointer(&status)),
	)
	if namePtr != nil {
		freeBuf.Call(uintptr(unsafe.Pointer(namePtr)))
	}
	if ret != 0 { // NERR_Success == 0
		return 0, false
	}
	return status, true
}

// dsRoleDNSName returns DomainNameDns from DsRoleGetPrimaryDomainInformation,
// or "" on any failure or a NULL name. The buffer is DsRoleFreeMemory'd.
func dsRoleDNSName() string {
	dll := syscall.NewLazyDLL("netapi32.dll")
	getInfo := dll.NewProc("DsRoleGetPrimaryDomainInformation")
	freeMem := dll.NewProc("DsRoleFreeMemory")

	var buf unsafe.Pointer
	// DWORD DsRoleGetPrimaryDomainInformation(LPCWSTR lpServer=NULL,
	//   DSROLE_PRIMARY_DOMAIN_INFO_LEVEL InfoLevel, PBYTE *Buffer)
	ret, _, _ := getInfo.Call(
		0, // local machine
		dsRolePrimaryDomainInfoBasicLevel,
		uintptr(unsafe.Pointer(&buf)),
	)
	if buf == nil {
		return ""
	}
	defer freeMem.Call(uintptr(buf))
	if ret != 0 { // ERROR_SUCCESS == 0
		return ""
	}
	info := (*dsRolePrimaryDomainInfoBasic)(buf)
	if info.DomainNameDns == nil {
		return ""
	}
	return utf16PtrToString(info.DomainNameDns)
}

// utf16PtrToString copies a NUL-terminated UTF-16 string out of an API-owned
// buffer. The scan is capped well above any legal domain name (DNS names top
// out at 255 characters) so a malformed buffer cannot run away.
func utf16PtrToString(p *uint16) string {
	const maxUnits = 1024
	n := 0
	for n < maxUnits && *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}
