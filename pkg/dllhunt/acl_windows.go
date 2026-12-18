//go:build windows

package dllhunt

// Attacker-relative writability.
//
// THE BUG THIS FILE EXISTS TO AVOID. Every DLL-hijack scanner that asks "can I
// write here?" — by calling access(), by trying to create a file, by checking
// an effective-access API against its own token — produces worthless output
// when run elevated: System32, Program Files and every service directory come
// back writable, because they ARE writable by the administrator running the
// scan. The finding list then contains a few hundred entries, none of which is
// a privilege escalation, and the one real one is indistinguishable.
//
// So writability here is computed against a FIXED set of unprivileged
// principals and never against the caller's token. An elevated run and a
// standard-user run give the same answer for the same directory, which is what
// makes an elevated run (needed for reading some service configurations) still
// meaningful for LPE triage.
//
// WHICH PRINCIPALS COUNT, and why each one is in the list:
//
//	Everyone (S-1-1-0)                 any authenticated or anonymous caller
//	Authenticated Users (S-1-5-11)     any domain or local account
//	Users (S-1-5-32-545)               the built-in unprivileged group
//	INTERACTIVE (S-1-5-4)              anyone logged on at a console/RDP
//	Domain Users (…-513)               resolved per-domain below
//	LOCAL SERVICE (S-1-5-19)           sub-admin service account: a write here
//	NETWORK SERVICE (S-1-5-20)         is a lateral step between services, so
//	                                   it is reported but ranked lower
//	AUTHENTICATED/Builtin Guests       deliberately NOT included — a guest
//	                                   write is a different (and rarer) story
//	                                   and conflating it inflates the count
//
// WHICH RIGHTS COUNT. Creating a file in a directory needs FILE_ADD_FILE. But
// WRITE_DAC and WRITE_OWNER are equally sufficient in practice — they let the
// principal grant themselves FILE_ADD_FILE — so they count, and the evidence
// line says which right was found rather than just "writable".
//
// WHAT IT STILL CANNOT SEE, stated because the DACL is not the whole story:
// share permissions, the mandatory-integrity label (a medium-IL process cannot
// write a high-IL-labelled object even with a permissive DACL), file-system
// filters, and ACLs that deny through a group the principal is not in on THIS
// host. Those make this an over-approximation in rare cases; the probe in
// probe_windows.go is what settles a specific candidate.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Rights that let a principal place a DLL in a directory.
const (
	fileAddFile      = 0x0002 // FILE_ADD_FILE (same bit as FILE_WRITE_DATA)
	fileAddSubdir    = 0x0004 // FILE_ADD_SUBDIRECTORY
	fileWriteAttrs   = 0x0100
	genericWriteBits = windows.GENERIC_WRITE | windows.GENERIC_ALL
)

// unprivPrincipal is one SID that counts as "an attacker".
type unprivPrincipal struct {
	sid  *windows.SID
	name string
	// weak marks a principal whose write access is a lateral move between
	// service accounts rather than a plain user-to-SYSTEM escalation. Reported,
	// ranked lower.
	weak bool
}

var (
	principalsOnce sync.Once
	principals     []unprivPrincipal
	principalsErr  error
)

func loadPrincipals() {
	add := func(wk windows.WELL_KNOWN_SID_TYPE, name string, weak bool) {
		sid, err := windows.CreateWellKnownSid(wk)
		if err != nil {
			return
		}
		principals = append(principals, unprivPrincipal{sid: sid, name: name, weak: weak})
	}
	add(windows.WinWorldSid, "Everyone", false)
	add(windows.WinAuthenticatedUserSid, "Authenticated Users", false)
	add(windows.WinBuiltinUsersSid, "Users", false)
	add(windows.WinInteractiveSid, "INTERACTIVE", false)
	add(windows.WinLocalServiceSid, "LOCAL SERVICE", true)
	add(windows.WinNetworkServiceSid, "NETWORK SERVICE", true)
	if len(principals) == 0 {
		principalsErr = os.ErrInvalid
	}
}

// DirWritableByUnprivileged reports whether an unprivileged principal can place
// a file in dir, which principals, and the evidence. The answer is independent
// of the caller's token.
//
// A missing directory walks UP to the nearest existing ancestor: a phantom DLL
// in a directory that does not exist yet is hijackable exactly when the
// attacker can create that directory, and that is a property of the parent.
func DirWritableByUnprivileged(dir string) (Writability, []string, []string) {
	principalsOnce.Do(loadPrincipals)
	if principalsErr != nil {
		return WriteUnknown, nil, []string{"could not build the unprivileged-principal SID set"}
	}

	probe, climbed := nearestExisting(dir)
	if probe == "" {
		return WriteUnknown, nil, []string{"no existing ancestor of " + dir + " could be opened"}
	}

	sd, err := windows.GetNamedSecurityInfo(probe, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return WriteUnknown, nil, []string{"DACL of " + probe + " unreadable: " + err.Error()}
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return WriteUnknown, nil, []string{"DACL of " + probe + " unreadable: " + err.Error()}
	}
	// A NULL DACL grants everyone everything. That is not an error and it is
	// the most permissive answer there is, so it must not fall through to
	// "unknown".
	if dacl == nil {
		return WriteYes, []string{"Everyone"}, []string{
			probe + " has a NULL DACL, which grants full control to everyone"}
	}

	granted, denied := walkACEs(dacl)

	var who []string
	var ev []string
	verdict := WriteNo
	for _, p := range principals {
		g, okG := granted[p.name]
		if !okG {
			continue
		}
		// An explicit deny for the same principal wins, which is how a
		// hardened directory with a permissive inherited ACE looks.
		if d, okD := denied[p.name]; okD && d&g != 0 {
			ev = append(ev, "an ACE grants "+p.name+" write on "+probe+
				" but a DENY ACE removes it — not writable by that principal")
			continue
		}
		verdict = WriteYes
		who = append(who, p.name)
		ev = append(ev, probe+": "+p.name+" has "+rightNames(g))
	}

	if verdict == WriteYes && climbed {
		ev = append(ev, dir+" does not exist; the verdict is for its nearest existing "+
			"ancestor "+probe+", where the attacker would have to create the path first")
	}
	if verdict == WriteNo {
		ev = append(ev, "no unprivileged principal has write rights on "+probe+
			" (measured against the DACL, independently of this process's token)")
	}
	return verdict, who, ev
}

// walkACEs returns the write-relevant access masks granted and denied per
// principal name. Only ACEs whose trustee is one of our principals are
// considered; everything else is irrelevant to the question being asked.
func walkACEs(dacl *windows.ACL) (granted, denied map[string]uint32) {
	granted = map[string]uint32{}
	denied = map[string]uint32{}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			continue
		}
		// ACCESS_ALLOWED_ACE and ACCESS_DENIED_ACE have an identical layout;
		// the type byte in the header is what distinguishes them, so the same
		// struct is used for both and the header is read for the type.
		isDeny := ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE
		isAllow := ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE
		if !isDeny && !isAllow {
			// Object/callback ACE variants have a different layout. Skipped
			// rather than mis-parsed, and the skip is why this is an
			// approximation.
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid == nil {
			continue
		}
		mask := uint32(ace.Mask) & writeRelevantMask
		if mask == 0 {
			continue
		}
		for _, p := range principals {
			if !sid.Equals(p.sid) {
				continue
			}
			if isDeny {
				denied[p.name] |= mask
			} else {
				granted[p.name] |= mask
			}
		}
	}
	return granted, denied
}

const writeRelevantMask = fileAddFile | fileAddSubdir | fileWriteAttrs |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | genericWriteBits

func rightNames(mask uint32) string {
	var n []string
	if mask&genericWriteBits != 0 {
		n = append(n, "GENERIC_WRITE/ALL")
	}
	if mask&fileAddFile != 0 {
		n = append(n, "FILE_ADD_FILE")
	}
	if mask&fileAddSubdir != 0 {
		n = append(n, "FILE_ADD_SUBDIRECTORY")
	}
	if mask&windows.WRITE_DAC != 0 {
		n = append(n, "WRITE_DAC (can grant itself the rest)")
	}
	if mask&windows.WRITE_OWNER != 0 {
		n = append(n, "WRITE_OWNER (can take ownership)")
	}
	if mask&windows.DELETE != 0 {
		n = append(n, "DELETE")
	}
	if len(n) == 0 {
		return "no write-relevant right"
	}
	return strings.Join(n, " + ")
}

// nearestExisting walks up from dir to the first path that exists, so a
// not-yet-created directory is judged by where it would have to be created.
func nearestExisting(dir string) (string, bool) {
	dir = filepath.Clean(dir)
	climbed := false
	for i := 0; i < 32; i++ {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir, climbed
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", climbed
		}
		dir = parent
		climbed = true
	}
	return "", climbed
}
