//go:build windows

package persist

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockHeld is the Windows half of the retry classification, and it is wider
// than unix's for reasons that were MEASURED on a Windows 11 ARM64 host
// (Ruling R89), not inferred: closing R73's condition (4) ran this
// package's suite there for the first time, and
// TestLockFileBySpinExcludesConcurrentCallers failed with five of eight
// goroutines abandoning their loop on
//
//	open ...\ledger.json.lock: Zugriff verweigert   (ERROR_ACCESS_DENIED)
//
// while maxObservedInside never exceeded 1. So mutual exclusion itself held
// perfectly; what broke was this classification. Two Windows conditions
// mean "another holder has it, it will clear" and neither one is
// os.ErrExist:
//
//   - ERROR_ACCESS_DENIED from a DELETE-PENDING name. A holder's release
//     does Close then os.Remove; Windows keeps the name in a delete-pending
//     state until the last handle to it is gone, and any CreateFile on a
//     delete-pending name fails with access-denied rather than
//     already-exists. With eight callers at a 20ms interval this is hit
//     routinely — it is the ordinary release race, not an error.
//
//   - ERROR_SHARING_VIOLATION from a FOREIGN holder that opened the lock
//     file with no share mode: an AV scanner, a backup agent, an indexer.
//     Go's own os.OpenFile always passes FILE_SHARE_READ|WRITE|DELETE, so
//     our own holders never produce this — which also corrects the claim
//     the wiki used to make, that a live Windows holder structurally has
//     "no FILE_SHARE_DELETE". Ours does. Only a non-Go holder does not.
//
// Treating either as fatal made a Windows console fail a ledger write
// outright where a unix console would have waited 20ms and succeeded. The
// cost of the wider classification is bounded and stated: a path that is
// genuinely unwritable now takes lockSpinBound to say so instead of
// answering at once. Bounded, because Ruling R70 bounded it.
func lockHeld(err error) bool {
	return os.IsExist(err) ||
		os.IsPermission(err) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
