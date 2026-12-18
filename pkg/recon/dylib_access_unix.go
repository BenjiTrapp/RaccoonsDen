//go:build !windows

package recon

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// dirWritable reports whether this process could write into dir, using access(2)
// with the process's real uid/gid. Read-only: it opens nothing and creates
// nothing. A hijack requires planting a dylib in the search directory, so
// writability there is the pivotal condition.
//
// THREE BUCKETS off unix.Access's error, per the brief: ENOENT, EACCES (and
// its macOS cousin EPERM — SIP-protected system directories deny access(2)
// with EPERM, not EACCES, and a design that only names EACCES silently
// mis-buckets the single most common denial on this platform), and other.
//
//   - nil                           → Yes.
//   - ENOENT                        → No. The directory does not exist, so
//     there is nothing to write into — a confirmed negative, not an open
//     question.
//   - EACCES or EPERM               → ambiguous IN ISOLATION: access(2)
//     returns the identical errno whether dir's OWN mode/ACL denies the
//     write, or a directory earlier in the path could not even be
//     traversed to reach dir at all. Those two situations must not read
//     the same way, so this is disambiguated with a second, independent
//     call: os.Stat(dir). Stat only needs to resolve dir's PARENT chain to
//     read dir's own inode — it does not need to enter dir itself — so if
//     Stat succeeds, the path to dir was fully traversable and the EACCES/
//     EPERM from Access is necessarily about dir's OWN permission bits:
//     a MEASURED No. If Stat also fails, the path itself could not be
//     resolved, and the question stays genuinely Unknown.
//   - anything else                  → Unknown — an unexpected failure
//     (I/O error, a symlink loop, …) that this process cannot interpret.
//
// Collapsing the EACCES/EPERM-but-Stat-fails case into "no" (the pre-fix
// bug) is exactly the thing this task exists to close: an unreadable
// directory would render exactly like a confirmed, writable-or-not answer.
// Collapsing the EACCES/EPERM-but-Stat-succeeds case into "unknown" (an
// earlier draft of this fix) is the opposite mistake: it makes the THIRD
// state unreachable in practice, because on macOS almost every denial a
// normal, non-root scan will ever see — SIP directories, other users'
// home directories, anything genuinely not writable — is exactly this
// case, and a "three-state" field whose middle state never occurs in
// production is a two-state field wearing the vocabulary.
func dirWritable(dir string) Verdict {
	err := unix.Access(dir, unix.W_OK)
	switch {
	case err == nil:
		return VerdictYes
	case errors.Is(err, unix.ENOENT):
		return VerdictNo
	case errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM):
		if _, statErr := os.Stat(dir); statErr == nil {
			return VerdictNo
		}
		return VerdictUnknown
	default:
		return VerdictUnknown
	}
}
