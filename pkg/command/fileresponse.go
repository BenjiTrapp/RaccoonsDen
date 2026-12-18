package command

// How a `fetch` responder's first line is read.
//
// WHY THIS IS ITS OWN FUNCTION. In `upload` the reading is inline in a function
// that also opens a stream, creates a file and copies bytes — and a second
// implementation needs this decision and none of that. The rules are also
// looser than they look, and all three places where that matters are here:
//
//   - the OK token is compared case-INSENSITIVELY;
//   - a missing size is not an error, and the size is ADVISORY anyway because
//     the body ends when the stream does;
//   - the ERROR check is a PREFIX test, and ANYTHING THAT IS NOT "ERROR..." IS
//     TREATED AS SUCCESS.
//
// That last one is the reference's behaviour and is recorded rather than
// tightened: a stricter implementation would refuse a transfer Go completes.
//
// `pkg/command/testdata/file-vectors.json` is the contract.

import (
	"strconv"
	"strings"
)

// fetchResponseVerdict reads a responder's first line. `ok` false means the far
// side refused; `size` is what it claimed, or zero.
func fetchResponseVerdict(line string) (ok bool, size int64) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "ERROR") {
		return false, 0
	}
	parts := strings.Fields(line)
	if len(parts) >= 2 && strings.EqualFold(parts[0], "OK") {
		if n, err := strconv.ParseInt(parts[1], 10, 64); err == nil {
			return true, n
		}
	}
	return true, 0
}
