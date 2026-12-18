//go:build unix

package persist

import (
	"fmt"
	"os"
)

// syncDir fsyncs dir itself, not merely a file inside it: saveLocked's
// rename is only durable across a crash if the DIRECTORY ENTRY pointing
// at the new inode is also on disk, not only the inode's own data — the
// one gap this fixes (the temp file was already fsynced; the rename that
// makes it the ledger's real name was not). See saveLocked's own doc for
// the D4/D5 scenario this closes: the intent row has to survive a crash
// right after the rename, on the file-ledger backend that exists
// precisely because there is no store to fsync instead.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("persist ledger: open dir for sync: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("persist ledger: sync dir: %w", err)
	}
	return nil
}
