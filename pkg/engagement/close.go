package engagement

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CloseReport summarizes what post-engagement cleanup did and — importantly —
// what it could NOT do offline (the honest rest-gaps below). Read Warnings before
// considering an engagement truly wound down.
type CloseReport struct {
	Name        string
	ArchivePath string   // .tar.gz snapshot written before cleanup
	Steps       []string // actions actually performed
	Warnings    []string // manual follow-ups the operator must complete
}

// Close winds down an engagement: it snapshots the whole tree to a .tar.gz
// archive, clears the ephemeral armory build cache, flips status to closed, and
// records the close time. It refuses to close an already-closed engagement.
//
// Honest scope (documented rest-gaps, surfaced as Warnings, not silently done):
//   - Self-destruct: whether deployed rascals are still live is NOT knowable from
//     the operator host offline. Close emits a checklist reminder; it does not
//     reach out to agents.
//   - Key rotation: keys under keys/ are archived, but rotating the key that live
//     implants trust requires a `morph`/re-deploy against those agents — Close
//     cannot re-key running implants. It reminds; it does not rotate remotely.
//   - Archival keeps the directory in place (marked closed) rather than deleting
//     it, so the audit trail survives for the record; delete the tree manually
//     once the archive is stored safely.
func Close(name string) (*CloseReport, error) {
	cfg, err := Open(name)
	if err != nil {
		return nil, err
	}
	if cfg.Status == StatusClosed {
		return nil, fmt.Errorf("engagement %q is already closed (since %s)", name, cfg.Closed)
	}
	dir, err := Dir(name)
	if err != nil {
		return nil, err
	}

	rep := &CloseReport{Name: name}

	// 1) Archive the full tree to <root>/archives/<name>-<ts>.tar.gz BEFORE any
	//    cleanup, so the snapshot is complete.
	closedAt := nowUTC()
	stamp := closedAt.Format("20060102T150405Z")
	archivePath, err := archiveDir(dir, name, stamp)
	if err != nil {
		return nil, fmt.Errorf("archive engagement: %w", err)
	}
	rep.ArchivePath = archivePath
	rep.Steps = append(rep.Steps, "archived engagement tree to "+archivePath)

	// 2) Clear the ephemeral armory build cache (regenerable; not part of the record).
	armory := filepath.Join(dir, "armory")
	if cleared, err := clearDirContents(armory); err == nil && cleared > 0 {
		rep.Steps = append(rep.Steps, fmt.Sprintf("cleared %d item(s) from armory/ build cache", cleared))
	}

	// 3) Flip status + record close time.
	cfg.Status = StatusClosed
	cfg.Closed = closedAt.Format(time.RFC3339)
	if err := Save(cfg); err != nil {
		return nil, fmt.Errorf("persist closed status: %w", err)
	}
	rep.Steps = append(rep.Steps, "marked engagement closed at "+cfg.Closed)

	// If this was the active engagement, clear the pointer.
	if active, _ := Active(); active == name {
		if root, rErr := Root(); rErr == nil {
			_ = os.Remove(filepath.Join(root, activePointer))
			rep.Steps = append(rep.Steps, "cleared active-engagement pointer")
		}
	}

	// 4) Honest follow-ups the operator must do by hand.
	rep.Warnings = append(rep.Warnings,
		"self-destruct: confirm every deployed rascal has been stopped/removed on-target — Close cannot verify live agents offline",
		"key rotation: keys/ were archived, but live implants still trust the old key; morph or re-deploy to rotate, then destroy the archived private key",
		"data handling: the engagement tree is retained and marked closed; delete it manually once "+filepath.Base(archivePath)+" is stored on approved media",
	)
	return rep, nil
}

// archiveDir writes dir into <root>/archives/<name>-<stamp>.tar.gz and returns the
// archive path. Paths inside the archive are relative to dir's parent so the
// engagement name is preserved as the top-level entry.
func archiveDir(dir, name, stamp string) (string, error) {
	root, err := Root()
	if err != nil {
		return "", err
	}
	archiveDirPath := filepath.Join(root, "archives")
	if err := os.MkdirAll(archiveDirPath, 0o700); err != nil {
		return "", err
	}
	out := filepath.Join(archiveDirPath, fmt.Sprintf("%s-%s.tar.gz", name, stamp))
	f, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	base := filepath.Dir(dir)
	walkErr := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(tw, src)
		return err
	})
	if walkErr != nil {
		return "", walkErr
	}
	return out, nil
}

// clearDirContents removes everything inside dir (but keeps dir). Returns the
// number of top-level entries removed. A missing dir is not an error.
func clearDirContents(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, e := range entries {
		// Defense-in-depth: never follow anything that resolves outside dir.
		p := filepath.Join(dir, e.Name())
		if !strings.HasPrefix(p, dir+string(os.PathSeparator)) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
