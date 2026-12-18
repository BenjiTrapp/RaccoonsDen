package smbserve

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// openHandle is a live CREATE handle into the exported tree.
type openHandle struct {
	fileID  [16]byte
	absPath string // cleaned absolute path, guaranteed within root
	relName string // path as the client named it (for FileName echoes)
	isDir   bool
	info    os.FileInfo
	dirDone bool // QUERY_DIRECTORY already returned its entries (single enumeration)
}

// tree is a rooted, read-only view of a directory plus a per-connection open
// handle table. All wire-supplied names are resolved through resolve(), which
// refuses to escape root.
type tree struct {
	root string // cleaned absolute export root

	mu      sync.Mutex
	handles map[[16]byte]*openHandle
	nextID  uint64
}

func newTree(root string) (*tree, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	return &tree{root: abs, handles: make(map[[16]byte]*openHandle)}, nil
}

// resolve maps a client-supplied name (which uses '\' separators and may be
// empty for the share root) to a cleaned absolute path within root. It returns
// ok=false for any name that would escape root.
func (t *tree) resolve(name string) (abs string, ok bool) {
	// SMB paths use backslashes; normalise and strip any leading/trailing seps.
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.Trim(name, "/")

	// Reject absolute-looking or drive-letter names outright.
	if strings.HasPrefix(name, "/") || (len(name) >= 2 && name[1] == ':') {
		return "", false
	}
	joined := filepath.Join(t.root, filepath.FromSlash(name))
	joined = filepath.Clean(joined)

	// Containment check: joined must be root or strictly under it.
	if joined != t.root {
		prefix := t.root + string(os.PathSeparator)
		if !strings.HasPrefix(joined, prefix) {
			return "", false
		}
	}
	return joined, true
}

// open resolves name, stats it, allocates a FileId and records the handle.
func (t *tree) open(name string) (*openHandle, uint32) {
	abs, ok := t.resolve(name)
	if !ok {
		return nil, statusAccessDenied
	}
	info, err := os.Stat(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, statusObjectNameNotFound(name)
		}
		return nil, statusAccessDenied
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.nextID++
	var id [16]byte
	// Encode the counter into the first 8 bytes; the rest stays zero. Opaque to
	// the client, unique per connection.
	for i := 0; i < 8; i++ {
		id[i] = byte(t.nextID >> (8 * i))
	}
	h := &openHandle{
		fileID:  id,
		absPath: abs,
		relName: strings.Trim(strings.ReplaceAll(name, "\\", "/"), "/"),
		isDir:   info.IsDir(),
		info:    info,
	}
	t.handles[id] = h
	return h, statusSuccess
}

// statusObjectNameNotFound picks PATH vs NAME not-found by whether the missing
// component looks like it had a parent directory.
func statusObjectNameNotFound(name string) uint32 {
	if strings.ContainsAny(name, `\/`) {
		return statusObjectPathNotFnd
	}
	return statusObjectNameNotFnd
}

func (t *tree) lookup(id [16]byte) *openHandle {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.handles[id]
}

func (t *tree) close(id [16]byte) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.handles[id]; !ok {
		return false
	}
	delete(t.handles, id)
	return true
}

// list returns the directory entries for a handle (including "." and ".."),
// each with a freshly-stat'd FileInfo. Non-directories return an empty slice.
type dirEntry struct {
	name string
	info os.FileInfo
}

func (t *tree) list(h *openHandle) []dirEntry {
	if !h.isDir {
		return nil
	}
	f, err := os.Open(h.absPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	infos, err := f.Readdir(-1)
	if err != nil {
		return nil
	}
	// "." and ".." first (real macOS/Windows clients expect them).
	out := make([]dirEntry, 0, len(infos)+2)
	if di, err := os.Stat(h.absPath); err == nil {
		out = append(out, dirEntry{name: ".", info: di})
		parent := filepath.Dir(h.absPath)
		if pi, err := os.Stat(parent); err == nil {
			out = append(out, dirEntry{name: "..", info: pi})
		} else {
			out = append(out, dirEntry{name: "..", info: di})
		}
	}
	for _, fi := range infos {
		out = append(out, dirEntry{name: fi.Name(), info: fi})
	}
	return out
}

// fileAttrsFor returns the SMB2 FileAttributes for a FileInfo.
func fileAttrsFor(info os.FileInfo) uint32 {
	if info != nil && info.IsDir() {
		return fileAttrDirectory
	}
	return fileAttrArchive
}
