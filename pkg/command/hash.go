package command

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// HashCommand returns the MD5 / SHA-1 / SHA-256 of the running implant (no
// argument) or of an arbitrary file on the target (path argument).
//
// Why all three: the mesh already carries the implant's SHA-256 passively (see
// info.go's SelfSHA256 line, consumed by the controller's BlueCheck inventory),
// and VirusTotal is looked up by SHA-256. But AV/EDR IOC feeds and YARA rules
// are frequently keyed on the *SHA-1* (and legacy MD5) of a sample, so an
// operator wanting to know "which of these hashes will a defender see / is this
// build already indexed" needs those forms too. This command is read-only.
type HashCommand struct{}

func NewHashCommand() *HashCommand { return &HashCommand{} }

func (c *HashCommand) Name() string { return "hash" }

func (c *HashCommand) Description() string {
	return "MD5/SHA-1/SHA-256 of the running implant (no arg) or a file (arg) — IOC/VT correlation"
}

func (c *HashCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// "self" is derived from the RAW argument. ResolvePath turns "" into the
	// session directory, so asking it first would hash the directory instead of
	// the running binary.
	self := strings.TrimSpace(rawArgs) == ""
	path := ""
	if !self {
		path = ResolvePath(ctx, rawArgs)
	}
	if self {
		p, err := selfExePath()
		if err != nil {
			return "", fmt.Errorf("resolve running binary: %w", err)
		}
		path = p
	}

	d, size, err := hashFileAll(path)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	if self {
		fmt.Fprintf(&b, "Target: running implant (%s)\n", path)
	} else {
		fmt.Fprintf(&b, "Target: %s\n", path)
	}
	fmt.Fprintf(&b, "Size:   %d bytes\n", size)
	fmt.Fprintf(&b, "MD5:    %s\n", d.md5)
	fmt.Fprintf(&b, "SHA1:   %s\n", d.sha1)
	fmt.Fprintf(&b, "SHA256: %s", d.sha256)
	return b.String(), nil
}

// digests holds the hex-encoded hashes of one input.
type digests struct {
	md5    string
	sha1   string
	sha256 string
}

// hashFileAll streams path ONCE through MD5+SHA-1+SHA-256 and returns the hex
// digests and the number of bytes hashed. Streaming (rather than ReadFile) keeps
// memory flat on a large implant and works on the /proc/self/exe pseudo-file,
// whose size is not known ahead of the read.
func hashFileAll(path string) (digests, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return digests{}, 0, err
	}
	defer f.Close()

	m, s1, s256 := md5.New(), sha1.New(), sha256.New()
	n, err := io.Copy(io.MultiWriter(m, s1, s256), f)
	if err != nil {
		return digests{}, 0, err
	}
	return digests{
		md5:    hex.EncodeToString(m.Sum(nil)),
		sha1:   hex.EncodeToString(s1.Sum(nil)),
		sha256: hex.EncodeToString(s256.Sum(nil)),
	}, n, nil
}

// selfExePath resolves the path of THIS running binary. On Linux it prefers the
// /proc/self/exe pseudo-file, which the kernel still serves even after the
// binary has been unlinked from disk (memfd / anti-forensic staging) — there
// os.Executable() yields a "(deleted)" path that won't open. Everywhere else it
// falls back to os.Executable().
func selfExePath() (string, error) {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/self/exe"); err == nil {
			return "/proc/self/exe", nil
		}
	}
	return os.Executable()
}
