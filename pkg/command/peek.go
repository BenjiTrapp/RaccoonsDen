package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// peekMaxBytes hard-caps how much of a file the peek command will ever return,
// regardless of the requested size. peek exists so the File Browser can run
// header / hex / honeypot analysis on just the first few KB of a file instead of
// pulling the whole thing — minimizing mesh traffic and, for a suspected canary
// / honeyfile, minimizing the read that would itself trip the tripwire.
const peekMaxBytes = 64 * 1024

// PeekResult is the JSON the peek command returns: a bounded, base64-encoded
// prefix of a file plus enough metadata for the caller to know whether it saw
// the whole file.
type PeekResult struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"` // total file size on disk
	Read   int    `json:"read"` // bytes actually returned in Base64
	EOF    bool   `json:"eof"`  // true when the prefix covers the whole file
	Base64 string `json:"b64"`  // the prefix bytes, base64 (std encoding)
}

type PeekCommand struct{}

func NewPeekCommand() *PeekCommand { return &PeekCommand{} }

func (c *PeekCommand) Name() string { return "peek" }

func (c *PeekCommand) Description() string {
	return "Returns a bounded base64 prefix of a file for header/hex/honeypot analysis"
}

func (c *PeekCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// Args: <path> <maxbytes>. maxbytes is the LAST whitespace-separated token so
	// the path may itself contain spaces.
	raw := strings.TrimSpace(rawArgs)
	idx := strings.LastIndex(raw, " ")
	if idx < 0 {
		return "", fmt.Errorf("usage: peek <path> <maxbytes>")
	}
	path := ResolvePath(ctx, raw[:idx])
	n, err := strconv.Atoi(strings.TrimSpace(raw[idx+1:]))
	if err != nil || n <= 0 {
		return "", fmt.Errorf("invalid maxbytes")
	}
	if n > peekMaxBytes {
		n = peekMaxBytes
	}

	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s is a directory", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	buf := make([]byte, n)
	read, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", err
	}
	buf = buf[:read]

	res := PeekResult{
		Path:   path,
		Size:   info.Size(),
		Read:   read,
		EOF:    int64(read) >= info.Size(),
		Base64: base64.StdEncoding.EncodeToString(buf),
	}
	data, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
