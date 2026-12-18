package command

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

type LsJsonEntry struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	Modified    string `json:"modified"`
	IsDir       bool   `json:"isDir"`
	Permissions string `json:"permissions"`
}

type LsJsonResult struct {
	Path    string        `json:"path"`
	Entries []LsJsonEntry `json:"entries"`
}

type LsJsonCommand struct{}

func NewLsJsonCommand() *LsJsonCommand {
	return &LsJsonCommand{}
}

func (c *LsJsonCommand) Name() string {
	return "lsjson"
}

func (c *LsJsonCommand) Description() string {
	return "Lists directory contents as JSON"
}

func (c *LsJsonCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// ResolvePath already returns an absolute path against this operator's
	// directory, so filepath.Abs — which resolves against the PROCESS directory
	// and was the bug — is gone.
	absPath := ResolvePath(ctx, rawArgs)

	entries, err := os.ReadDir(absPath)
	if err != nil {
		return "", err
	}

	result := LsJsonResult{
		Path:    absPath,
		Entries: make([]LsJsonEntry, 0, len(entries)),
	}

	for _, entry := range entries {
		e := LsJsonEntry{
			Name:  entry.Name(),
			IsDir: entry.IsDir(),
		}
		info, err := entry.Info()
		if err == nil {
			e.Size = info.Size()
			e.Modified = info.ModTime().Format("2006-01-02 15:04")
			e.Permissions = info.Mode().String()
			if info.IsDir() {
				e.Size = 0
			}
		}
		result.Entries = append(result.Entries, e)
	}

	data, err := json.Marshal(result)
	if err != nil {
		return "", fmt.Errorf("marshal: %w", err)
	}
	return string(data), nil
}
