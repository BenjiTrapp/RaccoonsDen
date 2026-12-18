package command

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

type DownloadCommand struct {
	fileHandler *FileHandler
}

func NewDownloadCommand(fh *FileHandler) *DownloadCommand {
	return &DownloadCommand{fileHandler: fh}
}

func (c *DownloadCommand) Name() string {
	return "download"
}

func (c *DownloadCommand) Description() string {
	return "Downloads a file from the remote rascal to the local machine"
}

func (c *DownloadCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// Args should be: <remote_path> <local_path>
	parts := strings.Fields(rawArgs)
	if len(parts) < 2 {
		return "", fmt.Errorf("usage: download <remote_path> <local_path>")
	}
	remotePath := ResolvePath(ctx, parts[0])
	localPath := parts[1]

	// Extract the operator's peer ID from context (who requested this)
	operatorID, ok := ctx.Value("source_peer").(string)
	if !ok || operatorID == "" {
		return "", fmt.Errorf("could not determine operator peer ID")
	}

	// This is running on the TARGET agent.
	// We need to fetch the file from `remotePath` locally on this machine,
	// and stream it to the operator's agent so they can save it to `localPath`.

	file, err := os.Open(remotePath)
	if err != nil {
		return "", fmt.Errorf("failed to open file on target: %w", err)
	}
	defer file.Close()

	fileInfo, statErr := file.Stat()
	fileSize := int64(0)
	if statErr == nil {
		fileSize = fileInfo.Size()
	}

	// Open stream to operator, telling them to SAVE the data to `localPath`
	stream, err := c.fileHandler.OpenFileStream(ctx, operatorID, FileHeader{
		Cmd:  "save",
		Path: localPath,
	})
	if err != nil {
		return "", fmt.Errorf("failed to open stream to operator: %w", err)
	}
	defer stream.Close()

	nodeID, _ := ctx.Value("target_peer").(string)
	emitTransferProgress(ctx, transferProgressPayload{
		Command:    "download",
		Phase:      "start",
		NodeID:     nodeID,
		SourcePath: remotePath,
		TargetPath: localPath,
		BytesTotal: fileSize,
	})

	// Stream the file contents over the network directly.
	copied, err := copyWithProgress(
		ctx,
		stream,
		file,
		250*time.Millisecond,
		func(transferred int64, elapsed time.Duration) {
			rate := 0.0
			if elapsed > 0 {
				rate = float64(transferred) / elapsed.Seconds()
			}
			emitTransferProgress(ctx, transferProgressPayload{
				Command:          "download",
				Phase:            "progress",
				NodeID:           nodeID,
				SourcePath:       remotePath,
				TargetPath:       localPath,
				BytesTransferred: transferred,
				BytesTotal:       fileSize,
				RateBPS:          rate,
			})
		},
		func(transferred int64, elapsed time.Duration) {
			rate := 0.0
			if elapsed > 0 {
				rate = float64(transferred) / elapsed.Seconds()
			}
			emitTransferProgress(ctx, transferProgressPayload{
				Command:          "download",
				Phase:            "done",
				NodeID:           nodeID,
				SourcePath:       remotePath,
				TargetPath:       localPath,
				BytesTransferred: transferred,
				BytesTotal:       fileSize,
				RateBPS:          rate,
			})
		},
	)
	if err != nil {
		return "", fmt.Errorf("failed during file transfer: %w", err)
	}

	return fmt.Sprintf("Download complete: %d bytes transferred to %s", copied, localPath), nil
}
