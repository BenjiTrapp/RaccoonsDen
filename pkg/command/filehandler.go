package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// FileProtocolID is the no-PSK fallback for the file-transfer protocol. When a
// PSK is set the actual ID is PSK-derived (node.DeriveProtocolID) to remove the
// shared, framework-attributing "/app/file/1.0.0" literal.
const FileProtocolID = "/app/file/1.0.0"

// fileProtocolID returns the PSK-derived file protocol ID for a node.
func fileProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "file", FileProtocolID))
}

// FileHeader represents the metadata sent at the start of a file stream.
type FileHeader struct {
	Cmd  string `json:"cmd"` // "fetch" or "save"
	Path string `json:"path"`
}

type FileHandler struct {
	node *node.Node
}

func NewFileHandler(n *node.Node) *FileHandler {
	fh := &FileHandler{node: n}
	n.Host().SetStreamHandler(fileProtocolID(n), fh.HandleFileStream)
	return fh
}

func (fh *FileHandler) HandleFileStream(s network.Stream) {
	defer s.Close()

	// Read header length (uint32) and JSON header
	// For simplicity, we decode the JSON directly from the stream.
	// Since JSON objects are self-delimiting, decoder.Decode will read just the object.
	decoder := json.NewDecoder(s)
	var header FileHeader
	if err := decoder.Decode(&header); err != nil {
		logger.Error("Failed to read file header: %v", err)
		return
	}

	logger.Debug("Received file stream request: %+v", header)

	switch header.Cmd {
	case "fetch":
		// Remote node wants to fetch a file from us (Download)
		// Need to ensure safe path extraction to prevent traversing out of intended dirs if needed
		// For now, allow absolute paths as the C2 operator runs this.
		file, err := os.Open(header.Path)
		if err != nil {
			logger.Error("Failed to open file for fetch: %v", err)
			// Return error string to stream
			fmt.Fprintf(s, "ERROR: %v\n", err)
			return
		}
		defer file.Close()

		fileInfo, statErr := file.Stat()
		fileSize := int64(0)
		if statErr == nil {
			fileSize = fileInfo.Size()
		}

		// Tell the remote end we are ready (send OK line)
		fmt.Fprintf(s, "OK %d\n", fileSize)

		// Stream file to the remote node
		copied, err := io.Copy(s, file)
		if err != nil {
			logger.Error("Error streaming file: %v", err)
			return
		}
		logger.Info("Streamed %d bytes of %s", copied, header.Path)

	case "save":
		// Remote node wants to save a file to us (Upload)
		// the stream contents immediately following the JSON header will be the raw file data

		// Ensure directory exists
		if err := os.MkdirAll(filepath.Dir(header.Path), 0755); err != nil {
			logger.Error("Failed to create directory for save: %v", err)
			return
		}

		f, err := os.Create(header.Path)
		if err != nil {
			logger.Error("Failed to create file for save: %v", err)
			return
		}
		defer f.Close()

		// The header is written with json.Encoder.Encode (see OpenFileStream),
		// which appends exactly one '\n' after the JSON object. json.Decoder leaves
		// that separator in its buffer, so it must be discarded before copying — or
		// it is written as the first byte of every saved file, silently corrupting
		// downloads and peer-to-peer copies with a leading 0x0a.
		copied, err := io.Copy(f, saveBodyReader(decoder, s))
		if err != nil {
			logger.Error("Error saving file: %v", err)
		}

		logger.Info("Saved %d bytes to %s", copied, header.Path)

	default:
		logger.Warn("Unknown file stream command: %s", header.Cmd)
	}
}

// saveBodyReader returns a reader over the true file body of a "save" stream,
// transparently discarding the single '\n' separator that json.Encoder.Encode
// appends after the JSON header. json.Decoder over-reads that separator (and
// possibly some leading file bytes) into its internal buffer, so the body is the
// decoder's buffered bytes followed by the remaining stream, minus that one
// separator byte.
//
// It peeks exactly one byte: if it is the expected '\n' separator it is dropped;
// otherwise (a sender that emitted no separator) the byte is put back so no real
// data is lost. Because json.Encoder always emits exactly one '\n', a file whose
// content legitimately begins with '\n' is preserved — the separator '\n' is
// stripped and the content '\n' is the next byte.
func saveBodyReader(dec *json.Decoder, s io.Reader) io.Reader {
	body := io.MultiReader(dec.Buffered(), s)
	var sep [1]byte
	if _, err := io.ReadFull(body, sep[:]); err != nil {
		// Empty body (zero-length file) or read error: nothing to write.
		return bytes.NewReader(nil)
	}
	if sep[0] == '\n' {
		return body
	}
	return io.MultiReader(bytes.NewReader(sep[:]), body)
}

// OpenFileStream opens a stream to the target peer for file operations.
func (fh *FileHandler) OpenFileStream(ctx context.Context, targetPeerID string, header FileHeader) (network.Stream, error) {
	target, err := fh.node.PeerManager().ParsePeer(targetPeerID)
	if err != nil {
		return nil, fmt.Errorf("invalid peer ID: %w", err)
	}

	s, err := fh.node.Host().NewStream(ctx, target, fileProtocolID(fh.node))
	if err != nil {
		return nil, fmt.Errorf("failed to open file stream: %w", err)
	}

	// Send header
	encoder := json.NewEncoder(s)
	if err := encoder.Encode(header); err != nil {
		s.Close()
		return nil, fmt.Errorf("failed to encode file header: %w", err)
	}

	return s, nil
}
