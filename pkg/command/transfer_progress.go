package command

import (
	"context"
	"encoding/json"
	"io"
	"time"
)

const transferProgressPrefix = "__transfer_progress__ "

type transferProgressPayload struct {
	Type             string  `json:"type"`
	Command          string  `json:"command"`
	Phase            string  `json:"phase"`
	NodeID           string  `json:"node_id,omitempty"`
	SourcePath       string  `json:"source_path,omitempty"`
	TargetPath       string  `json:"target_path,omitempty"`
	BytesTransferred int64   `json:"bytes_transferred"`
	BytesTotal       int64   `json:"bytes_total,omitempty"`
	RateBPS          float64 `json:"rate_bps"`
}

func emitTransferProgress(ctx context.Context, payload transferProgressPayload) {
	cb, ok := ctx.Value("progress_callback").(func(string))
	if !ok || cb == nil {
		return
	}
	if payload.Type == "" {
		payload.Type = "transfer"
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	cb(transferProgressPrefix + string(data))
}

func copyWithProgress(ctx context.Context, dst io.Writer, src io.Reader, emitInterval time.Duration, onProgress func(transferred int64, elapsed time.Duration), onFinal func(transferred int64, elapsed time.Duration)) (int64, error) {
	if emitInterval <= 0 {
		emitInterval = 250 * time.Millisecond
	}

	start := time.Now()
	lastEmit := start
	buf := make([]byte, 64*1024)
	var transferred int64

	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			w, writeErr := dst.Write(buf[:n])
			transferred += int64(w)
			if writeErr != nil {
				return transferred, writeErr
			}
			if w != n {
				return transferred, io.ErrShortWrite
			}

			now := time.Now()
			if now.Sub(lastEmit) >= emitInterval {
				onProgress(transferred, now.Sub(start))
				lastEmit = now
			}
		}

		if readErr == io.EOF {
			elapsed := time.Since(start)
			onFinal(transferred, elapsed)
			return transferred, nil
		}
		if readErr != nil {
			return transferred, readErr
		}
	}
}
