package command

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestCopyWithProgress_FullCopy(t *testing.T) {
	src := strings.NewReader("hello world")
	var dst bytes.Buffer

	progressCalled := false
	finalCalled := false

	n, err := copyWithProgress(
		context.Background(),
		&dst,
		src,
		time.Hour,
		func(transferred int64, elapsed time.Duration) {
			progressCalled = true
		},
		func(transferred int64, elapsed time.Duration) {
			finalCalled = true
			if transferred != 11 {
				t.Errorf("final transferred = %d, want 11", transferred)
			}
		},
	)

	if err != nil {
		t.Fatalf("copyWithProgress error: %v", err)
	}
	if n != 11 {
		t.Errorf("returned bytes = %d, want 11", n)
	}
	if dst.String() != "hello world" {
		t.Errorf("dst = %q, want %q", dst.String(), "hello world")
	}
	if !finalCalled {
		t.Error("onFinal should be called")
	}
	// Progress may not be called for small data with large interval
	_ = progressCalled
}

func TestCopyWithProgress_EmptySource(t *testing.T) {
	src := strings.NewReader("")
	var dst bytes.Buffer

	finalCalled := false
	n, err := copyWithProgress(
		context.Background(),
		&dst,
		src,
		time.Millisecond,
		func(int64, time.Duration) {},
		func(transferred int64, elapsed time.Duration) {
			finalCalled = true
			if transferred != 0 {
				t.Errorf("final transferred = %d, want 0", transferred)
			}
		},
	)

	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if n != 0 {
		t.Errorf("n = %d, want 0", n)
	}
	if !finalCalled {
		t.Error("onFinal should be called even for empty source")
	}
}

func TestCopyWithProgress_ProgressCallback(t *testing.T) {
	data := make([]byte, 256*1024) // 256KB
	for i := range data {
		data[i] = byte(i % 256)
	}
	src := bytes.NewReader(data)
	var dst bytes.Buffer

	var progressBytes []int64
	n, err := copyWithProgress(
		context.Background(),
		&dst,
		src,
		time.Nanosecond, // very short interval to ensure callback fires
		func(transferred int64, elapsed time.Duration) {
			progressBytes = append(progressBytes, transferred)
		},
		func(int64, time.Duration) {},
	)

	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("n = %d, want %d", n, len(data))
	}
	if !bytes.Equal(dst.Bytes(), data) {
		t.Error("dst content does not match source")
	}
}

func TestCopyWithProgress_DefaultInterval(t *testing.T) {
	src := strings.NewReader("test")
	var dst bytes.Buffer

	n, err := copyWithProgress(
		context.Background(),
		&dst,
		src,
		0, // should default to 250ms
		func(int64, time.Duration) {},
		func(int64, time.Duration) {},
	)

	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if n != 4 {
		t.Errorf("n = %d, want 4", n)
	}
}

type errReader struct {
	data []byte
	pos  int
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, r.err
	}
	return n, nil
}

func TestCopyWithProgress_ReadError(t *testing.T) {
	src := &errReader{data: []byte("partial"), err: io.ErrUnexpectedEOF}
	var dst bytes.Buffer

	_, err := copyWithProgress(
		context.Background(),
		&dst,
		src,
		time.Hour,
		func(int64, time.Duration) {},
		func(int64, time.Duration) {},
	)

	if err != io.ErrUnexpectedEOF {
		t.Errorf("expected ErrUnexpectedEOF, got %v", err)
	}
}

func TestEmitTransferProgress_NoCallback(t *testing.T) {
	ctx := context.Background()
	// Should not panic when no callback is set
	emitTransferProgress(ctx, transferProgressPayload{Command: "upload"})
}

func TestEmitTransferProgress_WithCallback(t *testing.T) {
	var received string
	ctx := context.WithValue(context.Background(), "progress_callback", func(s string) {
		received = s
	})

	emitTransferProgress(ctx, transferProgressPayload{
		Command:          "upload",
		Phase:            "transferring",
		BytesTransferred: 1024,
	})

	if !strings.HasPrefix(received, transferProgressPrefix) {
		t.Errorf("received = %q, should start with prefix", received)
	}
	if !strings.Contains(received, "upload") {
		t.Error("received should contain command name")
	}
}

func TestEmitTransferProgress_DefaultType(t *testing.T) {
	var received string
	ctx := context.WithValue(context.Background(), "progress_callback", func(s string) {
		received = s
	})

	emitTransferProgress(ctx, transferProgressPayload{Command: "test"})

	if !strings.Contains(received, `"type":"transfer"`) {
		t.Errorf("should default type to 'transfer', got %q", received)
	}
}
