package proxyfn

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"internal/sync-mesh/pkg/lots"
)

// This file holds the durable Store implementations for BackendDropSink and the
// env-driven selector the deployed egress-proxyfn uses to build one. Two stores:
//
//   disk — writes into a directory on the function's local filesystem. Fine for
//          the Codespaces backend (persistent per-codespace disk; the operator
//          fetches via gh) but EPHEMERAL on true serverless (AWS Lambda / Cloud
//          Run / Azure Functions scale instances down and lose local disk), so it
//          is only a sane default there for a quick smoke test.
//   s3   — writes to any SigV4 S3-compatible bucket the operator already controls
//          (real S3, GCS XML API, Azure Blob S3-compat, MinIO), decoupled from the
//          compute cloud. This is the durable choice for serverless deploys.
//
// Objects are timestamp-prefixed so repeated uploads of the same X-Drop-Name do not
// silently overwrite each other.

// stamp returns a sortable, collision-resistant filename prefix. Uses the wall
// clock down to nanoseconds (this runs in the deployed function, ordinary Go — not
// a workflow script — so time is available).
func stamp() string {
	return time.Now().UTC().Format("20060102T150405.000000000Z")
}

// DiskStore persists uploads under Dir (created on demand).
type DiskStore struct {
	Dir string
}

// NewDiskStore returns a disk-backed store rooted at dir (default os.TempDir()).
func NewDiskStore(dir string) *DiskStore {
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "drop")
	}
	return &DiskStore{Dir: dir}
}

func (d *DiskStore) Put(_ context.Context, name string, body io.Reader, _ int64) (string, error) {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir: %w", err)
	}
	// filepath.Base defends against traversal even though the handler already
	// flattened the name.
	fname := stamp() + "_" + filepath.Base(name)
	full := filepath.Join(d.Dir, fname)
	f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create: %w", err)
	}
	defer f.Close()
	if _, err := io.Copy(f, body); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	return full, nil
}

// S3Store persists uploads to an S3-compatible bucket via SigV4 (reusing the LoTS
// signer). SigV4 requires the full payload hash, so the body is buffered in memory
// before signing — bounded by the upload cap enforced client-side.
type S3Store struct {
	be *lots.S3Backend
}

// NewS3Store builds an S3-compatible store. prefix is an optional key prefix.
func NewS3Store(accessKey, secretKey, region, bucket, endpoint, prefix string) *S3Store {
	be := lots.NewS3Backend(accessKey, secretKey, region, bucket)
	be.Endpoint = endpoint
	// Default to a flat, non-attributable key prefix rather than the LoTS default.
	if prefix == "" {
		prefix = "drop/"
	} else if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	be.Prefix = prefix
	return &S3Store{be: be}
}

func (s *S3Store) Put(ctx context.Context, name string, body io.Reader, _ int64) (string, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("read body: %w", err)
	}
	return s.be.PutObject(ctx, stamp()+"_"+name, "application/octet-stream", data)
}

// StoreFromEnv builds the drop-sink Store the deployed function should use from the
// EGRESS_DROP_* environment baked at deploy time. It returns nil (and no error) when
// EGRESS_DROP_STORE is unset, so a non-drop-sink deploy is unaffected.
func StoreFromEnv() (Store, error) {
	switch strings.ToLower(os.Getenv("EGRESS_DROP_STORE")) {
	case "", "none":
		return nil, nil
	case "disk":
		return NewDiskStore(os.Getenv("EGRESS_DROP_DIR")), nil
	case "s3":
		bucket := os.Getenv("EGRESS_DROP_BUCKET")
		if bucket == "" {
			return nil, fmt.Errorf("drop-sink s3: EGRESS_DROP_BUCKET is required")
		}
		ak := os.Getenv("EGRESS_DROP_AK")
		sk := os.Getenv("EGRESS_DROP_SK")
		if ak == "" || sk == "" {
			// Fall back to the standard AWS credential env if the drop-specific
			// keys were not baked (e.g. an execution role provides them).
			ak = firstNonEmpty(ak, os.Getenv("AWS_ACCESS_KEY_ID"))
			sk = firstNonEmpty(sk, os.Getenv("AWS_SECRET_ACCESS_KEY"))
		}
		return NewS3Store(ak, sk, os.Getenv("EGRESS_DROP_REGION"), bucket,
			os.Getenv("EGRESS_DROP_ENDPOINT"), os.Getenv("EGRESS_DROP_PREFIX")), nil
	default:
		return nil, fmt.Errorf("drop-sink: unknown EGRESS_DROP_STORE %q", os.Getenv("EGRESS_DROP_STORE"))
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
