//go:build !windows

package harvest

import (
	"context"
	"fmt"
	"runtime"
)

// collectSecrets is the non-Windows stub for the SILPH SAM/LSA/DCC2 collector.
// Live hive/registry acquisition is Windows-only (it needs the Windows registry
// and SYSTEM-context backup opens); on other hosts we self-disable and say so
// rather than pretending. The pure-Go offline decryptors in samdecrypt.go remain
// available on every platform for hives captured elsewhere.
func collectSecrets(ctx context.Context, opt Options) ([]Finding, error) {
	return []Finding{{
		Collector: CollectorSecrets,
		Type:      "silph_unavailable",
		Detail: fmt.Sprintf(
			"SAM/LSA/DCC2 live extraction is Windows-only (host is %s). Offline decryption of captured SYSTEM/SAM/SECURITY hives is still available via the samdecrypt.go primitives.",
			runtime.GOOS),
	}}, nil
}
