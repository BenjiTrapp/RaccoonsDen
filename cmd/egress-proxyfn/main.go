// Command egress-proxyfn is the deployable cloud proxy binary. The egress provider
// (pkg/egress) ships it to each region as a Cloud Run container or an Azure Functions
// custom handler; it forwards traffic per the pkg/egress/proxyfn contract.
//
// Configuration is entirely via environment (never argv — secrets stay off the
// process table):
//
//	EGRESS_MODE    proxy-per-region | jump-host | drop-sink (default jump-host)
//	EGRESS_TARGET  baked target URL               (required for proxy-per-region)
//	EGRESS_SECRET  shared secret for X-Egress-Auth (strongly recommended)
//
// drop-sink mode (exfil receiver) additionally reads (see proxyfn.StoreFromEnv):
//
//	EGRESS_DROP_STORE  disk | s3   (required in drop-sink mode)
//	EGRESS_DROP_DIR    disk directory (disk store)
//	EGRESS_DROP_BUCKET, EGRESS_DROP_REGION, EGRESS_DROP_ENDPOINT, EGRESS_DROP_PREFIX,
//	EGRESS_DROP_AK, EGRESS_DROP_SK   (s3 store; AK/SK fall back to AWS_* if unset)
//
// The listen port is taken from PORT (Cloud Run / GCP) or, failing that,
// FUNCTIONS_CUSTOMHANDLER_PORT (Azure Functions custom handler); default 8080.
package main

import (
	"log"
	"net/http"
	"os"

	"internal/sync-mesh/pkg/egress"
	"internal/sync-mesh/pkg/egress/proxyfn"
)

func main() {
	mode := egress.Backend(getenv("EGRESS_MODE", string(egress.BackendJumpHost)))
	if !mode.Valid() {
		log.Fatalf("egress-proxyfn: invalid EGRESS_MODE %q", mode)
	}
	cfg := proxyfn.Config{
		Mode:   mode,
		Target: os.Getenv("EGRESS_TARGET"),
		Secret: os.Getenv("EGRESS_SECRET"),
	}
	if mode == egress.BackendProxyPerRegion && cfg.Target == "" {
		log.Fatal("egress-proxyfn: EGRESS_TARGET required for proxy-per-region mode")
	}
	if mode == egress.BackendDropSink {
		store, err := proxyfn.StoreFromEnv()
		if err != nil {
			log.Fatalf("egress-proxyfn: drop-sink store: %v", err)
		}
		if store == nil {
			log.Fatal("egress-proxyfn: EGRESS_DROP_STORE required for drop-sink mode")
		}
		cfg.Store = store
	}

	addr := ":" + port()
	log.Printf("egress-proxyfn: mode=%s listening on %s", mode, addr)
	if err := http.ListenAndServe(addr, proxyfn.Handler(cfg)); err != nil {
		log.Fatalf("egress-proxyfn: %v", err)
	}
}

func port() string {
	if p := os.Getenv("PORT"); p != "" {
		return p
	}
	if p := os.Getenv("FUNCTIONS_CUSTOMHANDLER_PORT"); p != "" {
		return p
	}
	return "8080"
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
