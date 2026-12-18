package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"internal/sync-mesh/pkg/staging"
)

// cmdStage implements `kitgen stage upload|cleanup` — the operator side of the
// Mode-2 staged delivery flow (docs/archive/STAGED_PAYLOAD_BLUEPRINT_V5.md TEIL 1).
//
//	kitgen stage upload  --payload-url <URL> --key-url <URL> --payload <file>
//	kitgen stage cleanup --payload-url <URL> --key-url <URL>
//
// SECURITY: secrets are read from the environment, never from argv (argv is
// visible in ps / /proc/<pid>/cmdline / EDR telemetry):
//   - $MESH_PSK  — pre-shared key used to wrap the one-time content key (required)
//   - $LOTS_TOKEN — optional bearer token for the staging endpoint's Authorization
//
// Only the generic HTTPS channel is wired here (object URLs via GET/PUT/DELETE),
// which covers custom-https, raw gists, and S3/Spaces pre-signed or
// direct-object endpoints. LoTS-API-specific staging channels (lots-graph,
// lots-slack, …) are a documented follow-up (they need staging adapters over
// the pkg/lots backends).
func cmdStage() {
	args := os.Args[2:]
	if len(args) == 0 {
		printStageUsage()
		os.Exit(1)
	}
	action := args[0]

	var payloadURL, keyURL, payloadPath, channelKind string
	channelKind = "https"
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--payload-url":
			i++
			if i < len(rest) {
				payloadURL = rest[i]
			}
		case "--key-url":
			i++
			if i < len(rest) {
				keyURL = rest[i]
			}
		case "--payload":
			i++
			if i < len(rest) {
				payloadPath = rest[i]
			}
		case "--channel":
			i++
			if i < len(rest) {
				channelKind = rest[i]
			}
		case "--help", "-h":
			printStageUsage()
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", rest[i])
			printStageUsage()
			os.Exit(1)
		}
	}

	if channelKind != "https" {
		fmt.Fprintf(os.Stderr, "channel %q not yet supported by `kitgen stage` (only https).\n", channelKind)
		fmt.Fprintln(os.Stderr, "LoTS-API staging channels (lots-graph/lots-slack/…) are a documented follow-up.")
		os.Exit(1)
	}
	if payloadURL == "" || keyURL == "" {
		fmt.Fprintln(os.Stderr, "both --payload-url and --key-url are required")
		printStageUsage()
		os.Exit(1)
	}

	ch := &staging.HTTPSChannel{
		PayloadURL: payloadURL,
		KeyURL:     keyURL,
		Header:     stageAuthHeader(),
		Timeout:    2 * time.Minute,
	}
	ctx := context.Background()

	switch action {
	case "upload":
		psk := os.Getenv("MESH_PSK")
		if psk == "" {
			fmt.Fprintln(os.Stderr, "upload requires $MESH_PSK in the environment (never on argv)")
			os.Exit(1)
		}
		if payloadPath == "" {
			fmt.Fprintln(os.Stderr, "upload requires --payload <file>")
			os.Exit(1)
		}
		data, err := os.ReadFile(payloadPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read payload: %v\n", err)
			os.Exit(1)
		}
		peLen, keLen, err := stageUpload(ctx, ch, psk, data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "stage upload: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("staged %d-byte payload → %s (%d enc) + key → %s (%d enc)\n",
			len(data), payloadURL, peLen, keyURL, keLen)
		fmt.Println("one-time-use: the agent deletes the key after fetch; run `kitgen stage cleanup` to remove the payload afterwards.")

	case "cleanup":
		if err := ch.Cleanup(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "stage cleanup: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("staging artifacts removed")

	default:
		fmt.Fprintf(os.Stderr, "unknown stage action: %s\n", action)
		printStageUsage()
		os.Exit(1)
	}
}

// stageUpload seals payload under psk and uploads it via ch, returning the
// encrypted payload and key byte-lengths. Factored out for testability.
func stageUpload(ctx context.Context, ch staging.Channel, psk string, payload []byte) (payloadEncLen, keyEncLen int, err error) {
	pe, ke, err := staging.Seal(psk, payload)
	if err != nil {
		return 0, 0, err
	}
	if err := ch.Upload(ctx, pe, ke); err != nil {
		return 0, 0, err
	}
	return len(pe), len(ke), nil
}

// stageAuthHeader builds an optional Authorization header from $LOTS_TOKEN.
func stageAuthHeader() http.Header {
	tok := os.Getenv("LOTS_TOKEN")
	if tok == "" {
		return nil
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok)
	return h
}

func printStageUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen stage <upload|cleanup> [flags]")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  --payload-url <URL>  Object URL for the encrypted payload (GET/PUT/DELETE)  (required)")
	fmt.Println("  --key-url <URL>      Object URL for the wrapped one-time key                (required)")
	fmt.Println("  --payload <file>     upload only: the rascal binary to stage                (required)")
	fmt.Println("  --channel <kind>     Staging channel kind (only 'https' supported)          (default https)")
	fmt.Println()
	fmt.Println("Secrets come from the environment, never argv:")
	fmt.Println("  $MESH_PSK    PSK that wraps the one-time content key (required for upload)")
	fmt.Println("  $LOTS_TOKEN  optional bearer token for the staging endpoint")
	fmt.Println()
	fmt.Println("Example:")
	fmt.Println("  MESH_PSK=... kitgen stage upload \\")
	fmt.Println("    --payload-url https://example.com/o/p.enc --key-url https://example.com/o/k.enc \\")
	fmt.Println("    --payload rascal-linux-amd64")
	fmt.Println("  MESH_PSK=... kitgen stage cleanup --payload-url ... --key-url ...")
}
