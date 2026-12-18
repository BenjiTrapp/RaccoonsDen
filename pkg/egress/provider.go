// Package egress is the operator-side attack-traffic egress rotator — a native
// re-implementation of the "spin up serverless reverse proxies in your own attack
// cloud and rotate outbound IPs through them" technique (cf. fireprox / tmt) for
// AWS, GCP and Azure.
//
// It runs on the OPERATOR's machine (controller / a standalone cmd), NOT on a
// rascal — it is the inverse of pkg/cloud (which harvests identity from INSIDE a
// landed cloud workload). It provisions short-lived serverless HTTP proxies across
// many regions of the operator's own attack-cloud account and exposes a local
// rotating proxy so pentest tools egress from the cloud's IP pool instead of the
// operator's own IP. This defeats single-IP blocking, per-IP rate limits, and
// naive geo-blocking.
//
// HONESTY / OPSEC scope (mirrored in RestGaps, help, and the wiki):
//   - All three major clouds PUBLISH their egress ranges, so a defender who blocks
//     the whole GCP/Azure serverless netblock defeats this. The win is anti-
//     single-IP, anti-rate-limit and geo-rotation — NOT cloud anonymity.
//   - Rotation granularity differs by provider: the AWS proxy-per-region backend
//     uses API Gateway, whose managed fleet rotates the source IP roughly per
//     request; GCP Cloud Run/Functions and Azure Consumption Functions instead draw
//     egress from PER-REGION pools and change IP on cold-start/instance churn, so on
//     those clouds diversity comes from deploying across many regions and rotating
//     regional endpoints.
//   - Provisioning leaves audit trails in the operator's OWN attack account
//     (Cloud Audit Logs / Azure Activity Log). Resources are tracked in a local
//     ledger so teardown is reliable; orphaned resources are surfaced, never hidden.
//   - The deployed proxy is protected by a per-deploy shared secret so it is not an
//     open relay for the world.
//
// This package is provider-agnostic: providers (aws.go, gcp.go, azure.go) satisfy
// Provider; the local rotating MITM proxy (proxy.go) and state ledger (ledger.go)
// are shared.
package egress

import (
	"context"
	"time"
)

// Backend selects how a deployed proxy chooses its forwarding target.
type Backend string

const (
	// BackendProxyPerRegion bakes a single target into each deployed proxy (the
	// fireprox model): every request to endpoint URL /<path> is forwarded to
	// <target>/<path>. Good for hammering one host from many IPs.
	BackendProxyPerRegion Backend = "proxy-per-region"

	// BackendJumpHost deploys a generic forward proxy that reads the intended
	// absolute target from a control header per request (the tmt jump-host model),
	// so one fleet serves arbitrary targets and the local MITM proxy can route any
	// tool's traffic through it.
	BackendJumpHost Backend = "jump-host"

	// BackendSOCKS5 is not a deployed HTTP proxy at all: the endpoint URL is a
	// LOCAL SOCKS5 listener (socks5://127.0.0.1:PORT) tunnelled over SSH into an
	// ephemeral cloud shell (GitHub Codespaces). The local rotating proxy dials the
	// real target through it, so the target sees the cloud shell's egress IP. No
	// resource is deployed target-side and no control header is used.
	BackendSOCKS5 Backend = "socks5"

	// BackendDropSink is the pwnlift-style exfil RECEIVER: instead of forwarding,
	// the deployed function STORES the request body (an on-target file uploaded by
	// the `exfil` command / httpdrop BOF) into durable object storage, gated by the
	// per-deploy X-Egress-Auth secret. It turns the same rotating serverless fleet
	// into a low-attribution exfil drop (T1041). The upload lands in the operator's
	// own S3-compatible bucket (decoupled from the compute cloud) or on the
	// function's local disk (Codespaces; operator fetches via gh).
	BackendDropSink Backend = "drop-sink"
)

// Valid reports whether b is a known backend.
func (b Backend) Valid() bool {
	return b == BackendProxyPerRegion || b == BackendJumpHost || b == BackendSOCKS5 || b == BackendDropSink
}

// DropStoreOpts configures where a drop-sink deposits received bodies. Kind ""
// or "disk" uses the function's local disk (ephemeral on serverless — fine for
// Codespaces where the operator fetches via gh, but lost on scale-down); "s3"
// uses any SigV4 S3-compatible bucket the OPERATOR already controls (real S3,
// GCS XML API, Azure Blob S3-compat, MinIO). The S3 creds are the operator's own
// attack-bucket keys; they are baked into the deployed function's environment
// (never argv), so treat them as burnable and scope them to that one bucket.
type DropStoreOpts struct {
	Kind      string // "s3" | "disk" (default disk)
	Bucket    string // s3 bucket
	Region    string // s3 region
	Endpoint  string // optional s3-compatible endpoint override
	Prefix    string // s3 key prefix / disk subdirectory
	AccessKey string // s3 access key (baked into fn env)
	SecretKey string // s3 secret key (baked into fn env — sensitive)
}

// Endpoint is one deployed cloud proxy. The ID must be sufficient for the owning
// provider to tear the resource down.
type Endpoint struct {
	ID       string    `json:"id"`       // provider resource identifier (for Destroy)
	Provider string    `json:"provider"` // "aws" | "gcp" | "azure"
	Region   string    `json:"region"`
	URL      string    `json:"url"`              // https invoke URL of the deployed proxy
	Backend  Backend   `json:"backend"`          //
	Target   string    `json:"target,omitempty"` // baked target (proxy-per-region only)
	Secret   string    `json:"secret,omitempty"` // per-deploy shared secret (X-Egress-Auth)
	Created  time.Time `json:"created"`
}

// DeployOpts drive a provider Deploy call.
type DeployOpts struct {
	Backend   Backend       // required
	Regions   []string      // one deployed proxy per region
	Target    string        // required for BackendProxyPerRegion; ignored for jump-host
	Prefix    string        // resource name prefix (default "rd-egress")
	Secret    string        // shared secret baked into the proxy; generated if empty
	DropStore DropStoreOpts // required for BackendDropSink; ignored otherwise
}

// dropStoreEnv renders the drop-store configuration as the environment variables
// the deployed egress-proxyfn reads at startup (see cmd/egress-proxyfn). Providers
// merge this into the function's baked env when Backend == BackendDropSink. The S3
// secret key is included here and is therefore baked into the function environment
// (never argv); it is the operator's own attack-bucket key — treat it as burnable.
func (o DropStoreOpts) env() map[string]string {
	m := map[string]string{}
	kind := o.Kind
	if kind == "" {
		kind = "disk"
	}
	m["EGRESS_DROP_STORE"] = kind
	if o.Prefix != "" {
		m["EGRESS_DROP_PREFIX"] = o.Prefix
	}
	if kind == "s3" {
		m["EGRESS_DROP_BUCKET"] = o.Bucket
		m["EGRESS_DROP_REGION"] = o.Region
		if o.Endpoint != "" {
			m["EGRESS_DROP_ENDPOINT"] = o.Endpoint
		}
		if o.AccessKey != "" {
			m["EGRESS_DROP_AK"] = o.AccessKey
		}
		if o.SecretKey != "" {
			m["EGRESS_DROP_SK"] = o.SecretKey
		}
	}
	return m
}

// Provider provisions and tears down cloud egress proxies for one cloud.
type Provider interface {
	// Name is the short provider id ("aws" | "gcp" | "azure").
	Name() string
	// Regions lists the regions this provider can currently deploy proxies to.
	Regions(ctx context.Context) ([]string, error)
	// Deploy provisions one proxy per requested region and returns their endpoints.
	// Partial success is possible: the returned endpoints are whatever came up, and
	// a non-nil error describes what did not (callers should still ledger + tear
	// down the successful ones).
	Deploy(ctx context.Context, opts DeployOpts) ([]Endpoint, error)
	// Destroy tears down the resources behind the given endpoint IDs. It is
	// idempotent: an already-gone resource is not an error.
	Destroy(ctx context.Context, ids []string) error
	// List queries the cloud for proxies this tool deployed (best-effort; the local
	// ledger is authoritative for teardown).
	List(ctx context.Context) ([]Endpoint, error)
}

// RestGaps returns the honest limitations of the egress rotator, for surfacing in
// command output / help / the wiki (the honesty contract).
func RestGaps() []string {
	return []string{
		"Cloud egress ranges are PUBLISHED (AWS ip-ranges.json, GCP cloud.json, Azure ServiceTags) — blocking the whole serverless netblock defeats this; the win is anti-single-IP / anti-rate-limit / geo-rotation, not cloud anonymity.",
		"Rotation granularity differs: AWS proxy-per-region uses API Gateway's managed fleet (roughly per-request source-IP rotation); GCP/Azure draw from per-region pools + cold-start churn, so on those clouds diversity requires deploying across many regions.",
		"JA3/TLS mimicry (uTLS) applies to the local→cloud hop; the target-facing TLS is originated by the cloud runtime unless the deployed proxy itself does uTLS (not yet).",
		"Provisioning + each proxied request is logged in the operator's own attack-cloud audit trail (AWS CloudTrail / GCP Cloud Audit Logs / Azure Activity Log).",
		"API Gateway / Consumption-Flex Functions / Cloud Run have per-request/response size + timeout limits; very large bodies or long-poll/streaming targets may be truncated or time out.",
		"Teardown relies on the local ledger; a lost ledger can orphan billable resources (List is best-effort recovery).",
		"The AWS jump-host backend runs the egress-proxyfn container as a Lambda behind a Function URL, so the image MUST embed the AWS Lambda Web Adapter to speak the Runtime API; it also creates a per-function IAM execution role (with AWSLambdaBasicExecutionRole) unless --role-arn is supplied, and only tears down roles it created. AWS proxy-per-region (API Gateway) needs no container, no adapter and no IAM role.",
		"Provisioning uses each cloud's REST control plane and requires operator prerequisites (AWS: static/STS credentials via -env; jump-host also needs a Lambda-runtime egress-proxyfn ECR image (--image). GCP: a prebuilt egress-proxyfn container image + run.googleapis.com enabled. Azure: an AAD app with Contributor on the target subscription). The deploy paths are verified by offline unit tests against faked control-plane responses; end-to-end provisioning is exercised only in a live lab account.",
		"Codespaces backend: the endpoint is a LOCAL SOCKS5 tunnel (ssh -D) into an ephemeral GitHub Codespace, so the target sees GitHub's Codespaces egress IP — but GitHub PUBLISHES those ranges and can flag/kill abusive codespaces, and billable compute minutes accrue while a codespace is up (destroy them when done).",
		"Codespaces tunnels are process-scoped: a controller restart drops the local SSH tunnel (the ledger still tracks the codespace name for teardown, but the live socks5:// address is lost until redeploy); `list` therefore shows codespaces with an empty URL.",
		"The Codespaces backend needs the gh CLI on PATH (it provisions the codespace SSH key) plus a PAT with 'codespace' scope; the GitHub REST paths are verified by offline unit tests against a faked API, but the live SSH tunnel is not exercised in CI.",
		"drop-sink (exfil receiver) is a Lambda/Cloud Run/Container-App backend, NOT API Gateway — it needs the egress-proxyfn container image (--image on AWS/Azure, prebuilt image on GCP), same as jump-host. AWS proxy-per-region cannot host a drop-sink.",
		"drop-sink disk store is EPHEMERAL on true serverless (instances scale to zero and lose local disk) — only durable on the Codespaces-style persistent host; use --drop-store s3 (any SigV4-compatible bucket the operator controls) for a durable drop. The S3 secret key is baked into the deployed function's environment (operator's own attack-bucket key — scope it tightly and treat it as burnable).",
		"drop-sink stores request bodies verbatim; the `exfil` command / httpdrop BOF seal with the engagement PSK by default so objects are ciphertext at rest, but a --raw upload lands in cleartext. Object size is bounded by the client's in-memory cap and the serverless request-size/timeout limits.",
		"drop-sink List() best-effort labels container backends as jump-host (it does not fetch per-function env to distinguish the mode); the local ledger records the true drop-sink backend and is authoritative for teardown.",
	}
}
