# Living off Trusted Sites (LoTS)

Relay C2 through legitimate SaaS/cloud sites as a **Priority-4 degradation fallback** — never the primary transport. When the mesh and polling are both blocked, an operator can drive an agent through traffic that looks like ordinary Dropbox / S3 / Slack / Sheets / Notion / MS-Graph usage.

## Backend interface (`pkg/lots/transport.go`)

```go
type Backend interface {
    Name() string
    Post(ctx, content string) error
    Read(ctx) ([]string, error)
}
```

Backends deal only in **opaque text**; encryption + marker framing live in `Channel`, so a backend never sees plaintext.

**Markers are always PSK-derived** (`keyderiv.Marker`, label `"lots-marker"`) — there is **deliberately no static-marker fallback** (a fixed `[rd]`/`[/rd]` literal would be a cross-deployment IOC). A channel built **without a PSK is disabled** (`Enabled() == false`) and refuses Send/Recv.

## Providers

| Provider | API surface | Why it blends |
|---|---|---|
| **Dropbox** (`dropbox.go`) | `/2/files/upload`, `/2/files/list_folder`, `/2/files/download`; folder default `/rd` | Dropbox Business traffic is normal in enterprises |
| **S3 / S3-compatible** (`s3.go`) | **real AWS SigV4**, path-style `endpoint/bucket/key`, `ListObjectsV2` + GET/PUT; prefix default `rd/` | cloud-native ubiquity; S3-compatible endpoints (Spaces/B2/MinIO) diversify off AWS |
| **Slack / Sheets / Notion / MS-Graph** | `slack.go`, `sheets.go`, `notion.go`, `msgraph.go` | SaaS collaboration traffic |

## Wiring

- **Rascal flags:** `--lots-slack`, `--lots-sheets`, `--lots-notion`, `--lots-msgraph`, `--lots-dropbox <FOLDER>`, `--lots-s3 <region/bucket[/prefix]>`. Token from **`$LOTS_TOKEN` only, never argv**; if empty → warn + LoTS disabled. S3 creds = `$LOTS_TOKEN` as `ACCESS_KEY:SECRET_KEY`.
- **Controller:** `lots send|recv <backend> <resource> …`. Both `$MESH_PSK` and `$LOTS_TOKEN` come from env — never argv, audit log, or web body.

## Two Teams channels, and they are not the same thing

Microsoft Teams appears **twice** in this framework, and conflating the two is
the easiest mistake to make here. They share a vendor and nothing else — not the
endpoint, not the direction, not the authority model, not the build tag, not the
paired detection:

| | **Teams-log covert channel** (`pkg/teamsc2`) | **Gjallarhorn relay transport** (`pkg/rlymesh`) |
|---|---|---|
| what Teams provides | a **chat message store**, read from the local log | a **TURN relay** (RFC 8656) that forwards packets |
| what rides it | one AES-GCM-sealed **command** | the **whole mesh** — libp2p, Noise, yamux, every stream protocol |
| endpoint | `graph.microsoft.com` (operator side) + the local log file | `teams.microsoft.com` (credentials) + `worldaz.relay.teams.microsoft.com:443` (TURN) |
| credentials | an operator-provisioned Graph token (`$LOTS_TOKEN`) | **anonymous visitor token, no account at all** |
| direction | **inbound only** — results return over the mesh | **bidirectional** |
| build tag | none — in every build | **`relayalt`**, off by default |
| agent network traffic on receive | **zero** | a sustained TLS session to the relay |
| paired detection | `teams_log_reader.yml`, `macos_teams_log_reader.yml` | `teams_relay_credential_fetch.yml`, `teams_relay_sibling_process.yml`, `yara/rly_artefact.yar` |

They do meet in exactly one place, and it is worth knowing about: the relay
transport's **signaling** (how two peers tell each other their relayed
addresses) can ride either of these channels — `-rly-signal site` uses a LoTS
backend, `-rly-signal log` uses the Teams-log reader above. That is the
rendezvous only, never the mesh traffic, and `log` is inbound-only there for the
same reason it is inbound-only here.

See [Transport and Networking ▸ Gjallarhorn](Transport-and-Networking.md#gjallarhorn-relay-transport)
for the relay transport and its honest costs — it is a **published, signatured**
technique and the page says so before it says anything else.

## Teams-log covert channel (`pkg/teamsc2`)

A **distinct** trusted-site channel — *not* one of the `Backend`-interface relays above. Modelled on ConvoC2: the operator injects an AES-GCM-sealed command into a bound Microsoft Teams chat (as an invisible span via Graph); the rascal reads it by **tailing Teams' own local message log**, so the **receive side sends zero inbound network traffic**. Results return over the **mesh** (embedding the operator + command IDs), never back through Teams.

- **Trust model:** command authenticity is **PSK-derived AES-256-GCM, not the operator Ed25519 signature** used for ordinary mesh commands (same model as LoTS).
- **Controller:** `teams setup` (bind peer→chat) → `teams inject` (covert) / `teams msg` / `teams read`. **Rascal:** `-teams-poll <dur>` (0 = disabled). See [Command Reference](Command-Reference.md) and [Rascal Agent](Rascal-Agent.md).
- **Reader is cross-platform** (mac-7): Windows (`%LOCALAPPDATA%`/`%APPDATA%`), macOS (`~/Library/Application Support/Microsoft/Teams` + the New-Teams Group Container), best-effort Linux (`~/.config`); it **self-disables** where no Teams log is present.
- **Rest-gaps:** only `inject`'s *receive* path is covert — `msg`/`read` are ordinary operator→`graph.microsoft.com` calls (not covert); the injection itself is a normal Teams chat message at the network layer; the New-Teams-macOS cached-HTML filename and the Linux paths are best-effort globs that fail quiet if the layout differs; `--user` on a live tenant is a documented rest-gap. Paired detection: `detection/sigma/teams_log_reader.yml` + `macos_teams_log_reader.yml`. **Authorized lab only.**

## Rest-gaps (honest)

- **No OAuth flow / no token refresh** — the operator provisions the token.
- **First listing page only** — no Dropbox cursor / `list_folder/continue`; no S3 continuation-token following.
- **Read objects are not deleted** — dedup is handled by the Channel/Beacon layer, at the cost of folder/bucket growth.
- **S3 path-style only** (AWS is deprecating path-style for some regions).
- Classic *foreign-SNI* domain-fronting is **not** bypassed — `CDNFront` (SNI=edge, Host=backend) works only against an operator-controlled edge.

*Figure — CDN fronting: SNI=edge, Host=origin — egress sees only the CDN domain.*

```mermaid
sequenceDiagram
    participant R as Rascal (CDNFront)
    participant Edge as CDN Edge (EdgeHost)
    participant Origin as Operator Origin (FrontHost)

    Note over R: TLS SNI = EdgeHost (port stripped)<br/>HTTP Host header = FrontHost
    R->>Edge: uTLS ClientHello (Chrome 133), SNI=EdgeHost
    Note over Edge: Egress sees only the CDN domain
    Edge->>Origin: forwards by Host header
    Origin-->>Edge: response
    Edge-->>R: response (inside uTLS)
```

_Source: `pkg/lots/{transport,dropbox,s3,slack,sheets,notion,msgraph,cdn}.go`, `pkg/teamsc2/`, `rascal/main.go`, `controller/main.go`._
