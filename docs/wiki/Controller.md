# Controller (Operator Console)

`controller` is the operator console. It does not join the P2P network itself: it drives a local `rascal` on the same host over platform IPC (`pkg/ipc`), and that rascal is the mesh ingress. A compromised remote implant never reveals the operator.

## Launching

```
controller                 # REPL against your local rascal
controller -graph          # also start the web console
controller -mcp            # run as an MCP stdio server (AI-agent integration)
```

If no local rascal is running, the controller prints `No running rascal found` and exits. Launch flags: `-mcp`, `-key-file <path>`, `-audit <path>`, `-engagement <name>`, `-graph` (see [Command Reference](Command-Reference.md#controller-launch-flags)).

## The REPL

- TAB completion and history (`peterh/liner`); a plain-stdin fallback REPL serves environments without a console handle.
- Prompt shows `[N peers]>`, or `[<peerID>]>` when a peer is selected.
- The completion set switches between global and peer commands with the selection.
- `use <peerID>` selects a target; input is then forwarded as a signed mesh command. `back` deselects. `bf-*` commands auto-dispatch as `busybof`.

### TAB completion

| Input | Completes |
|---|---|
| `win`<kbd>TAB</kbd> | command name — `winrm ` |
| `socks `<kbd>TAB</kbd> | subcommands — `start`, `stop`, `status` |
| `winrm h u p --ht`<kbd>TAB</kbd> | flag — `--https ` |
| `winrm h u p --`<kbd>TAB</kbd> | all flags (terminal cycles; web lists them with descriptions) |
| `use 12D3`<kbd>TAB</kbd> | matching peer IDs |
| `armory info `<kbd>TAB</kbd> | BOF names from the armory index |
| `winrm `<kbd>TAB</kbd> (web) | usage hint: synopsis, parameters, required ones |

A trailing space means the word is finished and the next one is offered. Flags are derived from `controller/cmdhelp.go` (terminal) and `commandRegistry` in `static/graph.gohtml` (web) — the same metadata `winrm -h` and the Commands card render, so a documented flag is completable immediately. A flag already on the line is not offered again.

The liner prompt must contain no control characters: `liner.PromptWithSuggestion` rejects any prompt containing one (an ANSI colour escape triggers `ErrInvalidPrompt`), and the controller then falls back to the basic REPL. `getPromptPlain()` strips ANSI before the two liner calls, so the liner prompt is monochrome; the fallback REPL prints its own coloured prompt. `TestLinerPromptHasNoControlCharacters` guards the regression.

When driving the REPL from a script, give the pty a real size: liner also bails when `columns < len(prompt)+10`, and an unsized pty reports `0`. In `expect`: `stty rows 45 columns 150 < $spawn_out(slave,name)`.

Limits:

- A command with no help entry in `controller/cmdhelp.go` gets no flag completion in the terminal. 48 commands have one.
- Values are not completed (`--shell `<kbd>TAB</kbd> does not offer `cmd|powershell`); positionals such as `<host>` are not completable.
- The terminal cycles candidates instead of listing them; `<cmd> -h` is faster for flag-heavy commands. The web console lists each flag with its description.
- The TAB usage hint exists in the web console only; in the terminal, `<cmd> -h` is the equivalent.

## Signing in

`sign <privkey>` / `sign -path <file>` loads an Ed25519 operator private key into the local rascal, or set `$APP_SYNC_KEY`. Commands to peers are signature-verified; unsigned commands are rejected fail-closed. The controller also resolves an operator signing key at startup to sign pushed BOFs. There is no `--key` flag: argv is visible in `ps`.

## Multiplayer

Each operator runs their own controller and rascal and joins the same `--psk` mesh. Any node can be an ingress; authorization is per-operator Ed25519 signing, not a central server. There is no shared session or lock; `notes` annotations are local to each controller.

## Audit logging

`-audit <path>` (default `raccoons-den/audit.jsonl` in the user config dir) records options and targets only, never secrets or harvested material. `-engagement <name>` routes the audit log into an engagement's isolated directory. See [Evasion and Kit Generation](Evasion-and-Kit-Generation.md).

## Web console

`graph on` (or `-graph`) starts the web UI on loopback: the operator console (live REPL, D3 force-directed topology graph, and cards for BOF Designer, Evasion Builder, Initial Access, Persistence, Loot, BlueCheck, Log Explorer and others), plus `/topology`, `/files`, `/smb`, `/evasion`, `/rider`, `/rly`, `/rdpview`, `/tools/raccshells` and `/tools/raccdrop`. The same authorized command surface is reachable over HTTP (`POST /api/exec`). See [Web UI](Web-UI.md) and the [HTTP API list](Command-Reference.md#http-api-web-console-backend).

## MCP mode

`-mcp` runs the controller as a Model Context Protocol stdio server, exposing the same authorized command surface to an AI agent.

## IPC to the local rascal

CLI input becomes a command that flows through the IPC client, the socket, the rascal's command handler and protocol layer, and onto the libp2p node.

```mermaid
graph LR
    subgraph "Controller Process"
        cli[CLI Input] --> ipc_client[IPC Client]
    end
    subgraph "Rascal Process"
        ipc_server[IPC Server] --> handler[Command Handler]
        handler --> proto[Protocol Layer]
        proto --> p2p[libp2p Node]
    end
    ipc_client -->|JSON + newline| ipc_server
```

The transport is a Unix domain socket on Unix/macOS (`/tmp/.dbus-session-bus`) and a named pipe on Windows whose name mimics Chromium Mojo IPC (`\\.\pipe\mojo.*`), so it blends with legitimate Chrome traffic.

Three message patterns share the JSON-over-newline protocol:

| Pattern | Request | Response |
|---|---|---|
| Synchronous | `{"cmd":"peers","args":[]}` | `{"response":"[12D3KooW...]"}` |
| Async, `CmdID`-correlated | `{"cmd":"send","args":["12D3KooW...","whoami"]}` | `{"response":"cmd-id-12345"}`, later `{"response":"root","cmd_id":"cmd-id-12345","async":true}` |
| Event | — | `{"event":"peer_connected","data":"12D3KooW...","async":true}` |

Async responses are matched by `WaitAsync(cmdID, timeout)`; events cover peer connect/disconnect.

_Source: `controller/main.go`, `controller/cmdhelp.go`._
