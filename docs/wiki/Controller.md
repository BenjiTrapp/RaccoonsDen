# Controller (Operator Console)

`controller` is the operator's console. It never touches the P2P network directly — it drives a **local `rascal` on the same host** over platform IPC (`pkg/ipc`), and that rascal is your mesh ingress. Compromising a remote implant never reveals the operator.

## Launching

```
controller                 # REPL against your local rascal
controller -graph          # also start the web console
controller -mcp            # run as an MCP stdio server (AI-agent integration)
```

If no local rascal is running, the controller prints `No running rascal found` and exits. Launch flags: `-mcp`, `-key-file <path>`, `-audit <path>`, `-engagement <name>`, `-graph` (see [Command Reference](Command-Reference.md#controller-launch-flags)).

## The REPL

- TAB-completion + history (`peterh/liner`), with a plain-stdin fallback REPL.
  **This did not actually work before the completion pass** — see *The prompt that disabled the whole line editor* below.
- Prompt shows `[N peers]>` normally, or `[<peerID>]>` when a peer is selected.
- Completion set switches between global and peer commands based on selection.
- `use <peerID>` selects a target; input is then forwarded as a **signed mesh command**. `back` deselects. `bf-*` commands auto-dispatch as `busybof`.

### TAB completion

Both REPLs complete the same four things, and a trailing space means *"I am done with that word, show me the next one"*:

| You type | TAB gives you |
|---|---|
| `win`<kbd>TAB</kbd> | the command name — `winrm ` |
| `socks `<kbd>TAB</kbd> | its subcommands — `start`, `stop`, `status` |
| `winrm h u p --ht`<kbd>TAB</kbd> | the flag — `--https ` |
| `winrm h u p --`<kbd>TAB</kbd> | every flag it takes (terminal cycles; web lists them with descriptions) |
| `use 12D3`<kbd>TAB</kbd> | matching peer IDs |
| `armory info `<kbd>TAB</kbd> | BOF names from the armory index |
| `winrm `<kbd>TAB</kbd> (web console) | a usage hint: synopsis, each parameter, and which are required |

**Flags are not a separate list.** The terminal derives them from the per-command help in `controller/cmdhelp.go`, and the web console from `commandRegistry` in `static/graph.gohtml` — the same metadata that `winrm -h` and the ⌘ Commands card already render. A newly documented flag is completable immediately, and there is no second table to drift.

A flag already on the line is not offered again.

#### The prompt that disabled the whole line editor

Worth stating plainly, because it invalidates what this page used to claim: **the terminal
REPL had no TAB completion, no history and no arrow keys at all.** Not a narrow gap — the
`liner` dependency and every line of `complete()` were dead code in practice.

`liner.PromptWithSuggestion` scans the prompt for `unicode.C` and returns `ErrInvalidPrompt`
if it finds one. An ANSI escape starts with ESC — U+001B, category `Cc`. The REPL prompt is
coloured (`[4 peers]>` with grey brackets and a green count), so liner refused it on the
**first** call; the probe in `runREPL()` read that error as *"no console handle"* and dropped
to `runFallbackREPL()`, which has none of those features. The only visible symptom was a
one-line `(using basic input mode)` notice that looked like an environment quirk.

The fix is `getPromptPlain()` — `stripANSI(getPrompt())` — for the two `liner.Prompt` calls.
**Honest cost: the liner prompt is monochrome.** liner has no bracketed-escape form (the
readline `\001…\002` trick uses control characters too, which it rejects for the same
reason), and printing the colour separately while passing an empty prompt breaks liner's
cursor arithmetic on every redraw. Completion, history and arrow keys are worth more than a
coloured prompt. The fallback REPL prints its own prompt and keeps the colour.

A test (`TestLinerPromptHasNoControlCharacters`) now fails if a control character returns to
the prompt, because the failure mode is silent.

> **If you are driving the REPL from a script,** give the pty a real size. liner also bails
> to its unsupported path when `columns < len(prompt)+10`, and an unsized pty reports `0` —
> which looks exactly like "TAB is broken". In `expect`:
> `stty rows 45 columns 150 < $spawn_out(slave,name)`.

**Limits, stated plainly:**

- A command with **no** help entry (`controller/cmdhelp.go`) gets **no** flag completion in the terminal. 48 of them have one; writing it is mandatory for a new command anyway, so the gap is visible rather than silent.
- **Values** are not completed. `--shell `<kbd>TAB</kbd> will not offer `cmd|powershell`; the help documents the choices but not machine-readably. Positionals like `<host>` are likewise not completable — there is nothing to complete them from.
- The terminal **cycles** through candidates (`liner`'s default) instead of printing them. For a flag-heavy command such as `ldap`, `<cmd> -h` is the faster way to see all of them at once. The web console prints the list with each flag's description.
- The usage hint on <kbd>TAB</kbd> exists in the **web console only**; `liner`'s completer can return replacement lines but cannot print. In the terminal, `<cmd> -h` is the equivalent and shows more.

## Signing in

`sign <privkey>` / `sign -path <file>` loads an Ed25519 operator private key into the local rascal (or set `$APP_SYNC_KEY`). Commands to peers are signature-verified; unsigned commands are rejected fail-closed. The controller also resolves an operator signing key at startup to sign pushed BOFs. There is deliberately **no `--key` flag** — argv leaks to `ps`.

## Multiplayer

Inherently multi-operator: each operator runs their own controller+rascal and joins the same `--psk` mesh. Any node can be an ingress; authorization is per-operator Ed25519 signing rather than a central server. There is no shared session/lock; `notes` annotations are local to each controller.

## Audit logging

`-audit <path>` (default `raccoons-den/audit.jsonl` in the user config dir) records **options and targets only — never secrets or harvested material**. `-engagement <name>` routes the audit log into an engagement's isolated directory. See [Evasion and Kit Generation](Evasion-and-Kit-Generation.md) for engagements.

## Web console

`graph on` (or `-graph`) starts the web UI on loopback: the main operator console (live REPL + D3 force-directed topology graph, with docked cards for BOF Designer, Evasion Builder, Initial Access, Persistence, Loot, BlueCheck, Log Explorer and more), plus the separate pages `/topology`, `/files`, `/smb`, `/evasion`, `/rider`, `/rly`, `/rdpview`, `/tools/raccshells` and `/tools/raccdrop`. The same authorized command surface is reachable through the HTTP API (`POST /api/exec`). See [Web UI](Web-UI.md) and the [HTTP API list](Command-Reference.md#http-api-web-console-backend).

## MCP mode

`-mcp` runs the controller as a Model Context Protocol stdio server so an AI agent can drive the mesh through the same authorized command surface.

## IPC to the local rascal

The controller drives a local rascal over platform IPC — the controller process turns CLI input into a command that flows through the IPC client, across the socket, into the rascal's command handler and protocol layer, and finally onto the libp2p node.

*Figure — Controller → IPC → rascal component pipeline (CLI to libp2p).*

```mermaid
graph LR
    subgraph "Controller Process"
        cli[CLI Input] --> ipc_client[IPC Client]
    end

    subgraph IPC Transport
        ipc_client -->|JSON + newline| socket
        socket -->|JSON + newline| ipc_client
    end

    subgraph "Rascal Process"
        socket --> ipc_server[IPC Server]
        ipc_server --> handler[Command Handler]
        handler --> proto[Protocol Layer]
        proto --> p2p[libp2p Node]
    end

    socket -.->|"Unix: /tmp/.dbus-session-bus<br/>Windows: named pipe (mojo.*)"| socket

    style cli fill:#2d6a4f,color:#fff
    style p2p fill:#1b4332,color:#fff
```

The IPC transport is platform-specific: a Unix domain socket on Unix/macOS, a named pipe on Windows whose name mimics Chromium Mojo IPC so it blends with legitimate Chrome traffic.

*Figure — IPC transport: Unix domain socket vs Windows named pipe (Mojo camouflage).*

```mermaid
graph LR
    subgraph "Unix / macOS"
        unix_ctrl["Controller"] -->|"Unix Domain Socket"| unix_sock["/tmp/.dbus-session-bus"]
        unix_sock --> unix_rascal["Rascal"]
    end

    subgraph "Windows"
        win_ctrl["Controller"] -->|"Named Pipe"| win_pipe["#92;#92;.#92;pipe#92;mojo.8524.3120.*"]
        win_pipe --> win_rascal["Rascal"]
        note_win["Pipe name mimics Chromium Mojo IPC<br/>to blend with legitimate Chrome traffic"]
    end

    style unix_sock fill:#2d6a4f,color:#fff
    style win_pipe fill:#4a1942,color:#fff
```

Three message patterns flow over the JSON-over-newline IPC protocol: synchronous request/response for local commands, async responses correlated by `CmdID` for P2P command results, and one-way event notifications for peer connect/disconnect.

*Figure — The three IPC message patterns: sync, async CmdID-correlated, and events.*

```mermaid
sequenceDiagram
    participant C as Controller
    participant R as Rascal

    Note over C,R: 1. Synchronous Request/Response

    C->>R: {"cmd":"peers","args":[]}
    R-->>C: {"response":"[12D3KooW...]"}

    Note over C,R: 2. Async Command + Correlated Response

    C->>R: {"cmd":"send","args":["12D3KooW...","whoami"]}
    R-->>C: {"response":"cmd-id-12345"}
    Note over R: Rascal sends command via P2P mesh<br/>Waits for response from target

    R-->>C: {"response":"root","cmd_id":"cmd-id-12345","async":true}
    Note over C: WaitAsync(cmdID, timeout)<br/>Matches response by CmdID

    Note over C,R: 3. Event Notification

    R-->>C: {"event":"peer_connected","data":"12D3KooW...","async":true}
    R-->>C: {"event":"peer_disconnected","data":"12D3KooW...","async":true}
```

_Source: `controller/main.go`, `controller/cmdhelp.go`._
