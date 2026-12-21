# Web UI

`controller -graph` (or `graph on` in the REPL) serves a browser operator console alongside the terminal REPL. It is six single-file Go HTML templates in `static/*.gohtml` with inline CSS and JavaScript, backed by the controller HTTP API. The console uses the same authorized command surface as the REPL: `POST /api/exec` with `{id, command, timeout}`, where an empty `id` runs a global command, a peer id targets that peer, and `__controller__` targets the operator's filesystem.

![Operator Console — mesh topology and interactive terminal](../img/operator-console.png)

## Window dock

- Each floating card and panel has a `_` control beside its `×`. Minimising parks the window as a chip in a dock row under the command bar; clicking the chip restores it.
- 38 windows are registered in `DOCK_WINDOWS` (`static/graph.gohtml:11982-12025`): 32 floating cards, five slide-out panels (Queue, Operator Log, BlueCheck, Crackcoon, Runtime Morph) and Settings.
- The empty dock collapses via `#dock-strip:empty`.
- The sign-in overlay and the short-lived inspector overlays (traffic-pattern editor, flow/recon inspectors, urlscan) have no minimise control.
- Animation is a macOS-style scale effect. The genie effect is not implemented. `prefers-reduced-motion: reduce` skips to the end state.
- Minimised state persists under `raccden-dock.v1`. Unknown ids, wrong types, `null` and duplicates are dropped; corrupt JSON reads as nothing minimised.
- Restore re-opens each window through its own open function. A refusing opener, such as Crackcoon with its Settings toggle off, removes the chip and prints the reason to the console.
- Hidden windows use `.win-minimised` (`display:none !important`) without changing the window's own display mode.
- Tests: `static/dock_browser_test.go` drives the dock over CDP in headless Chrome and skips under `-short` or without a browser; `static/dock_structure_test.go` is the browser-free CI check.

## Pages

### Operator Console — `graph.gohtml` (`/`)

The console combines a live terminal/REPL with a D3 force-directed topology graph (radar sweep, zoom/fit, per-peer tabs). Header controls (`static/graph.gohtml:6889-6959`):

| Control | Contents |
|---|---|
| Queue | Asynchronous command queue |
| Log | Operator log |
| BlueCheck | Blue-team check panel |
| Morph | Runtime Morph |
| Chat | Operator chat |
| Loot | Captured loot |
| Commands | Command palette |
| Engagement ▾ | Shown with an active engagement: Planner, Threat Profile, Attack Flow, Pretext Designer, ATT&CK Matrix, Recon, Notepad, Report Writer |
| Tools ▾ | Grouped by Unified Kill Chain: BOF Designer, Evasion, Guided relay posture, Initial Access, Intel Feeds, Login Clone, Persistence, Teams Phishing, VersionChecker, AD Breaker, K8s Attack Paths, RaccoonRoute, RDP Viewer, Session Rider, SMB Browser, Topology, Browser Hooks, Files, Log Explorer, Traffic Bender |
| Crackcoon | Hidden until the detonation chamber is configured |
| Settings | Preferences and OpSec Posture tabs |

A sign-in overlay accepts an Ed25519 key or key file. Files and the Evasion Builder sit under Tools ▾.

![Engagement menu — Planner, Threat Profile, Attack Flow, ATT&CK Matrix, Recon, Notepad](../img/engagement-menu.png)

#### Terminal output

- All output paths call one dispatcher, `renderCommandOutput(cmdText, output, type)`: the live REPL, the node context menu and the asynchronous queue viewer. The dispatcher is pure. Side effects such as refreshing the peer list after `peers` or re-checking auth after `sign` stay in the live REPL.
- `info` renders as a key/value table with values coloured by type. `Elevated: true` is the only key-specific exception (red, bold).
- `env` colours variable names and dims separators inside `PATH`-style lists.
- Commands without a formatter fall back to shape-based colouring when output has at least three lines that nearly all look like `key: value`. Text is never rewritten, only wrapped. `pkg/command/info.go` marks `Elevated`, `BOFLoader`, `Profile`, `Caps` and `SelfSHA256` as load-bearing keys.
- The terminal REPL uses the same formatters (`controller/colorize.go`, honours `NO_COLOR`).
- `privesc` is highlighted line by line over its text form, not over `--json`. Severity bands are filled labels: critical, high and medium in red, orange and yellow; low and info outlined. The accent marks runnable findings and measured results; orange marks "NOT measured" and the manual-method arrow. Finding ids, paths, sha256 digests and `cap_*` names are lifted out of prose. Exploit results colour the frame but not the command's own output; a refusal is orange. Test: `static/privesc_render_test.go`.
- `privesc` shows the progress label "Enumerating escalation vectors…".

#### TAB completion

- Completes command names, subcommands, peer IDs, armory names and flags. Flags derive from the `args` metadata in the Commands card, so a newly registered command is completable without a second list.
- A flag already on the line is not offered again. An ambiguous prefix lists candidates with descriptions; a prefix matching nothing says so. With nothing more specific, TAB prints a usage hint: synopsis, parameters, types, descriptions and a `required` badge. The terminal equivalent is `<cmd> -h`.
- The subcommand table is package-level (`controller/complete_flags.go`), and a test fails if the browser and Go copies diverge. It covers `intercept`, `proxy`, `logtap`, `tunnel`, `bluecheck`/`bc`, `nxc`/`netexec`, `gopacket`/`gp` and `armory push|run|serve`.
- Limits: parameter values and positionals such as `<host>` are not completed.
- Tests: `static/completion_test.go`, `controller/complete_flags_test.go`.

#### Console features

- **Node context menu:** System Info, Processes, Environment, List Files, RDP Connect, VNC Connect, in-browser VNC Viewer and Attacks. RDP and VNC use WebSockets at `/ws/rdp` and `/ws/vnc`.
- **Command palette (`commandRegistry`):** 184 entries (`static/graph.gohtml:11072-11437`): 56 `busybof`, 51 `builtin`, 29 `module`, 24 `bof`, 11 `catalog`, 11 `helper`, 2 `framework`. Entry shape `{name, type, desc, args, alt?}`.
- **`ATTACK_TACTICS` menu:** calls `attackRun()`. Tactics are Discovery, Lateral Movement, Collection, Execution, Command and Control, Persistence. Leaf actions dispatch a command (`{cidr}`/`{ip}` substituted), an RDP/VNC session, a screen stream, a file-browser jump, a `vncbof`, or a paste-ready hint for credential-requiring operations (SSH, SMB, NTLM relay).
- **Loud commands:** `scan`, `relayscan`, `relay`, `deploy`, `persist`, `bootstage`, `dllhunt` and `rly` are flagged in `LOUD_COMMANDS` (`static/graph.gohtml:11932`).
- **Audit panel:** command entries are auto-tagged with ATT&CK technique badges from `pkg/attack` via the `audit.TechniqueMapper` hook, with a "TTPs only" filter. With an active `-engagement`, a report export control offers markdown, JSON and HTML. See [OpSec and the Honesty Contract](OpSec-and-Honesty-Contract.md#attck-ttp-tagging--the-coverage-tripwire).
- **JSON colouring:** one tokenizer, `rdJsonHTML`, and one palette class set are used wherever JSON is shown. Output is escaped before colouring. Any REPL output that `rdLooksLikeJSON()` recognises is coloured automatically.
- **Progress bar:** the walking raccoon marks waits with a known bound: Browser Hooks loot, Page Mirror fetches, Recon and VersionChecker long calls, Crackcoon upload and scans, and BlueCheck VirusTotal re-queries. It is labelled with the actual schedule and cleared on every exit path.
- **Topology marks:** a raccoon head is an IP-reachable peer (crowned if a signed-in operator), a world tree is an overlay-only peer, a red thicker edge has an operator at both ends, and a labelled hull is a cluster (`/24`, or `overlay` for peers with no IP). `docs/FEATURES.md` carries the table and limits.

![Topology — world trees for overlay-only peers, raccoon heads for IP peers, and a red operator-to-operator link](../img/topology-overlay.png)

- **Chat and presence:** a header Chat button with an unread badge opens operator-to-operator chat with a live presence roster. Backed by `/api/chat` (GET poll, POST send); chat bodies are group-sealed to the operator set. Signed-in operators are crowned in the topology. See [Multi-Operator](Multi-Operator.md).
- **Engagement sync:** Settings ▸ Engagement shows each peer operator's active engagement (peer, engagement, owner, version, class) with an in-sync or mismatch badge. `POST /api/engagement/adopt` joins a peer engagement. `GET /api/engagement` includes a `sync` key. See [Multi-Operator](Multi-Operator.md).

### Guided relay posture — `rly.gohtml` (`/rly`)

The browser half of the console's `rly step` sequence (Tools ▾ → **🦝 Guided relay posture**, also an embedded card). Four decisions in order — the peer, the signaling channel, the lifetime posture, the preset — each with the reason it matters rendered beside the control that makes it, then the launch flags and `kitgen` recipe the four answers amount to, with the lint the combination earns. Backed by `GET /api/rly/steps` and `POST /api/rly/plan` (`controller/rlysteps.go` + `controller/rlyplan.go`; one registration function owns the page and both endpoints).

- **It holds no prose of its own.** The four labels and reasons come from **one table in Go** (`controller/rlysteps.go`), which the terminal's `rly step` renders too; the three vocabularies come from `pkg/evasion`; the OpSec warnings beside the lifetime switch and the preset selector are **`pkg/evasion`'s own lint messages**, not a copy written for the page.
- **The warning sits inside the step it is about**, not in a footer. The relay path is a **published, signatured** technique and a persistent allocation held round the clock is the anomaly it is most likely to be caught by.
- **An unknown value is refused, never coerced.** `POST /api/rly/plan` answers **400** with `pkg/evasion`'s own refusal (the valid set and the reason), because a posture rendered from a value the rascal would reject at startup is flags that cannot launch.
- **Honesty:** nothing on the page is applied — no kit is built, no profile written, no running agent changed. The whole dispatch budget of this feature is **one read-only `info`**, and the page does not spend it: `rly step 1 <peerID>` in the console sends it to ask what transport the peer came up on (T1082/T1033, audited). The page therefore **cannot** tell you whether the peer you typed can carry the relay transport, and its own disclosure — fetched from the feed, not written in the template — says so.
- **The preset link** is the posture made portable: the pane offers a `/evasion#t=…` URL that opens the Evasion Builder with these four values already in the form, and `rly step`'s summary prints the same one from the same encoder (`controller/presetlink.go`). The payload rides the **URL fragment**, so it is not in the request line a server logs and not in a `Referer`, and the controller never resolves a link or stores one.

<!--PART2-->
