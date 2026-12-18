# AD Breaker — the six tabs, against a live domain

Taken with `cmd/uishot` against the running demo mesh and the GOAD lab
(`sevenkingdoms.local`, DC01 `kingslanding`) over LDAPS through a four-hop
tunnel. Every number in them is measured; nothing is staged.

| | |
|---|---|
| `01-console.png` | the operator console: 11 nodes, 27 edges, 10 peers in `172.23.0.0/24` |
| `02-explorer.png` | GOAD's directory as a tree — Crownlands, Dorne, IronIslands, Riverlands, Stormlands, Vale, Westerlands |
| `03-hunt.png` | the `dcs` preset, with `UNCONSTRAINED DELEGATION` decoded from `userAccountControl` |
| `04-permissions.png` | 33 certificate templates, 33 descriptors read, 14 ESC classifications, **0 critical** |
| `05-posture.png` | 7 checks and the intra-forest trust to `north.sevenkingdoms.local` |
| `06-segments.png` | the segment map and its graph, against the throwaway directory (GOAD declares no subnets) |
| `07-loot.png` | the Loot card: 9 items, grouped by kind, **no secrets in the list** — one revealed, with "this reveal is in the audit log" under it |
| `08-loot-sessions.png` | the cookie export in the layout evilginx2 emits, which the Chrome importers consume |
| `09-loot-certs.png` | the certificate manager: **two certificates with the identical subject** `CN=Administrator,O=Seven Kingdoms`, one usable and one not. AD maps by the UPN in an otherName SAN — which `crypto/x509` discards — so the one that cannot authenticate says all three reasons instead of looking the same as the one that can |
| `10-loot-autocollect.png` | the All tab with `auto-collect ON · N filed from M result(s) · 15s per peer`. It reports what it **looked at** as well as what it took, because a collector that silently stopped working otherwise looks identical to one with nothing to find |
| `11-embed-failed.png` | an embedded tool card that **could not load**, saying so with a reason and a retry. Before this it spun on "Loading…" forever: the veil came off on the iframe's `load` event and the retry was guarded by `if (!frame.src)`, so one failed attempt was permanent until the whole console was reloaded |
| `12-evasion-preflight.png` | the Evasion Builder's preflight: **2 of 16 combinations can be built here**, the six toolchains it probed, and all sixteen cells in four distinct categories — works, install something, never works, cannot be checked. Measured against the controller's own container, where only `kitgen` is present |
| `13-download-button-fixed.png` | the build result and its Download button, no longer overlapping. The button is an `<a class="btn">`, an `<a>` is `display:inline`, and vertical padding on an inline box does not grow its line box — so its top border was painted across the text above it (measured: text 1311→1326, button 1322→1351) and the build line read as struck through |
| `14-card-chrome-fixed.png` | the AD Breaker header with its `−` and `×` at the right edge. The card was missing from `DOCK_WINDOWS`, so `dockInit()` never injected the minimise button — and because `.win-min-btn` carries `margin-left:auto`, that one omission also left the × 753 px from the edge |
| `15-accent-green.png` | the AD Breaker with the base accent `#00ff88` — the default, and the first swatch in Settings |
| `16-accent-purple.png` | the same card with `#b464ff` chosen in Settings. Title, active tab, border and window controls all follow; `--secondary` follows as `#dd64ff`, a +16° rotation. Before 108 literals were converted, 79 surfaces stayed green here |
| `17-entra-prt.png` | the Entra tab: a PRT cookie forged offline from a looted PRT + session key (`kdf_ver: 2`, filed in Loot marked FORGED), the Conditional Access assessment grant by grant, and the four steps that talk to Microsoft listed as **not** implemented with the reason each needs a peer |

## Why 04 shows 0 critical, and why that is the point

Every ESC1/ESC2/ESC3 hit in that screenshot is on a **built-in** template —
`EnrollmentAgent`, `EnrollmentAgentOffline`, `MachineEnrollmentAgent`, `CA`,
`SubCA` — enrollable only by Domain Admins, and reported as a **note**. The
conditions on the template are genuinely met; nobody unprivileged can use them.

A tool that called those critical would open with fourteen criticals on every
Active Directory ever installed, and the operator would learn to ignore the
word. The honesty block above the findings says what the analysis cannot see at
all: ESC6 and ESC7 live in the CA's registry, not in the directory.

## Why 06 uses the throwaway directory

GOAD declares **no subnets in Sites and Services** — the Segments tab against it
correctly reports `0 segments · 11 peers in no declared subnet`. That is an
answer, not a failure, and it makes for an empty picture. `./scripts/ad-demo.sh
breaker` seeds a directory that does declare them, which is what 06 shows.

## Reproducing them

    ./scripts/goad-tunnel.sh up        # four hops, verified with a TLS handshake
    ./scripts/redeploy-demo.sh         # and it refuses to leak socat this time
    ./scripts/ad-demo.sh breaker       # prints the values to paste

## Why 07 shows shapes instead of passwords

`30 chars, upper+lower+digits` is the whole row. Not the first few characters —
those are the part a human remembers and the part that makes a wordlist guess
land. A console that shows credentials in a list cannot be screenshotted, shared
in a standup, or left open on a second monitor, and operators do all three.

The one revealed row is `jon.snow`'s net-NTLMv2 response, and the hint beside it
says **crackable, NOT passable**. The `KINGSLANDING$` row above says **LM:NT —
passable**. Confusing those two wastes an engagement on an attack that cannot
work, which is why the kind is derived rather than displayed as "hash".

A cookie's hint DOES show a prefix, because the first bytes of a session cookie
are a format marker rather than a secret, and it is how two sessions are told
apart.

## The cookie values in 08 are test values

They say `TESTVALUE-NOT-A-REAL-SESSION` because they are. Nothing in this lab
produces a real Entra session: that needs an Entra-joined host, which is the
same boundary `bof-src/aadprt` runs into. The export mechanism is real and
measured; the sessions in it are not captured.
