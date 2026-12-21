# RDP + VNC through the mesh (`rdp-mesh-demo.sh`)

A desktop host you have **no implant on**, in a segment the operator **cannot
route to**, reached because a rascal somewhere else can — over RDP in the
console's in-browser viewer, and over VNC on the same desktop.

```
  raccoon-desk-ops                     raccoon-desk-seg  (isolated)
    desk-operator   rascal + console     desk-target   xrdp   :3389
    desk-pivot  ─────────────────────────              x11vnc :5900
                 (legs in BOTH nets)                   one Xvfb desktop
```

## Why a dedicated demo, next to `vnc-bof/`

They are opposite directions, and the distinction matters:

| | `vnc-bof/` | this demo |
|---|---|---|
| who serves the desktop | the **implant** — an in-memory RFB server inside the rascal | the **target's own** xrdp / x11vnc |
| implant on the desktop host | yes, that is the point | **none** |
| what is being shown | a BOF with no file on disk | reaching a host you only have *network* access to |
| needs a cgo rascal | yes (ELF BOF loader) | no — static is fine |

This is the more common engagement shape: a jump box, a management server or a
workstation that is RDP-reachable from *somewhere inside*, and nowhere else.

## No Windows needed — and that found two faults

The target is a Debian container running xrdp and x11vnc against one Xvfb
desktop. That is not a compromise for convenience; pointing the code at a
non-Windows, non-NLA RDP server and at a segmented target surfaced two bugs that
every previous test had missed:

**1. The viewer could not talk to any server with NLA disabled.**
`pkg/rdpclient` called `Client.Authenticate()` unconditionally. `pkg/rdp.Dial`
deliberately offers `protocolHybrid|protocolSSL` and records the answer, because
(its own comment) *"a host that has NLA disabled answers protocolSSL and the
CredSSP stage must then be skipped"*. `Authenticate` returns a hard error for a
non-Hybrid session — so xrdp, most other Linux RDP servers, and any Windows host
with *Require NLA* unticked all died with `there is nothing to authenticate at
this layer` while the rest of the stack was perfectly able to continue. Every
earlier test ran against Windows with NLA **on**, where the bug is invisible.

**2. A forward to a target NAME transferred zero bytes.**
Two documented intentions were in conflict and one silently defeated the other.
`pkg/socks` resolves target hostnames *at the exit*, on purpose: *"the exit peer
resolves it, on the target network, where the name may well mean something
different."* But the rascal installs DNS-over-HTTPS as Go's **global**
`net.DefaultResolver`, and `--doh` defaults to Cloudflare rather than being
opt-in. So the exit asked a public resolver for an internal name. On a segment
with no egress that is an `i/o timeout`; with egress it is `NXDOMAIN`. Either
way the exit answers `0x01`, the operator's listener resets the connection, and
the only symptom is `forward … · 3 conns (0 active) · 0 bytes` with no error
anywhere. Measured here: the same forward to the target's **IP** carried 41 KB.

Fixed in `pkg/socks/exitdial.go` — exit-side target names resolve through the
*system* resolver, which is also the better OpSec answer on that path: a
plaintext query from a host inside the segment to its own DNS server is the most
ordinary packet on that wire, whereas a DoH query to Cloudflare from the same
host is the anomaly. The implant's own lookups are untouched.

## Prerequisites

- **Docker** (Desktop or engine). Set `DOCKER=/path/to/docker` if `docker` is a
  `sudo docker` alias.
- Nothing else. The rascal is built `CGO_ENABLED=0`, so unlike `vnc-bof/` this
  demo needs **no cgo cross-compiler**.
- `docker buildx` only if you cross-build a foreign arch (`ARCH` ≠ host).

Env overrides include `PORT`, `ARCH`, `DOCKER`, `RDP_USER` / `RDP_PASS`, and
`MESH_PSK` (shared by the operator and pivot rascal; defaults to
`rdp-mesh-demo-psk`).

## Run

```sh
./demos/rdp-mesh/rdp-mesh-demo.sh start    # build + bring up, print the URLs
./demos/rdp-mesh/rdp-mesh-demo.sh smoke    # headless proof, no browser needed
./demos/rdp-mesh/rdp-mesh-demo.sh status
./demos/rdp-mesh/rdp-mesh-demo.sh stop
```

### `smoke` — what it actually proves

A screenshot of a viewer cannot tell a working session from a black canvas with
a broken decoder, and it cannot run unattended. `smoke` drives `cmd/deskprobe`,
which uses the same `pkg/rdp` the viewer uses plus a minimal RFB client, and it
checks the claims in order:

1. **the operator CANNOT reach `desk-target:3389`** — asserted, not assumed. If
   the segments were not isolated, everything after it would prove nothing;
2. the **pivot can** (otherwise the lab is broken, not the code);
3. **RDP** through `forward … desk-target:3389 <pivot>` reaches real pixels;
4. **VNC** through `forward … desk-target:5900 <pivot>` pulls a framebuffer.

Both targets are given as a **name**, not an IP, because an internal name is
what an operator actually has — and because that is the path fault 2 broke.
A passing run ends with the forward byte counters, which are the honest measure:

```
forward 127.0.0.1:13389 → desk-target:3389 · 1 conns (1 active) · 13826 bytes
forward 127.0.0.1:15900 → desk-target:5900 · 1 conns (1 active) · 1572968 bytes
```

`smoke` is re-runnable: it clears forwards left by an earlier run first. Without
that, a second run hits "port in use" and then tests a **stale** forward whose
exit peer may no longer exist — a failure that looks exactly like a broken fix.

## Interactive: the two paths are not symmetric

`start` prints both URLs. The asymmetry is real and worth seeing:

**RDP — the viewer does the forward for you.** Add `peer=<pivotID>` and
`pkg/rdpclient` opens a `forward` on the operator's own rascal, dials the local
port, and stops the forward again when the session ends:

```
/rdpview?addr=desk-target:3389&user=demo&peer=<pivotID>
```

**VNC — you forward yourself.** The VNC viewer takes no `peer` parameter, so:

```
forward start desk-target:5900 <pivotID> --port 15900     # in the console terminal
/ws/vnc?mode=bind&host=127.0.0.1&port=15900
```

The desktop runs `xeyes`, `xclock` and `xlogo` on purpose: the eyes track the
pointer and the clock ticks, so a viewer shows **capture and input working**
rather than a still frame that could equally be a frozen decoder.

## Rest-gaps

- **xrdp is not Windows.** What is proven here is the negotiation, TLS, MCS,
  activation, bitmap decode and input path against *xrdp* — plus, for the first
  time, the non-NLA branch. The CredSSP/NLA path still needs a Windows host;
  Test 117 covers that and this demo cannot.
- **16bpp, no NLA, security type None for VNC.** The desktop is configured for
  what the viewers implement, not for what a hardened host would offer. A real
  target with VNC authentication will not connect — `pkg/vncview` implements
  `None` only, and says so.
- **One pivot, one hop.** `--chain` is untested here.
- `smoke` proves the transport and the protocol. It does **not** prove the
  browser frontend renders them; that is what opening the URLs is for.

## PowerShell

`rdp-mesh-demo.ps1` is a *thin wrapper* that forwards to the bash script via
WSL / Git-Bash. The demo is Docker + Xvfb + xrdp orchestration that is
Linux-container specific, so a native PowerShell port would be untestable — and
this project does not ship untested "native" PowerShell.

```powershell
.\demos\rdp-mesh\rdp-mesh-demo.ps1 start
```
