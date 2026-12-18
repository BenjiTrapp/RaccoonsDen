# krbrelay — Kerberos-relay capture BOF (KrbRelay-style, T1557 / T1558 / T1649)

The **Windows-only half** of a Kerberos relay. This BOF does the three things
that can only happen on the target, then hands the loot to the operator's Go
relay engine over the mesh:

1. **Listen** — stand up a loopback TCP listener on `<listen_port>` (a capture
   thread) *before* triggering anything.
2. **Coerce** — ask a privileged local principal (typically the **machine
   account**) to authenticate to that port via COM/RPC activation, requesting a
   Kerberos ticket for `<spn>`.
3. **Capture** — read the inbound **DCERPC bind** PDU and extract the Kerberos
   **AP-REQ** from its authentication verifier (the SPNEGO token in the
   sec-trailer).
4. **Forward** — stream that raw AP-REQ to the operator's Go relay bridge
   (`pkg/relay` `KerberosBridge`) at `<bridge_ip>:<bridge_port>` as a **KRB1**
   frame, then print the bridge's outcome.

**What it deliberately does NOT do:** any relay logic or privileged action. The
Go bridge binds the captured AP-REQ into LDAP (**RBCD** / **Shadow-Credentials**)
or ADCS (**ESC8**) and runs the action. No target address, no attacker SID/DN, no
certificate template lives on target — the BOF is a dumb capture-and-forward, so
its on-disk/in-memory footprint carries none of the engagement's blast-radius
config (P4/P5). **No local admin is required.**

This mirrors `antroguy/KrbRelayBof`: their BOF does the Windows coercion + RPC
intercept + SSPI capture and streams the AP-REQ to a Python relay server; here
the BOF streams it over the mesh to the Go relay engine instead.

## Args

Packed by the controller (Beacon `BeaconDataParse` order):

```
<bridge_ip> <bridge_port> <listen_port> <spn>
```

| Arg           | Type         | Meaning                                                      |
|---------------|--------------|-------------------------------------------------------------|
| `bridge_ip`   | z (cstr)     | where the Go `KerberosBridge` listens (forward with `--via`)|
| `bridge_port` | s (uint16)   | bridge port                                                 |
| `listen_port` | s (uint16)   | loopback port the coerced auth is driven at (127.0.0.1)     |
| `spn`         | z (cstr)     | SPN to coerce a ticket for, e.g. `HOST/dc.corp.local`       |

Operator flow (controller side): start the receiving end first —
`relay krb start --listen <host:port> --action rbcd|shadowcred|esc8 …` — forward
that port over the mesh to the target, then run this BOF pointed at it. On a
successful relay, `relay krb result` prints the PKINIT material.

## Wire protocol

**KRB1** (BOF → bridge, captured AP-REQ):

```
"KRB1"(4) | version 0x01(1) | spnLen u16 BE(2) | spn | tokLen u32 BE(4) | token
```

**KRBR** (bridge → BOF, relay outcome):

```
"KRBR"(4) | status(1: 0x00 ok / 0x01 err) | msgLen u16 BE(2) | msg
```

The AP-REQ extraction is straight DCERPC: the verifier trailer is the final
`auth_length + 8` bytes of the bind/alter_context PDU (an 8-byte `sec_trailer`
followed by the `auth_value`); the auth_value is the SPNEGO/AP-REQ token. The Go
bridge normalises the three shapes it may receive (bare AP-REQ `[APPLICATION 14]`,
GSS-wrapped Kerberos token, or a complete SPNEGO token).

## Honesty — read this first

**Verification level: execute-verified up to the AD boundary** (E2E Test 12,
Win11 ARM64 / x64-emulation). CI has no Windows target, so this stays symbol-
hygiene-verified in the pipeline, but it **was live-detonated** on a real Windows
kernel: the COFF loads through the shipped `pkg/bof` loader (all `WS2_32$`/
`OLE32$`/`KERNEL32$` externals resolve), the args parse, the loopback listener
stands up, and — fed a **synthetic** DCERPC bind carrying a bare AP-REQ — the
`capture_thread`+`extract_apreq` path pulls the token off a real Windows socket,
frames **KRB1**, and forwards it to the real Go `KerberosBridge`, which normalises
it into a SASL GSS-SPNEGO bind before the relay leg. On the WORKGROUP test host the
bind/enroll leg fails honestly (no AD), which is why the capture BOF is scored
**up to the AD boundary** — but the relay leg itself is **no longer unproven**:

> **Go relay half — now E2E-verified against real Active Directory (GOAD).** The one
> previously-unproven stage (a **KDC-issued, cryptographically valid** ticket relayed
> through the genuine KRB1 frame into the **real** `KerberosBridge` → **real** DC LDAP
> write) was proven end-to-end against a real GOAD `north.sevenkingdoms.local` DC
> (winterfell), bridge-only over SOCKS (E2E Test 12 Nachtrag). A freshly minted
> `castelblack$` AP-REQ was accepted by the DC as a GSS-SPNEGO Kerberos bind, and:
> **RBCD** (`msDS-AllowedToActOnBehalfOfOtherIdentity`) machine self-write landed +
> read-back-verified + cleaned; **Shadow-Cred** (`msDS-KeyCredentialLink`) blob was
> **DC-accepted** (via a write-capable ticket) + verified + cleaned — proving
> `shadowcred.go`'s MS-ADTS 2.2.20 blob is DC-valid, not just KAT-valid. Honest finding:
> **KeyCredentialLink self-write is default-DENIED (`INSUFF_ACCESS`); RBCD self-write is
> default-permitted.** Landed only because the DC did **not** enforce LDAP signing/channel
> binding (the documented condition). **ADCS/ESC8** was not exercised in that lab.

The Go relay half (`pkg/relay/kerberos*.go`, `shadowcred.go`) is thus **E2E-verified against
real AD for the LDAP path** (`esc8.go` stays **KAT-verified**), and the KRB1/KRBR framing is
exercised by a real-TCP bridge test. In the *capture-BOF* live test the AP-REQ was **synthetic**
(not KDC-issued) — that leg proves the wire/parse path; the KDC-issued ticket was minted
operator-side for the AD-relay Nachtrag (bridge-only).

Rest-gaps (also tracked by the `RestGaps()` honesty contract):

- **COM-activation coercion trigger is lab-tuned.** The OBJREF marshalling that
  redirects OXID resolution to `127.0.0.1:<listen_port>` is environment-specific
  and is **not** assembled in this BOF — `trigger_coercion()` initialises COM and
  leaves the concrete activation to the operator. **This is by design:** the
  capture thread relays *whatever* authenticated RPC connection reaches the
  listener, so any coercion primitive works identically — a chosen COM CLSID, a
  printer/EFS RPC coercion (PetitPotam/PrinterBug/DFSCoerce), or an operator-driven
  authentication. Coerce out-of-band if the built-in trigger does not fire.
- **The relay only lands if the target does not defend it.** LDAP relay needs LDAP
  **signing / channel binding** NOT enforced on the DC; ESC8 needs **EPA** NOT
  enforced on the enrollment vdir. Kerberos relay is **one-shot** (a single
  AP-REQ), so a target that renegotiates/multi-legs the handshake is out of reach.
  *(Verified live: against a default GOAD DC with LDAP signing NOT enforced, the
  relayed bind was accepted — E2E Test 12 Nachtrag. A hardened DC rejects it.)*
- **Private key stays operator-side.** The Shadow-Credentials / ESC8 private key
  is generated in the Go bridge and never touches the target or the mesh command
  channel; it is printed only by `relay krb result` and never written to audit
  logs.

## Detection

Paired rule: `detection/sigma/kerberos_relay_capture_windows.yml`. Signals: a
short-lived process opening a **loopback listener** and near-simultaneously
receiving a **machine-account Kerberos AP-REQ** over local RPC, COM activation
(`CoInitializeEx` + OXID resolution to `127.0.0.1`), and — on the DC/CA side — a
Kerberos bind or `certsrv` enrollment from a host that is not the named principal.
Enforce the real fixes: **LDAP signing + channel binding**, **EPA on ADCS web
enrollment**, and monitor `msDS-KeyCredentialLink` /
`msDS-AllowedToActOnBehalfOfOtherIdentity` writes.

## Build

```
./build.sh          # zig cc -target x86_64-windows-gnu → krbrelay.coff.x64.o
```

Freestanding, no PIC/GOT, no stack protector / unwind tables — the emitted object
carries only the externals the COFF loader resolves (Beacon API + `WS2_32` /
`OLE32` / `KERNEL32` `LIB$Func` imports). OPSEC-string-clean.
