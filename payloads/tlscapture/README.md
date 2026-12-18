# tlscapture — on-target TLS capture/tamper preload library

Build-host-only source for the target half of the `intercept` capability. It is
a preload shared object that hooks the TLS read/write calls of common libraries
**inside the TLS boundary** — no CA, no certificate warning, no traffic
redirect. Captured plaintext is framed and relayed (by the rascal) to the
operator's `tlsview` viewer; tamper rules flow back the same way.

Like `loader/nim`, this is **never part of `go build ./rascal`**. It is compiled
on a build host, added to the private armory as a preload artifact, and
delivered on demand — so the decoder, UI, and native hook code never sit in the
rascal binary.

## Hooked engines

OpenSSL / LibreSSL (`SSL_read`/`SSL_write`/`…`), GnuTLS (`gnutls_record_*`,
symbol-versioned), NSS/NSPR (`PR_Read`/`PR_Write`/`…`), mbedTLS
(`mbedtls_ssl_*`), wolfSSL (`wolfSSL_*`).

## Build

```bash
./build.sh                                    # native: .so on Linux, .dylib on macOS
CC=aarch64-linux-gnu-gcc ARCH=arm64 ./build.sh   # cross-compile a Linux arm64 .so
CC=musl-gcc ./build.sh                        # static-friendly musl .so
```

Output lands in `dist/` (gitignored), stripped, with an OPSEC self-check that
**fails the build** if any attribution string or internal symbol survived into
the artifact. `make test` runs the pure-logic unit tests (agent framing + rule
engine) — the hooks themselves need a real TLS client and live in the E2E suite.

## Deliver via the private armory

```bash
kitgen armory add tlscap --file dist/libshim_linux_x64.so \
    --os linux --arch x64 --format so --sign <priv-b64>
```

`--format so` (or `dylib`) is **required** — a preload `.so` is itself an ELF, so
magic bytes cannot distinguish it from an ELF executable. It then rides the same
signed envelope + transfer-once cache as any BOF, and the rascal stages it
filelessly and sets it as an operator-launched child's preload (see the
`intercept` peer command). It is never object-loaded.

## Runtime contract (set by the rascal, not by hand)

| env | meaning |
|-----|---------|
| `IPCR_SOCK` | endpoint the library relays framed plaintext to (`unix:/path` or `host:port`) |
| `IPCR_KEY`  | shared secret; sent in the HELLO frame, matched by the viewer |
| `IPCR_DBG`  | non-empty enables stderr debug logging (off by default) |
| `IPCR_OFF`  | non-empty disables all hooking for this process |

These names are deliberately neutral. The wire framing keeps the generic `TLS1`
4-byte marker so it stays in lockstep with `pkg/tlsview/wire`.

## OPSEC

- **Loaded on demand, not baked in.** The rascal binary contains none of this
  code, none of the decoder, and no `tls-intercept`/`tlscapture`/tool strings.
- The delivered artifact is scrubbed at the source level (no attribution string
  literals) and at link time (internal `tlsi_*` symbols forced local via
  `versions.map` on Linux / `-unexported_symbols_list` on macOS). `build.sh`
  enforces both with a `strings`/`nm` gate.

## Rest-gaps (honesty contract)

- **Runtime footprint remains observable.** Fileless staging removes the disk
  artifact, not the runtime signal: the child's `environ` shows the preload env,
  and `/proc/<pid>/maps` shows the mapped object (as a `memfd:`/deleted region).
  Linux EDR (eBPF/auditd/Falco) can catch preload-spawn + an anonymous mapped
  library. Paired detection: `detection/sigma/tls_preload_intercept_linux.yml`.
- **Only processes the operator launches.** Preload affects children started
  under `intercept start`; it does not attach to already-running processes.
- **Statically-linked TLS and Go programs are unhookable** — they expose no
  dynamic `SSL_*` symbols to interpose.
- **macOS is best-effort.** Uses dyld interpose; SIP strips
  `DYLD_INSERT_LIBRARIES` from protected binaries, so only self-built /
  non-protected targets are hookable. Symbol hiding is coarser than Linux.
- **Windows is unsupported** this iteration — no `LD_PRELOAD`, and target TLS
  usually goes through Schannel, not OpenSSL. A Schannel hook is a separate
  ground-up project (documented rest-gap).
- NSS/wolfSSL paths are implemented but less exercised than OpenSSL/GnuTLS;
  inbound rewrites that grow past the caller's buffer are deferred to the next
  read. No credential collection: an LDAP bind reports occurrence + secret
  length, never the value.
