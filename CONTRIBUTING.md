# Contributing to Raccoon's Den

Thanks for wanting to improve Raccoon's Den. It is an **authorized** red-team /
security-research framework; contributions are expected to keep it that way. Please
read the [Code of Conduct](CODE_OF_CONDUCT.md) and the sections below before opening
a PR.

## Authorized use & the honesty contract

This project runs on an **honesty contract**. Contributions must preserve it:

- **Never present a documented rest-gap as a working feature.** If something is
  unfinished, unverified on the current host/arch, or best-effort, label it that way
  in code comments and — where user-facing — surface it (e.g. via `RestGaps()` or a
  warning). See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and
  [`docs/wiki/OpSec-and-Honesty-Contract.md`](docs/wiki/OpSec-and-Honesty-Contract.md).
- **Pair offensive capability with detection.** New tradecraft should come with (or
  reference) blue-team detection guidance — see
  [`docs/wiki/Detection-Engineering.md`](docs/wiki/Detection-Engineering.md).
- **Flag anything you could not verify.** "Compiles" is not "works"; say which you mean.
- Offensive/active techniques (NTLM relay, coercion, lateral movement) are for
  **authorized lab/engagement use only** and must stay clearly marked as active
  (not opsec-quiet) where that is the case.

## Secrets never go on argv

A hard rule: **no secret is ever passed as a command-line argument or written to a
log.** Secrets come from the environment only:

- `$MESH_PSK` — mesh pre-shared key
- `$LOTS_TOKEN` — SaaS/CDN channel token
- `$APP_SYNC_KEY` — operator Ed25519 private key (there is deliberately **no** `--key` flag)
- `$RD_SMB_CRED` — SMB credential for authenticated share search
- `$RD_STAGE_*` — staging config

Build-time `-ldflags -X` values are visible in the transient `go build` argv on the
**build host only** (never on-target); still avoid baking secrets on shared/untrusted
build hosts. Non-secret bake values (the operator *public* key, a KDF salt) are fine.

## Building

```bash
make kitgen        # air-gapped implant/engagement factory
make controller    # operator console (REPL + web UI)
go build ./...     # everything
```

Cross-compilation and obfuscated (garble) builds: see
[`docs/wiki/Installation-and-Build.md`](docs/wiki/Installation-and-Build.md).

## Testing

```bash
go test ./...      # full suite
go vet ./...
```

- Add tests for new behaviour. Crypto/protocol changes need unit tests with
  golden/deterministic vectors where feasible.
- If a change can only be verified on a running multi-node mesh or a native
  Windows x64 host, say so in the PR and mark the unverified path as such — do not
  claim end-to-end verification you did not perform.
- C code (`bof-src/`, `stub-src/`) is verified via its own standalone harnesses per
  the blueprints, not the Go test runner; note how you verified it.

## Code standards

- Standard Go style: `gofmt`/`go vet` clean; match surrounding naming, comment
  density, and idiom.
- Comments explain **why**, not what. Rest-gaps get an explicit comment stating the
  gap and, where useful, the intended future approach.
- Keep packages cohesive; reuse the shared key schedule (`pkg/keyderiv`) rather than
  hand-rolling `SHA-256("label:"+psk)`.

## BOF development

Custom Beacon Object Files plug into the armory. See
[`docs/wiki/BOFs.md`](docs/wiki/BOFs.md) for the loader model, signing, and the
in-memory cache. New BOFs targeting Windows COFF should document any non-Windows gaps.

## Pull-request process

1. Branch from `main`; keep PRs focused (one logical change / "strand").
2. Ensure `go build ./...`, `go test ./...`, and `go vet ./...` pass.
3. Write a clear description: what changed, why, how you verified it, and any
   remaining rest-gaps.
4. Update the relevant docs (`docs/` and the `docs/wiki/` mirror) when behaviour or
   flags change.
5. Commit messages: imperative subject, explain the *why* in the body.

## Reporting security issues

Do **not** file public issues for vulnerabilities in the framework — see
[`SECURITY.md`](SECURITY.md).
