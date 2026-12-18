<!--
Thanks for contributing! Keep PRs focused (one logical change / "strand").
Do NOT open a PR that discloses a security vulnerability — see SECURITY.md.
-->

## What & why

<!-- What does this change, and why? Link the relevant issue / blueprint sprint or recon module. -->

## How verified

<!--
Be precise per the honesty contract: "compiles" is not "works".
State which you actually did, and on what host/arch.
-->

- [ ] `go build ./...`
- [ ] `go test ./...`
- [ ] `go vet ./...`
- [ ] Added/updated tests for new behaviour (golden/deterministic vectors for crypto/protocol)
- [ ] Verified on a running mesh / native Windows x64 / target arch (describe below, or mark N/A)

Verification notes:

## Honesty contract

- [ ] No documented rest-gap is presented as a working/verified feature; unfinished or
      unverified paths are labeled in code and surfaced where user-facing.
- [ ] Anything I could not verify is flagged as such (here and in code comments).
- [ ] New offensive capability ships with or references paired detection (`detection/`),
      or I explain why detection is out of scope.

## Safety & secrets

- [ ] No secret is passed on argv or written to a log (env-only: `$MESH_PSK`,
      `$APP_SYNC_KEY`, `$LOTS_TOKEN`, `$RD_SMB_CRED`, `$RD_STAGE_*`, …).
- [ ] No private key material or binaries committed (BOF `.o` objects excepted).
- [ ] Active/loud techniques (relay, spray, coercion, WinRM/WMI) stay clearly marked
      active and authorized-lab-only.

## Docs

- [ ] Updated the relevant docs in `docs/` (and the `docs/wiki/` mirror) when behaviour
      or flags changed, or marked N/A.
