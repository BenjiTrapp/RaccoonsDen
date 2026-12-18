# aadprt — the Entra PRT cookie, from the session that already has it

Adapted from [KingOfTheNOPs/aad_prt_bof][orig], which builds on Dirk-jan
Mollema's [ROADtoken][rt] and Lee Christensen's [RequestAADRefreshToken][rr].
The technique is theirs. What is reimplemented here is the plumbing: the
original is a Cobalt Strike BOF against CS-Situational-Awareness-BOF's
`base.c`, and this loader has a different symbol-resolution model.

## What it does, and why it is quiet

It asks a COM object Windows provides for exactly this purpose —
`IProofOfPossessionCookieInfoManager::GetCookieInfoForUri` — for the cookies it
would attach to a request to `login.microsoftonline.com`. On an Entra-joined or
hybrid-joined host with a signed-in user, one of them is
`x-ms-RefreshTokenCredential`: an assertion derived from the Primary Refresh
Token, enough to complete an OAuth flow as that user.

**No injection, no handle to a sensitive process, no memory read.** It is a
documented call made by the user's own session. That is what makes it worth
having, and it is also why the detections that watch for credential theft do
not see it.

## What it cannot do

- **The host must be Entra-, hybrid- or Workplace-joined.** On a purely
  on-premises domain member there is no PRT, the call succeeds, and zero
  cookies come back. That is the correct answer and the BOF says so in words
  rather than looking broken.
- **On a host that was never joined, the COM class is often not registered at
  all** — `CoCreateInstance` fails with `REGDB_E_CLASSNOTREG`. The error text
  distinguishes that from an empty result, because they mean different things.
- **It runs as the calling user.** There is no PRT for a user who is not signed
  in, and as SYSTEM you get SYSTEM's, which is none.
- **The nonce has to come from outside.** The cookie is bound to it, and
  obtaining one means talking to Microsoft — which this object deliberately
  does not do.

## Usage

    # 1. get a nonce (off-target)
    roadrecon auth --prt-init

    # 2. on the target, through the rascal
    bof aadprt <NONCE>

    # 3. use the cookie
    roadrecon auth --prt-cookie <x-ms-RefreshTokenCredential value>

Run without a nonce and the cookie that comes back cannot complete a login —
but its **presence proves the host has a PRT at all**, which is a useful thing
to know cheaply. The BOF says that too.

## Build

    ./build.sh      # Windows x64 only; the capability IS a Windows COM object

`-mno-stack-arg-probe` is not optional. `___chkstk_ms` is a bare symbol this
COFF loader cannot resolve (it resolves `__imp_*` only), so an object that
references it fails to load entirely rather than misbehaving. That was measured
once on `bof-src/rdpinput`.
`pkg/bof/aadprt_loadable_test.go` asserts the symbol is absent, that every
undefined symbol is resolvable by the loader's two rules, and that the object
stays under 16 KB.

[orig]: https://github.com/KingOfTheNOPs/aad_prt_bof
[rt]: https://github.com/dirkjanm/ROADtoken
[rr]: https://github.com/leechristensen/RequestAADRefreshToken
