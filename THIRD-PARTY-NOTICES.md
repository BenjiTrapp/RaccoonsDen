# Third-Party Notices

This file lists the third-party software components that this project links
against, together with their licence terms and the specific obligations that
each licence places on a distributor.

One entry — `elastic/protections-artifacts` — is NOT linked against: it is a
set of detection rules vendored so that `scripts/scan-gate.sh` can scan this
framework's own builds with a third party's signatures. It is here because
redistributing it carries licence obligations all the same, and a notices file
that only covered linked code would have left that unrecorded.

---

## yggdrasil-network/yggdrasil-go

**Version used:** v0.5.15  
**Source:** <https://github.com/yggdrasil-network/yggdrasil-go>  
**Licence:** LGPLv3 with an explicit static-linking exception

This library is included only when the binary is built with the `meshalt` build
tag (the Ratatoskr overlay transport). An untagged build does not link it.

The licence is reproduced in full at
`vendor/github.com/yggdrasil-network/yggdrasil-go/LICENSE`.

### The static-linking exception

The copyright holders have granted the following exception, which is quoted
verbatim from that file:

> As a special exception to the GNU Lesser General Public License version 3
> ("LGPL3"), the copyright holders of this Library give you permission to
> convey to a third party a Combined Work that links statically or dynamically
> to this Library without providing any Minimal Corresponding Source or Minimal
> Application Code as set out in 4d or providing the installation information
> set out in section 4e, provided that you comply with the other provisions of
> LGPL3 and provided that you meet, for the Application the terms and conditions
> of the license(s) which apply to the Application.

This project's own code is GPLv3, so the combination is fine: GPLv3 satisfies
the "other provisions of LGPL3" requirement because it is at least as
restrictive as LGPL3.

### What the exception waives and what it does not

The exception waives the §4d/§4e duties (providing Minimal Corresponding
Source and installation information). It does **not** waive:

- **LGPL §4a** — the obligation to carry a prominent notice in the Combined Work
  stating that this Library is used in it, that this Library and its use are
  covered by the LGPL, and directing the user to the copy of the LGPL
  reproduced below (this file satisfies that obligation).
- **LGPL §4b** — the obligation to accompany the Combined Work with a copy of
  the GNU GPL and the GNU LGPL (the GPL is at `LICENSE` at the repository root;
  the LGPL text is in `vendor/github.com/yggdrasil-network/yggdrasil-go/LICENSE`,
  which also contains the full LGPL3 text referenced above).

---

## Arceliar/ironwood

**Version used:** v0.0.0-20261023231900-0712eccbb962  
**Source:** <https://github.com/Arceliar/ironwood>  
**Licence:** MPL-2.0

Ironwood is the routing layer used internally by yggdrasil-go's `src/core`.
It is included transitively when building with `meshalt`.

The licence is reproduced at `vendor/github.com/Arceliar/ironwood/LICENSE`.

MPL-2.0 is a file-level copyleft licence. It requires that any modifications
to the ironwood source files themselves be made available under MPL-2.0; it
places no restriction on the larger Combined Work.

---

## yggdrasil-network/yggquic (adapted files)

**Files:** `pkg/yggmesh/session.go`, `pkg/rlymesh/session.go`  
**Upstream:** <https://github.com/yggdrasil-network/yggquic>  
**Licence:** MPL-2.0  
**Copyright:** © 2023 Neil Alexander

`pkg/yggmesh/session.go` is adapted from the upstream `yggquic` package.
The original MPL-2.0 copyright header is retained verbatim at the top of that
file. The following changes were made from upstream:

- One cached session per remote key, with a second concurrent session displacing
  the first from the cache without tearing down open streams.
- Concurrent dials to one key share a single handshake.
- A dead cached session is retried exactly once.
- A dial waits, within its context, for the overlay to know a path to the key
  before attempting a QUIC handshake.

`pkg/rlymesh/session.go` is adapted in turn from `pkg/yggmesh/session.go`, so
it is a second-generation derivative of the same upstream and carries the same
MPL-2.0 header verbatim. It runs QUIC over a TURN allocation on a public relay
instead of over an overlay node. The session cache, the shared-handshake
bookkeeping, the retry-once dial loop and the `net.Conn` wrapper around a QUIC
stream are adapted code; the relay permission, the certificate handling and the
accept path are not. Its changes from `pkg/yggmesh/session.go` are listed in
its own header comment.

These changes and all other material in `pkg/yggmesh/session.go` and
`pkg/rlymesh/session.go` are available under MPL-2.0 in accordance with that
licence's requirements. The rest of `pkg/yggmesh/` and `pkg/rlymesh/` is
original code under this project's own licence (GPLv3).

The upstream `yggquic` package was not taken as a dependency so that this
package controls which quic-go API version it calls (the pin at `go.mod:replace
github.com/quic-go/quic-go => …v0.59.1` is required; see
`docs/wiki/Transport-and-Networking.md` for the reason).

---

## `static/ovl.svg` — the world-tree symbol

**Source:** a raster image supplied by the project owner for this purpose.
**Upstream origin and licence:** NOT ESTABLISHED — see the obligation below.

Every other symbol in this console is drawn in-tree. This one is not: it is a
**mechanical trace** of that raster — threshold at luma 140, vectorised with
potrace, then re-rasterised and compared pixel-for-pixel against the source
(0.47 % of pixels differ, which is the source's own anti-aliasing). Tracing
does not create a new work; it reproduces the original's expression. The file
in this repository is therefore a derivative of that image.

The raster arrived with the visual hallmarks of a stock-image download. The
"tree of life in a ring" is a common motif with many freely licensed renderings
(openclipart.org is CC0 throughout, as are PD/CC0-tagged files on Wikimedia
Commons), but this particular rendering is somebody's work.

**Obligation on a distributor:** before this project is redistributed, the
origin of that raster has to be established and this entry completed with its
source and licence. If the licence turns out to be incompatible with GPLv3 —
"free for personal use" and attribution-only terms both are — then either the
rights have to be obtained or the file has to be replaced by a compatibly
licensed tracing of the same motif, which is a ten-minute job with the script
that produced this one.

Nothing else in the tree depends on the drawing: `static/ovl.svg` and the
verbatim `OVL_NODE_URI` copy in `static/graph.gohtml` are the only places it
appears, and `static/ovlicon_test.go` fails if the two drift apart.

---

## `static/gopher.svg` and `static/ferris.svg` — the two language marks

The Evasion Pipeline's artefact selector shows one of these beside each
language it can build. **Both are drawn in this tree**, in the console's flat
style at 32×32, and both carry their own provenance comment.

**NEITHER IS AN OFFICIAL LOGO, and that is the reason they are drawn rather
than fetched.** The Go wordmark and the blue-gopher logo are Google's
trademarks. The Rust logo's trademark policy carries an explicit
non-endorsement rule and forbids adding elements to it or combining it with
others — an implant builder is precisely the context that rule exists for. This
repository has already made the same call once, for `static/ad.svg`, whose own
comment reads *"a vendor logo is a trademark"*.

### `gopher.svg` — the Go mark

**Source:** drawn in this tree (`static/gopher.svg`).
**Upstream origin:** the Go gopher character, by **Renée French**
(<https://go.dev/blog/gopher>).
**Licence:** **CC-BY 3.0** (<https://creativecommons.org/licenses/by/3.0/>).

**ATTRIBUTION IS A CONDITION, NOT A COURTESY.** A drawing of the gopher is a
derivative of a CC-BY work, so the credit above is what the licence asks for in
exchange. `static/langselector_test.go` fails if this entry is missing, so the
asset cannot ship without it.

**What a distributor should know:** CC-BY permits commercial use and
modification, and asks for credit and a licence notice. Both are here. It does
not permit implying endorsement by Renée French or by the Go project, and
nothing in this console does.

### `ferris.svg` — the Rust mark

**Source:** drawn in this tree (`static/ferris.svg`).
**Upstream origin:** Ferris the crab, the Rust community's unofficial mascot,
by **Karen Rustad Tölva** (<https://rustacean.net/>).
**Licence:** **CC0 1.0** — a public domain dedication.

**IT HAS AN ENTRY ANYWAY, and the reason is this file's whole subject.** CC0
asks for nothing. But a reader who finds the gopher documented and Ferris not
cannot tell *"public domain"* from *"nobody checked"* — and knowing which is
the only thing this file is for.

**What a distributor should know:** nothing is owed for Ferris. It is also
**not** the Rust logo and must not be presented as one; the logo's policy, not
Ferris's licence, is what would be at issue then.


---

## `static/shell.svg` and `static/pipe.svg` — two evasion-builder tab marks

**Source:** raster images supplied by the project owner for this purpose.
**Upstream origin:** third-party artwork. The designs are a shell and a pipe
in the visual language of a well-known video-game franchise, and both are
immediately recognisable as such.
**Licence:** NONE OBTAINED.

Unlike `static/ovl.svg`, whose underlying motif (a tree of life in a ring) is
an old and freely reproducible one, these two are **specific designs belonging
to a specific rights holder**. Both files are mechanical traces, which is the
strongest form of copying there is:

- `shell.svg` — threshold at luma 140, vectorised with potrace, re-rasterised
  and compared against the source: 0.202 % of pixels differ, which is the
  source's own anti-aliasing. Recoloured to the logo's grey, because the
  original is black line art and black is invisible on this console's tab bar.
- `pipe.svg` — the source is true pixel art (six colours, no anti-aliasing,
  every run length a multiple of ten). The grid phase (8, 7) makes 2939 of 2940
  cells a single colour, so one rectangle per cell reproduces it **losslessly**:
  rebuilt and compared, zero cells differ.

**What a distributor should know.** This is a trademark and copyright question,
not a licence-compatibility one, and it is not resolved by either of the two
arguments that cover the other assets here: these files are operator-side, so
they are not an IOC in a shipped implant — but that addresses only half of it.
This project's own `static/ad.svg` carries the comment "a vendor logo is a
trademark" and is drawn in-tree for exactly that reason; these two are the
opposite choice, made knowingly.

The practical exposure is a takedown of the repository rather than a licence
breach, and the rights holder in question is known for pursuing fan use of its
assets. Note also that the pixel-accuracy buys nothing visible: the marks are
displayed at 26x27 px, where a freehand homage would be indistinguishable. A
redraw in this console's own flat style is the mitigation if that exposure is
ever unwanted, and it is a short job — `shell.svg` and `pipe.svg` are
referenced only by the two `<img>` tags in `static/evasion.gohtml` and by their
routes in `controller/graph.go`.

---

## cmprmsd/BusyBOF (compiled objects embedded in the rascal)

**Files:** `pkg/bof/busybof/bofs/{x64,arm64}/*.o` — 64 objects per architecture,
**not committed** (`.gitignore:112`; the directories hold only `.gitkeep`).
Produced by `scripts/build/build-busybof.sh`, which fetches the upstream repo
at the pinned commit below and cross-compiles it, and embedded into the rascal
by `pkg/bof/busybof`.
**Source:** <https://github.com/cmprmsd/BusyBOF>
**Pinned commit:** `93aab2ff16584926ee02759ffcc78f09c98c41c4` (fetched 2026-11-20)
**Licence:** GNU General Public License v3.0 (verified 2026-11-20 via GitHub's
licence API: `"spdx_id": "GPL-3.0"`, `LICENSE` sha
`f288702d2fa16d3cdf0035b15a9fcbc552cd88e7`).

This entry exists because it was missing. `docs/BLUEPRINT_V4.md` lists
"BusyBOF (embedded)" among the shipped payload formats and
`docs/BUILD_PROFILES_BLUEPRINT.md` sizes it at "embedded objects (648 KB + vnc
objs)", so object code compiled from a third party's GPL-3.0 sources is carried
inside a distributed rascal — and this file, whose whole purpose is to say
precisely that, said nothing about it. Not even a "no entry, because…", which
is the form used three times in the section below for the cases where an entry
genuinely is not warranted.

**The licences combine.** This project is GPL-3.0 (`LICENSE`), so GPL-3.0
object code inside its binary raises no compatibility question at all — unlike
a GPL-2.0-only component, which could not be combined with it. What it does
raise is an obligation.

**The obligation, and how it is met.** GPL §6 requires that whoever conveys the
object code also conveys, or offers, the *Corresponding Source* for it. Until
2026-11-20 that was not satisfiable here. `build-busybof.sh` ran

    git clone --depth=1 "$BUSYBOF_REPO" "$BUSYBOF_DIR"

with **no tag, branch or commit**, and `git pull --ff-only` on an existing
checkout, so each build took whatever upstream `main` happened to be at that
moment and kept no record of it. Two rascals built a week apart could carry
different BusyBOF object code and neither could say which sources corresponded
to it. That was a real §6 problem rather than a theoretical one: the duty is to
supply the source for the object code *you shipped*, and an unpinned shallow
clone does not retain the information needed to identify it.

The commit above is now pinned in the script itself —
`BUSYBOF_REF="${BUSYBOF_REF:-93aab2ff…}"`, upstream HEAD on 2026-11-20 and
committed 2026-08-22 — fetched from github.com by SHA rather than by branch,
and the script **refuses to build** when the checkout is not at exactly that
commit instead of compiling whichever sources it happened to find. The sources
corresponding to a shipped rascal's object code are therefore identifiable:
they are that commit, recorded here and named in the build log, which now
prints the ref it built. Recorded in the same shape as the
`elastic/protections-artifacts` entry below, which is where that form comes
from.

**What pinning costs, and what keeps the pin from going stale.** Upstream fixes
stop arriving on their own, which is the reason this was the operator's call
rather than a documentation change. `.github/workflows/busybof-update.yml` is
the other half of it: weekly, and on demand with a `ref` input, it builds a
candidate with `BUSYBOF_REF=<candidate>` and runs `go test ./pkg/bof/...`,
skipping when the candidate is already the pinned commit. **Nothing about a
bump is automated past that point: no workflow pushes one.** The check prints
the two edits a bump needs — the pinned-commit line above and the script's
`BUSYBOF_REF` default — and a human applies them, because giving a workflow
write access to this repository is a separate decision and nobody has made it.

A verbatim copy of GPL-3.0 already sits at this repository's own `LICENSE`, so
the licence text obligation is met by the file that is already shipped.

## `core-rs` — the Rust mesh core, and its dependency tree

Milestone 4 adds a SECOND distributed binary family. Until then this repository
shipped one, built from Go sources, and this file was written for that: an
operator now builds `core-rs`, stamps a configuration into it and drops it on a
host, which is distribution in every sense a licence means it.

**This section does not list the crates.** The crate names **29** direct
dependencies — 28 unconditional plus `libc` under `cfg(unix)` — and **236**
packages are built for the lab's target, of which **235 are third-party**: the
236th is `core-rs` itself, which is why one row below declares no licence. A
list of 235 entries is one nobody keeps current, and a stale list is worse than
none. It
names the licence FAMILIES instead, and then the components whose terms are not
plain attribution. `docs/rustnotices_test.go` re-measures and fails when a
family appears that is not accounted for here.

**HOW THIS WAS MEASURED, because the first attempt measured the wrong thing.**
`cargo metadata` lists every package in the dependency *universe*, including
optional ones that are never compiled — it reported 325 crates, among them
`aws-lc-sys` (a C crypto library) and `attohttpc` (MPL-2.0). Neither is built:
no artifact for either appears in `target/`, and neither is in `cargo tree` for
this target and feature selection. **A licence inventory taken that way claims
obligations this project does not have, and would equally hide one it does.**
The figures below come from `cargo tree --target aarch64-unknown-linux-musl
--edges normal`, cross-referenced against `cargo metadata` for each crate's
declared licence — the set that is actually linked.

**Measured 2026-11-19 on darwin/arm64, for `aarch64-unknown-linux-musl`;
re-measured 2026-11-25 on `Hackepeter-2.local` (darwin/arm64, go1.27.1) with the
same result.**

The table below used to carry `Apache-2.0 AND ISC` TWICE and therefore summed to
237 against the prose's 236. `docs/rustnotices_test.go` compares the families it
measures against the ones named here, and a family present twice is still
present once — so the duplicate was invisible to it. It now checks the SUM as
well, which is the arithmetic a reader does by hand and the only thing that
could have caught this.

| count | licence | obligation |
|---|---|---|
| 110 | `MIT OR Apache-2.0` | attribution |
| 53 | `MIT` | attribution |
| 33 | `Apache-2.0 OR MIT` | attribution |
| 18 | `Unicode-3.0` | attribution |
| 4 | `MIT/Apache-2.0` | attribution |
| 4 | `BSD-3-Clause` | attribution |
| 3 | `Unlicense OR MIT` | attribution |
| 2 | `Apache-2.0` | attribution + NOTICE |
| 1 | `(none declared)` | **`core-rs` itself** — not a third-party obligation |
| 1 | `Apache-2.0 / MIT` | attribution |
| 1 | `Zlib` | attribution |
| 1 | `Apache-2.0/MIT` | attribution |
| 1 | `(MIT OR Apache-2.0) AND Apache-2.0` | both |
| 1 | `Zlib OR Apache-2.0 OR MIT` | attribution |
| 1 | `(MIT OR Apache-2.0) AND Unicode-3.0` | both |
| 1 | `ISC` | attribution |
| 1 | `Apache-2.0 AND ISC` | **both**, see below |

**No GPL, LGPL, AGPL or MPL crate is linked INTO THE RUST CORE**, measured
rather than assumed — and the MPL crate the first measurement turned up
(`attohttpc`) is exactly why the method matters.

**THAT SENTENCE NAMES ITS SCOPE NOW, and it has to.** It read "no GPL, LGPL,
AGPL or MPL *component* is linked", unqualified, in a file that documents
**yggdrasil-go under LGPLv3** two hundred lines above it, states that this
project's own code is **GPLv3**, and — in the section DIRECTLY ABOVE this one —
**BusyBOF under GPL-3.0**. Its position under the Rust table scoped it for
anyone reading top to bottom; a compliance reader skimming for copyleft
exposure would have been misled in the dangerous direction, in the one file
where licence scope is the entire subject.

The BusyBOF section above is the clearest case of why: those objects are
embedded in the rascal, under the strongest obligation in this file, and they
are not crates.

The claim itself is enforced rather than asserted:
`docs/rustnotices_test.go` measures the crate tree against an allowlist and
fails on a family the notices do not account for, so a copyleft crate entering
the Rust dependency graph turns a test red. **It says nothing about the Go
side**, whose own components — yggdrasil-go (LGPLv3 with a static-linking
exception) and BusyBOF (GPL-3.0) — carry their obligations in their own
sections above.

### `ring` — and BoringSSL-derived code ships after all

`ring` declares **`Apache-2.0 AND ISC`**, and the `AND` is not a typo: both sets
of terms apply at once. Its own `LICENSE` says why — new code is ISC, and code
**sourced from BoringSSL** is Apache-2.0.

So BoringSSL-derived code is distributed inside the Rust core, even though this
project deliberately did **not** take the `boring2` dependency. It arrives
transitively: `libp2p-noise` pins `snow`'s `ring-resolver` with
`default-features = false`, and Cargo features are additive, so it cannot be
opted out of from `core-rs/Cargo.toml`.

`pkg/buildreq/rust.go` says BoringSSL is not linked. That is true of `boring2`
and of the C toolchain it would require — nasm, CMake, a musl cross compiler —
and this is the other half of the sentence: the *library* is absent, some of its
*code* is present through ring, and the Apache-2.0 attribution for those files
travels with every core built. `untrusted` (ISC) is ring's companion parser.

### `Unicode-3.0` — eighteen crates, and not by choice

The ICU4X set (`icu_*`, `zerovec`, `yoke`, `tinystr`, `litemap`, `writeable`,
`zerotrie`, `zerofrom`, `potential_utf`) arrives through `multiaddr` and `url`
into `idna`, because a multiaddr may carry a DNS name and `url` does IDNA
normalisation properly. Unicode-3.0 is permissive and its obligation is
attribution plus the Unicode data notice. `unicode-ident` carries it in
combination with MIT-or-Apache, so both apply.

### `BSD-3-Clause` — the dalek curves and `subtle`

`curve25519-dalek`, `ed25519-dalek`, `x25519-dalek` and `subtle`. Attribution,
and the no-endorsement clause that distinguishes BSD-3 from BSD-2.

### What a distributor has to do

Ship the attribution. Every licence above is permissive and none is copyleft, so
there is no source-disclosure obligation and no static-linking exception to
reason about — unlike the Yggdrasil entry at the top of this file. A build that
embeds these crates must carry their notices, which for a stripped single-file
implant means carrying them **with the release** rather than inside the binary,
the same way the Go core's notices travel.

---

## What this file does **not** enumerate, and two decisions recorded rather than inherited

The scope line at the top is wider than the practice below it. In practice the
entries above are the components whose licence places a **notable or
non-obvious obligation on a distributor** — an LGPLv3 static-linking exception
that has to be quoted and bounded, MPL-2.0 file-level copyleft on specific
adapted files, or an asset whose provenance is not established. This file does
**not** list the project's permissively licensed Go dependencies: go-libp2p,
quic-go, go-multiaddr and the rest are vendored with their own `LICENSE` files
under `vendor/` and have no entry here. That is the standing practice, and it is
written down because the Gjallarhorn relay transport (`relayalt`) raised the
question twice and both answers are "no entry", for two different reasons.

### `pion/turn/v4` and `pion/logging` — no entry, because nothing about the licence surface changed

`pkg/rlymesh/alloc.go` imports `github.com/pion/turn/v4` and
`github.com/pion/logging`, and this project's `go.mod` now lists both in the
**direct** require block (`go.mod:22-23`). Both are **MIT**
(`vendor/github.com/pion/turn/v4/LICENSE`, `vendor/github.com/pion/logging/LICENSE`).

Measured before deciding, at the plan's base commit `3f1dc04`:
`github.com/pion/turn/v4 v4.0.2` and `github.com/pion/logging v0.2.4` were
**already in `go.mod`**, at **those same versions**, in the `// indirect` block,
along with fourteen other pion modules. This work moved two lines from the
indirect block to the direct block. **No module was added, no version changed,
and no binary links anything it did not link before.**

The second half of the measurement is the one that settles it. `go list -deps
./rascal` **without** any build tag links **76 pion packages** — including
`webrtc`, `turn`, `dtls`, `sctp`, `ice` and `stun` — pulled in by go-libp2p's
default transports, with **no file in this tree importing pion**. The count is
76 with `-tags relayalt` as well. So pion is not a dependency this feature
introduced; it is a dependency every build of this project has always carried.

**A specific wrong entry to avoid if this is ever revisited.** The analogue of
the yggdrasil-go sentence above — *"included only when the binary is built with
the `relayalt` build tag; an untagged build does not link it"* — would be
**false** for pion, by the 76-package measurement. `relayalt` withholds a string
table, not a dependency (`scripts/check-profiles.sh` §4c records the same
number and the 0.21 MiB size delta that follows from it).

What remains open is **not specific to pion or to this feature**: MIT requires
the copyright and permission notice to travel with distributions, and this
repository discharges that by vendoring each dependency's `LICENSE`. Whether a
**binary-only** distribution of the controller or a generated kit carries those
notices is a project-wide question about every permissively licensed dependency
in `vendor/`, not something this work changed. It is named here so it is not
mistaken for having been answered.

### TURNt — no entry, because no code was adapted

The spec's §17 decision was *"adapt nothing"*, and the implementation kept it.
TURNt (Apache-2.0) was read and cited in a comment; its useful content for this
transport was two HTTP request shapes and an ICE policy line that approach B
does not use at all. Verified rather than assumed: a case-insensitive
`grep -ril turnt pkg/` matches nothing but the substring inside
`ReturnTheCanonicalError`, a test name in `pkg/yggmesh/off_test.go`. Apache-2.0
requires attribution and a NOTICE **for work it covers**; no work here is
covered by it, so there is nothing to attribute.

The one MPL-2.0 obligation this transport **did** incur is already discharged
above: `pkg/rlymesh/session.go` is a second-generation derivative of `yggquic`
and is listed in that entry.

### atomiczsec/Adrenaline — no entry, because the root list is a fact and no code is adapted

The vscode-extension-dual design's survey measured this repo's licence two
ways: GitHub's licence API returns `MIT`, and the raw `LICENSE` reads `MIT
License / Copyright (c) 2025 atomiczsec`. Adoption is therefore *permitted*.

The reason not to adopt is what `collection/ide_extension_surface/` actually
is: `ide_extension_surface.c` (28,595 bytes), `beacon.h`, a `Makefile` and a
committed `ide_extension_surface.x64.o`, with `DECLSPEC_IMPORT …
KERNEL32$ExpandEnvironmentStringsW`-style dynamic imports and
`inline-execute` usage — a **Windows-only Cobalt Strike BOF in C**. Against
`docs/BUILD_PROFILES_BLUEPRINT.md` §9.3, the ELF/Mach-O object loaders need
`CGO_ENABLED=1`, so a static CGO-free Linux/macOS rascal has no object loader
at all, and the `sleeper` profile drops `bof` entirely. Adopting that code
would deliver this recon surface on Windows only, on non-`sleeper` profiles
only, for a technique whose whole premise is developer workstations — which
are disproportionately macOS and Linux.

So: the BOF's ten extension-root locations — all `%USERPROFILE%` or
`%LOCALAPPDATA%`-anchored: `.vscode`, `.vscode-insiders`, `.vscode-oss`,
`.cursor`, `.windsurf`, `.codeium\windsurf`, `Zed\extensions\installed`,
`.vscode-server`, `.cursor-server`, `.vscode-remote` — are **adopted as
fact**, because a vendor's choice of filesystem location is not expression.
The C that reads them is not adopted at all; a cross-platform implementation
is written in Go instead.

**That implementation now exists, in plan 2.** Design decision B8 places the
root table in `pkg/command`, beside the persistence family that resolves
it — `pkg/command/persist_apply_vscodeext.go`'s `vscodeExtRoot`, a closed
switch, anchored to the home directory `os.UserHomeDir` resolves (`$HOME` on
unix, `%USERPROFILE%` on Windows) rather than to `%USERPROFILE%` by name
(this is a cross-platform Go implant; Adrenaline's BOF is Windows-only, and
its `%USERPROFILE%` anchor is the one piece of its shape that does not
travel).

**It is also an eleven-key switch, and it is not the upstream ten** —
worth stating exactly, because the only thing adopted here is a list, so
how much of it was taken is the whole of the obligation. **Nine** of the
upstream locations above are carried (`.vscode`, `.vscode-insiders`,
`.vscode-oss`, `.cursor`, `.windsurf`, `.codeium\windsurf`,
`.vscode-server`, `.vscode-remote` and, since 2026-11-23,
`.cursor-server`, as their `$HOME` equivalents). **One is not carried at
all:** `Zed\extensions\installed`, by design — Zed's extension model is
`extension.toml` plus WASM, not `package.json`, so it shares neither this
family's builder nor its `scan`, and the design document names it as a
non-goal.

`.cursor-server` **used to be the second**, ruled out deliberately in plan
2's task 7 fix round for one stated reason: nobody had measured Cursor's
remote index behaviour, and this family's design (D1) refuses to ship a
path on an unmeasured assumption. It is now carried because that premise
fell, and the measurement is what moved it rather than a change of
appetite — Cursor's own `product.json` **declares** `serverDataFolderName`
as `.cursor-server`, and a real `cursor-server --install-extension` on the
artefact Cursor's own download API names put both `extensions.json` and the
extension directory under `~/.cursor-server/extensions`, writing that index
directly. Evidence addendum **A9**, second half, in
`docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md`. The
decision and its cost are recorded where coverage is actually read —
`vscodeExtRoot`'s own per-key note (`pkg/command/persist_apply_vscodeext.go`)
and the paired Sigma rule's HONEST SCOPE, which states the part the new root
does **not** buy: the measured writer is `node`, so no writer exclusion can
exist for it. This record points at those, which is the whole of its
obligation: a licence record is not where anyone reads coverage, and that
argument only works if the licence record says where the coverage decision
lives. The sentence this
replaced asserted that no decision for `.cursor-server` was recorded
anywhere in the tree and that the root was simply absent; that was true
before the fix round and false after it, in the one document whose entire
purpose is to state precisely what was and was not taken. (Paraphrased
rather than quoted here on purpose: `docs/doccontract_test.go` greps the
old sentence as a literal, and a verbatim quotation of it inside this
record would trip its own guard.) **Two are additions**, per
decision D5, where the upstream list is short for this purpose:
`.vscodium` and `code-server`'s own `~/.local/share/code-server/extensions`.
Per controller ruling F-P2-1, only the `code` key installs in phase 1; the
remaining ten — including `code-insiders`, whose own index behaviour is
unmeasured on the build this family's activation spike actually ran — are
scan/recon targets only. The C that reads any of them
(`ide_extension_surface.c`) is still not adapted anywhere in this tree;
only the locations, which are a vendor's filesystem choice, not expression.

`docs/doccontract_test.go`'s `TestNoticesRecordTheAdoptedRootList` pins the
paragraph above against the real tables: it parses `vscodeExtFlavourList`
and `vscodeExtInstallFlavourSet` out of the implementation and fails if the
"remaining ten" here ever stops matching them, so a twelfth root — or a
second install target — cannot be added without this record being brought
along with it. It earned that on 2026-11-23: the eleventh root landed and
this guard was the thing that failed, naming the number it wanted.

Verified rather than assumed: a case-insensitive search for "adrenaline"
across `pkg/` and `controller/` matches nothing but
`pkg/bof/armory/catalog.go` and `pkg/bof/armory/catalog_test.go` — an
unrelated, pre-existing BOF catalog entry for `github.com/gavz/Adrenaline_bof`
— a different repository,
already recorded in `README.md`'s armory table with its own "none" licence
and "do not vendor" note. `docs/doccontract_test.go`'s
`TestNoAdrenalineCodeWasAdapted` pins that search, with only that one
collision exempted. `pkg/command/persist_apply_vscodeext.go`'s own comment
does not name the repository at all — deliberately, so this guard's
exemption table never has to grow for a citation at the point of use; it
states the adopted-fact/no-code-adapted substance and points back to this
entry for the provenance and licence position instead.

### securezeron/VsCodeExtLure — no entry, because there is no licence to adopt under

Measured: GitHub's licence API returns **404 on a repository that exists**
(Python, last pushed 2024-07-08); its root holds `README.md`,
`VsCodeLure.sh`, `config.json`, `stage1.py`, `stage2.py` and a `Files/`
directory, and there is no `LICENSE` file anywhere in it. No licence means
all rights reserved, which makes the code unusable as code under any
reading — unlike Adrenaline above, there is no permission to weigh against a
reason not to use it, because there is no licence at all.

Its contribution here is a **technique description only**: it builds a
malicious extension and the `vscode://PublisherId.ExtensionName` URI that
prompts the editor to install it. That description is what `pkg/vscodeext`'s
own, independently written `LureURI()` reproduces the *shape* of; no line of
`VsCodeExtLure`'s Python was read into any file in this tree. This is the
same treatment the design document's constraints table gives `DropSpawn_BOF`
and the other no-licence repos it surveyed: technique descriptions only,
clean-room reimplementation.

### kinghacker0/WhatsApp-OSINT — no entry, because no code was adapted

The Recon card's Phone tab (`pkg/osint/phone*.go`, `controller/phone.go`) was
prompted by this project (MIT), a thin client for a commercial RapidAPI
service. **No code, structure, naming or text** from it is in this tree: every
Go identifier, comment, message and error string is our own, and the upstream
repository was not read into any file here. MIT requires its copyright notice
and permission text to travel with *copies or substantial portions of the
software*; nothing here is a copy or a portion of it, so there is nothing to
carry.

What was taken is the **endpoint map** of the remote service, used as design
input: the six paths (`/wspic/dck`, `/about`, `/wspic/b64`, `/bizos`,
`/devices`, `/privacy`), the host `whatsapp-osint.p.rapidapi.com`, and the two
RapidAPI request headers (`X-RapidAPI-Key`, `X-RapidAPI-Host`) — together with
the JSON field names of the service's own responses, which belong to the
remote service's wire format and not to the wrapper. Those are facts about
someone else's API, and a client for an API has to speak it. They are credited
here as the design input they were, not as adopted work. Nothing else was
taken.

---

## elastic/protections-artifacts (vendored YARA rules, not linked)

**Files:** `detection/third-party/elastic-protections-artifacts/yara-rules/*.yar` (3 files)
**Source:** <https://github.com/elastic/protections-artifacts>
**Pinned commit:** `a87715d87a2babd51b37ff6c55f104fe7e567911` (fetched 2026-11-12)
**Licence:** Elastic License 2.0, reproduced at
`detection/third-party/elastic-protections-artifacts/LICENSE.txt`

Unlike every other entry in this file, **this is not a component the binary
links against**. These are detection rules, used by `scripts/scan-gate.sh` to
scan this framework's own builds with somebody else's signatures. No shipped
artefact contains them and no build reads them.

They are vendored verbatim, including each rule's `author = "Elastic Security"`
and `license = "Elastic License v2"` metadata.

ELv2 grants permission to "use, copy, distribute, make available, and prepare
derivative works". Copying three rule files into this repository is covered by
that grant. Of its three limitations, none applies here: this repository is not
a hosted or managed service offering these rules; there is no licence-key
functionality in a YARA rule to circumvent; and no notice has been altered,
removed or obscured — the files are byte-identical to upstream and the licence
text is vendored beside them.

**The licence was read before anything was copied.** That ordering is recorded
because the alternative, vendoring first and checking afterwards, turns the
check into a formality performed under pressure to keep what is already there.

Three of upstream's 1057 rule files are vendored. That subset is justified by a
measurement rather than by selection: the full pinned set was compiled and run
over five builds of this framework first, and exactly these three fire.
`scripts/scan-gate.sh --full` repeats that whole-set run from the same pin, so
the claim is reproducible rather than asserted. The reasoning is in
`detection/third-party/elastic-protections-artifacts/README.md`.

## Copies of the relevant licences

- **GNU General Public License v3.0:** this repository's own `LICENSE` — the same text `cmprmsd/BusyBOF` is licensed under, so no second copy is vendored
- **GNU Lesser General Public License v3.0:** `vendor/github.com/yggdrasil-network/yggdrasil-go/LICENSE` (contains the full LGPL3 text and the static-linking exception)
- **Mozilla Public License 2.0:** `vendor/github.com/Arceliar/ironwood/LICENSE`
- **Elastic License 2.0:** `detection/third-party/elastic-protections-artifacts/LICENSE.txt` — also at <https://www.elastic.co/licensing/elastic-license>
- **MIT (pion):** `vendor/github.com/pion/turn/v4/LICENSE`, `vendor/github.com/pion/logging/LICENSE` — pointed at here for convenience; see the section above for why neither has an entry of its own

The GNU texts and the MPL are also retrievable from
<https://www.gnu.org/licenses/gpl-3.0.html>,
<https://www.gnu.org/licenses/lgpl-3.0.html> and
<https://www.mozilla.org/en-US/MPL/2.0/> respectively. (This sentence used to
say "the first two of those", which stopped being true the moment GPL-3.0 was
added at the top of the list — a positional reference into a list breaks on
every insertion, so the licences are named instead.) For MIT, read the
vendored copies rather than a generic template: the copyright line is part of
the licence text, and the two above are byte-identical (`cmp` on them is
silent) and both read `Copyright (c) 2023 The Pion community
<https://pion.ly>`.
