# Evasion Architecture — Diagrams

> **Source of truth for the rendered wiki:** this document's diagrams are mirrored in
> [`docs/wiki/Evasion-Architecture-Diagrams.md`](wiki/Evasion-Architecture-Diagrams.md),
> which is compiled into the self-contained offline wiki
> (`docs/wiki/raccoons-den-wiki.html`) by `python3 docs/wiki/build-wiki.py`. GitHub
> renders the Mermaid below natively; keep the two copies in sync when editing.

Ten Mermaid diagrams of Raccoon's Den's evasion architecture — from
build-time polymorphism through network and runtime evasion to operational
burn detection. Prose context: [`THREAT-MODEL.md`](THREAT-MODEL.md) and the feature pages in the
[Wiki](wiki/Home.md).

> **Honesty contract.** The diagrams show the *implemented* design. Where a
> building block has a documented rest-gap (e.g. Sleep-Masking only masks the
> BOF region, not the Go heap), the labeling of the respective feature page
> applies — a documented gap is not a shipped capability.

---

## 1. Evasion Stack Overview

*Figure — the six evasion layers from build time to operational security.*

```mermaid
graph TB
    subgraph "Layer 1: Build-Time Polymorphism"
        G[garble -tiny -seed=random<br/>-literals only with --garble-literals]
        JG[Junk-Globals — Random .data Layout]
        JC[Junk-Code Injection — 3-6 functions, Platform-Flavored]
        BP[Build-Permutation — Random Stamp, unique Hash]
    end

    subgraph "Layer 2: Nim-Loader Hardening"
        IAT[IAT-Camouflage — 19 Decoy-Imports, 5 DLLs, Polymorphic Bitmask]
        SOB[String Obfuscation — XOR-Rolling, no plaintext in .rdata]
        ISC[Indirect Syscalls — Hells+Halos Gate, ntdll-Gadget]
        SM[Sleep-Masking — RC4 Region-Encryption, PAGE_NOACCESS]
    end

    subgraph "Layer 3: Network Evasion"
        UTLS[uTLS — Chrome/Firefox/Safari JA3]
        OBFS[ObfsConn — AES-CTR Wire Obfuscation]
        GK[Gatekeeper — Knock-Auth + Cover-Site]
        MIM[Polling-Mimicry — Verb-Mix, Browser-Headers]
        TS[Traffic-Shaper — Padding, Jitter, Cover-Traffic]
        MP[Malleable Profiles — YAML, 4 profiles, Burp-Import]
    end

    subgraph "Layer 4: Runtime-Evasion BOFs"
        HWBP[HWBP AMSI/ETW — DR0-DR3, VEH, no patches]
        CSS[Call-Stack-Spoofing — Synthetic Frames ntdll]
        HG[Indirect Syscalls BOF — Hells Gate in the BOF layer]
        PP[PoolParty — Thread-Pool Worker Hijack]
        SMB[Sleep-Mask BOF — Ekko-Style, Timer-Queue]
    end

    subgraph "Layer 5: Delivery-Evasion"
        NL[Nim-Loader — 3 disguise formats]
        IW[Installer-Wrapper — Trojanized installer]
        AB[App-Bundle — macOS Gatekeeper-Evasion]
        SMBS[SMB Server — quarantine-free delivery]
    end

    subgraph "Layer 6: Operational Security"
        BC[BlueCheck — VT-Burn-Detection]
        AM[Auto-Morph — binary rotation on burn]
        EK[Environmental Keying — Domain-Join, CPU, Debugger]
        SD[Self-Destruct + TTL — Ephemeral by Default]
    end

    G --> JG --> JC --> BP
    BP --> NL
    NL --> IAT --> SOB --> ISC --> SM
    SM --> UTLS --> OBFS --> GK --> MIM --> TS --> MP
    MP --> HWBP --> CSS --> HG --> PP --> SMB
    NL --> IW --> AB --> SMBS
    BC --> AM --> EK --> SD
```

---

## 2. Build Pipeline (kitgen to Binary)

*Figure — kitgen extracts, injects junk, garbles, mutates and bakes in the Ed25519 key; then the delivery modes branch off.*

```mermaid
flowchart LR
    OP[Operator] -->|kitgen generate| KG[kitgen]
    KG -->|Step 1| SRC[Source Extraction]
    SRC -->|Step 2| JUNK[Junk-Injection<br/>junk.go + junkcode.go<br/>Platform-Flavored]
    JUNK -->|Step 3| GARBLE[garble build<br/>-tiny -seed=random<br/>-literals only with --garble-literals]
    GARBLE -->|Step 4| MUTATE[Binary-Mutation<br/>PE/ELF Metadata-Cleaner]
    MUTATE -->|Step 5| SIGN[Ed25519-Key<br/>bake in via ldflags]
    SIGN -->|stageless| RASCAL[Go-Rascal Binary]
    SIGN -->|nim-loader| NIMENC[RC4-Encrypt<br/>Disguise-Format]
    NIMENC --> NIMC[Nim-Compile<br/>+ IAT-Camouflage<br/>+ strobf<br/>+ Indirect Syscalls]
    NIMC --> PAIR[Loader + Payload]
    SIGN -->|installer-wrap| WRAP[Embed Installer<br/>+ Rascal-Payload]
    WRAP --> WNIMC[Nim-Compile<br/>with installer flags]
    WNIMC --> INST[Trojanized installer]
```

---

## 3. Junk-Code Retention (Opaque Predicate)

*Figure — why the linker keeps dead junk code: an opaque predicate over an ldflags variable that the compiler cannot prove away.*

```mermaid
flowchart TD
    INIT[init] -->|Stamp = ldflags-injected| OF[_opaqueFalse]
    OF -->|sum Stamp bytes less than 0 ?| CHECK{Result}
    CHECK -->|ALWAYS false<br/>byte sum >= 0| SKIP[Junk is never executed]
    CHECK -->|Compiler cannot prove<br/>Stamp is var not const| RETAIN[Linker keeps the code]
    SINK[_junkSink = addresses of all junk funcs] -->|Address-Taking| RETAIN
    RETAIN --> TEXT[.text contains real basic blocks<br/>zero runtime cost]
```

---

## 4. Nim-Loader Sleep-Masking Cycle

*Figure — between two active phases the entire Go region is RC4-encrypted and set to PAGE_NOACCESS.*

```mermaid
sequenceDiagram
    participant L as Nim-Loader
    participant M as Memory Go-Region
    participant K as Kernel

    Note over L,M: Go-Rascal ACTIVE (Mesh, BOFs, Harvest)
    L->>M: VirtualProtect(RW)
    L->>M: RC4-Encrypt(entire Go region)
    L->>M: VirtualProtect(NOACCESS)
    Note over M: No scannable code/heap/pclntab
    L->>K: Sleep(interval)
    Note over L: Timer-Callback / Sleep-Return
    L->>M: VirtualProtect(RW)
    L->>M: RC4-Decrypt(entire Go region)
    L->>M: VirtualProtect(EXECUTE_READ)
    Note over L,M: Go-Rascal ACTIVE again
```

---

## 5. Indirect Syscalls (Hells Gate + Halos Gate)

*Figure — SSN resolution via Hells Gate; if the stub is hooked, fall back to Halos Gate (neighbor scan); the syscall runs through an ntdll gadget, RIP stays in ntdll.*

```mermaid
flowchart TD
    START[ntAllocRW size] --> INIT[initSyscalls]
    INIT --> PEB[PEB-Walk<br/>gs 0x60 Ldr ntdll Base]
    PEB --> EXPORT[Export-Directory-Parse<br/>NtAllocateVirtualMemory Stub]
    EXPORT --> HG{Hells Gate<br/>Stub-Prologue clean?<br/>4C 8B D1 B8 SSN}
    HG -->|Yes| SSN[Extract SSN]
    HG -->|No hooked| HALO[Halos Gate<br/>scan +-16 neighbors]
    HALO --> NEIGHBOR{Neighbor clean?}
    NEIGHBOR -->|Yes| CALC[SSN = neighbor SSN +- offset]
    NEIGHBOR -->|No| FAIL[Fallback VirtualAlloc API]
    SSN --> GADGET[Find gadget<br/>0F 05 C3 syscall ret<br/>in ntdll]
    CALC --> GADGET
    GADGET --> STUB[Naked Stub<br/>mov r10 rcx<br/>mov eax SSN<br/>jmp gadget]
    STUB --> NTDLL[Syscall executed<br/>RIP points to ntdll]
    FAIL --> API[kernel32 VirtualAlloc<br/>RIP points to loader]
```

---

## 6. BlueCheck Auto-Morph Lifecycle

*Figure — periodic VT lookup (GET-only); on detected burn, rebuild with a new permutation, Ed25519 signature and optional mesh push.*

```mermaid
flowchart LR
    BUILD[kitgen generate<br/>--permutate] --> DEPLOY[Deploy<br/>Hash abc123]
    DEPLOY --> TRACK[BlueCheck tracks<br/>Hash abc123]
    TRACK --> POLL[Periodic<br/>VT-Lookup<br/>GET only]
    POLL -->|200 sample known| BURN[BURNED<br/>3/72 Detections]
    POLL -->|404 unknown| CLEAN[CLEAN]
    CLEAN --> POLL
    BURN -->|OnBurn notify| WEBHOOK[Slack/Teams Webhook]
    BURN -->|OnBurn rebuild| REBUILD[kitgen generate<br/>--permutate<br/>new hash def456]
    BURN -->|OnBurn morph| MORPH[Rebuild +<br/>Mesh-Push to peers]
    REBUILD --> SIGN2[morph-sign Ed25519]
    MORPH --> SIGN2
    SIGN2 --> NEWTRACK[BlueCheck tracks<br/>new hash def456]
    NEWTRACK --> POLL
```

---

## 7. Network Evasion Stack

*Figure — from the application layer to the egress layer; the transport cascade is mesh-first with CDN/Polling/LoTS as fallbacks.*

```mermaid
flowchart TB
    subgraph "Application Layer"
        CMD[C2 Command/Response]
        ENV[NaCl-Secretbox Envelope<br/>PSK-derived Key]
    end
    subgraph "Presentation Layer"
        MPR[Malleable Profile<br/>REST-API Body-Template<br/>Endpoint-Rotation<br/>Verb-Mix 70/25/5]
        HJ[Human-Jitter<br/>Burst/Idle/Night]
        CT[Cover-Traffic<br/>Crypto-Random Padding]
        CD[Cover-DNS<br/>Google Microsoft etc]
    end
    subgraph "Transport Layer"
        UTLS2[uTLS Chrome/Firefox JA3]
        OBFS2[ObfsConn AES-CTR]
        GK2[Gatekeeper Knock-Auth<br/>Cover-Site on probe]
    end
    subgraph "Egress Layer"
        MESH[P2P Mesh Prio 1]
        CDN[CDN WebSocket Prio 2]
        POLLR[HTTPS Polling Prio 3]
        LOTS[LoTS 6 SaaS-Backends Prio 4]
        EGRR[Egress Rotator<br/>GCP + Azure + AWS]
    end
    CMD --> ENV --> MPR --> HJ --> CT
    CD -.-> HJ
    CT --> UTLS2 --> OBFS2 --> GK2
    GK2 --> MESH
    GK2 --> CDN
    GK2 --> POLLR
    GK2 --> LOTS
    POLLR --> EGRR
```

---

## 8. Delivery Paths

*Figure — kitgen's delivery modes and the Nim-Loader's three disguise formats.*

```mermaid
flowchart TD
    KG2[kitgen generate] --> MODE{Delivery mode}
    MODE -->|stageless| SL[Go-Binary<br/>garble + junk + mutate]
    MODE -->|staged| ST[Go-Stub ~11 MB<br/>+ Cloud-Payload]
    MODE -->|nim-loader| NL2[Nim-Loader + RC4-Payload]
    MODE -->|installer-wrap| IW2[Nim-Wrapper<br/>+ Installer + Payload]
    MODE -->|app-bundle darwin| AB2[.app Bundle + Custom-Icon]
    NL2 --> DIS{Disguise format}
    DIS -->|Raw-RC4| DLL[slack.dll]
    DIS -->|IPv4-List| TXT[ip4_list.txt]
    DIS -->|JSON-Config| JSON[sync-config.json]
    IW2 --> WRAP2[MicrosoftTeamsUpdate.exe]
    AB2 --> SMB2[SMB-Server<br/>no quarantine]
    SL --> TARGET[Target-Host]
    ST --> TARGET
    DLL --> TARGET
    TXT --> TARGET
    JSON --> TARGET
    WRAP2 --> TARGET
    SMB2 --> TARGET
```

---

## 9. IAT-Camouflage Polymorphism

*Figure — each build gets a different IAT fingerprint via a polymorphic bitmask (524288 combinations).*

```mermaid
flowchart LR
    subgraph "Build 1 Mask 0x3A1F7"
        B1K[kernel32<br/>VirtualAlloc CreateProcess<br/>GetTickCount GetACP]
        B1U[user32<br/>GetSystemMetrics GetSysColor<br/>GetCaretBlinkTime]
        B1A[advapi32<br/>GetUserNameA]
        B1S[shell32<br/>SHGetFileInfoA]
    end
    subgraph "Build 2 Mask 0x5C8E2"
        B2K[kernel32<br/>VirtualAlloc CreateProcess<br/>GetCurrentProcessId GetSystemDefaultLangID]
        B2U[user32<br/>GetDoubleClickTime GetDesktopWindow<br/>GetActiveWindow]
        B2G[gdi32<br/>GetStockObject GetDeviceCaps]
        B2V[version.dll<br/>GetFileVersionInfoSizeA]
    end
    B1K -.->|Each build has<br/>a different IAT fingerprint<br/>524288 combinations| B2K
```

---

## 9b. Binary Mutation: two goals that disagree about one field

*Figure — the post-compilation metadata pass has two mutually exclusive targets. The
same checksum byte is correct in one and wrong in the other, so the goal is chosen,
never defaulted.*

```mermaid
flowchart TB
    ART[Built artefact<br/>PE from kitgen / loader / scgen] --> GOAL{What is being defeated?}

    GOAL -->|"MATCHING<br/>(default)"| FP[fingerprint-removal]
    GOAL -->|"a static ML CLASSIFIER<br/>(binmutate -ml)"| ML[ml-hygiene]

    FP --> F1[Rich header wiped]
    FP --> F2[section names wiped]
    FP --> F3[Go build ID wiped]
    FP --> F4[debug dir + PDB path wiped]
    FP --> F5["CheckSum := 0<br/>cannot be compared"]

    ML --> M1[same wipes as above]
    ML --> M2["MajorLinkerVersion := 0<br/>MinorLinkerVersion := 0<br/>Go emits 3.0, which no<br/>real compiler emits"]
    ML --> M3["CheckSum := CORRECT<br/>ordinary software has one;<br/>Go writes none at all"]

    F5 -.->|"direct conflict"| M3
```

**Why both exist.** Anti-matching wants fields that no longer line up with a known
artefact, so zeroing the checksum is right. A classifier is not matching — it scores a
feature vector, and a zero checksum is itself a malware-ish input because real signed
software almost always carries a correct one. Running both passes in sequence undoes
part of each; `Report.Goal` records which one ran.

**Measured on this tree's own artefacts.** A Go-linked PE already has
`TimeDateStamp = 0` and no debug directory, so two of the four classic steps are
no-ops here. The two that are not: `linker = 3.0` (a plain "built by Go" tell) and
`CheckSum = 0` (Go writes none). Verified by executing both the unmutated and the
mutated image on real Windows 11 ARM64 — same output, `exit=0` — so the pass is
loader-safe as a measurement rather than as an argument.

### The same question for ELF and Mach-O, measured

**Linux / ELF — yes, and the adaptation is the INVERSE of what it looks like.** The
provenance half was already covered more thoroughly than the PE half ever was
(`.comment` is the compiler-version analogue, plus build-ID notes, symbols, debug
sections). And ELF has **no checksum**, so the "fix the validity field" half has no
counterpart at all.

What it does have is the same conflict, larger, plus one field where keeping the
structure was itself the anomaly. Counted across real system binaries:

| | Alpine | Debian | together |
|---|---|---|---|
| ELF64 binaries scanned | 414 | 310 | **724** |
| **without** a section-header table | 0 | 0 | **0 (0.0%)** |
| with `.note.gnu.build-id` | 413 | 310 | **723 (99.9%)** |

The anti-matching pass removes both — correct for its purpose, and a shape that occurs
in **none** of those 724 files (removing the table also goes beyond `strip(1)`, which
keeps it). So `ml-hygiene` does **less** to an ELF: zero the contents, keep the
structure, and refill the build-id *descriptor* with random bytes instead of emptying it,
because present-but-unique reads as ordinary while absent does not. Measured on one
artefact: 26 sections kept, `.text` kept, `.symtab` 54312 B zeroed, build-id note
well-formed with a fresh ID — and it still runs.

The cost points the other way and is why this is a goal, not an improvement: a kept
section table gives signature and YARA matching more to work with.

**But keeping the structure kept one thing the population does not have.** Re-measured
with `conform -describe` across both distributions:

| | Alpine (64) | Debian (267) | together (331) |
|---|---|---|---|
| `has_section_headers` | 100% | 100% | 100% |
| `has_build_id_note` | 98.4% | 100% | 99.7% |
| **`has_symtab`** | 4.7% | **0%** | **3/331 = 0.9%** |
| `has_comment` | 70.3% | **0%** | 13.6% |

Zeroing `.symtab`'s contents matches the population on *emptiness* and leaves the
artefact in the 0.9% on *presence* — distribution binaries are stripped, so a
present-but-blank symbol table is the unusual shape. `StripSymtab` (`-strip-symtab`, in
the conformity preset) therefore removes the `.symtab` and `.strtab` **entries** from the
kept table: `strip(1)`'s shape rather than a debug build's.

Removing an entry renumbers every later section, so references move with them — and a
reference that would *dangle* cannot be rewritten at all, so the whole operation is
**declined with the reason** rather than producing an ELF whose cross-references lie.

Measured against the Debian population, the progression is clean:

```
base.elf                 3 × ALONE   has_symtab, symtab_has_content, section_count
-keep-structure          2 × ALONE   (zeroing fixed symtab_has_content)
-conform (with the drop) 1 × ALONE   section_count
```

Verified by execution on Alpine **and** Debian (both print `ALIVE`, exit 0) and by
`debug/elf`: 26 → 24 sections, `.symtab`/`.strtab` gone, `.shstrtab` intact, no dangling
`sh_link`, and `Symbols()` now fails with "no symbol section" — which is what a stripped
binary does.

**`section_count` is the one left, and it is not fixable here.** Go emits 26 sections;
Debian's are 27–31, so the count was already outside that range *before* the drop. Adding
sections is a build-time change. Note also that `.comment` is carried by 70.3% of Alpine
and 0% of Debian, so there is no cross-distribution right answer for it — which bounds
how far this kind of conformity can be taken.

**macOS / Mach-O — not as an in-place edit at all.** Go ad-hoc signs its own darwin
binaries (`flags=0x20002(adhoc,linker-signed)`) and the platform enforces it. Flipping
**one bit** of `LC_UUID` — a pure provenance field — gave **exit 137 (SIGKILL)** on the
first run. The only workable shape is edit-then-re-sign, which was also measured:
`codesign -s - --force` makes it run again and the edit survives.

The cure leaves its own trace, and that is stated rather than sold: the flags become
`0x2 (adhoc)`, so the `linker-signed` bit the Go toolchain set is gone — one toolchain
fingerprint traded for another, with a sign nobody here can measure. It also needs
`codesign`, so the build host must be a Mac, and re-signing changes the file size.
Fat binaries are refused: each slice carries its own signature.

### Then a real engine was asked, and it contradicted the premise

Everything above is a statement about *feature inputs*. The claim that mattered — that
moving those inputs lowers a classifier's score — went unmeasured, so `cmd/aiscore` was
built to ask one: an operator-supplied commercial static-AI engine, loaded by path,
reporting its own score and verdict. One engine, API 6.0.0, two files: a 1.6 MB Go
hello-world and this tree's own 41 MB `rascal` build. The bundle was decomposed so a
change could be attributed to a single field.

| variant | hello.exe | Δ | rascal.exe (41 MB) | Δ |
|---|---|---|---|---|
| baseline | 0.6186 | — | 0.0678 | — |
| valid checksum only | 0.5627 | **−0.056** | 0.0954 | **+0.028** |
| linker `0.0` only | 0.7608 | **+0.142** | 0.1223 | **+0.055** |
| both | 0.7176 | +0.099 | 0.1691 | +0.101 |
| wipes only (default goal) | 0.6422 | +0.024 | 0.0785 | +0.011 |
| **`MLHygiene()` — all of it** | **0.7802** | **+0.162** | **0.2315** | **+0.164** |

Higher is worse. **The bundle raised the score on both files, substantially.** Zeroing
the linker version — the field carrying the largest published credit in the recipe this
implements — moved it the wrong way on both. The valid checksum, the only field that
behaved as advertised, did so on one file and hurt on the other.

With hindsight the linker result agrees with this tree's own reasoning: `0.0` is emitted
by **no** real compiler, so it is not a benign value but an impossible one. `3.0` reads
as "built by Go"; `0.0` reads as "built by nothing", which is more anomalous, not less.

**What that settles and what it does not.** One engine, one version, two files. Enough to
say the premise does not hold *for that engine*; not enough to discard the technique, and
not enough to flip a default on n=2. So the options are unchanged and the measurement
sits in `pkg/mutate/conformity.go`, where somebody decides whether to switch it on, rather
than in a changelog. Anyone enabling this against a specific product should measure that
product.

**What it still does not establish.** A score is not a detection: what a deployed agent
does with one depends on policy no harness here can see. The report states the before and
after of every field it touched; that remains the honest output.

**The engine is not in this tree and is not named by it.** Engines are third-party
licensed binaries; `cmd/aiscore` takes one by path, ships none, and prints the engine's
*own* self-reported version strings so a measurement stays attributable at runtime
without the repository identifying anything.

### A second, reproducible model agrees — and names the single feature responsible

The commercial engine's numbers cannot be reproduced from this repository, which is the
price of not naming it. [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) can
be: Apache-2.0, published feature extractor, downloadable LightGBM models, driven by
`scripts/ember_score.py`. Same two files, same decomposition, `EMBER2024_Win64.model`
(2568 features, 500 trees):

| variant | hello.exe | Δ | rascal.exe | Δ |
|---|---|---|---|---|
| baseline | 0.9934 | — | 0.0932 | — |
| wipes only (default goal) | 0.9963 | +0.003 | 0.2515 | **+0.158** |
| wipes + valid checksum | 0.9961 | +0.003 | 0.2652 | +0.172 |
| wipes + linker `0.0` | 0.9982 | +0.005 | 0.3921 | **+0.299** |
| **`-ml`, the whole bundle** | 0.9981 | +0.005 | **0.4092** | **+0.316** |

Same direction, same field responsible, larger magnitude. `hello.exe` is **saturated** —
an unmodified Go hello-world already scores 0.993 to this model, so it cannot move much,
which is itself worth knowing about Go artefacts.

**And it is one feature out of 2568.** `--vs` reports which feature *groups* move, which
is what turns "the score rose" into an attributable statement. Against the default goal,
the checksum edit moves **1** of the 74 hashed header features and the linker edit moves
**1**; everything else in the diff is byte-histogram noise from four changed bytes in a
41 MB file. So ≈+0.14 of score came from a single hashed header bucket flipping. The
finding is therefore not "the technique is backwards" but "the model is extremely
sensitive to one feature, and this recipe moves it the unhelpful way".

**The ELF model was a trap, and this is the correction.** The release ships an
`EMBER2024_ELF.model`, so the obvious move is to score the ELF mutation with it — which
is what happened first, producing numbers so flat that the 41 MB base, default and
`keep-structure` builds were *identical to six decimals*. The reason: `thrember` has **no
ELF extractor**. `predict_sample` is documented "Predict a PE file" and hardwires
`PEFeatureExtractor`. Measured rather than assumed — for an ELF whose entire
section-header table had been removed, the `header`, `section`, `imports`, `exports`,
`datadirectories`, `richheader`, `authenticode` and `pefilewarnings` groups moved by
**0**, all 1 872 of them; only byte histograms and strings shifted. `ember_score.py` now
**refuses** non-PE input rather than scoring it, because a number driven purely by byte
statistics while wearing the costume of a classifier score is worse than no number.

### What was changed as a result

The conformity count was then run from the other direction, against **171 real PEs in
`C:\Windows\System32`** — the population question, asked of Windows:

| property | share of 171 System32 PEs |
|---|---|
| `linker_version_zero = true` | **0** |
| `any_section_name_wiped = true` | **0** |
| `checksum_zero = true` | **0** |
| `timestamp_zero = true` | **0** |

So the two edits point in **opposite directions**. Fixing the checksum moves a Go binary
from alone-in-171 to agreeing with all of them; zeroing the linker version moves it from
agreeing with all of them to alone. The section-name wipe does the same. Counting how
many properties a file is *alone* on:

```
hello.exe        (unmutated)             3 × ALONE
hello.exe        (default goal)          4 × ALONE   ← worse than unmutated
old -ml preset   (checksum + linker)     3 × ALONE   ← traded one anomaly for another
-conform preset  (after this change)     1 × ALONE
```

Three changes followed, and the goal was renamed with them:

1. **`ZeroLinkerVersion` is out of the preset.** Bad on both axes; still available as
   `-zero-linker` because the reasoning may not hold for another toolchain or model, but
   a caller has to ask for it by name.
2. **The PE section-name wipe is now a knob** (`-keep-section-names`, set by the preset).
   It was unconditional in *both* goals and was the one edit that measured badly on both
   axes with no way out. It remains the **default**, because defeating a signature is the
   default goal's actual job and names are what signatures key on.
3. **`ml-hygiene` is now `conformity`** (`MLHygiene()` → `Conformity()`, `-ml` →
   `-conform`). The old name promised evasion of a static ML classifier and the
   measurement refuted it. What is left in the preset — valid checksum, kept section
   names, kept ELF structure, Mach-O re-sign — is exactly the set a measured population
   supports, and it claims nothing about any model. `-ml` still works and says why it
   changed, because the preset a script asks for is no longer the one it would have got.

### Re-measured, and the timestamp closes the gap

The changes were then measured against all three yardsticks. Same two files, same two
models:

| | EMBER hello | EMBER rascal | engine hello | engine rascal | System32 `ALONE` |
|---|---|---|---|---|---|
| baseline | 0.9934 | 0.0932 | 0.6186 | 0.0678 | 3 |
| default goal | 0.9963 | 0.2515 | 0.6422 | 0.0785 | 4 |
| old `-ml` bundle | 0.9981 | 0.4092 | 0.7802 | 0.2315 | 3 |
| `-conform`, no timestamp | 0.9924 | 0.1033 | 0.5627 | 0.0954 | 1 |
| **`-conform` (current)** | 0.9943 | 0.1296 | **0.5627** | 0.0954 | **0** |

On `hello.exe` the preset now scores **below the unmutated baseline on both models** — the
first time any mutation here improved a score instead of worsening it. On `rascal` most of
the old damage is gone (0.1296 against 0.4092), though it remains slightly above the
untouched file.

**The timestamp is the first edit where the two axes disagree**, which is stated rather
than smoothed over. Go writes 0, and 0 is carried by 0 of 171 System32 PEs and 4 of 364
under Program Files — the single worst value in every population measured. Replacing it
takes the conformity count from 1 to **0**. The commercial engine does not react at all
(identical scores to six decimals, so it evidently does not read the field). EMBER2024
does read it and dislikes the change: +0.026 on rascal, +0.002 on hello. It stays in the
preset because the goal is named conformity and 0 is measurably the worst available value;
`-timestamp=keep` declines it.

**Which replacement conforms depends on the population**, which is why this is a mode and
not a boolean:

| share whose timestamp reads as an actual date | |
|---|---|
| `C:\Windows\System32` (171 PEs) | 25.7% |
| `C:\Program Files` (364 PEs) | 47.3% |
| `C:\Program Files (x86)` (258 PEs) | 67.8% |

Microsoft builds its own system binaries with `/Brepro`, which writes a hash of the build
inputs into the field instead of a date, so System32 argues for a non-date while
third-party software mostly carries a real one. These artefacts do not pose as Microsoft
system components, so the third-party populations are the right reference — a *choice*
with a stated basis, not an obvious fix.

**And across all three populations — 793 PEs — not one carries a zeroed linker version or
an all-zero section name.** That is what the removal of those two edits rests on now,
rather than on the single population it started from.

**The conformity count saturates on a diverse population**, which bounds the claim:
against `C:\Program Files` every variant scores 0 `ALONE`, including the unmutated file,
because 1.1% of that population carries a zero timestamp and 2.5% a zero checksum. "Alone"
only discriminates on a homogeneous population, so the System32 figures are the strict
case, not the typical one.

**What is left is a build-time problem, not an in-place one.** The remaining conformity
headroom is the resource directory (98.2% of System32 carries one, Go builds carry none)
and the debug directory (98.8% / none). Neither can be added by editing bytes in place,
so neither is in scope for this pass.

### The corpus run, which settles the direction and dissolves its importance

Everything above is n=2. Repeated across **28 real programs** from this tree (every
`cmd/*` plus `rascal` and a hello-world, 1.6–41 MB), paired per program, three variants
each:

| | EMBER2024 | commercial engine |
|---|---|---|
| fingerprint-removal vs. baseline | **26/28 worse**, median +0.019 | **28/28 worse**, median +0.021 |
| conformity vs. baseline | 14 worse / 14 better, median −0.000 | 12 worse / 16 better, median −0.003 |
| conformity vs. fingerprint-removal | **27/28 better**, median −0.015 | 18/28 better, median −0.022 |

The direction found on two files holds on twenty-eight. The default goal is *reliably*
worse than doing nothing; the conformity goal is reliably better than the default and a
wash against an untouched binary.

**And then the calibration, which is the actual result.** Scored against the software
installed on the same machine:

| population | EMBER2024 median | engine median |
|---|---|---|
| 150 System32 DLLs | 0.0001 | **all 120 refused** |
| Program Files EXEs (132 / 98 scorable) | 0.0038 | 0.0139 |
| our 28 artefacts, untouched | 0.9444 | 0.4130 |
| our 28 artefacts, conformity | 0.9417 | 0.3634 |

Real third-party software sits at 0.004 and 0.014. These artefacts sit at 0.94 and 0.41 —
two to three orders of magnitude away on one model, thirty times on the other — while
every mutation here moves the number by 0.02 to 0.04. **The header-level pass is noise at
the scale that matters.** That is consistent with the per-feature attribution: the fields
this pass edits are 74 of EMBER's 2568 features, and one hashed bucket moves per edit. The
distance lives in what the binary *contains* — byte and entropy histograms, strings,
imports — which no in-place metadata pass touches.

**The verdict never changed.** Across all three variants the commercial engine returned
the same **24 suspicious / 4 benign**. Not one file crossed its threshold in either
direction.

So the honest recommendation: prefer `--mutate=conform` over `--mutate=fingerprint`
against a static classifier, because it is measurably less bad and costs nothing — and do
not expect either to decide anything. If a static classifier is the threat, the lever is
the content and the toolchain, not the header.

**The engine refuses DLLs.** All 120 System32 DLLs returned `scan result 4` with no result
callback. `cmd/aiscore` reports that as an error rather than as a benign 0.0, which is why
it shows up here as a property of the engine instead of as 120 fake zeroes in a table.

**Bounds.** Program Files is not a like-for-like comparison: that software is signed and
resource-rich, and both populations may well be in EMBER's goodware training set. Two
models, one version each.

### 9c. The import table, which is where the distance actually was

The calibration above said the gap lives in what the binary *contains*. It had a cause
nobody here had identified, and it is published: Fabian Mosch's
[Evading Machine Learning Based Detections](https://msecops.de/blog/posts/ml-evasion/)
(companion to his x33fcon talk *The Art of Evasion*, building on
[mez0's EMBER evaluation](https://mez0.cc/posts/evaluating-implants-with-ember/))
describes the same effect for Nim: an ML engine learns a **language's uniform import
table**, until even a hello-world in that language is flagged — *"because every Nim binary
contains the exact same benign-looking imports in its IAT"*.

Measured here, that is exactly our shape:

```
Go windows/amd64 PE → 48 imported functions, all 48 from kernel32.dll, in EVERY build
```

Which is why an unmodified Go hello-world scores 0.993 on EMBER2024. The hypothesis
logged as unexplained in Test 102 now has an answer.

**The lever follows from the cause.** The same analysis reports benign IAT entries as the
largest downward lever on an EMBER score. For a pure-Go binary (`CGO_ENABLED=0`, internal
linking) that needs the directive the Go runtime uses for its own kernel32 imports:

```go
//go:cgo_import_dynamic localName RealName "some.dll"
//go:linkname localName localName
var localName uintptr
```

plus a package-level reference so dead-code elimination keeps it. `buildtag.JunkOptions`
generates these per build; `--junk-code` enables them and `--iat-camouflage` sizes them.

**Measured on a rascal build** — sweeping the count, both models:

| +IAT | EMBER2024 | Δ | commercial engine | Δ |
|---|---|---|---|---|
| 0 | 0.0837 | — | 0.0948 | — |
| 40 | 0.0526 | −0.031 | 0.0287 | −0.066 |
| 80 | 0.0588 | −0.025 | 0.0177 | −0.077 |
| **120** | **0.0295** | **−0.054** | **0.0184** | **−0.076** |
| 133 (pool max) | 0.0383 | −0.045 | 0.0247 | −0.070 |

**The first lever in this tree that improves both models.** The engine's best run reached
0.0125, below its 0.0139 median for real third-party software. Three independent draws at
120 varied by only ±0.005, an order of magnitude less than the effect.

**It is a plateau, not a ramp.** At the pool maximum both models get worse again, so the
default draws randomly in 96–133 rather than maximising — which also keeps the import
count from becoming a constant of its own.

**Two constraints the pool obeys, both from the source material.** Malware-typical
imports move the score the *wrong* way, so the injection, credential and
process-manipulation cluster is absent by construction and asserted absent by test
(`OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`,
`EnumProcesses`, `CryptUnprotectData`, `SetWindowsHookEx`, `GetAsyncKeyState`, …). And a
camouflage that looks identical every build becomes the indicator it was meant to avoid,
so the draw, its size, the local symbol names and the number of generated files are all
per-build random.

**What it costs, stated plainly.** The image then load-time-depends on `user32`, `gdi32`,
`ole32`, `oleaut32`, `shlwapi`, `shell32`, `version`, `winmm`, `comdlg32` and `advapi32`.
All in-box on desktop and Server Core — but a trimmed install may lack some and the
process then **does not start at all**, which is why the pool holds only long-standing
exports and why the test executes the result instead of only parsing it. An analyst also
sees GUI imports a headless implant never calls: the addresses are referenced, never
called, so "is any of this used" has a clear answer.

**`.pdata` does not apply to Go.** The source material lists a larger function table as a
further (small) lever. A 41 MB Go binary already has **~34 500** `.pdata` entries and
adding 64 junk functions does not move that number. The lever is already saturated by the
runtime.

### What the measurements changed in the defaults

| setting | before | now | why |
|---|---|---|---|
| UI mutation goal | `fingerprint-removal` | **`conformity`** | 0 vs 4 `ALONE` properties; better on both models than the alternative |
| `--junk-code` (UI) | off | **on, with IAT camouflage** | the only lever measured to improve both models |
| `--garble` | opt-in, undocumented cost | opt-in, **cost in the flag text** | +0.76 EMBER, and the only lever that flipped a product verdict |
| `--mutate` itself | off | off | conformity is a *wash* against doing nothing; turning it on by default would claim a gain the corpus does not show |

**Windows Defender, for completeness.** No detection on any variant, before or after,
engine 1.1.26090.9 / signatures 1.461.31.0, real-time protection on and the directory not
excluded. Cloud lookup was disabled for the scan so the verdict is the local engine's own
and nothing left the lab. A **null result with no headroom**: the unmutated baseline is
already clean, so it cannot distinguish a working mutation from an irrelevant one.

**Provenance.** The four-field recipe is the one demonstrated publicly by
[BinarySoap](https://github.com/kyle41111/BinarySoap), crediting @0xTriboulet's 44CON
talk on evading the machine classifier. That repository ships **no license**, so
nothing in it is copied: `pkg/mutate/conformity.go` is a clean-room Go implementation
against the PE specification, with its own checksum routine (including the trailing
byte of an odd-length image, which a truncating implementation silently drops), its
own bounds handling, and a refusal to mutate an Authenticode-signed image. Its
published per-field model attributions are deliberately not reproduced — they were
measured against a model this tree does not have.

### The same engine, driven as a scanner — and a scanner that needs no engine

`cmd/aiscore` asks one engine one question about one file: its score and its verdict, so a
before/after can be attributed. `cmd/scanengine`, with `pkg/scanengine` behind it, is the
same engine driven as a *scanner* — a tree walked recursively, archive members unpacked,
the whole result schema printed — and, alongside it, a second engine that needs no licensed
binary at all.

Both answer one interface (`Scan`, `ScanFile`, `Info`, …) and return one `Result`, so a file
can be scanned either way and the two compared field for field. The output names which
engine answered (`engine.source`: `dll` or `builtin`), because they are not the same
detector and the difference must not be invisible:

- **`-engine <path>`** loads the operator-supplied vendor DLL exactly as `cmd/aiscore`
  does. Nothing here ships it, names it, or reproduces it; it self-reports its version so a
  measurement stays attributable. It runs only on Windows.
- **`-builtin`** (the default) is this tree's *own* static analyser: pure Go, no third-party
  binary, no cgo, and it runs on every host. It parses PE / ELF / Mach-O structure and
  imports, computes MD5 / SHA-1 / SHA-256 and an ssdeep-*shaped* fuzzy hash, extracts ASCII
  and UTF-16LE strings and indicators (URLs, IPs, registry keys, paths), walks Office/OLE
  containers for macro storage, unpacks zip / gzip / bzip2 / tar to a bounded depth, and
  runs a small rule engine that is an honest **subset** of YARA.

**The built-in score is explained, not opaque.** Where the DLL returns one number, the
built-in returns a number *and* the named findings that produced it — one point per
heuristic, each with a weight, sorted worst-first. The score is `1 − exp(−Σw / 4)`, with
bands at `<0.35` benign, `≥0.35` suspicious and `≥0.70` malware. It is this tree's
heuristics, and it is not presented as comparable to the vendor model: they are different
detectors, and the output says which one spoke.

**What the built-in is not.** It does not clone the engine's model. The vendor's classifier
is proprietary and is not reproduced, reverse-engineered, or approximated here; the built-in
is an independent analyser that stands on its own. The rule engine is a subset on purpose:
module imports (`pe.*`), regex strings, `for` loops and the rest fail to compile with a
message naming the token, rather than matching nothing or everything. The fuzzy hash is
ssdeep-*shaped* (block sizes and piecewise hashes) but is **not** byte-compatible with
libfuzzy, and is labelled that way wherever it is emitted.

**Safety is `cmd/aiscore`'s, unchanged.** The vendor DLL is unverified native code handed
your own artefacts, and its parsers are the attack surface; the built-in parses hostile
input too. Run either on a disposable host with no credentials and no engagement data in
the process.

```
scanengine -builtin -dir ./build                       # this tree's scanner, everywhere
scanengine -engine <engine.dll> -file a.exe -json      # the vendor engine, Windows
scanengine -builtin -rules ours.yar -dir ./payloads    # with our YARA subset
scanengine -engine <engine.dll> -list-exports          # the DLL's exports, and which we drive
```

**The same scanner, under the build it scores.** The Evasion Builder's pipeline tab carries a
**Detection Challenge** panel that runs the built-in scanner over the payload the pipeline just
produced. When a streamed build finishes, the controller scores its own artifact in-process
(`GET /api/evasion/build/scan?job=<id>` → `pkg/scanengine`'s built-in engine) and the panel shows
the engine that answered, the score and verdict, the named findings, the indicators, and any
archive members — the same `Result` the CLI prints. It is deliberately the built-in engine, not
the vendor DLL: the built-in is pure Go and runs on every controller host, whereas the DLL is
Windows-only and would leave the panel silently empty elsewhere. The panel says which engine
spoke, and it points at `scanengine -engine <dll>` for the vendor model's number, so the
explained built-in score is never mistaken for the vendor's. As with the build stream, the scan
result stays in the response to the operator's own browser and is never written to the audit log —
findings and extracted indicators can quote target-lock strings baked into the payload.

**What that panel can and cannot move.** Scored this way, a Windows rascal with debug info
stripped sits at `0.6035` whatever the build switches do, because 3.20 of its 3.70 weight is the
**Go runtime's own import table** (`setthreadcontext`, `queryperformancecounter`,
`getprocaddress`) plus the Go linker's zeroed PE timestamp and checksum — a language constant,
not a property of the payload. An unstripped build used to score worse (`0.7595`, malware band)
purely because the Go linker's default DWARF compression (`.zdebug_*`) read as
`pe.high_entropy_section` (weight 2.0) — a measured false positive, now FIXED (2026-10-25): an
unstripped build scores identically to its stripped twin. `garble`
is a wash on this score, `--junk-code`/`--iat-camouflage` raise it not at all (their entries are
benign, so no category fires), and `--mutate=conform` takes the free 0.5. The measured
fingerprint inventory, the per-lever effect, and the one architecture that removes the constant
(a native PEB-walk loader that keeps the Go payload off disk).

---

## 10. Detection vs. Evasion Matrix

*Figure — what a Defender/EDR observes vs. how the accompanying purple-team material maps to it.*

```mermaid
flowchart LR
    subgraph "Defender/EDR sees"
        D1[Process: slack.exe<br/>normal app name]
        D2[IAT: 5 DLLs GUI+System<br/>normal desktop app]
        D3[Strings: none readable<br/>XOR-obfuscated]
        D4[Syscalls: RIP in ntdll<br/>Indirect via Gadget]
        D5[TLS: Chrome JA3<br/>uTLS-Fingerprint]
        D6[Timing: Log-Normal<br/>human pattern]
        D7[Sleep: PAGE_NOACCESS<br/>no scannable code]
        D8[Binary-Hash: unique<br/>Junk + Permutation]
    end
    subgraph "Purple-Team detects"
        P1[56 Sigma-Rules]
        P2[4 YARA-Rules]
        P3["ATT&CK Auto-Tagging"]
        P4[Honesty-Contract<br/>RestGaps per feature]
    end
    D1 --> P1
    D2 --> P2
    D7 --> P3
    D8 --> P4
```
