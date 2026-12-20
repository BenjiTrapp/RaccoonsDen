# Evasion Architecture Diagrams

This page bundles Raccoon's Den's evasion architecture into ten
Mermaid diagrams — from build-time polymorphism through network and
runtime evasion to operational burn detection. It complements the prose pages
[Evasion and Kit Generation](Evasion-and-Kit-Generation.md),
[Stealth Modules](Stealth-Modules.md) and
[Transport and Networking](Transport-and-Networking.md) with the overall view.

> **Honesty contract.** The diagrams show the *implemented* design. Where a
> building block has a documented rest-gap, the labeling of the respective
> feature page and the [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md)
> applies — a documented gap is not a shipped capability. In particular,
> sleep-masking (the Ekko-style BOF and the Nim-loader `sleepMask`/`sleepMaskEx`
> primitive) **only masks a region it is handed** — never the separate Go
> rascal's runtime image, stacks or heap — and the Nim-loader primitive is
> compile-verified only, with no resident-payload variant calling it yet.

---

## 1. Evasion Stack Overview

*Figure — the six evasion layers from build time to operational security.*

```mermaid
graph TB
    subgraph "Layer 1: Build-Time Polymorphism"
        G[garble -literals -tiny -seed=random]
        JG[Junk-Globals — Random .data Layout]
        JC[Junk-Code Injection — 3-6 functions, Platform-Flavored]
        BP[Build-Permutation — Random Stamp, unique Hash]
    end

    subgraph "Layer 2: Nim-Loader Hardening"
        IAT[IAT-Camouflage — 19-entry pool across 5 DLLs, per-build Bitmask]
        SOB[String Obfuscation — XOR-Rolling, no plaintext in .rdata]
        ISC[Indirect Syscalls — Hells+Halos Gate, ntdll-Gadget]
        SM[Sleep-Masking — RC4 Region-Encryption, PAGE_NOACCESS<br/>region only; compile-verified, no resident caller]
    end

    subgraph "Layer 3: Network Evasion"
        UTLS[uTLS — Chrome/Firefox/Safari JA3]
        OBFS[ObfsConn — AES-CTR Wire Obfuscation]
        GK[Gatekeeper — Knock-Auth + Cover-Site]
        MIM[Polling-Mimicry — Verb-Mix, Browser-Headers]
        TS[Traffic-Shaper — Padding, Jitter, Cover-Traffic]
        MP[Malleable Profiles — YAML, 13 built-ins, Burp-Import]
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
    SRC -->|Step 2| JUNK[Junk-Injection<br/>junk.go + junkcode.go<br/>default on; --no-junk-code opts out]
    JUNK -->|Step 3| GARBLE[garble build (opt-in --garble)<br/>-tiny -seed=random; -literals only with --garble-literals]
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

*Figure — Nim-loader `sleepMask`/`sleepMaskEx` primitive (compile-verified only): masks only the region it is handed, not the separate Go rascal process.*

```mermaid
sequenceDiagram
    participant L as Nim-Loader
    participant M as Supplied region
    participant K as Kernel

    Note over L,M: L calls sleepMask(region, size, key, ms)<br/>or sleepMaskEx(region, size, key, ms, chunks, wasExecutable)
    L->>M: maskProtect(region, RW)<br/>(ntdll syscall gadget when -d:indirectSyscalls)
    L->>M: RC4-Encrypt(supplied region)
    L->>M: maskProtect(region, PAGE_NOACCESS)
    Note over M: Region is ciphertext behind no-access<br/>(not the Go runtime image/stacks/heap)
    L->>K: Sleep(ms) (sleepMaskEx: jittered chunks)
    Note over L: Wakes
    L->>M: maskProtect(region, RW)
    L->>M: RC4-Decrypt(supplied region)
    L->>M: if wasExecutable: maskProtect(region, PAGE_EXECUTE_READ)
    Note over L,M: COMPILE-VERIFIED ONLY — no resident-payload variant calls it yet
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
    MODE -->|staged| ST[Go-Stub 50 KB<br/>+ Cloud-Payload]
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

*Figure — each hardened Nim-loader build gets a different IAT fingerprint from a 19-entry pool across 5 DLLs via a per-build bitmask (524288 combinations); kitgen forces at least one symbol per non-kernel DLL group.*

```mermaid
flowchart LR
    subgraph "Build 1 Mask 0x3A1F7"
        B1K[kernel32<br/>VirtualAlloc CreateProcess<br/>GetTickCount GetACP]
        B1U[user32<br/>GetSystemMetrics GetSysColor<br/>GetCaretBlinkTime]
        B1A[advapi32<br/>GetUserNameA]
        B1G[gdi32<br/>GetStockObject]
        B1S[shell32<br/>SHGetFileInfoA]
        B1V[version.dll<br/>GetFileVersionInfoSizeA]
    end
    subgraph "Build 2 Mask 0x5C8E2"
        B2K[kernel32<br/>VirtualAlloc CreateProcess<br/>GetCurrentProcessId GetSystemDefaultLangID]
        B2U[user32<br/>GetDoubleClickTime GetDesktopWindow<br/>GetActiveWindow]
        B2A[advapi32<br/>RegCloseKey]
        B2G[gdi32<br/>GetStockObject GetDeviceCaps]
        B2S[shell32<br/>SHGetFolderPathA]
        B2V[version.dll<br/>GetFileVersionInfoSizeA]
    end
    B1K -.->|Each build has<br/>a different IAT fingerprint<br/>524288 combinations| B2K
```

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
        D7[Sleep: BOF sleep-mask masks only<br/>its supplied region; Go runtime untouched;<br/>Nim loader sleepMask compile-verified only]
        D8[Binary-Hash: unique<br/>Junk + Permutation]
    end
    subgraph "Purple-Team detects"
        P1[201 Sigma documents<br/>in 128 files]
        P2[54 YARA rules<br/>in 17 files]
        P3["ATT&CK Auto-Tagging"]
        P4[Honesty-Contract<br/>RestGaps per feature]
    end
    D1 --> P1
    D2 --> P2
    D7 --> P3
    D8 --> P4
```
