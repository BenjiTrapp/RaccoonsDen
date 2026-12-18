# Mode-3 Loader Templates — Rest-Gap (Scaffolds)

> **These templates are part of the Mode-3 rest-gap.** They load the flat
> `stub.bin` produced from `stub-src/shellcode/`. That `.bin` **cannot be built
> on the dev host and its loader stages are TODO** (see
> `stub-src/shellcode/README.md`). Therefore these templates are **untested
> reference scaffolds**, not working delivery artifacts.
>
> The working staged-delivery path today is **Mode 2** (`cmd/stub`, pure Go),
> which is delivered as a normal executable and needs no shellcode loader.

Each template contains a `__RD_SHELLCODE_B64__` placeholder that an operator-side
packer (not yet written) would replace with the base64 of a patched `stub.bin`.

| Template | Vector | Runtime-verified |
|---|---|---|
| `macro.vba` | Office VBA macro | **no** |
| `hta.html` | mshta / .hta | **no** |
| `ps1.ps1` | PowerShell one-liner / .ps1 | **no** |

## Detection pairing

These use textbook allocate→copy→execute primitives (`VirtualAlloc` +
`CreateThread` in VBA; `VirtualAlloc` + `CallWindowProc` in PowerShell; `mshta`
spawning script). All are heavily signatured by AMSI/EDR. Corresponding hunting
guidance lives in `detection/sigma/` (script-host + suspicious-allocation
patterns). Do not assume these evade anything — they are the loud, well-known
end of the delivery spectrum, provided for completeness of the blueprint.
