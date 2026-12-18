## strobf.nim — compile-time per-string XOR obfuscation for the Nim loader.
##
## MOTIVATION (ML-metadata hardening). Static-PE ML classifiers (e.g. the
## EMBER2024 family) score partly on printable-string content and per-section
## byte entropy. A loader whose .rdata carries readable operational literals
## ("usage: ...", dropped-image names, error text) both fingerprints trivially
## for a human analyst AND nudges string-histogram features. This module lifts
## chosen string LITERALS out of the binary: at compile time each literal is
## XOR-rolled into an opaque byte array (the obfuscated form is what lands in
## .rdata), and a tiny runtime routine reconstructs the plaintext into a heap
## Nim string on first use.
##
## HONESTY (this is obfuscation, not confidentiality — mirrors rc4.nim's framing):
##   * The XOR key ships in the loader, so a determined analyst recovers every
##     string. The goal is raising static-triage cost and denting string/entropy
##     ML features, NOT hiding intent from reverse engineering.
##   * A sufficiently aggressive optimizer could, in principle, constant-fold the
##     deobfuscation of a string used exactly once back into the plaintext. In
##     practice gcc -O2/-Os does not reconstruct the literal (the deobf output is
##     a runtime heap string over a runtime-visible const array); the acceptance
##     test is `strings rd_loader_host | grep <literal>` returning nothing.
##
## OPT-IN. Default is a compile-time identity: obf(s) == s and NOTHING changes
## unless the loader is built with -d:strobf (kitgen --loader-strobf). This keeps
## the default artifact byte-identical to today's.
##
## Adapted in spirit from public string-obfuscation techniques used by
## NimSyscallPacker (S3cur3Th1sSh1t, BSD-3-Clause) and the wider Nim offensive
## tooling scene; the implementation here is our own (no winim, no external dep).

const
  strobf {.booldefine.} = false
    ## Master switch. Off → obf() is the identity and the binary is unchanged.
  strobfKey {.strdefine.} = "sync-mesh/loader/strobf/v1"
    ## Baked XOR key. Loader-internal; changing it only reshuffles the opaque
    ## bytes (per-build polymorphism if the operator varies it).

## xorRoll is a position-dependent XOR (key byte XOR low byte of index) so a
## repeated plaintext byte does not map to a repeated cipher byte — this keeps
## the obfuscated array from leaking obvious runs and slightly flattens its own
## entropy signature. Usable at BOTH compile time (from obfBytes) and runtime
## (from deobf); it uses only ops the Nim VM allows.
func xorRoll(data: openArray[byte], key: string): seq[byte] =
  result = newSeq[byte](data.len)
  for i in 0 ..< data.len:
    result[i] = data[i] xor byte(key[i mod key.len]) xor byte(i and 0xff)

proc obfBytes*(s: string): seq[byte] {.compileTime.} =
  ## Compile-time: turn a literal into its opaque on-disk form. Because this is
  ## {.compileTime.}, the result is materialised as a const byte array (the
  ## OBFUSCATED bytes) — the plaintext never reaches .rdata.
  var b = newSeq[byte](s.len)
  for i, c in s:
    b[i] = byte(c)
  xorRoll(b, strobfKey)

proc deobf*(b: openArray[byte]): string =
  ## Runtime: reconstruct the plaintext from the opaque bytes into a heap string.
  let d = xorRoll(b, strobfKey)
  result = newString(d.len)
  for i, x in d:
    result[i] = char(x)

template obf*(s: static string): string =
  ## The one call site macro. When -d:strobf is set, `obf("literal")` compiles
  ## the literal away (only opaque bytes remain) and rebuilds it at runtime;
  ## otherwise it is exactly the literal. Use for any operational string literal
  ## you do not want visible to `strings`.
  when strobf:
    deobf(obfBytes(s))
  else:
    s
