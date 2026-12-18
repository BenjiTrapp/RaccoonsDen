# Test fixtures for `pkg/command`'s dll-proxy family

Six real PE binaries, committed for the same reason `pkg/proxylib/testdata`'s four
are: they cost no host and no credentials to build, and nothing here is
hand-assembled. `gen-dllproxy-fixtures.go` in this directory produced every one of
them and is the only way they should be regenerated:

```sh
go run pkg/command/testdata/gen-dllproxy-fixtures.go
```

It needs `zig` on PATH (0.16.0 was used) and the `pkg/proxylib/testdata` fixtures,
which it reads as the genuine library and the host binary. The four proxies are
built by the **real generator** (`proxylib.BuildWindows`), not by a hand-written
`zig cc` line, so what the family's tests feed to `apply` is exactly what the
console emits.

## Why committed rather than built at test time

`pkg/command`'s Windows-only tests run on CI's `test-windows` lane, which has no
`zig` and no C toolchain — and that lane's own `$required` list fails the build if
a named Windows-only test does not print `--- PASS`. A fixture built at test time
would therefore turn into a `SKIP` there, which is exactly the regression the
`$required` list exists to catch. Committing the bytes keeps those tests executing
on the one platform where the code they test actually runs.

## The four proxies

| file | mode | forwards to | payload |
| --- | --- | --- | --- |
| `dllproxy-forward-amd64.dll` | `forward` | `real.dllbk7xq` | `C:\Windows\Temp\rd-fixture-payload.exe` |
| `dllproxy-forward-arm64.dll` | `forward` | `real.dllbk7xq` | same |
| `dllproxy-stub-amd64.dll` | `stub` | nothing (by design) | same |
| `dllproxy-stub-arm64.dll` | `stub` | nothing (by design) | same |

`real.dllbk7xq` is `basename(genuine)` + `backup-suffix`, with the genuine library
named `real.dll` and the suffix `bk7xq`. That is not decoration: since the final
review's Critical 1 fix, `apply` refuses a proxy whose forwarders do not name the
backup the install is about to create, so any test whose `apply` is expected to
**succeed** must use exactly those two values (the test file spells them as
`dllProxyFixtureGenuine` / `dllProxyFixtureSuffix`).

The `forward` proxies carry three forwarders, inherited from
`pkg/proxylib/testdata/genuine-*.dll`'s own export shape: a plain name, a
`@`-decorated stdcall name, and an ordinal-only export at ordinal 55. The
ordinal-only one is why `dllProxyForwardModule` cannot simply strip after the last
dot — its target is `real.dllbk7xq.#55`.

The `stub` proxies export `Bar` and `Baz` (what
`pkg/proxylib/testdata/importer-*.exe` imports from the phantom `missing.dll`) and
forward nothing, which is what a correct phantom-row library looks like.

## The two hosts

`dllproxy-host-amd64.exe` and `dllproxy-host-arm64.exe` are `int main(void) {
return 0; }` built with `zig cc -O2 -g0 -Wl,--strip-all`. Nothing runs them; they
exist because `apply` now reads `host-binary`'s own PE header to check the staged
proxy's architecture against it, and the arm64 one is what lets the wrong-arch
test pair a mismatched library and host without depending on which architecture
the CI runner happens to be.

## Verified after building

Measured on this console with `pkg/pegraph` — the same parser the family's own
check uses:

```
dllproxy-forward-amd64.dll   machine=amd64  fwd=3  modules=[real.dllbk7xq]  notes=[]  payload_present=true
dllproxy-forward-arm64.dll   machine=arm64  fwd=3  modules=[real.dllbk7xq]  notes=[]  payload_present=true
dllproxy-stub-amd64.dll      machine=amd64  fwd=0  modules=[]               notes=[]  payload_present=true
dllproxy-stub-arm64.dll      machine=arm64  fwd=0  modules=[]               notes=[]  payload_present=true
dllproxy-host-amd64.exe      machine=amd64  fwd=0  modules=[]               notes=[]  payload_present=false
dllproxy-host-arm64.exe      machine=arm64  fwd=0  modules=[]               notes=[]  payload_present=false
```
