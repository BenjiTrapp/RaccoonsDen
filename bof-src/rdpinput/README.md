# Input-injection BOF for the screen viewer

Delivers a **batch** of pointer and keyboard events into the target's desktop
with a single `SendInput` call, from inside the rascal's own process.

## What it replaces

The in-browser screen viewer (`pkg/rdpview`) used to deliver *every single
input event* as its own command line:

```
powershell -NoProfile -c "$sig='[DllImport(\"user32.dll\")] public static extern
                          void keybd_event(byte k,byte s,int f,int i);';
                          $m=Add-Type -MemberDefinition $sig …; $m::keybd_event(…)"
```

That is a process spawn **and a C# compile** per keystroke. Three costs, the
third of which was the actual defect:

1. **Latency** — `Add-Type` invokes the C# compiler. Hundreds of milliseconds
   before the key reaches the desktop.
2. **Noise** — `powershell.exe` plus `csc.exe` in the process tree for every
   click of a drag. A 60-event drag is 60 of each.
3. **Order** — each event was fired off concurrently, so two events whose
   compiles finished in the wrong sequence arrived in the wrong sequence. A
   typed password became an anagram of itself.

Measured on the batching path: **62 input events → 1 command, 2 event records**
(consecutive moves coalesce; see `TestADragBecomesOneCommandNotOnePerEvent`).

## Argument format

One binary blob (`BeaconDataExtract`), N records of 8 bytes, little-endian:

| Field | Size | Meaning |
|-------|------|---------|
| `kind` | u8 | 1 move, 2 button, 3 wheel, 4 key |
| `arg` | u8 | kind 2: `0` left, `1` middle, `2` right, bit 7 set = press<br>kind 4: `1` press, `0` release |
| `code` | u16 | kind 4: virtual-key code |
| `x` | u16 | kind 1: absolute X **in screen pixels**<br>kind 3: wheel delta as i16 |
| `y` | u16 | kind 1: absolute Y in screen pixels |

**Coordinates are pixels and the BOF converts them.** `SendInput`'s absolute
mode wants 0..65535. The first version of this made the *controller* do that
conversion, against the viewer's hardcoded 1920x1080 — which put every click on
a 2560x1440 host two thirds of the way to where the operator aimed. The target
is the only side that knows its own resolution, so it asks `GetSystemMetrics`
(after `SetProcessDPIAware`, or a scaled display reports the scaled size).

A fixed-width record instead of one BOF call per event is the point: the loader
holds a single BOF execution slot per implant (`pkg/bof/inflight.go`), so a call
per keystroke would serialise the viewer behind itself.

## Why the batch limit is 64

`sizeof(INPUT)` is 40, so 64 entries is 2560 bytes of stack. 128 would be 5 KB —
past the page where the compiler inserts a stack probe, and the object then
carries an undefined `___chkstk_ms`. The loader resolves Beacon API names and
`LIB$Func` imports and **nothing else**, so that is an object which fails to
load *on the target*, not in CI. Measured by reading the symbol table before
shipping it; `bof-src/vncserver`'s object has no such symbol either, and
`TestObjectIsAnX64Coff` now fails if one appears.

`MaxBatch` in `pkg/bof/rdpinputbof` mirrors the C constant, and a test pins the
two together. An oversized batch is **refused, not truncated**: a dropped key
release leaves a modifier stuck down on the target, which the operator can
neither see nor clear.

## Windows x64 only, deliberately

The viewer drives a Windows session, so a Linux or arm64 object would be dead
weight embedded in every build. Other platforms are refused **by name, with the
reason** rather than served the wrong object — the lesson `vncbof` learned when a
darwin peer was relabelled as Linux upstream and the operator saw "invalid magic
number", which reads as a loader defect rather than an unimplemented feature.

## Build

```sh
./build.sh          # needs zig (used as a hermetic clang cross-compiler)
```

Produces `rdpinput.coff.x64.o`, which is copied into
`pkg/bof/rdpinputbof/objs/` and embedded in the controller. It is **not** carried
by the rascal: the controller pushes it once with `bof-preload` and then runs it
with `bof-run <id>`, so no object crosses the mesh per batch.

## Fallback

A rascal built with `-tags nocap_bof` has no `bof` command at all. The viewer
keeps the old PowerShell path for exactly that case, attempts the BOF first, and
**says which path it is on** in the viewer's status bar — because "the mouse
feels slow" and "the mouse does not work" send an operator to different places.
