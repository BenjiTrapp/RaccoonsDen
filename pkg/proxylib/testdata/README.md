# Test fixtures for `pkg/proxylib`'s Windows half

All four files here are real `zig cc`-compiled PE binaries, committed because they
cost no host and no credentials to build (the Linux rig's own lesson, repeated in
spec §5.1 and the task-2 brief: there is no excuse not to commit them). They are
regenerated with the exact commands below — nothing here is hand-assembled.

Built with `zig` 0.16.0. Re-run from a scratch directory; none of the intermediate
files (`.lib`, `.pdb`, `.dll` for `missing`) are committed.

## `genuine-amd64.dll` / `genuine-arm64.dll`

The "real library" `ModeForward`'s tests forward to. Exports three names chosen to
exercise Review Focus 1 and the `@`-decoration case in the same fixture:

- `GenuineNamed` — an ordinary named export.
- `_GenuineDecorated@4` — a stdcall-decorated name, carried verbatim through both
  the `.def` writer and `pkg/pegraph`'s parser.
- an ordinal-only export at ordinal 55 (`Export.Nameless`) — the one a silently
  dropped forwarder would be caught losing.

```sh
cat > genuine.c <<'EOF'
void GenuineImpl(void) {}
EOF
cat > genuine.def <<'EOF'
EXPORTS
GenuineNamed = GenuineImpl
_GenuineDecorated@4 = GenuineImpl
rd_genuine_ord_55 = GenuineImpl @55 NONAME
EOF
zig cc -target x86_64-windows-gnu  -shared -o genuine-amd64.dll genuine.c genuine.def
zig cc -target aarch64-windows-gnu -shared -o genuine-arm64.dll genuine.c genuine.def
```

(`GenuineImpl` never runs in these tests — only the export directory's shape
matters. `.def` entries alias every export to that one real symbol rather than
to a bare name, because `.def` is a *forwarder* syntax: `Name = InternalName`,
not `Name = Address`.)

## `importer-amd64.exe` / `importer-arm64.exe`

The "host binary" `ModeStub`'s tests read exports-to-satisfy from: an EXE that
imports two functions, `Bar` and `Baz`, from a DLL named `missing.dll` — a
*phantom* import. The importer links against `missing.dll`'s import library and
then `missing.dll` itself is deleted, because a binary cannot be linked against
an import it has no library for, and once linked the import is baked into the
EXE's import table regardless of whether the DLL still exists on disk.

Per architecture, in a scratch subdirectory (the import library's name is derived
from the `.def` file's own basename, not from `-o`, so building both architectures
in the same directory makes the second overwrite the first's `.lib` — hence the
separate directories below):

```sh
mkdir amd64 && cd amd64
cat > missing.c <<'EOF'
void Bar(void) {}
void Baz(void) {}
EOF
cat > missing.def <<'EOF'
EXPORTS
Bar
Baz
EOF
cat > importer.c <<'EOF'
void Bar(void);
void Baz(void);
int main(void) { Bar(); Baz(); return 0; }
EOF
zig cc -target x86_64-windows-gnu -shared -o missing.dll missing.c missing.def
zig cc -target x86_64-windows-gnu -o importer-amd64.exe importer.c missing.lib
rm -f missing.dll missing.lib missing.pdb importer.pdb   # the deletion step
cd ..
```

Repeat in an `arm64` directory with `-target aarch64-windows-gnu` and
`importer-arm64.exe`.

Verified after building, both architectures (`pkg/pegraph.Parse`):

```
importer-amd64.exe  machine=amd64  missing.dll functions=[Bar Baz]
importer-arm64.exe  machine=arm64  missing.dll functions=[Bar Baz]
```
