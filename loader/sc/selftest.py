#!/usr/bin/env python3
"""
selftest.py — verifies build.sh's OWN wiring without a real toolchain or a Windows
target. It stubs `nim`, the mingw gcc, and `x86_64-w64-mingw32-objdump` on PATH and
drives build.sh end-to-end, asserting the pieces we can check on any host:

  * per-FORMAT export wiring   (dll -> DllRegisterServer, xll -> xlAutoOpen,
                                cpl -> CPlApplet) threaded through to the real
                                objdump export-check in build.sh;
  * the -d:format / -d:technique / -d:embed defines reach nim;
  * gate flags map to the right -d: defines
    (--gate-domain -> -d:gateDomainJoined, --gate-min-cpus N -> -d:gateMinCpus:N, …);
  * baking a target-lock value (--proc-name / --gate-hostname / --gate-username)
    force-enables -d:strobf so it never sits in cleartext `strings`;
  * fail-closed on a bad --format / --technique / missing --embed (exit 2, no nim run).

The real cross-compile + detonation is a separate step (needs nim + mingw; the
artifact is compile/export-verified, NOT detonated on this darwin host).
Run: python3 selftest.py   (or ./build.sh selftest)
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# fmt -> the export the host application actually calls (must match build.sh).
FMT_EXPORT = {"dll": "DllRegisterServer", "xll": "xlAutoOpen", "cpl": "CPlApplet"}


def _write_exec(path, body):
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _make_stub_toolchain(tmp):
    """Create a bindir with fake nim / mingw-gcc / objdump; return (bindir, argslog).

    - fake nim: parses -o:PATH and -d:format:FMT from argv, writes the matching
      export symbol into PATH (so the real objdump stub + grep in build.sh can
      verify per-format wiring), and appends its full argv to $NIM_ARGS_LOG.
    - fake objdump: prints an "Export Table" section containing the file's content
      (i.e. the symbol the fake nim chose) so build.sh's `grep -qw $want` is a real
      per-format check — a wrong fmt->symbol mapping makes it fail.
    - fake mingw gcc: present only so `command -v` succeeds; never invoked for real.
    """
    bindir = os.path.join(tmp, "fakebin")
    os.makedirs(bindir)
    argslog = os.path.join(tmp, "nim_args.log")

    _write_exec(os.path.join(bindir, "nim"), f"""#!/usr/bin/env bash
printf '%s\\n' "$*" >> "{argslog}"
out=""; fmt="dll"
for a in "$@"; do
  case "$a" in
    -o:*)        out="${{a#-o:}}" ;;
    -d:format:*) fmt="${{a#-d:format:}}" ;;
  esac
done
sym="DllRegisterServer"
[[ "$fmt" == "xll" ]] && sym="xlAutoOpen"
[[ "$fmt" == "cpl" ]] && sym="CPlApplet"
[[ -n "$out" ]] && printf 'STUB-PE %s\\n' "$sym" > "$out"
exit 0
""")

    _write_exec(os.path.join(bindir, "x86_64-w64-mingw32-gcc"),
                "#!/usr/bin/env bash\nexit 0\n")

    _write_exec(os.path.join(bindir, "x86_64-w64-mingw32-objdump"), """#!/usr/bin/env bash
f="${@: -1}"
echo "Export Address Table:"
cat "$f" 2>/dev/null || true
echo
exit 0
""")
    return bindir, argslog


def _run_build(bindir, args):
    env = dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"])
    return subprocess.run(
        ["bash", os.path.join(HERE, "build.sh")] + args,
        capture_output=True, text=True, env=env)


def test_per_format_export_wiring():
    tmp = tempfile.mkdtemp(prefix="rd-sc-selftest-")
    try:
        bindir, argslog = _make_stub_toolchain(tmp)
        blob = os.path.join(tmp, "loader.blob")
        open(blob, "wb").write(os.urandom(32))
        for fmt, sym in FMT_EXPORT.items():
            out = os.path.join(tmp, "loader." + fmt)
            open(argslog, "w").close()
            r = _run_build(bindir, ["--embed", blob, "--format", fmt,
                                    "--technique", "local_mapping", "--out", out])
            assert r.returncode == 0, "%s build failed: %s\n%s" % (fmt, r.stdout, r.stderr)
            assert ("export '%s' present" % sym) in r.stdout, \
                "%s: expected export %s to verify; got:\n%s" % (fmt, sym, r.stdout)
            defs = open(argslog).read()
            assert ("-d:format:" + fmt) in defs, "%s: -d:format not threaded" % fmt
            assert ("-d:embed:" + blob) in defs, "%s: -d:embed not threaded" % fmt
            assert "-d:technique:local_mapping" in defs, "%s: -d:technique not threaded" % fmt
        print("ok  per-format export wiring (dll/xll/cpl) + format/embed/technique defines")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_gate_define_mapping():
    tmp = tempfile.mkdtemp(prefix="rd-sc-selftest-")
    try:
        bindir, argslog = _make_stub_toolchain(tmp)
        blob = os.path.join(tmp, "loader.blob")
        open(blob, "wb").write(os.urandom(32))
        out = os.path.join(tmp, "loader.dll")
        r = _run_build(bindir, [
            "--embed", blob, "--format", "dll", "--technique", "remote_thread", "--out", out,
            "--gate-domain", "--gate-tpm", "--gate-min-ram", "4096", "--gate-min-cpus", "4",
            "--gate-debugged", "--gate-hostname", "WIN-DC01", "--gate-username", "svc_sql"])
        assert r.returncode == 0, "gate build failed: %s\n%s" % (r.stdout, r.stderr)
        defs = open(argslog).read()
        for want in ("-d:gateDomainJoined", "-d:gateTpm", "-d:gateMinRamMb:4096",
                     "-d:gateMinCpus:4", "-d:gateAbortIfDebugged",
                     "-d:gateHostname:WIN-DC01", "-d:gateUsername:svc_sql",
                     "-d:technique:remote_thread"):
            assert want in defs, "gate flag not mapped to %s; got:\n%s" % (want, defs)
        print("ok  gate flags map to the right -d: defines")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_targetlock_forces_strobf():
    tmp = tempfile.mkdtemp(prefix="rd-sc-selftest-")
    try:
        bindir, argslog = _make_stub_toolchain(tmp)
        blob = os.path.join(tmp, "loader.blob")
        open(blob, "wb").write(os.urandom(32))

        # (a) --proc-name alone force-enables -d:strobf.
        open(argslog, "w").close()
        r = _run_build(bindir, ["--embed", blob, "--format", "dll",
                                "--technique", "remote_thread", "--out", os.path.join(tmp, "a.dll"),
                                "--proc-name", r"C:\Windows\System32\RuntimeBroker.exe"])
        assert r.returncode == 0, r.stderr
        assert "-d:strobf" in open(argslog).read(), "--proc-name did not force -d:strobf"

        # (b) --gate-hostname force-enables -d:strobf.
        open(argslog, "w").close()
        r = _run_build(bindir, ["--embed", blob, "--format", "dll",
                                "--technique", "local_mapping", "--out", os.path.join(tmp, "b.dll"),
                                "--gate-hostname", "WIN-DC01"])
        assert r.returncode == 0, r.stderr
        assert "-d:strobf" in open(argslog).read(), "--gate-hostname did not force -d:strobf"

        # (c) no target-lock, no explicit --strobf => NOT forced.
        open(argslog, "w").close()
        r = _run_build(bindir, ["--embed", blob, "--format", "dll",
                                "--technique", "local_mapping", "--out", os.path.join(tmp, "c.dll")])
        assert r.returncode == 0, r.stderr
        assert "-d:strobf" not in open(argslog).read(), "-d:strobf set without a target-lock value"
        print("ok  target-lock (proc-name/hostname) force-enables -d:strobf; absent otherwise")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_fail_closed():
    tmp = tempfile.mkdtemp(prefix="rd-sc-selftest-")
    try:
        bindir, argslog = _make_stub_toolchain(tmp)
        blob = os.path.join(tmp, "loader.blob")
        open(blob, "wb").write(os.urandom(32))
        out = os.path.join(tmp, "x.dll")

        r = _run_build(bindir, ["--embed", blob, "--format", "exe",
                                "--technique", "local_mapping", "--out", out])
        assert r.returncode == 2 and "bad --format" in r.stderr, (r.returncode, r.stderr)
        assert not os.path.exists(argslog) or open(argslog).read() == "", "nim ran on a bad --format"

        r = _run_build(bindir, ["--embed", blob, "--format", "dll",
                                "--technique", "process_hollow", "--out", out])
        assert r.returncode == 2 and "bad --technique" in r.stderr, (r.returncode, r.stderr)

        r = _run_build(bindir, ["--format", "dll", "--technique", "local_mapping", "--out", out])
        assert r.returncode == 2 and "--embed" in r.stderr, (r.returncode, r.stderr)
        print("ok  fail-closed on bad --format / --technique / missing --embed")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_per_format_export_wiring()
    test_gate_define_mapping()
    test_targetlock_forces_strobf()
    test_fail_closed()
    print("\nALL PASS")
