/* bofdefs.h — WSL command-execution BOF.
 *
 * Runs a command INSIDE a Windows Subsystem for Linux (WSL2) distribution
 * WITHOUT spawning wsl.exe, by driving the WSL user-session COM service
 * (CLSID {A9B7A1B9-…}) directly:
 *
 *   CoCreateInstance(CLSID_LxssUserSession, IID_ILxssUserSession) -> session
 *   session->GetDistributionId(<name>)   -> distro GUID
 *   session->CreateLxProcess(<guid>, "/bin/bash", {"-c", <cmd>}) -> stdout socket
 *   recv(stdout socket)                  -> command output
 *
 * WHY THIS EXISTS (vs. a plain `run wsl.exe -d <distro> -- <cmd>`): calling the
 * COM service avoids the wsl.exe (and wslhost.exe) child process and its
 * command line, which is the load-bearing IOC for WSL abuse — the Linux process
 * is spawned by the WSL service (wslservice.exe), not by the beacon's process
 * tree. MITRE T1559.001 (IPC: COM) + T1202 / T1059.004 (WSL / Unix shell).
 *
 * PROVENANCE / ATTRIBUTION (this is an ADAPTED port, not a verbatim copy):
 *  - Technique + COM-service approach: MayerDaniel/the-one-wsl-bof.
 *  - COM interface research (ILxssUserSession vtable layouts): Biswa96/wslbridge2.
 *  - The version-bucketed interface vtables in the headers dir are MIDL-generated
 *    descriptions of Microsoft's own (undocumented) COM interfaces; they are
 *    vendored here as interop headers (client vtable only — the _i.c/_p.c/
 *    dlldata.c proxy-stub marshalling is NOT included, we are a pure client).
 *  Upstream carries NO explicit license → treat as all-rights-reserved; see
 *  README.md. Our wsl.c is authored for this project's freestanding COFF build.
 *
 * HONEST SCOPE / rest-gaps (see README.md):
 *  - Windows x64 only. Requires WSL2 installed and the user's distro registered
 *    (HKCU\…\Lxss). No distro / WSL1-only / no WSL => GetDistributionId or
 *    CoCreateInstance fails and the BOF reports the HRESULT (no faked success).
 *  - Runs in the CURRENT user's context (its own WSL distros). No privesc, no
 *    token theft — an admin/SYSTEM beacon does NOT transparently reach another
 *    user's WSL instances (documented rest-gap).
 *  - Output is a ONE-SHOT drain of the stdout socket after a fixed settle delay
 *    (interactive/long-running commands are not streamed) and is bounded.
 *  - RPC raises errors via SEH, which the COFF environment cannot unwind; the
 *    COM work therefore runs on a sacrificial thread under a VEH that converts
 *    an unhandled RPC exception into a clean thread exit code (fail-safe, the
 *    beacon does not crash) — this mirrors the upstream design.
 *  - Compile-verified only in this tree (no WSL host on the build platform);
 *    see docs/E2E_TESTLOG.md — NOT claimed E2E.
 *
 * AUTHORIZED RED-TEAM USE ONLY.
 */
#ifndef WSL_BOFDEFS_H
#define WSL_BOFDEFS_H

/* ---- Beacon API (subset) — resolved by the COFF loader ------------------- */
typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} datap;

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR  0x0d

DECLSPEC_IMPORT void  BeaconDataParse(datap *parser, char *buffer, int size);
DECLSPEC_IMPORT char *BeaconDataExtract(datap *parser, int *size);
DECLSPEC_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

#endif /* WSL_BOFDEFS_H */
