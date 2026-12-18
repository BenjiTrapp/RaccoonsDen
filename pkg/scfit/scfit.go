// Package scfit answers one question in one place: does THIS payload fit THAT
// container?
//
// WHY THIS EXISTS. The shellcode loader in loader/sc validated the format name
// and the technique name and nothing else — `build.sh` checked only that the
// --embed file existed. So handing it a darwin/arm64 payload and asking for a
// Windows XLL BUILT SUCCESSFULLY and produced an artefact that could only crash
// on the target. That was survivable while the only shellcode in the tree was
// Windows-oriented; pkg/scgen generating darwin/arm64 bytes made it a trap.
//
// The matrix below is therefore code rather than prose: the build engine refuses
// a mismatch from it, the UI renders it, and the wiki page is generated from the
// same table. A matrix that lives in a document drifts from the one the build
// enforces, and the document is what people read.
//
// WHAT THIS DELIBERATELY DOES NOT DO: it does not sniff architecture from
// arbitrary bytes. Shellcode has no header, and a heuristic that guesses wrong
// is worse than no heuristic because it overrides a correct declaration. The
// operator DECLARES the platform; Detect() only recognises this framework's own
// artefacts, says so, and returns unknown for everything else.
package scfit

import (
	"fmt"
	"sort"
	"strings"
)

// Platform is an OS/arch pair.
type Platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (p Platform) String() string {
	if p.OS == "" && p.Arch == "" {
		return "unknown"
	}
	return p.OS + "/" + p.Arch
}

// Known reports whether both halves are filled in.
func (p Platform) Known() bool { return p.OS != "" && p.Arch != "" }

// InputKind is what a container actually swallows. Conflating these is how
// ".app" ends up on a list next to "XLL": one takes a finished executable, the
// other takes raw bytes, and an operator who treats them as interchangeable
// gets a build that fails late or an artefact that does nothing.
type InputKind string

const (
	// InputShellcode means raw position-independent bytes.
	InputShellcode InputKind = "shellcode"
	// InputExecutable means a finished binary for the target platform.
	InputExecutable InputKind = "executable"
	// InputCommand means a command line — the container launches something
	// already present, or downloads it. It never carries shellcode.
	InputCommand InputKind = "command"
	// InputFiles means a carrier that bundles arbitrary files.
	InputFiles InputKind = "files"
)

// Tier is how far a container's output has been taken on the machine this was
// built on. Same three-way split as pkg/scgen, for the same reason.
type Tier string

const (
	TierExecuted  Tier = "executed"
	TierCompiled  Tier = "compiled, not executed"
	TierGenerated Tier = "generated, not compiled or executed"
	TierDriven    Tier = "needs an external tool that is not installed here"
)

// Container is one output option.
type Container struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Platform the container runs ON. An empty Arch means any arch for that OS.
	Platform Platform `json:"platform"`
	// Input is what it accepts.
	Input InputKind `json:"input"`
	// Entry is how the payload gets control — the single most useful thing to
	// know before choosing one, and the thing most tool catalogues omit.
	Entry string `json:"entry"`
	// Impl is where in this tree it is implemented, or "" if it is not.
	Impl string `json:"impl"`
	// Tier is the verification level.
	Tier Tier `json:"tier"`
	// Gap is the honest limitation, always present.
	Gap string `json:"gap"`
	// ATTACK is the MITRE technique, where one applies.
	ATTACK string `json:"attack,omitempty"`
}

// Containers is the whole matrix. Entries with an empty Impl are listed BECAUSE
// they do not exist: a catalogue that silently omits what is missing is how an
// operator ends up assuming MSI support is there.
func Containers() []Container {
	return []Container{
		// ── Windows, carrying shellcode ──
		{
			ID: "dll", Label: "DLL — regsvr32 / rundll32",
			Platform: Platform{"windows", "amd64"}, Input: InputShellcode,
			Entry: "DllRegisterServer (regsvr32) plus a rundll32-style Start export",
			Impl:  "loader/sc (Nim) via the scload build stage", Tier: TierExecuted,
			Gap: "Windows amd64 only; the seven injection techniques are all Win32. " +
				"EXECUTED on Windows Server 2019 (GOAD lab): regsvr32 " +
				"loaded it, DllRegisterServer detonated and the shellcode burned 5.8 s of CPU " +
				"in the thread localMapping created. It did NOT work before that run — the " +
				"build imported libgcc_s_seh-1.dll and regsvr32 failed with exit 3.",
			ATTACK: "T1218.010",
		},
		{
			ID: "xll", Label: "XLL — Excel add-in",
			Platform: Platform{"windows", "amd64"}, Input: InputShellcode,
			Entry: "xlAutoOpen, called by Excel after the add-in loads",
			Impl:  "loader/sc (Nim) via the scload build stage", Tier: TierCompiled,
			Gap: "THE ENTRY POINT DETONATES, EXCEL'S OWN LOADING PATH DOES NOT. Calling " +
				"xlAutoOpen directly (`rundll32 file.xll,xlAutoOpen`) on Windows Server 2019 " +
				"ran the payload — 6.1 s of CPU in its thread. What remains unproven is Excel " +
				"itself: the lab host had no Office and no Excel COM registration, so add-in " +
				"trust, the XLL manifest handling and the click-through prompt are untested. " +
				"Needs the add-in path trusted or the user to accept the warning.",
			ATTACK: "T1137.006",
		},
		{
			ID: "cpl", Label: "CPL — Control Panel applet",
			Platform: Platform{"windows", "amd64"}, Input: InputShellcode,
			Entry: "CPlApplet, called by control.exe / Control_RunDLL",
			Impl:  "loader/sc (Nim) via the scload build stage", Tier: TierExecuted,
			Gap: "Windows amd64 only. Double-clicking a .cpl is unusual enough to be noticed. " +
				"EXECUTED on Windows Server 2019 via `rundll32 shell32.dll,Control_RunDLL`: " +
				"5.9 s of CPU in the payload thread.",
			ATTACK: "T1218.002",
		},
		{
			ID: "exe", Label: "EXE — standalone Windows executable",
			Platform: Platform{"windows", "amd64"}, Input: InputShellcode,
			Entry: "main(), detonating immediately",
			Impl:  "loader/sc (Nim) via the scload build stage", Tier: TierExecuted,
			Gap: "The loudest option: a new unsigned process doing its own thing. It exists " +
				"because the alternative — telling an operator to find a host application — is " +
				"worse. EXECUTED on Windows Server 2019: 6.1 s of CPU in the payload thread. " +
				"SIX OF THE SEVEN INJECTION TECHNIQUES were exercised through this format with " +
				"a `jmp $` payload: local_mapping and pool_direct spin the loader itself, while " +
				"hijack_thread, remote_thread, remote_mapping and early_cascade each spun the " +
				"spawned notepad.exe at 6.9–7.1 s of CPU — which is what proves the payload " +
				"reached the REMOTE process rather than the local one. The seventh, " +
				"callback_enum, does spin the loader itself: EXECUTED through this format on a " +
				"different host — 7.72 s of CPU on Win 11 ARM64 running x64 under emulation, " +
				"self-terminating at its 8000 ms bound with exit 0 (E2E Test 177). Its dll, cpl " +
				"and xll rows are NOT run, and the kernel32 stack frame that is its only " +
				"rationale remains UNMEASURED. Through this format it additionally needs a " +
				"non-zero -d:callbackWaitMs, which then bounds the payload's MAXIMUM LIFETIME " +
				"rather than a stall, because an EXE's whole lifetime is run() returning.",
		},

		// ── macOS, carrying shellcode ──
		{
			ID: "dylib", Label: "dylib — DYLD_INSERT_LIBRARIES or dlopen",
			Platform: Platform{"darwin", "arm64"}, Input: InputShellcode,
			Entry: "__attribute__((constructor)), which runs before main of the host process",
			Impl:  "pkg/scwrap", Tier: TierExecuted,
			Gap: "DYLD_INSERT_LIBRARIES is ignored for hardened-runtime and SIP-protected " +
				"binaries, which is most of the system. It works against unsigned or " +
				"ad-hoc-signed targets — the common development and rascal case — and against " +
				"anything that dlopens it deliberately.",
			ATTACK: "T1574.006",
		},
		{
			ID: "macho-exe", Label: "Mach-O executable",
			Platform: Platform{"darwin", "arm64"}, Input: InputShellcode,
			Entry: "main(), mapping the payload MAP_JIT and jumping to it",
			Impl:  "pkg/scwrap", Tier: TierExecuted,
			Gap: "Unsigned, so Gatekeeper blocks it on download; it has to arrive by a path " +
				"that does not set the quarantine attribute, which is what pkg/appbundle and " +
				"the SMB delivery exist for. PINNED TO arm64, unlike the Linux containers: " +
				"compilerFor uses the host's clang, which targets the host arch, so a " +
				"darwin/amd64 container would need an explicit -arch, has never been built or " +
				"run here, and pkg/scgen has no darwin/amd64 payload to put in one.",
		},

		// ── Linux, carrying shellcode ──
		{
			// ARCH-AGNOSTIC on purpose: the container is generated C, and
			// compilerFor maps both linux arches to a zig -target. Pinning it to
			// one arch was an artefact of the machine this started on, and it
			// REFUSED a valid amd64 build on a real Debian host until corrected.
			ID: "so", Label: "shared object — LD_PRELOAD or dlopen",
			Platform: Platform{OS: "linux"}, Input: InputShellcode,
			Entry: "__attribute__((constructor))",
			Impl:  "pkg/scwrap", Tier: TierExecuted,
			Gap: "LD_PRELOAD is dropped for setuid and setgid binaries and is plainly visible " +
				"in /proc/<pid>/environ. EXECUTED on linux/arm64 (container) and linux/amd64 " +
				"(a Debian 12 VM); no other arch has been run.",
			ATTACK: "T1574.006",
		},
		{
			ID: "elf-exe", Label: "ELF executable",
			Platform: Platform{OS: "linux"}, Input: InputShellcode,
			Entry: "main(), mapping the payload and jumping to it",
			Impl:  "pkg/scwrap", Tier: TierExecuted,
			Gap: "A new process, no persistence, nothing hidden.",
		},

		// ── Launchers: these carry a COMMAND, not shellcode ──
		{
			ID: "hta", Label: "HTA — mshta.exe",
			Platform: Platform{OS: "windows"}, Input: InputCommand,
			Entry: "mshta.exe runs the embedded script on open",
			Impl:  "pkg/htaweapon", Tier: TierExecuted,
			Gap: "AN HTA CANNOT RUN SHELLCODE. It runs script, so it is a launcher like a LNK " +
				"— it fetches or starts something else. Listing it beside XLL conflates two " +
				"axes. EXECUTED on Windows Server 2019: mshta.exe ran the generated file, the " +
				"embedded command wrote its marker and mshta exited on its own.",
			ATTACK: "T1218.005",
		},
		{
			ID: "lnk", Label: "LNK — Windows shortcut",
			Platform: Platform{OS: "windows"}, Input: InputCommand,
			Entry: "Explorer resolves the shortcut when the user clicks it",
			Impl:  "pkg/lnkweapon", Tier: TierGenerated,
			Gap: "Carries a command line, not a payload. A .lnk cannot embed an icon image " +
				"either — pkg/icoweapon produces a second file that must travel with it.",
			ATTACK: "T1204.001",
		},

		// ── Carriers ──
		{
			ID: "iso", Label: "ISO image",
			Platform: Platform{OS: "windows"}, Input: InputFiles,
			Entry: "The user mounts it; Explorer shows the contents",
			Impl:  "pkg/isoweapon", Tier: TierGenerated,
			Gap:    "Mark-of-the-Web does not propagate to files inside — that is the point, and it is also what detection keys on.",
			ATTACK: "T1553.005",
		},
		{
			ID: "vhd", Label: "VHD image",
			Platform: Platform{OS: "windows"}, Input: InputFiles,
			Entry: "Explorer attaches it on double-click",
			Impl:  "pkg/vhdweapon", Tier: TierGenerated,
			Gap:    "Never tested on a real Windows host — the Explorer attach path is unverified.",
			ATTACK: "T1553.005",
		},
		{
			ID: "app", Label: ".app bundle",
			Platform: Platform{OS: "darwin"}, Input: InputExecutable,
			Entry: "LaunchServices runs CFBundleExecutable",
			Impl:  "pkg/appbundle", Tier: TierCompiled,
			Gap: "TAKES AN EXECUTABLE, NOT SHELLCODE. It is not the macOS analogue of an XLL; " +
				"wrap shellcode in a dylib or a Mach-O executable first and put THAT in the " +
				"bundle.",
			ATTACK: "T1204.002",
		},

		// ── Listed because it does NOT exist ──
		{
			ID: "msi", Label: "MSI — Windows Installer package",
			Platform: Platform{OS: "windows"}, Input: InputFiles,
			Entry: "msiexec runs the install sequence, including custom actions",
			Impl:  "", Tier: TierDriven,
			Gap: "NOT IMPLEMENTED as a container. A real MSI is an OLE compound document with " +
				"the Installer table schema inside; writing that from scratch is a project, and " +
				"none of wixl, msibuild, msiinfo or gcab is installed on this host. " +
				"pkg/htaweapon.WiXSource() emits WiX SOURCE with the deferred, non-impersonating " +
				"custom action, plus the wixl command to compile it elsewhere — useful, and not " +
				"the same thing as producing an MSI.",
			ATTACK: "T1218.007",
		},
	}
}

// ByID looks a container up.
func ByID(id string) (Container, bool) {
	for _, c := range Containers() {
		if c.ID == id {
			return c, true
		}
	}
	return Container{}, false
}

// Fit reports whether a payload on platform p can go into container id, and
// says why not in words an operator can act on.
//
// The unknown-platform case is the interesting one: it is allowed, with a
// warning, because refusing it would block every BYO payload whose origin the
// operator knows and this code does not. Silence would be worse than either.
func Fit(id string, p Platform) (ok bool, reason string) {
	c, found := ByID(id)
	if !found {
		return false, fmt.Sprintf("unknown container %q — have: %s", id, strings.Join(IDs(), ", "))
	}
	if c.Impl == "" {
		return false, fmt.Sprintf("%s is not implemented in this tree: %s", c.ID, c.Gap)
	}
	if c.Input != InputShellcode {
		return false, fmt.Sprintf("%s takes %s, not shellcode. %s", c.ID, c.Input, c.Gap)
	}
	if !p.Known() {
		return true, fmt.Sprintf("the payload's platform was not declared, so this cannot be "+
			"checked. %s runs on %s — if the payload is for anything else, the artefact will "+
			"build and then crash on the target.", c.ID, c.Platform)
	}
	if c.Platform.OS != p.OS {
		return false, fmt.Sprintf("%s runs on %s; the payload is %s. A %s payload cannot execute "+
			"in a %s process no matter how it is wrapped.", c.ID, c.Platform.OS, p, p.OS, c.Platform.OS)
	}
	if c.Platform.Arch != "" && c.Platform.Arch != p.Arch {
		return false, fmt.Sprintf("%s is %s; the payload is %s. The instruction encodings are "+
			"not interchangeable.", c.ID, c.Platform, p)
	}
	return true, ""
}

// IDs lists container ids, sorted.
func IDs() []string {
	var out []string
	for _, c := range Containers() {
		out = append(out, c.ID)
	}
	sort.Strings(out)
	return out
}

// ForPlatform lists the containers that can carry shellcode for p.
func ForPlatform(p Platform) []Container {
	var out []Container
	for _, c := range Containers() {
		if ok, _ := Fit(c.ID, p); ok && c.Input == InputShellcode {
			out = append(out, c)
		}
	}
	return out
}

// Detect recognises THIS FRAMEWORK'S OWN artefacts and nothing else.
//
// It exists to catch a mislabelled blob — an operator who declares
// windows/amd64 and hands over a darwin/arm64 payload this tree generated five
// minutes earlier. It is not an architecture classifier and does not pretend to
// be: for anything it does not recognise it returns an unknown platform and a
// reason saying so, and the caller falls back to the declaration.
func Detect(blob []byte) (Platform, string) {
	if len(blob) < 16 {
		return Platform{}, "too short to recognise"
	}
	// pkg/scgen's darwin/arm64 exec stub: the stack-built argv immediately
	// followed by the execve trap. Same anchor as the paired YARA rule, and for
	// the same reason — it is the part that is fixed regardless of the command.
	const argvBuild = "\xe0\x0f\x00\xa9\xe4\x7f\x01\xa9\xe1\x03\x00\x91"
	const execveTrap = "\x02\x00\x80\xd2\x70\x07\x80\xd2\x01\x10\x00\xd4"
	if i := strings.Index(string(blob), argvBuild); i >= 0 {
		if strings.HasPrefix(string(blob[i+12:]), execveTrap) {
			return Platform{"darwin", "arm64"},
				"recognised pkg/scgen's darwin/arm64 exec stub by its argv construction and execve trap"
		}
	}
	// A Mach-O or PE or ELF header means someone passed a FILE where raw
	// shellcode was expected — a different and very common mistake.
	switch {
	case blob[0] == 0xCF && blob[1] == 0xFA && blob[2] == 0xED && blob[3] == 0xFE:
		return Platform{}, "this is a 64-bit Mach-O FILE, not raw shellcode — it has a header and " +
			"load commands, and jumping to offset 0 would execute the header"
	case blob[0] == 'M' && blob[1] == 'Z':
		return Platform{}, "this is a PE/DOS executable, not raw shellcode — jumping to offset 0 " +
			"would execute the DOS header"
	case blob[0] == 0x7F && blob[1] == 'E' && blob[2] == 'L' && blob[3] == 'F':
		return Platform{}, "this is an ELF FILE, not raw shellcode"
	}
	return Platform{}, "not an artefact this tree recognises; the declaration is all there is"
}
