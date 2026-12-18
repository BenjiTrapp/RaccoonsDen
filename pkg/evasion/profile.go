// Package evasion implements Module T of the stealth blueprint: a configurable
// EDR-evasion framework. It is authorized red-team tooling — every technique here
// is paired with detection-engineering guidance (see bofs/*/README and the Sigma
// rules referenced in docs/archive/STEALTH_BLUEPRINT_V2.md) so that blue teams can build
// the corresponding detections.
//
// The package is organized around a Profile: a declarative, JSON-serializable
// description of which evasion behaviours a rascal should apply at launch and at
// runtime. The profile is resolved once (see profiles.go for the built-in set)
// and its knobs are consumed by the platform-specific implementations. Techniques
// that cannot be implemented in pure/portable Go (Process Ghosting, PPID spoofing,
// module stomping, full heap encryption) are represented in the config surface but
// documented as rest-gaps in RestGaps() rather than silently ignored.
package evasion

import (
	"encoding/json"
	"fmt"

	yaml "go.yaml.in/yaml/v2"
)

// Profile is the top-level, serializable evasion configuration.
type Profile struct {
	Name      string          `json:"name" yaml:"name"`
	Desc      string          `json:"desc" yaml:"desc"`
	Launch    LaunchConfig    `json:"launch" yaml:"launch"`
	Disguise  DisguiseConfig  `json:"disguise" yaml:"disguise"`
	Telemetry TelemetryConfig `json:"telemetry" yaml:"telemetry"`
	Runtime   RuntimeConfig   `json:"runtime" yaml:"runtime"`
	// Keying gates execution to the intended target; a mismatch aborts before any
	// payload behaviour runs (see keying.go).
	Keying KeyingConfig `json:"keying" yaml:"keying"`
	// Network is the malleable-C2 / on-the-wire shaping surface (see network.go).
	Network NetworkConfig `json:"network" yaml:"network"`
	// Loader carries BUILD-TIME hardening for the native Nim loader. Unlike the
	// other sections (consumed by the running rascal), these knobs are read by
	// `kitgen generate --mode nim-loader --profile <file>` and shape the loader
	// PE, not the rascal. They are inert for every other mode. See LoaderConfig.
	Loader LoaderConfig `json:"loader,omitempty" yaml:"loader,omitempty"`
}

// LoaderConfig is the nim-loader build-time hardening surface (ML-metadata +
// syscall). These map 1:1 to kitgen's --loader-strobf / --loader-iat-camouflage
// / --loader-indirect-syscalls / --loader-camouflage-mask flags; a profile lets
// an operator carry the posture instead of re-typing flags. ONLY meaningful with
// `kitgen generate --mode nim-loader`; RestGaps says so on every platform.
type LoaderConfig struct {
	// StrObf compile-time XOR-obfuscates the loader's string literals so no
	// operational plaintext lands in .rdata (obfuscation, not crypto).
	StrObf bool `json:"strobf,omitempty" yaml:"strobf,omitempty"`
	// IATCamouflage pads the import table with benign imports across five DLLs so
	// a static-PE ML classifier sees an ordinary application rather than a loader.
	IATCamouflage bool `json:"iat_camouflage,omitempty" yaml:"iat_camouflage,omitempty"`
	// CamouflageMask pins the benign-import selector. 0 (default) = kitgen picks a
	// fresh random mask each build (per-build IAT polymorphism). Valid 0..0x7FFFF.
	CamouflageMask int `json:"camouflage_mask,omitempty" yaml:"camouflage_mask,omitempty"`
	// IndirectSyscalls routes the loader's OWN sleep-mask VirtualAlloc/Protect
	// through an ntdll syscall gadget (Hell's/Halo's Gate). COMPILE-VERIFIED ONLY.
	IndirectSyscalls bool `json:"indirect_syscalls,omitempty" yaml:"indirect_syscalls,omitempty"`
}

// LaunchConfig covers process-creation-time evasion. The Go-incompatible entries
// (Ghosting/PPIDSpoof/Sideload) are honoured only by the Windows loader BOFs; on
// unsupported platforms they are reported by RestGaps and are no-ops.
type LaunchConfig struct {
	// ProcessGhosting maps to a delete-pending image launch. Windows-only, BOF.
	ProcessGhosting bool `json:"process_ghosting" yaml:"process_ghosting"`
	// PPIDSpoof sets a fake parent PID (e.g. explorer.exe). Windows-only, BOF.
	PPIDSpoof bool `json:"ppid_spoof" yaml:"ppid_spoof"`
	// PPIDSpoofTarget is the process name to reparent under, e.g. "explorer.exe".
	PPIDSpoofTarget string `json:"ppid_spoof_target,omitempty" yaml:"ppid_spoof_target,omitempty"`
	// DLLSideload marks the payload for launch via a benign signed host binary.
	DLLSideload bool `json:"dll_sideload" yaml:"dll_sideload"`
	// BlockNonMSSignedDLLs sets the mitigation policy that blocks non-Microsoft
	// DLLs from being loaded into the process. Applied for real by launch.go
	// (SetProcessMitigationPolicy / ProcessSignaturePolicy) — and it is
	// IRREVERSIBLE for the lifetime of the process, so read that file's header
	// before switching it on.
	BlockNonMSSignedDLLs bool `json:"block_non_ms_signed_dlls" yaml:"block_non_ms_signed_dlls"`
	// BlockDLLsAuditOnly sets AuditMicrosoftSignedOnly instead: nothing is
	// blocked and the kernel logs what WOULD have been. The only safe way to
	// find out whether the policy breaks the host's own software before
	// committing to it.
	BlockDLLsAuditOnly bool `json:"blockdlls_audit_only,omitempty" yaml:"blockdlls_audit_only,omitempty"`

	// PhantomDLLHollow records the intent to place payload code in a hollowed
	// image mapping rather than in private memory (bof-src/phantom). It is not
	// applied at startup — the BOF performs it on demand — but it belongs in
	// the profile because it is a decision about WHERE this operation's code
	// lives, and the engagement report should say so.
	PhantomDLLHollow bool `json:"phantom_dll_hollow,omitempty" yaml:"phantom_dll_hollow,omitempty"`
	// PhantomDLLMode is probe, map or txf. See bof-src/phantom/README.md: map
	// needs no privilege but leaves a copy-on-write page and an NtProtect on
	// image memory; txf leaves neither and needs a writable copy of a signed
	// DLL.
	PhantomDLLMode string `json:"phantom_dll_mode,omitempty" yaml:"phantom_dll_mode,omitempty"`
}

// DisguiseConfig covers portable, cross-platform self-camouflage. Everything here
// IS implementable in Go and is applied by disguise.go.
type DisguiseConfig struct {
	// ProcessName overrides the visible process/argv[0] name where the OS allows
	// it (Linux prctl(PR_SET_NAME) + argv scrub; no-op elsewhere).
	ProcessName string `json:"process_name,omitempty" yaml:"process_name,omitempty"`
	// ScrubArgv overwrites the original command-line arguments in memory so a
	// process listing / /proc/<pid>/cmdline no longer reveals invocation flags.
	ScrubArgv bool `json:"scrub_argv" yaml:"scrub_argv"`
	// Timestomp copies mtime/atime from a reference file onto the implant on disk.
	Timestomp bool `json:"timestomp" yaml:"timestomp"`
	// TimestompRef is the file whose timestamps are cloned (default: a system lib).
	TimestompRef string `json:"timestomp_ref,omitempty" yaml:"timestomp_ref,omitempty"`
}

// TelemetryConfig covers sensor-blinding. These are delivered as Armory BOFs (C
// source under bofs/) because they require in-process patching that Go cannot do
// safely to itself; the flags here select which BOFs the operator should stage.
type TelemetryConfig struct {
	// PatchAMSI neuters AmsiScanBuffer for the current process (Windows, BOF).
	PatchAMSI bool `json:"patch_amsi" yaml:"patch_amsi"`
	// BlindETW patches EtwEventWrite to suppress ETW providers (Windows, BOF).
	BlindETW bool `json:"blind_etw" yaml:"blind_etw"`
	// UnhookNtdll restores a clean ntdll .text from disk to remove user-land hooks
	// (Windows, BOF).
	UnhookNtdll bool `json:"unhook_ntdll" yaml:"unhook_ntdll"`
}

// RuntimeConfig covers in-memory posture while the implant sleeps or idles.
type RuntimeConfig struct {
	// SleepObfuscation encrypts the beacon's own memory region during sleep
	// (Ekko/Foliage-style RW→encrypt→sleep→decrypt→RX). This is NOT done in Go
	// and cannot be: a pure-Go implant cannot encrypt its own live goroutine
	// stacks/heap and the RX-mapped runtime image from within the same runtime.
	// It ships as an embedded Windows/x64 BOF (bof-src/sleepmask,
	// pkg/bof/sleepmaskbof) run via the `sleepmask` command; it masks only the
	// region it is pointed at, never the Go image — see RestGaps for the honest
	// scope. Setting this flag does NOT self-encrypt the Go process.
	SleepObfuscation bool `json:"sleep_obfuscation" yaml:"sleep_obfuscation"`
	// ThreadlessInject uses a threadless execution primitive to avoid a new remote
	// thread IOC (Windows, BOF).
	ThreadlessInject bool `json:"threadless_inject" yaml:"threadless_inject"`
	// ScrubTransientBuffers zeroes decrypted payload/task []byte buffers as soon
	// as they are consumed. Portable and REAL: wired into the polling client
	// (pkg/polling, ClientConfig.ScrubBuffers) which zeroes the decrypted command
	// plaintext and the marshaled result plaintext after use. Honest limit: only
	// the []byte buffers are wiped — derived Go strings are immutable/GC-managed,
	// so this shrinks the plaintext residency window rather than guaranteeing none.
	ScrubTransientBuffers bool `json:"scrub_transient_buffers" yaml:"scrub_transient_buffers"`
	// ProxyModuleLoads requests that sensitive module loads / memory-protection
	// changes be routed through a thread-pool `jmp`-trampoline so they issue from
	// an ntdll!TppWorkerThread with no return frame into the implant — ETW-Threat-
	// Intelligence stack-tracing evasion (0xdarkvortex proxied-DLL-load). Like
	// SleepObfuscation this is NOT, and cannot be, done by pure Go: it is backed by
	// the Windows/x64 bof-src/proxyload BOF and the loader/sc `-d:proxyLoad`
	// shellcode-loader path. Setting the flag records the intent for the stageless/
	// nim-loader build and surfaces an honest RestGaps entry; it does not make the
	// Go process self-proxy. Windows-only (no ETW-TI on Linux/macOS).
	ProxyModuleLoads bool `json:"proxy_module_loads" yaml:"proxy_module_loads"`
}

// Validate checks the profile for internally inconsistent settings.
func (p *Profile) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("evasion profile: name is required")
	}
	if p.Launch.PPIDSpoof && p.Launch.PPIDSpoofTarget == "" {
		return fmt.Errorf("evasion profile %q: ppid_spoof enabled but ppid_spoof_target is empty", p.Name)
	}
	if err := p.Launch.validate(); err != nil {
		return fmt.Errorf("evasion profile %q: %w", p.Name, err)
	}
	if p.Disguise.Timestomp && p.Disguise.TimestompRef == "" {
		return fmt.Errorf("evasion profile %q: timestomp enabled but timestomp_ref is empty", p.Name)
	}
	if err := p.Network.validate(p.Name); err != nil {
		return err
	}
	if p.Loader.CamouflageMask < 0 || p.Loader.CamouflageMask > 0x7FFFF {
		return fmt.Errorf("evasion profile %q: loader.camouflage_mask %d out of range (0..%d)", p.Name, p.Loader.CamouflageMask, 0x7FFFF)
	}
	return nil
}

// MarshalJSON-friendly helpers for the operator side.

// Encode serializes the profile to indented JSON.
func (p *Profile) Encode() ([]byte, error) {
	return json.MarshalIndent(p, "", "  ")
}

// DecodeProfile parses a profile from JSON and validates it.
func DecodeProfile(b []byte) (*Profile, error) {
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("evasion profile: decode: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// EncodeYAML serializes the profile to YAML — the malleable-C2 profile DSL's
// on-disk form (ADV-6). The struct carries matching yaml/json tags so a profile
// round-trips identically through either codec.
func (p *Profile) EncodeYAML() ([]byte, error) {
	return yaml.Marshal(p)
}

// DecodeProfileYAML parses a malleable profile from YAML and validates it. This
// is what `rascal -profile <file.yaml>` loads to shape the beacon's on-the-wire
// HTTP identity and timing (see NetworkConfig).
func DecodeProfileYAML(b []byte) (*Profile, error) {
	var p Profile
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("evasion profile: decode yaml: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}
