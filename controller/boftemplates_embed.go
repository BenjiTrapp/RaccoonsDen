package main

// Embedded BOF Designer starter templates + the shared beacon.h that is dropped
// into every C compile workspace so a template only needs `#include "beacon.h"`.

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
)

//go:embed boftemplates/beacon.h boftemplates/skeleton.c boftemplates/hello.c boftemplates/whoami.c boftemplates/hostname.c boftemplates/args-echo.c boftemplates/process-enum.c boftemplates/registry-read.c boftemplates/inject-shellcode.c boftemplates/cwd.c boftemplates/env.c boftemplates/osinfo.c boftemplates/isadmin.c boftemplates/listdir.c boftemplates/filecat.c boftemplates/autoruns.c boftemplates/messagebox.c boftemplates/skeleton.etpy boftemplates/hello.etpy boftemplates/pslist.etpy
var bofTemplateFS embed.FS

// builtinTemplate describes one starter template (metadata; Source filled on GET).
type builtinTemplate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Lang        string `json:"lang"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description"`
	Source      string `json:"source,omitempty"`
}

// builtinTemplates is the fixed catalog surfaced by /api/bof/templates.
var builtinTemplates = []builtinTemplate{
	{ID: "skeleton", Name: "skeleton.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Blank starter: go() entry + BeaconDataParse scaffold. Start here for a new BOF."},
	{ID: "hello", Name: "hello.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Minimal BOF: entry point + a Beacon output callback."},
	{ID: "whoami", Name: "whoami.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Current user via ADVAPI32$GetUserNameA (inline dynamic-import example)."},
	{ID: "hostname", Name: "hostname.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Computer name via KERNEL32$GetComputerNameA."},
	{ID: "args-echo", Name: "args-echo.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Decode packed args: BeaconDataExtract (string) + BeaconDataInt. Try `-- z:hi i:42`."},
	{ID: "process-enum", Name: "process-enum.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Process list via CreateToolhelp32Snapshot (KERNEL32$ import loop)."},
	{ID: "registry-read", Name: "registry-read.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Read a single registry value (ADVAPI32$ + BeaconDataParse args)."},
	{ID: "inject-shellcode", Name: "inject-shellcode.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Local shellcode runner (alloc→RX→CreateThread). Baseline, not stealthy."},
	{ID: "cwd", Name: "cwd.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Situational awareness: current working directory (KERNEL32$GetCurrentDirectoryA)."},
	{ID: "env", Name: "env.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Dump the process environment block — proxy/cloud creds staged in env, %USERDOMAIN%, etc."},
	{ID: "osinfo", Name: "osinfo.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "OS build via NTDLL$RtlGetVersion (bypasses the GetVersionEx manifest cap)."},
	{ID: "isadmin", Name: "isadmin.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Privesc triage: is this beacon elevated? Uses the Beacon API BeaconIsAdmin (no Win32 import)."},
	{ID: "listdir", Name: "listdir.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "List a directory via FindFirstFileA/FindNextFileA. Try `-- z:C:\\Users\\*`."},
	{ID: "filecat", Name: "filecat.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Read a file (CreateFileA/ReadFile) and return up to 64 KiB. Try `-- z:C:\\Windows\\win.ini`."},
	{ID: "autoruns", Name: "autoruns.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Persistence recon: enumerate the per-user HKCU\\...\\Run autostart key (RegEnumValueA)."},
	{ID: "messagebox", Name: "messagebox.c", Lang: bofLangC, OS: "windows", Arch: "x64",
		Description: "Exec-proof: pop a MessageBox (USER32$MessageBoxA). Interactive-desktop only; try `-- z:hi`."},
	{ID: "skeleton-etpy", Name: "skeleton.etpy", Lang: bofLangEntropia, OS: "windows", Arch: "x64", Type: bofTypeBOF,
		Description: "Blank Entropia BOF starter (needs the entc toolchain)."},
	{ID: "hello-etpy", Name: "hello.etpy", Lang: bofLangEntropia, OS: "windows", Arch: "x64", Type: bofTypeBOF,
		Description: "Minimal Entropia BOF (needs the entc toolchain)."},
	{ID: "pslist-etpy", Name: "pslist.etpy", Lang: bofLangEntropia, OS: "windows", Arch: "x64", Type: bofTypeBOF,
		Description: "Entropia process list showcasing --opsec=all polymorphism."},
}

// templateFile maps a builtin id to its embedded filename.
func templateFile(id string) string {
	for _, t := range builtinTemplates {
		if t.ID == id {
			return "boftemplates/" + t.Name
		}
	}
	return ""
}

func listBuiltinTemplates() []builtinTemplate {
	// Return copies without Source (kept small for the list view).
	out := make([]builtinTemplate, len(builtinTemplates))
	copy(out, builtinTemplates)
	return out
}

func readBuiltinTemplate(id string) (builtinTemplate, error) {
	for _, t := range builtinTemplates {
		if t.ID == id {
			b, err := bofTemplateFS.ReadFile("boftemplates/" + t.Name)
			if err != nil {
				return builtinTemplate{}, fmt.Errorf("template %q: %w", id, err)
			}
			t.Source = string(b)
			return t, nil
		}
	}
	return builtinTemplate{}, fmt.Errorf("unknown template %q", id)
}

// dropBeaconHeader writes the shared beacon.h into a C compile workspace.
func dropBeaconHeader(workDir string) error {
	b, err := bofTemplateFS.ReadFile("boftemplates/beacon.h")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(workDir, "beacon.h"), b, 0o600)
}
