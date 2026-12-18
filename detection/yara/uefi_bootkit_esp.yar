/*
 * uefi_bootkit_esp.yar — heuristic memory/file scan for a foreign UEFI
 * bootloader staged on the EFI System Partition (ESP).
 *
 * Paired detection for the `bootstage` peer command (pkg/command/bootstage*.go),
 * which atomically swaps the default ESP bootloader (\EFI\<distro>\grubx64.efi or
 * \EFI\BOOT\BOOTX64.EFI) for an operator-supplied, signed EFI image — pre-OS-boot
 * persistence (MITRE T1542.003 Bootkit; the payload typically chains a kernel
 * rootkit, T1014).
 *
 * HONESTY / confidence = LOW. bootstage is payload-AGNOSTIC — it moves whatever
 * signed EFI image the operator supplies, so there is no framework-specific byte
 * signature to anchor on (that is by design). This rule therefore targets the
 * GENERIC shape of a UEFI-runtime bootkit — an EFI PE that hooks boot/runtime
 * services and patches the OS handoff — plus the framework's on-disk staging
 * tells. Expect false negatives (a well-written or packed bootkit) and tune
 * against your baseline shim/grub images before alerting.
 *
 * Scan targets:
 *   - files under the ESP mount: any .efi under <esp>/EFI/<vendor>/, plus any
 *     .efi.original or .rdstage left beside it
 *     (written without a glob on purpose: "EFI/" + "**" + "/" closes this comment)
 *   - a memory image of the running loader / SMM if you have one
 */

import "pe"

private rule is_efi_application
{
    meta:
        description = "PE image subsystem is EFI application/boot-service/runtime driver"
    condition:
        uint16(0) == 0x5A4D and
        (
            pe.subsystem == pe.SUBSYSTEM_EFI_APPLICATION or
            pe.subsystem == pe.SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER or
            pe.subsystem == pe.SUBSYSTEM_EFI_RUNTIME_DRIVER
        )
}

rule uefi_bootkit_runtime_hook_heuristic
{
    meta:
        description = "Heuristic: EFI image with boot/runtime-service hooking + OS-handoff patching (generic UEFI bootkit shape)"
        reference   = "pkg/command/bootstage_linux.go; https://attack.mitre.org/techniques/T1542/003/"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"     // generic UEFI-bootkit shape; bootstage is payload-agnostic
        status      = "heuristic; baseline against the host's shipped shim/grub before alerting"
    strings:
        // EFI runtime/boot services commonly hooked by a bootkit to survive the
        // OS handoff and gain a persistent runtime foothold.
        $svc1 = "ExitBootServices" ascii wide
        $svc2 = "SetVirtualAddressMap" ascii wide
        $svc3 = "InstallConfigurationTable" ascii wide
        $svc4 = "LocateProtocol" ascii wide
        // Variable services abused for staging/config persistence in NVRAM.
        $var1 = "GetVariable" ascii wide
        $var2 = "SetVariable" ascii wide
        // Tells of patching the OS loader / kernel from firmware context.
        $os1 = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi" ascii wide
        $os2 = "grubx64.efi" ascii wide
        $os3 = "vmlinuz" ascii wide
        $os4 = "bzImage" ascii wide
        $os5 = "Linux" ascii wide
    condition:
        is_efi_application and
        2 of ($svc*) and 1 of ($var*) and 1 of ($os*)
}

rule esp_bootloader_staging_artifacts
{
    meta:
        description = "bootstage on-disk staging artifacts on the ESP (backup + atomic-swap temp)"
        reference   = "pkg/command/bootstage_swap.go (writeAtomic .rdstage suffix, <loader>.original backup)"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // framework-specific file names; scan the ESP filesystem
        status      = "validated against the writeAtomic/backupThenSwap naming"
    strings:
        // These are FILE-NAME artifacts — most useful applied to a directory
        // listing / filesystem index of the ESP, not to the EFI binary content.
        $stage = ".rdstage" ascii wide
        $orig  = ".efi.original" ascii wide
    condition:
        any of them
}
