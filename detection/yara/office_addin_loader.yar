/*
 * office_addin_loader.yar — static detection for the small Office-add-in / Control-
 * Panel-applet shellcode loaders the Evasion Builder's "shellcode" mode emits
 * (in-tree loader/sc generator: a native x64 PE delivered as an XLL / DLL / CPL that
 * wraps operator-supplied shellcode and injects it).
 *
 * Honesty note: the embedded shellcode is operator-chosen and polymorphic, and the
 * loader is tiny with a generic (mingw) code shape — so a static rule cannot key on
 * "looks malicious". It keys on the loader's concrete, format-defining artifacts:
 * the Office-add-in / applet / regsvr32 export names on a small, DLL-characteristic
 * PE. Confidence is annotated per rule; treat these as hunt anchors, correlate with
 * the paired Sigma (office_addin_shellcode_loader_windows.yml) and the Nim-loader
 * rules (nim_loader_hardening.yar, which this overlaps), and do not alert on a single
 * low hit. These rules are format-generic: they also fire on any other framework's
 * XLL/CPL loader with the same export surface.
 */

import "pe"

rule office_xll_addin_loader
{
    meta:
        description = "Excel XLL add-in loader (T1137.006): exports xlAutoOpen from a small DLL-characteristic PE"
        reference   = "loader/sc, office_addin_shellcode_loader_windows.yml"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // xlAutoOpen is legitimate for real add-ins; the tell is an UNSIGNED tiny XLL from a user path
        attack      = "T1137.006, T1055"
    strings:
        $x1 = "xlAutoOpen"   ascii
        $x2 = "xlAutoClose"  ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.characteristics & pe.DLL and
        pe.exports("xlAutoOpen") and
        // a genuine analytics XLL is usually large + signed; a loader is small.
        filesize < 512KB and
        1 of ($x*)
}

rule office_cpl_applet_loader
{
    meta:
        description = "Control Panel applet loader (T1218.011-adjacent): exports CPlApplet from a small unsigned DLL/CPL"
        reference   = "loader/sc, office_addin_shellcode_loader_windows.yml"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"
        attack      = "T1218.011, T1055"
    condition:
        uint16(0) == 0x5A4D and
        pe.characteristics & pe.DLL and
        pe.exports("CPlApplet") and
        filesize < 512KB
}

rule regsvr32_shellcode_loader
{
    meta:
        description = "regsvr32/rundll32-triggered loader DLL: exports DllRegisterServer (+ a bare Start) from a small unsigned DLL with no COM registry footprint"
        reference   = "loader/sc, office_addin_shellcode_loader_windows.yml"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"    // DllRegisterServer is normal for real COM servers; meaningful only on a tiny unsigned DLL, correlate with the Sigma delivery hit
        attack      = "T1218.010, T1055"
    strings:
        $s1 = "DllRegisterServer" ascii
        $s2 = "Start" ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.characteristics & pe.DLL and
        pe.exports("DllRegisterServer") and
        filesize < 512KB and
        all of ($s*)
}

rule loader_sc_callback_enum_technique
{
    meta:
        description = "loader/sc callback_enum technique: a small add-in / applet / exe loader PE that imports kernel32!EnumUILanguagesW — the enumeration callback it hands the RX payload to, so the OS and not the loader makes the call into it"
        reference   = "loader/sc/inject.nim (callbackEnum/callbackEnumThunk), office_addin_shellcode_loader_windows.yml"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // the import ATTRIBUTES the technique; it does not establish intent — EnumUILanguagesW is an ordinary MUI API
        attack      = "T1620, T1055"
        note        = "THE ONLY RULE IN THIS FILE THAT NAMES A TECHNIQUE. The three above key on the container (export name + DLL characteristic + filesize) and fire on every library-format artifact this generator emits, whichever of its seven injection techniques was compiled in; this one says which, and is also the only rule here that fires on the exe format at all. BRITTLE BY CONSTRUCTION: its only selector is the STATIC kernel32!EnumUILanguagesW import-table entry, so resolving that API through GetProcAddress removes the import and defeats this rule entirely — inject.nim keeps the static importc deliberately, for exactly that reason. --camouflage does NOT defeat it: loader/nim/camouflage.nim:18-24 only APPENDS benign imports and says in its own honesty note that it does not hide the operational imports that remain — BUT that survival is a property of the IAT and not of a shippable build, because camouflage links -lgdi32/-lversion and loader/sc/build.sh's stock-Windows import allowlist lists neither, so the build gate refuses a --camouflage artifact for EVERY technique (docs/E2E_TESTLOG.md Test 176). THE TWO HALVES OF THE CONDITION DIFFER IN BREADTH, deliberately and unequally: the library branch also requires one of the three generator export names, while the exe branch requires only that the DLL characteristic is clear — so on an exe this rule is MZ + filesize < 512KB + an ordinary MUI import with no generator-specific anchor, a shape small localisation-aware installers also have. False-positive rate against legitimate localisation-aware PEs: UNMEASURED (this tree ships no PE corpus and the build host is darwin/arm64), and the exe half is the broader exposure within that unmeasured total — so this is a hunt anchor like its siblings, not an alert."
    condition:
        uint16(0) == 0x5A4D and
        filesize < 512KB and
        // The technique selector, and the only one (see note).
        pe.imports("kernel32.dll", "EnumUILanguagesW") and
        (
            // The three library formats, each named by the export its host calls.
            (pe.characteristics & pe.DLL and
                (pe.exports("xlAutoOpen") or
                 pe.exports("CPlApplet") or
                 pe.exports("DllRegisterServer"))) or
            // The exe format exports nothing — no host application calls into it —
            // so what is checkable is that it is an executable image, not a library.
            // That makes this half BROADER than the one above, which also demands a
            // generator export name (see note).
            ((pe.characteristics & pe.DLL) == 0)
        )
}
