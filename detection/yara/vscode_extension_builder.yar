/*
   vscode_extension_builder.yar — static detection for the VS Code extension
   artefacts this repository's own builder emits (pkg/vscodeext, driven by the
   Initial-Access card's VS Code Ext tab / POST /api/initaccess/vscodeext).

   Paired detection for T1176.002 (Software Extensions — IDE extensions) and
   T1204.001 (user execution of a vscode:// link). The Sigma half of this
   capability does not exist, deliberately; detection/README.md records the
   reason, which is that the artefact is installed by the editor itself, so a
   "written by a process that is not the editor" rule excludes it by
   construction.

   WHAT THESE RULES ACTUALLY CATCH — read this before deploying.

   * They match the extension's ACTIVATION SCRIPT (package.json's "main",
     written as extension.js), as it sits ON DISK inside an installed
     extension directory — e.g. ~/.vscode/extensions/<publisher>.<name>-<ver>/.
     That is the realistic DFIR surface: it is what an installed extension
     leaves behind, and it is readable without unpacking anything.

   * THEY DO NOT MATCH THE .vsix. A .vsix is a zip and the script is
     deflate-compressed inside it, so none of the strings below appear as
     bytes in the container. Scanning a quarantined .vsix with these rules
     will find nothing. Unpack it first (it is an ordinary zip), or scan the
     extensions directory after installation. The paired test asserts this
     non-match rather than leaving a deployer to discover it.

   * The strings rule 1 keys on are THIS BUILDER'S OWN FIXED TEMPLATE, not a
     property of malicious VS Code extensions in general. pkg/vscodeext
     renders one hard-coded activation body with exactly one variable in it —
     the operator's payload command — so every artefact it emits is
     byte-identical apart from that literal. That is what makes the rule
     cheap and reliable against this tool, and it is also an unnamed
     cross-deployment IOC: one seized artefact hands a defender a grep for
     every other engagement that used this builder unmodified. The capability
     says so in its own rest-gaps (pkg/vscodeext/iameta).

   * ONE EDITED LINE DEFEATS RULE 1. An operator who rewrites the spawn call
     by hand — different option order, single quotes, a helper function, any
     bundler — walks past it. Rule 2 is the wider, weaker net for that case
     and is honest about its own confidence.

   * NOBODY HAS MEASURED A FALSE-POSITIVE RATE AGAINST REAL EXTENSIONS. The
     only corpus these rules have been run against is the 29 real extensions
     on this project's reference host (VS Code 1.133.0): 0 hits for both
     rules over the 1,992 .js files — 16,066 files in total — in that tree,
     scanned read-only. 29 extensions from one developer's machine is not an
     estate and that number is not a rate. Baseline rule 2 in your own
     environment before alerting on it — legitimate extensions do spawn
     child processes.

   * Both rules also fire on pkg/vscodeext/activation.go, the Go source that
     holds the template as a format string. That is correct, not a false
     positive: that file is the builder. An analyst hunting for the artefact
     on a victim host will not meet it; one scanning an operator's own
     workstation should.
*/

rule vscode_extension_builder_activation_body
{
    meta:
        description = "Activation script emitted by this repository's VS Code extension builder: a detached, shell-interpreted, output-discarded child spawned from activate() and unref()'d, in the builder's exact fixed template"
        author      = "raccoons-den (paired detection)"
        date        = "2026-11-13"
        reference   = "pkg/vscodeext/activation.go, detection/README.md"
        attack      = "T1176.002, T1204.001"
        severity    = "high"
        confidence  = "high against THIS builder, nil as a general statement about extensions — the strings are its own template, and one hand-edited line defeats them"
        note        = "Matches extension.js on disk, NOT the .vsix (the script is deflate-compressed inside the zip). False-positive rate against real extensions is UNMEASURED beyond 0 hits over the 1992 .js files in the 29 extensions on the reference host."

    strings:
        // The builder's own spawn options, verbatim and in its own order.
        $opts     = "{ shell: true, detached: true, stdio: \"ignore\" }" ascii
        $unref    = "child.unref();" ascii
        $require  = "const { spawn } = require(\"child_process\");" ascii
        // The CommonJS surface VS Code's extension host looks for.
        $exports  = "module.exports = { activate, deactivate };" ascii
        $activate = "function activate(context) {" ascii

    condition:
        // An activation script is a few hundred bytes; the bound keeps this
        // off bundled extensions that happen to contain the same idiom.
        filesize < 8KB
        and all of them
}

rule vscode_extension_detached_shell_on_activate
{
    meta:
        description = "VS Code extension activation script that spawns a DETACHED, shell-interpreted child with its output discarded and then unref()s it — the shape a launcher extension needs, independent of which tool wrote it"
        author      = "raccoons-den (paired detection)"
        date        = "2026-11-13"
        reference   = "pkg/vscodeext/activation.go, detection/README.md"
        attack      = "T1176.002"
        severity    = "medium"
        confidence  = "low — HUNT ANCHOR, NOT AN ALERT. Real extensions spawn children; the discriminator is detached + stdio ignore + unref in the activate() path of a small script, and its rate against real extensions is unmeasured."
        note        = "Deliberately quote- and order-agnostic so it survives the one-line edit that defeats rule 1. Correlate with: the directory's own age, whether extensions.json's entry has metadata.source gallery, and whether the publisher exists on the marketplace."

    strings:
        $act1 = "function activate" ascii
        $act2 = "exports.activate" ascii
        $act3 = "activate," ascii

        $cp1  = "require(\"child_process\")" ascii
        $cp2  = "require('child_process')" ascii
        $cp3  = "node:child_process" ascii

        $det1 = "detached: true" ascii
        $det2 = "detached:true" ascii
        $det3 = "detached: !0" ascii          // a minifier's own true

        $ign1 = "stdio: \"ignore\"" ascii
        $ign2 = "stdio: 'ignore'" ascii
        $ign3 = "stdio:\"ignore\"" ascii
        $ign4 = "stdio:'ignore'" ascii

        $un1  = ".unref()" ascii

    condition:
        filesize < 64KB
        and 1 of ($act*)
        and 1 of ($cp*)
        and 1 of ($det*)
        and 1 of ($ign*)
        and $un1
}
