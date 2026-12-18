// Package iameta holds the Initial-Access-only, console-only metadata for
// the vscodeext family: the MITRE ATT&CK technique IDs it exercises, and the
// operator-facing rest-gap text for the IA card. It exists as a package
// separate from pkg/vscodeext itself for one reason: pkg/vscodeext's own
// package doc says it "holds no technique data", and design decision B8
// names pkg/command — the implant — as an importer of pkg/vscodeext for its
// renderer. If the two ATT&CK ID string literals Techniques returns lived in
// pkg/vscodeext instead, pkg/command would link them the moment it imports
// the renderer, which is precisely the new-technique-string-in-the-implant
// regression D10 of the persistence design treats as measured, not assumed.
// Splitting them out here means pkg/command's import of pkg/vscodeext never
// has a reason to pull this package in too, and
// pkg/command/vscodeext_iameta_boundary_test.go turns that from an
// intention into a build-time guarantee: it runs `go list -deps` over
// pkg/command and fails if this package appears in the closure. That test
// landed in commit bf921aa, after an earlier version of this doc comment
// said there was no technical barrier; there is one now, and it is the thing
// to keep green rather than this paragraph.
//
// Only controller/ — the IA builder's HTTP surface — is expected to import
// this package. It imports nothing from this repository itself, including
// pkg/vscodeext: Techniques and RestGaps are plain string literals with no
// need for the renderer's types, and giving this package a dependency it
// does not need would be one more thing a future implant-side import could
// walk in through.
//
// One consequence worth naming: because Techniques and RestGaps no longer
// live on pkg/vscodeext, there is no shared, importable-from-either-side
// function for a later persistence-family consumer to call and have
// T1204.001 (an Initial-Access-only technique: user execution of the
// vscode:// link) attributed to a persistence install that never shows the
// victim a link at all. The split removes that misattribution risk by
// removing the thing that could be shared, not by adding a check that
// guards against misusing it.
package iameta

// Techniques lists the MITRE ATT&CK techniques the vscodeext family's two
// consumers exercise between them: T1176.002 (Software Extensions — IDE
// extensions, the persistence family's row) and T1204.001 (user execution of
// the vscode:// link, the Initial-Access row). See the design's D7. Callable
// only from the console side — see this package's own doc comment for why.
func Techniques() []string {
	return []string{"T1176.002", "T1204.001"}
}

// RestGaps honestly states what the Initial-Access card cannot verify or
// guarantee on its own. Verbatim operator-facing copy, and the only durable
// copy of it: the card renders this list into the pane's results box, which
// replaces the pane's own static hint text on the first build, so anything
// said only in that hint is gone the moment an operator uses the tab.
//
// The register follows pkg/clickonce's own RestGaps — the sibling this
// capability was modelled on — and the rule for every sentence here is that
// it names what was measured, on which version, and what was not.
func RestGaps() []string {
	return []string{
		"THE .VSIX IS UNSIGNED AND UNPUBLISHED. This console packages bytes; it never signs them and never contacts a marketplace. Whether the Visual Studio Marketplace or vsce accepts an unsigned, operator-published extension under your own account was NOT measured here — that is your act on your own attribution, and the first thing to find out before you rely on the lure.",
		"The lure URI resolves against the real marketplace: if this publisher.name already exists there, the victim installs somebody else's extension. This console is offline and cannot check — verify the identifier is free before you deliver.",
		"THE LURE ITSELF WAS NEVER RESOLVED. Nothing here measured a vscode://<publisher>.<name> URI being opened on a victim machine: not whether the handler is registered, not what prompt appears, not whether the icon and display name show in that prompt. What WAS measured, on VS Code 1.133.0: a .vsix built here installs via `code --install-extension`, the directory that lands matches the name this builder computes, extensions.json gains an entry whose id equals the extension id, and the packaged icon renders in the Extensions view.",
		"ACTIVATION WAS ONLY EVER OBSERVED WITH WORKSPACE TRUST OUT OF THE WAY. The activation body's payload command did run after an install on VS Code 1.133.0 — measured, in a scratch profile launched with --disable-workspace-trust. On a victim machine Workspace Trust is a second, independent gate: a folder that has never been trusted silently withholds activation, with no error logged. Whether a folder the victim had already trusted avoids that gate was not measured — see docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md.",
		"Whether a dropped extension directory activates without an entry in the extensions root's extensions.json is version-dependent — see docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md for what was measured and on which version.",
		"EVERY .VSIX THIS BUILDER EMITS CARRIES A BYTE-IDENTICAL ACTIVATION BODY apart from your payload command, so the activation script is a cross-deployment signature as well as a per-build one: anyone who has seen one of these artefacts can grep for the rest. detection/yara/vscode_extension_builder.yar is the paired rule for exactly that, and detection/README.md records why there is no Sigma rule for this half. Editing the activation body by hand defeats the rule — and removes the shared signature — which is a thing you can choose to do; nothing here does it for you.",
	}
}
