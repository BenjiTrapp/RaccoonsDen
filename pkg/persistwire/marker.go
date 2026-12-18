package persistwire

// ProxyMarkerSection is the named section a built proxy library (DLL or
// dylib) carries its engagement marker in. It lives here rather than in
// pkg/proxylib, which is where the marker is actually written, because of
// the same import boundary ScanHit and Artefact already sit on: the
// generator that writes it is console-side and shells out to a C
// compiler, so pkg/command must never import it, yet the implant-side
// family code that reads the marker back (the proxy families' own scan in
// pkg/command, readDllProxyMarker/readDylibProxyMarker) and the
// generator's caller both already import persistwire. A section-name
// string copied into two packages that cannot see each other is exactly
// the kind of drift nothing in this tree would catch — see
// EncodeArtefactLine's own reasoning for the same shape of problem.
//
// The marker is written by the generator, never by the implant: the
// console builds the library and the implant only ever copies a file it
// is handed into place, so it has nothing of its own left to stamp.
const ProxyMarkerSection = ".rdmark"

// DarwinForwardPrefix is the dyld path prefix a macOS proxy's own
// LC_REEXPORT_DYLIB carries in front of the renamed backup's bare name —
// the generator bakes it in at build time (pkg/proxylib/darwin.go's
// prepareReexportTarget and verifyBuiltDarwin), and the implant-side
// dylib-proxy family checks the agreement before it moves anything aside
// by PREPENDING this prefix to the backup's own basename and comparing
// the result against what the library actually re-exports — it never
// strips anything back off
// (pkg/command/persist_apply_dylibproxy_darwin.go's
// requireDylibProxyLibraryMatchesInstall, by way of
// inspectDylibProxyLibrary's
// `want := persistwire.DarwinForwardPrefix + filepath.Base(backup)`).
// It lives here for the identical import-boundary reason
// ProxyMarkerSection does: the two packages that must spell it the same
// way cannot see each other, and a prefix copied into both is drift
// nothing in this tree would catch — which is precisely how the wrong
// prefix survived to the final review once already. (That function
// carries a backlink comment naming this constant; if you rename it,
// that is where to look.)
//
// @loader_path, NOT @rpath, and this is a measured correction rather
// than a preference. @rpath resolves only through the LC_RPATH entries
// of the images in the loading chain; the proxy carries none (nothing in
// the generator adds one) and a real target's host binary carries one
// only if whoever built it chose to, so on the ordinary host — one that
// loads its library by an absolute install name, which is what most of
// pkg/recon/dylib.go's findings look like — dyld refuses the re-export
// with "no LC_RPATH's found" and the hijacked program dies on load.
// @loader_path resolves relative to the directory of the image doing the
// loading, which for the proxy IS the directory the backup sits in: the
// same-directory invariant applyDylibProxySlot already enforces (the
// backup is a new NAME beside `position`, never a new path). So it is
// correct in every case @rpath happened to work in AND in the cases it
// did not. pkg/proxylib's own
// TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath is the
// end-to-end proof, built deliberately on a host with no LC_RPATH at all.
//
// The proxy's OWN install name is a different thing and is still
// @rpath/<ProxyName> (pkg/proxylib/darwin.go's compileDarwin): that
// value is never resolved by dyld on this path at all, because the host
// opens the proxy by the position's own path, so it is not part of this
// agreement.
const DarwinForwardPrefix = "@loader_path/"
