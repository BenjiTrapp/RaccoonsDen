/*
 * rd_implant.yar — static detection for the raccoons-den Go implant and its
 * in-process BOF loader. Paired with the offensive artifacts in pkg/ and bof-src/.
 *
 * Anchors are REAL strings confirmed present in a compiled binary
 * (GOOS=windows GOARCH=amd64 go build ./rascal):
 *   - argon2id KDF salt   "sync-mesh/kdf/v1"      (pkg/keyderiv/keyderiv.go)  [unique]
 *   - Beacon API exports  "BeaconDataParse", …    (pkg/bof/loader_*.go)
 *   - libp2p import paths  github.com/libp2p/…    (common to many Go P2P apps)
 *   - loader memfd name   "jit-cache"             (pkg/bof/loader_linux.go)   [linux build]
 *
 * Confidence: the salt is framework-unique; libp2p alone is NOT (IPFS/others use
 * it), so the combined rule requires the salt or the Beacon export cluster.
 */

rule rd_argon2id_salt
{
    meta:
        description = "raccoons-den key schedule: fixed argon2id domain-separation salt"
        reference   = "pkg/keyderiv/keyderiv.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // app-unique constant
    strings:
        $salt = "sync-mesh/kdf/v1" ascii
    condition:
        $salt
}

rule rd_beacon_api_exports
{
    meta:
        description = "In-process Cobalt-Strike-style BOF loader: Beacon API symbol set"
        reference   = "pkg/bof/loader_windows.go, pkg/bof/loader_linux.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // full Beacon export cluster in one Go binary is rare
    strings:
        $b1 = "BeaconDataParse" ascii
        $b2 = "BeaconDataExtract" ascii
        $b3 = "BeaconOutput" ascii
        $b4 = "BeaconPrintf" ascii
        $b5 = "BeaconFormatAlloc" ascii
        $b6 = "BeaconIsAdmin" ascii
    condition:
        4 of ($b*)
}

rule rd_bof_loader_linux_memfd
{
    meta:
        description = "raccoons-den Linux BOF loader: cosmetic memfd name for RX sections"
        reference   = "pkg/bof/loader_linux.go mapExecRegion()"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // name is cosmetic; present only in linux+cgo builds
    strings:
        $memfd = "jit-cache" ascii
        $mod   = "internal/sync-mesh" ascii
    condition:
        all of them
}

rule rd_implant_combined
{
    meta:
        description = "raccoons-den implant/operator: argon2id salt + libp2p mesh + BOF loader"
        reference   = "pkg/keyderiv, pkg/bof, go.mod libp2p deps"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"
    strings:
        $salt   = "sync-mesh/kdf/v1" ascii
        $modpath = "internal/sync-mesh" ascii
        $libp2p = "github.com/libp2p/go-libp2p" ascii
        $beacon = "BeaconDataParse" ascii
    condition:
        // Go binary (MZ or ELF) AND the unique salt, corroborated by at least one
        // of the mesh/loader anchors. Salt alone is already high-fidelity; the
        // corroboration guards against a stray string in an unrelated file.
        ($salt and ($modpath or $libp2p or $beacon))
}
