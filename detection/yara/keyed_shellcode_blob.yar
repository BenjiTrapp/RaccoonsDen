/*
 * keyed_shellcode_blob.yar — shellcode sealed under an environmentally-derived
 * key, as produced by this project's pkg/shellcode (T1480.001, Execution
 * Guardrails: Environmental Keying).
 *
 * WHY THIS IS DETECTABLE AT ALL, AND WHY THAT IS NOT A FLAW IN THE TECHNIQUE.
 * The payload is encrypted with a key derived from facts about the target — the
 * AD domain, the hostname, the username, the host process — so the ciphertext
 * cannot be opened anywhere else, including in a sandbox and including by the
 * operator. But the loader has to know WHICH facts to collect, so the recipe
 * travels with the ciphertext: a magic, a version, a list of fact NAMES, and a
 * salt. That is the documented trade (see pkg/shellcode's package comment), and
 * it is exactly what a static rule can key on.
 *
 * So the honest position is: this rule finds the CONTAINER, not the payload.
 * It tells an analyst "this file is keyed to an environment and these are the
 * fact kinds used" — which is a real finding, because it says the artefact was
 * built for one target and that detonating it anywhere else will produce
 * nothing. It does NOT recover the shellcode; nobody can, off-target.
 *
 * HONEST LIMIT: this is OUR header. An adversary writing the same technique
 * chooses their own framing, and the generic variant below (fact names near
 * high-entropy data) is weak by comparison. Treat the first rule as coverage of
 * this toolkit and the second as a hunt.
 */

rule rd_keyed_shellcode_header
{
    meta:
        description = "Shellcode sealed under an environmentally-derived key (raccoons-den pkg/shellcode): recipe header + argon2 salt + ChaCha20-Poly1305 ciphertext"
        reference   = "pkg/shellcode/shellcode.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // our own four-byte magic plus our own fact vocabulary
        attack      = "T1480.001, T1027"
    strings:
        // The 4-byte magic, deliberately not an ASCII word: "RDSC" in a payload
        // would be a string an analyst greps for, so the generator does not use
        // one — which means a rule has to match the bytes.
        $magic = { 52 1D 5C 01 01 }
        // The fact vocabulary, stored as length-prefixed names in the header.
        $f1 = "domain"   ascii
        $f2 = "hostname" ascii
        $f3 = "username" ascii
        $f4 = "process"  ascii
    condition:
        // The magic is at the very start of a sealed blob. Also matched anywhere
        // for the case that matters more in practice: the blob embedded inside a
        // loader, a container or a document.
        ($magic at 0 or $magic) and 1 of ($f*)
}

rule rd_environmental_keying_recipe_generic
{
    meta:
        description = "HUNT: a small blob carrying machine-identity field names beside high-entropy data — the shape of an environmentally-keyed payload from any toolkit"
        reference   = "https://attack.mitre.org/techniques/T1480/001/"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"    // the names are ordinary words; this is a starting point, not an alert
        attack      = "T1480.001"
    strings:
        // The vocabulary any implementation of this technique needs, because
        // these are the facts a Windows host can report about itself.
        $n1 = "hostname"      ascii nocase
        $n2 = "computername"  ascii nocase
        $n3 = "USERDOMAIN"    ascii
        $n4 = "USERDNSDOMAIN" ascii
        $n5 = "domain"        ascii nocase
        $n6 = "username"      ascii nocase
        // And the APIs a loader uses to collect them, when the loader is in the
        // same file as the blob.
        $a1 = "GetComputerName"      ascii
        $a2 = "GetUserName"          ascii
        $a3 = "NetGetJoinInformation" ascii
        $a4 = "GetEnvironmentVariable" ascii
    condition:
        // Small, because a keyed payload is a payload and not an application;
        // and the names have to appear WITH the means of collecting them, or
        // every English-language binary matches.
        filesize < 8MB and 3 of ($n*) and 1 of ($a*)
}
