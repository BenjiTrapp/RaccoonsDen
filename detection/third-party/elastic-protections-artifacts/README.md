# `elastic/protections-artifacts` — vendored YARA rules

Three rule files from Elastic Security's public detection ruleset, vendored
**unmodified**, used by `scripts/scan-gate.sh` to measure this framework's own
binaries against third-party detection.

## Pin

```
repository: https://github.com/elastic/protections-artifacts
commit:     a87715d87a2babd51b37ff6c55f104fe7e567911
fetched:    2026-11-12
```

The commit is pinned rather than tracked. A moving upstream would make the
scan-gate's numbers irreproducible: a rule tightened by one string could flip a
result and nothing in this repo would record that the *rule* changed rather than
the *binary*. Re-pinning is a deliberate edit, and the gate's recorded numbers
must be re-measured when it happens.

## Licence, settled before anything was copied

Elastic License 2.0 (`LICENSE.txt` here, fetched from the same commit).

It grants a "non-exclusive, royalty-free, worldwide, non-sublicensable,
non-transferable license to use, copy, distribute, make available, and prepare
derivative works". Copying three rule files into this repository is *copy* and
*distribute*, which the grant covers.

The three limitations, and why none of them bites:

- **No hosted or managed service** providing a substantial set of the software's
  features. This repository is not a service and does not offer these rules to
  anyone as one.
- **No circumventing licence-key functionality.** There is none in a YARA rule.
- **No altering, removing or obscuring notices.** The files are byte-identical
  to upstream, including each rule's `author = "Elastic Security"` and
  `license = "Elastic License v2"` metadata, and the licence text is vendored
  alongside. Nothing here reformats or strips them.

Attribution is additionally recorded in `/THIRD-PARTY-NOTICES.md`.

**The order mattered.** The licence was read before a single file was copied,
because the alternative — vendor first, check later — makes the check a
formality performed under pressure to keep what is already there.

## Why only three files, when upstream has 1057

Because the full set was run first, and it found nothing else.

The pinned tarball (`codeload.github.com/elastic/protections-artifacts/tar.gz/<pin>`,
1 620 734 bytes; 1057 `.yar` files, 5.8 MB expanded) was compiled into one
`yarac` set and run over five builds of this framework. Exactly three rules
fire, and they are the three vendored here:

```
Windows_Hacktool_COFFLoader_81ba13b8
Windows_Trojan_CobaltStrike_a56b820f
Macos_Infostealer_Wallets_8e469ea0
```

So vendoring the subset is **justified by a measurement over the whole set**,
not by picking the rules that made a flattering table. 1054 rules were given the
chance to fire and did not.

`scripts/scan-gate.sh --full` re-runs that whole-set check by fetching the
pinned tarball, so the non-selective measurement is a command anyone can repeat
rather than a claim in this file. The default (offline, vendored) mode is what
CI runs: it needs no network and still *can fail*, which a gate that silently
skips when a download fails cannot.

## What vendoring these does NOT mean

It does not mean these three are the rules that matter in the field. They are
the rules **this pinned ruleset** has for this framework's shape. A different
vendor's ruleset, a newer pin, or a rule tuned against a sample of ours could
fire on things nothing here tests. The gate measures one ruleset at one commit;
that is its whole claim.
