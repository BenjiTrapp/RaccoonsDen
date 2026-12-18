// The executor registry, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persist-registry-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-registry-vectors.json`;
// a Go test compares the two.
//
// THE MATRIX IS CHECKED FOR ALL THREE PLATFORMS FROM ANY HOST, because the Go
// side extracted it from six files' build constraints with go/ast rather than
// transcribing it. That is what lets this Mac verify the Windows registry — the
// quarter of `persist` nothing on this branch can run.
//
// WHAT HAPPENS WHEN A LOOKUP MISSES IS THE POINT. `no such executor
// "dylib-proxy"` tells an operator this binary has never heard of the word;
// `dylib-proxy requires darwin, running on linux` tells them the mechanism
// exists and this host is the wrong one. Those lead to different next steps and
// only one of them is true.

use std::collections::BTreeMap;
use std::fs;

use core_rs::persist::goos;
use core_rs::persist_apply as pa;
use core_rs::persistwire as pw;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-registry-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-registry-vectors.json \
             core-rs/testdata/persist-registry-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

/// The NATIVE families this core has ported, per platform.
///
/// ONE PLACE, because more than one test needs it and the answer changes as the
/// port advances: a list that lived in two would let one of them keep passing
/// against a stale expectation. The proxy families are still to come, so off
/// Linux this is empty and the platform's own mechanism answers
/// `no such executor` — understating what this core will do rather than
/// overstating it.
pub fn ported_natives() -> Vec<&'static str> {
    match goos() {
        "linux" => vec!["shell-profile", "systemd-unit"],
        "darwin" => vec!["dylib-proxy", "dylib-proxy-slot"],
        // RECORDED AND NEVER EXERCISED, which is the honest state: there is no
        // Windows host on this project, so this row is data a future run would
        // check rather than a measurement anybody has taken.
        "windows" => vec!["dll-proxy", "dll-proxy-slot"],
        _ => vec![],
    }
}

/// Only the STAND-INS this build registers.
///
/// IT EXISTS BECAUSE THE TESTS BELOW ONCE DROVE REAL FAMILIES. They loop over
/// the registry asserting that apply FAILS — which is a stand-in's contract and
/// nobody else's. The moment the two native Linux families were registered,
/// that loop called `shell-profile`'s real apply and INSTALLED A PERSISTENCE
/// LINE, in a container, as a side effect of a test about refusals. It was
/// caught by the assertion that apply must fail, which it rightly did not.
///
/// A test whose scope widens silently when the thing it loops over grows is
/// worth a named helper, not a filter inline in three places.
fn stand_ins_here() -> Vec<(&'static str, &'static dyn pa::ExecFamily)> {
    let here = goos();
    let keys: Vec<&str> = pa::STAND_INS
        .iter()
        .filter(|s| s.requires != here)
        .map(|s| s.key)
        .collect();
    pa::families()
        .into_iter()
        .filter(|(k, _)| keys.contains(k))
        .collect()
}

/// What this build registers, and what each key declares.
fn live() -> Vec<(String, String)> {
    pa::families()
        .into_iter()
        .map(|(k, f)| (k.to_string(), f.artefact_kind().as_str().to_string()))
        .collect()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["stub_verify_verdict"].as_str().unwrap(),
        pw::Verdict::Unknown.as_str(),
        "a stand-in's verify must answer UNKNOWN — the one reading persistwire's three-state \
         verdict exists to prevent is \"could not look\" being read as \"it is gone\""
    );
    assert!(c["stub_locate_is_an_answer"].as_bool().unwrap());
    assert!(c["stub_scan_finds_nothing"].as_bool().unwrap());
    assert!(!c["shell_profile_has_stub"].as_bool().unwrap());
}

// THIS PLATFORM'S STAND-INS, against the reference's row for it. The native
// families are not ported yet, so they are expected to be ABSENT — which is
// asserted rather than skipped, so this test starts failing the moment a native
// implementation lands and has to be updated deliberately.
#[test]
fn this_platforms_stand_ins_match_the_reference() {
    let v = vectors();
    let rows = v["platforms"][goos()]
        .as_array()
        .unwrap_or_else(|| panic!("the reference has no matrix row for {}", goos()));

    let ported = ported_natives();
    // Every stand-in, PLUS the natives this core has ported. Both come from the
    // reference's own row, so the kinds are its kinds — which matters because
    // the console reads the kind BEFORE an install to decide whether
    // reconfiguring may install before removing.
    let mut want_standins: Vec<(String, String)> = rows
        .iter()
        .filter(|r| {
            let key = r["key"].as_str().unwrap();
            !r["native"].as_bool().unwrap() || ported.contains(&key)
        })
        .map(|r| {
            (
                r["key"].as_str().unwrap().to_string(),
                r["kind"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    want_standins.sort();

    assert_eq!(
        live(),
        want_standins,
        "on {} this core registers {:?} and the reference's stand-ins for this platform are \
         {:?} — its stand-ins plus the natives this core has ported",
        goos(),
        live(),
        want_standins
    );
    assert!(
        !want_standins.is_empty(),
        "the reference lists nothing for {}, so this test compared nothing",
        goos()
    );
}

// ALL THREE PLATFORMS' MATRICES, from any host: every family whose mechanism is
// real somewhere must be registered on every platform, under a bare GOOS and its
// negation — so no platform gets it twice and none gets it not at all.
#[test]
fn every_platforms_matrix_covers_every_family_exactly_once() {
    let v = vectors();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for g in ["linux", "darwin", "windows"] {
        let rows = v["platforms"][g]
            .as_array()
            .unwrap_or_else(|| panic!("no matrix for {g}"));
        let mut natives = 0;
        for r in rows {
            let key = r["key"].as_str().unwrap().to_string();
            *counts.entry(key.clone()).or_default() += 1;
            if r["native"].as_bool().unwrap() {
                natives += 1;
            }
            // A key appears at most once per platform, which is what the
            // bare-GOOS-and-negation pairing guarantees.
            assert_eq!(
                rows.iter()
                    .filter(|x| x["key"].as_str().unwrap() == key)
                    .count(),
                1,
                "{g} registers {key} more than once"
            );
        }
        assert!(
            natives > 0,
            "{g} has no NATIVE family at all, which would mean this tool can persist nothing \
             there"
        );
    }
    // EVERY FAMILY ON ALL THREE PLATFORMS, and shell-profile on one.
    //
    // THE COUNT WAS WRONG AND IS GONE. This line said "Five families on all
    // three platforms" and there have been SIX since vscode-extension arrived
    // (review A-M4); it was a sentence nothing read, beside a loop that does
    // not care how many there are. The membership is derived from the file's
    // own `constants.families` eighty lines below — the fix I5's ruling asks
    // for: drop the count, name the rule.
    for (key, n) in &counts {
        if key == "shell-profile" {
            assert_eq!(
                *n, 1,
                "shell-profile appears on {n} platforms; it has no off-platform stand-in \
                 because its two catalogue techniques are both Linux-only, so there is no \
                 platform on which an operator can be sent to it"
            );
            continue;
        }
        assert_eq!(
            *n, 3,
            "{key} appears on {n} of 3 platforms; a family whose mechanism is real somewhere \
             must be registered everywhere, or a lookup misses and the operator is told this \
             binary has never heard of the word"
        );
    }
    // AND THE MATRIX COVERS EXACTLY THE FAMILIES THE FILE DECLARES.
    //
    // THIS WAS `assert_eq!(counts.len(), 6, "the reference carries {} families",
    // counts.len())` — a hand-written count, and a message that printed the
    // number it had just rejected as though it were a statement of fact. When
    // main added a seventh family it failed with "the reference carries 7
    // families", which tells a reader nothing about what was expected. The same
    // shape as the `host_goos` field and the hand-listed `families` constant
    // this tree has already replaced twice.
    //
    // DERIVED FROM THE FILE'S OWN DECLARATION, so it asserts something instead:
    // `constants.families` is computed on the Go side from the registrars it
    // parses out of the source, and the matrix is built from the same walk. A
    // family declared with no matrix row, or a row for a family not declared,
    // is now a failure rather than a number to bump.
    let mut declared: Vec<String> = v["constants"]["families"]
        .as_array()
        .expect("the reference declares its families")
        .iter()
        .map(|f| f.as_str().expect("a family name").to_string())
        .collect();
    declared.sort();
    let mut covered: Vec<String> = counts.keys().cloned().collect();
    covered.sort();
    assert_eq!(
        covered, declared,
        "the matrix covers {covered:?} and the file declares {declared:?}. A declared family \
         with no row is a family an operator cannot be routed to; a row for an undeclared one \
         is a family nobody knows to read."
    );
}

// ── What a stand-in answers, verb by verb ───────────────────────────────────

#[test]
fn every_stand_in_answers_the_way_the_reference_answers() {
    let v = vectors();
    let empty = BTreeMap::new();
    let mut checked = 0;
    for row in v["stub_answers"].as_array().expect("stub_answers") {
        if row["on_goos"].as_str().unwrap() != goos() {
            continue;
        }
        let family = row["family"].as_str().unwrap();
        let (_, f) = pa::families()
            .into_iter()
            .find(|(k, _)| *k == family)
            .unwrap_or_else(|| panic!("{family} is not registered on {}", goos()));

        assert_eq!(
            f.apply(&empty).expect_error("a stand-in cannot apply"),
            row["apply_error"].as_str().unwrap(),
            "stub_answers/{family} apply: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            f.revert(&[]).expect_err("a stand-in cannot revert"),
            row["revert_error"].as_str().unwrap(),
            "stub_answers/{family} revert"
        );
        assert_eq!(
            f.verify(&[])
                .expect("verify must ANSWER, not fail")
                .as_str(),
            row["verify_verdict"].as_str().unwrap(),
            "stub_answers/{family} verify: {}",
            row["why"].as_str().unwrap_or("")
        );
        let loc = f.locate(&empty).expect("locate must ANSWER, not fail");
        assert_eq!(
            pw::encode_locate_reply(loc.feasible, loc.occupied, &loc.reason),
            row["locate_wire"].as_str().unwrap(),
            "stub_answers/{family} locate"
        );
        let hits = f.scan().expect_clean("scan must not fail");
        assert!(
            hits.is_empty(),
            "stub_answers/{family} scan found {hits:?}; the mechanism cannot exist here"
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "no stand-in row matched this host's platform ({}), so this test compared nothing",
        goos()
    );
}

// THE THREE VERBS THAT MUST NOT FAIL, stated on their own. A port that returned
// an error from all five would turn "I cannot look" into "it is gone", and an
// operator would stop looking for an artefact that is still there.
#[test]
fn verify_locate_and_scan_answer_rather_than_failing() {
    let empty = BTreeMap::new();
    for (key, f) in stand_ins_here() {
        assert_eq!(
            f.verify(&[]),
            Ok(pw::Verdict::Unknown),
            "{key}: verify must answer UNKNOWN on a platform that cannot look"
        );
        let loc = f
            .locate(&empty)
            .unwrap_or_else(|e| panic!("{key}: locate failed with {e:?} instead of answering"));
        assert!(
            !loc.feasible,
            "{key}: a stand-in must not claim feasibility"
        );
        assert!(
            !loc.occupied,
            "{key}: a stand-in cannot know what occupies a name"
        );
        assert!(
            !loc.reason.is_empty(),
            "{key}: an infeasible locate with NO reason greys out a row and tells the operator \
             nothing about why"
        );
        assert!(
            f.scan().expect_clean("scan must not fail").is_empty(),
            "{key}: a stand-in found something"
        );
    }
}

// AND THE TWO THAT MUST FAIL, with a message that names the platform. A
// stand-in that silently succeeded would report persistence the host does not
// have.
#[test]
fn apply_and_revert_fail_and_name_the_platform() {
    let empty = BTreeMap::new();
    for (key, f) in stand_ins_here() {
        let e = f
            .apply(&empty)
            .expect_error(&format!("{key}: a stand-in must not apply"));
        assert!(
            e.contains(&format!("running on {}", goos())),
            "{key}: the refusal {e:?} does not name this platform in Go's spelling"
        );
        assert!(
            !e.contains("macos") && !e.contains("aarch64"),
            "{key}: the refusal {e:?} carries a RUST platform name; a Go rascal beside this \
             one says `darwin`"
        );
        let e2 = f
            .revert(&[])
            .expect_err(&format!("{key}: a stand-in must not revert"));
        assert_eq!(e, e2, "{key}: apply and revert must refuse identically");
    }
}

// THE KIND IS DECLARED EVEN BY A STAND-IN, and the two proxy keys declare
// DIFFERENT kinds from one struct — which is the thing a port collapses by
// hardcoding one.
#[test]
fn the_two_proxy_keys_declare_different_kinds() {
    let v = vectors();
    for g in ["linux", "darwin", "windows"] {
        let rows = v["platforms"][g].as_array().unwrap();
        for (base, slot) in [
            ("dylib-proxy", "dylib-proxy-slot"),
            ("dll-proxy", "dll-proxy-slot"),
        ] {
            let kind_of = |k: &str| {
                rows.iter()
                    .find(|r| r["key"].as_str().unwrap() == k)
                    .map(|r| r["kind"].as_str().unwrap())
            };
            assert_eq!(kind_of(base), Some("discrete"), "{g}/{base}");
            assert_eq!(kind_of(slot), Some("slot"), "{g}/{slot}");
        }
    }
    // And on this host, through the live registry — stand-ins only, since a
    // native family's kind is its own business and is checked by its own tests.
    for (key, f) in stand_ins_here() {
        let want = if key.ends_with("-slot") {
            pw::Kind::Slot
        } else {
            pw::Kind::Discrete
        };
        assert_eq!(
            f.artefact_kind(),
            want,
            "{key} declares the wrong kind; removing a discrete artefact means DELETING it and \
             removing a slot means RESTORING what was there, so the two are not \
             interchangeable"
        );
    }
}

// THE WHOLE VERB PATH, end to end on a stand-in: the registry lookup succeeds,
// the family answers, and the reply is the wire form a console parses.
#[test]
fn a_stand_in_answers_through_the_verbs_rather_than_through_a_lookup_miss() {
    let standin = stand_ins_here()
        .into_iter()
        .map(|(k, _)| k)
        .next()
        .expect("at least one stand-in is registered");

    // verify and probe-locator produce REPLIES…
    let verdict = pa::verify_verb(&format!("--exec={standin} --artefact=x"));
    // …though verify first has to decode the descriptor, so a junk one is a
    // decode error rather than a verdict. That ordering is the contract.
    assert!(
        verdict
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("not base64url")),
        "verify on a junk descriptor gave {verdict:?}; the family is found first and the \
         descriptor decoded second, so this must be a DECODE error and not a lookup miss"
    );

    let located = pa::probe_locator_verb(&format!("--exec={standin}"))
        .expect("probe-locator answers rather than failing");
    assert_eq!(
        located,
        format!(
            "feasible=false occupied=false reason={standin} requires {}, running on {}",
            match standin {
                "systemd-unit" => "linux",
                "dylib-proxy" | "dylib-proxy-slot" => "darwin",
                _ => "windows",
            },
            goos()
        ),
        "probe-locator's reply is the wire form a console parses"
    );

    let scanned =
        pa::scan_verb(&format!("--exec={standin}")).expect("scan answers rather than failing");
    assert_eq!(
        scanned,
        format!("no {standin} locators found"),
        "an empty scan is the no-locators reply, never an empty body — an empty body parses as \
         \"I could not read the reply\""
    );

    let applied =
        pa::apply_verb(&format!("--exec={standin}")).expect_err("a stand-in cannot apply");
    assert!(
        applied.starts_with(&format!("persist apply {standin}: ")),
        "apply's failure must name the verb AND the family it was asked for: {applied}"
    );
    assert!(
        !applied.contains("no such executor"),
        "apply reported a lookup miss for a REGISTERED family: {applied}"
    );
}

// ── The whole matrix, from any host ─────────────────────────────────────────
//
// THESE TWO TESTS EXIST BECAUSE TWO MUTATIONS SURVIVED WITHOUT THEM. The
// stand-ins were cfg-gated at first, mirroring Go's build tags — and on a Mac
// that meant changing `dylib-proxy-slot`'s declared kind, or never registering
// the dylib stand-ins at all, touched code this host does not compile. Making
// the matrix DATA and filtering it at run time is what makes both visible here.

#[test]
fn the_stand_in_matrix_matches_the_reference_for_every_platform() {
    let v = vectors();
    for g in ["linux", "darwin", "windows"] {
        let rows = v["platforms"][g].as_array().unwrap();
        let want: Vec<(String, String)> = rows
            .iter()
            .filter(|r| !r["native"].as_bool().unwrap())
            .map(|r| {
                (
                    r["key"].as_str().unwrap().to_string(),
                    r["kind"].as_str().unwrap().to_string(),
                )
            })
            .collect();

        // What this core WOULD register on that platform, from the data.
        let mut got: Vec<(String, String)> = pa::STAND_INS
            .iter()
            .filter(|s| s.requires != g)
            .map(|s| (s.key.to_string(), s.kind.as_str().to_string()))
            .collect();
        got.sort();

        assert_eq!(
            got, want,
            "the stand-ins for {g} differ from the reference's. This is checkable from ANY \
             host because the matrix is data; the registry that USES it is still per-platform"
        );
    }
}

#[test]
fn every_stand_in_declares_the_kind_its_key_implies_and_names_its_family() {
    for s in pa::STAND_INS {
        let want = if s.key.ends_with("-slot") {
            pw::Kind::Slot
        } else {
            pw::Kind::Discrete
        };
        assert_eq!(
            s.kind, want,
            "{} declares {:?}; removing a discrete artefact means DELETING it and removing a \
             slot means RESTORING what was there, so the two are not interchangeable",
            s.key, s.kind
        );
        // THE MESSAGE CARRIES THE FAMILY, NOT THE KEY: Go's two proxy keys share
        // one struct, so a slot variant still says "dylib-proxy requires
        // darwin". A port that used the key would say something no Go rascal
        // says.
        assert_eq!(
            s.family,
            s.key.trim_end_matches("-slot"),
            "{}'s family name is {:?}; the refusal message carries the FAMILY",
            s.key,
            s.family
        );
        assert!(
            ["linux", "darwin", "windows"].contains(&s.requires),
            "{} requires {:?}, which is not a platform this core is built for — and it is \
             spelled in GO's vocabulary, so `macos` would be wrong",
            s.key,
            s.requires
        );
    }
    assert_eq!(
        pa::STAND_INS.len(),
        5,
        "five stand-ins: systemd-unit, both dylib keys and both dll keys. shell-profile has \
         none, because its two catalogue techniques are Linux-only"
    );
    assert!(
        !pa::STAND_INS.iter().any(|s| s.key == "shell-profile"),
        "shell-profile has a stand-in; it must not, because there is no platform on which an \
         operator can be sent to it"
    );
}

/// A unit path is CLEANED, as Go's `filepath.Join` cleans it — and its inverse
/// accepts every spelling Go accepts.
///
/// THE DEFECT THIS PINS: both path builders used a raw `format!`, so `HOME=/`
/// (ordinary in a container, and in a systemd unit with `User=`) produced
/// `//.config/systemd/user/x.service` where Go produces
/// `/.config/systemd/user/x.service`. A descriptor a GO rascal wrote was then
/// REFUSED by a Rust rascal's revert, because the inverse compared the
/// locator's directory against the uncleaned form.
///
/// AND THE INVERSE SPLIT WITH `rsplit_once('/')` where Go uses
/// `filepath.Dir`/`Base`, both of which Clean — so Go accepts a doubled
/// separator, a `.` segment and a `..` segment, and this refused all three. For
/// a trailing separator it reported the WRONG refusal, because `Base` strips it
/// and `rsplit_once` left the name empty.
///
/// Every vector row uses `""`, `/home/op` or `/Users/op` — all already clean —
/// so nothing covered this.
#[test]
fn a_unit_path_is_cleaned_and_its_inverse_accepts_what_go_accepts() {
    use core_rs::persist_apply::{
        scope_and_name_from_unit_path, shell_profile_from_path, shell_profile_path,
        systemd_unit_path,
    };

    for home in ["/", "/root/", "/root/."] {
        let built = systemd_unit_path("user", "x", home).expect("a legal scope and name");
        assert!(
            !built.contains("//"),
            "HOME={home:?} produced {built:?}, which Go's filepath.Join would have cleaned"
        );
        let (scope, name) = scope_and_name_from_unit_path(&built, home).unwrap_or_else(|e| {
            panic!("the family cannot revert the path it just built for HOME={home:?}: {e}")
        });
        assert_eq!((scope.as_str(), name.as_str()), ("user", "x"));
    }

    // THE SPELLINGS GO ACCEPTS. Each is the same location written differently,
    // and a Go rascal could have written any of them into a descriptor.
    for spelling in [
        "/etc/systemd/system/x.service",
        "/etc/systemd/system//x.service",
        "/etc/systemd/system/./x.service",
        "/etc/systemd/system/sub/../x.service",
    ] {
        let (scope, name) = scope_and_name_from_unit_path(spelling, "/home/op")
            .unwrap_or_else(|e| panic!("{spelling} was refused: {e}"));
        assert_eq!(
            (scope.as_str(), name.as_str()),
            ("system", "x"),
            "{spelling} did not resolve to the location it names"
        );
    }

    // AND THE SHELL-PROFILE PAIR, WHICH DID NOT GET THIS FIX.
    //
    // THE DEFECT: `shell_profile_path` cleaned and `shell_profile_from_path`
    // compared the raw `format!`, so on `HOME=/` the family appended its line
    // to `/.bashrc` and then answered *"not a shell-profile location this
    // family would have created"* about the path it had just written. The line
    // stayed in the file and the tool said it did not recognise its own
    // locator. `shell-profile` is one of the two native families this core
    // registers on Linux, and `HOME=/` is ordinary in a container.
    //
    // Found by review 2026-11-30. The unit-path half above was fixed earlier
    // and the profile half was not, which is why both now live in ONE test:
    // the next person to fix one is holding the other.
    for home in ["/", "/root/", "/root/.", "/home/op", "/home/op/"] {
        for profile in ["bashrc", "zshrc"] {
            let built = shell_profile_path(profile, home).expect("a legal profile");
            assert!(
                !built.contains("//"),
                "HOME={home:?} produced {built:?}, which Go's filepath.Join would have cleaned"
            );
            let back = shell_profile_from_path(&built, home).unwrap_or_else(|e| {
                panic!(
                    "the family cannot revert the {profile} path it just built for \
                     HOME={home:?} ({built:?}): {e}"
                )
            });
            assert_eq!(
                back, profile,
                "HOME={home:?}: {built:?} resolved to {back:?}"
            );
        }
    }

    // AND IT STILL REFUSES WHAT IT MUST. Cleaning the comparison must not widen
    // it: these are the shapes the doc comment names, and a prefix or substring
    // check would accept all four.
    for bad in [
        "/home/op/.bashrc2",
        "/home/op/.bashrc/evil",
        "/home/other/.bashrc",
        "/home/op/.bash_profile",
    ] {
        assert!(
            shell_profile_from_path(bad, "/home/op").is_err(),
            "{bad} was accepted as a shell-profile locator"
        );
    }
}

// ALL SIX STAND-IN ROWS, FROM ANY HOST — the other two thirds of the matrix.
//
// `every_stand_in_answers_the_way_the_reference_answers` drives the real trait
// objects, which is the right way to check the verbs, and it must therefore
// `continue` every row whose `on_goos` is not this build's. So TWO of the six
// rows were checked on a Mac, two on Linux and two on Windows — and this repo's
// hosts mean the Windows pair was checked NEVER. Four rows sat in the file with
// no reader at all. Review A-I6, 2026-11-30.
//
// WHAT THE PLATFORM ACTUALLY CHANGES IN A ROW IS THE MESSAGE, and nothing else:
// `verify_verdict` is "unknown" everywhere, `scan_reply` names only the family,
// and `locate_wire` is that same message wrapped by `encode_locate_reply`. So
// with `StandIn::unsupported_on` taking the platform as an argument — the split
// `persist::render_probes_for` already argues for — every row becomes checkable
// from every host.
//
// THIS DOES NOT REPLACE ITS SIBLING. It checks the three columns a platform can
// move; the sibling checks that the TRAIT really answers that way, which only
// the host's own platform can show. Said here because a reader who sees six
// rows covered might otherwise take the verbs as covered for six platforms.
#[test]
fn every_stand_in_rows_message_and_wire_are_checked_for_all_three_platforms() {
    let v = vectors();
    let mut checked = 0;
    for row in v["stub_answers"].as_array().expect("stub_answers") {
        let family = row["family"].as_str().unwrap();
        let on_goos = row["on_goos"].as_str().unwrap();
        let requires_os = row["requires_os"].as_str().unwrap();

        let stand_in = pa::STAND_INS
            .iter()
            .find(|s| s.key == family)
            .unwrap_or_else(|| panic!("{family} has no stand-in, so the row has nothing to read"));
        assert_eq!(
            stand_in.requires, requires_os,
            "stub_answers/{family}: the file says the mechanism requires {requires_os} and the \
             stand-in says {}. An operator is told which platform to move to",
            stand_in.requires
        );

        let msg = stand_in.unsupported_on(on_goos);
        assert_eq!(
            msg,
            row["apply_error"].as_str().unwrap(),
            "stub_answers/{family} on {on_goos}: apply's refusal"
        );
        assert_eq!(
            msg,
            row["revert_error"].as_str().unwrap(),
            "stub_answers/{family} on {on_goos}: revert's refusal. Apply and revert say the SAME \
             thing on purpose — neither wrote anything, so neither has anything else to report"
        );
        assert_eq!(
            pw::encode_locate_reply(false, false, &msg),
            row["locate_wire"].as_str().unwrap(),
            "stub_answers/{family} on {on_goos}: the locate wire carries the same refusal as the \
             reason, so an operator reading a probe and an apply gets one story"
        );

        // A REGISTRATION ASSERTION STOOD HERE AND WAS VACUOUS. It read "the
        // family is in `families_registered_for(on_goos)`", and for the row
        // (dylib-proxy, linux) on a Mac that is satisfied by the NATIVE dylib
        // registration rather than by the stand-in — so it could not fail.
        // Proved by making `families_registered_for` ignore its argument: every
        // test still passed. Per-platform registration is covered properly by
        // `the_stand_in_matrix_matches_the_reference_for_every_platform`, which
        // filters the matrix on `native` and can tell the two apart, and the
        // native half is covered by the test below.
        checked += 1;
    }
    assert_eq!(
        checked, 6,
        "the file carries {checked} stand-in rows; it emits 6, two per platform, and a \
         regeneration that dropped a platform's pair would otherwise be invisible"
    );
}

// THE NATIVE HALF OF THE MATRIX, FOR ALL THREE PLATFORMS — the reader for
// `families_registered_for`, and the half no test could reach before it.
//
// `the_stand_in_matrix_matches_the_reference_for_every_platform` builds what
// this core WOULD register from `STAND_INS` and the file's data, and filters the
// rows to `native == false`. So the native families — `dylib-proxy` and its slot
// on darwin, `dll-proxy` and its slot on windows, `systemd-unit` and
// `shell-profile` on linux — were checked only on the platform the test happened
// to run on. On this repo's hosts that means the Windows natives were never
// checked at all.
//
// AND IT IS ALSO THE READER FOR THE ONE DELIBERATE DIVERGENCE. The first version
// of this test compared against the file's keys unchanged and failed, correctly:
// `vscode-extension` is native on all three platforms in Go and this core does
// not implement it, which `persist_apply`'s module doc records as a decision
// rather than a gap ("naming the gap instead would mint a sentence with no Go
// twin"). So the expectation is the file's keys MINUS that one, and the day
// someone implements it this test fails and sends them to the doc.
#[test]
fn the_registry_registers_exactly_what_the_file_declares_on_every_platform() {
    // The one key Go registers natively on every platform and this core does
    // not. Named here so the subtraction is a statement, not a silent filter.
    const NOT_IN_THIS_CORE: &str = "vscode-extension";

    let v = vectors();
    for g in ["linux", "darwin", "windows"] {
        let mut want: Vec<String> = v["platforms"][g]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["key"].as_str().unwrap().to_string())
            .filter(|k| k != NOT_IN_THIS_CORE)
            .collect();
        want.sort();
        assert!(
            v["platforms"][g]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["key"] == NOT_IN_THIS_CORE),
            "the file no longer declares {NOT_IN_THIS_CORE} on {g}, so this subtraction is \
             hiding nothing and the divergence recorded in persist_apply's module doc has \
             either been closed or lost"
        );
        let mut got: Vec<String> = pa::families_registered_for(g)
            .into_iter()
            .map(|(k, _)| k.to_string())
            .collect();
        got.sort();
        assert_eq!(
            got, want,
            "on {g} this core registers {got:?} and the file declares {want:?} (less \
             {NOT_IN_THIS_CORE}). A declared key nothing registers answers `no such executor`, \
             which tells an operator the binary has never heard of the word when the truth is \
             that the mechanism exists"
        );
    }
}
