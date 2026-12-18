// The capability refusal, against the Go core's committed text.
//
// The contract is `core-rs/testdata/refusal-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/refusal-vectors.json`; a Go test compares the two.
//
// WHY WHOLE-STRING COMPARISON, EVERY TIME. The file's own note says it: the live
// demo asserts six separate patterns against this text, and a near-miss passes
// five of them. An operator has to be able to tell "this core does not have it"
// from "you typed it wrong", and that only holds if the words are the same
// words.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use core_rs::corecfg::Config;
use core_rs::refusal::{self, Cause, Tier, Unclaimed};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/refusal-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/refusal-vectors.json \
             core-rs/testdata/refusal-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn cause_of(token: &str) -> Cause {
    match token {
        "not-baked-no-source" => Cause::NotBakedNoSource,
        "module-unavailable" => Cause::ModuleUnavailable,
        "signature-invalid" => Cause::SignatureInvalid,
        "baked-only" => Cause::BakedOnly,
        other => panic!(
            "the file carries a cause token {other:?} this crate has no variant for: a cause it \
             cannot name is a refusal it cannot reproduce"
        ),
    }
}

fn tier_of(s: &str) -> Tier {
    match s {
        "A" => Tier::A,
        "B" => Tier::B,
        "C" => Tier::C,
        other => panic!("the file carries tier {other:?}, which is not one of A, B, C"),
    }
}

/// A configuration carrying nothing but the two stamps the refusal renders.
/// Every other field is empty on purpose: if one of them reached the text, this
/// test would see it as an empty string rather than as plausible content.
fn cfg_with(profile: &str, build_id: &str) -> Config {
    Config {
        profile: profile.into(),
        caps: String::new(),
        build_id: build_id.into(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: String::new(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

#[test]
fn every_vector_text_is_reproduced_byte_for_byte() {
    let vf = vectors();
    let vs = vf["vectors"].as_array().expect("vectors is an array");
    // A LOWER BOUND AGAINST A TRUNCATED FILE, and nothing more. This used to
    // read `>= 51` with the message "Go emits 51" — a claim about the other
    // implementation that this side cannot check, and one that went false the
    // moment Go legitimately dropped a duplicated row. Where the count IS exact
    // is the Go side's own `-update` guard plus the byte-identity table in
    // docs/vectorcopies_test.go; saying it twice, in a place that cannot verify
    // it, only produced a tripwire that fires on correct changes.
    // A FLOOR ON PURPOSE, and the only one in this sweep that stays.
    //
    // The 2026-12-03 pass replaced `>= N` with the emitted count everywhere it
    // found one, because four had drifted below their file. NOT HERE: the
    // comment above records that the exact count was REMOVED deliberately —
    // "saying it twice, in a place that cannot verify it, only produced a
    // tripwire that fires on correct changes." The file has 50 rows and this
    // asks for 45 because the number is expected to GROW; what it guards
    // against is a truncated file, not a changed one.
    //
    // A sweep that overrode a recorded ruling because the pattern matched would
    // be the same mistake in the other direction.
    assert!(
        vs.len() >= 45,
        "the file carries only {} refusal vectors, which is too few to be the committed \
         contract — it looks truncated rather than changed",
        vs.len()
    );

    // AND NO ROW IS REPEATED, which this side CAN check and which would have
    // caught the defect the bound above hid: the file carried the
    // `relay`/not-baked-no-source row twice, because the generator's loop over
    // every refusable command already emitted it and a line below the loop wrote
    // it out again. A repeated row buys no coverage and costs a reader's
    // attention, while looking like a case someone thought about.
    // A TUPLE AND NOT A JOINED STRING, so no separator has to be chosen that the
    // data is assumed not to contain — a build id or a cause is free to hold
    // whatever it holds.
    let mut keys: Vec<(&str, &str, &str, &str)> = vs
        .iter()
        .map(|v| {
            (
                v["command"].as_str().unwrap_or_default(),
                v["cause"].as_str().unwrap_or_default(),
                v["profile"].as_str().unwrap_or_default(),
                v["build_id"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    let before = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(
        keys.len(),
        before,
        "{} of the {before} refusal vectors repeat an earlier row's (command, cause, profile, \
         build_id)",
        before - keys.len()
    );

    for v in vs {
        let command = v["command"].as_str().expect("command");
        let group = v["group"].as_str().expect("group");
        let cause = cause_of(v["cause"].as_str().expect("cause"));
        let profile = v["profile"].as_str().expect("profile");
        let build = v["build_id"].as_str().expect("build_id");
        let want = v["text"].as_str().expect("text");

        assert_eq!(
            refusal::refusal(cause, command, group, profile, build),
            want,
            "the refusal for {command:?} (group {group:?}, profile {profile:?}, build {build:?}) \
             differs from the Go core's. The controller matches this text and the operator reads it"
        );
    }

    let ncs = vf["not_carried_vectors"]
        .as_array()
        .expect("not_carried_vectors is an array");
    // FIVE NOW, AND THE NUMBER IS A CONSEQUENCE RATHER THAN A CONSTANT: the
    // ungrouped Tier C commands MINUS the ones this core answers. It was six
    // and `>= 6` while `info` was the only name the second core implemented;
    // when `tunnel` was carried on 2026-11-27 the file still shipped a
    // not-carried vector for it and this test still asserted the crate
    // reproduces it — two green assertions saying opposite things about one
    // command. Found by review 2026-11-28.
    //
    // THE FLOOR IS GONE because `>=` could not catch that: the file had six and
    // one of them was wrong. The exact count is checked on the Go side against
    // its own derivation (`notCarriedByASecondCore`), and here the point is
    // that every vector present is reproducible — a command this core carries
    // has no refusal to reproduce, so its presence is the finding.
    assert!(
        !ncs.is_empty(),
        "the file carries no not-carried vectors at all, so this loop checks nothing"
    );
    for v in ncs {
        let name = v["command"].as_str().expect("command");
        assert!(
            !core_rs::commands::carried().contains(&name),
            "the file carries a not-carried vector for {name:?}, which THIS CORE ANSWERS — a \
             peer never refuses it, so these words are a refusal nobody can provoke and the \
             assertion below would pin text that never travels. See the Go side's \
             implementedBySecondCore."
        );
    }
    for v in ncs {
        let command = v["command"].as_str().expect("command");
        let tier = tier_of(v["tier"].as_str().expect("tier"));
        let want = v["text"].as_str().expect("text");
        assert_eq!(
            refusal::not_carried_refusal(
                command,
                tier,
                v["profile"].as_str().expect("profile"),
                v["build_id"].as_str().expect("build_id"),
            ),
            want,
            "the not-carried refusal for {command:?} differs from the Go core's"
        );
    }
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];

    assert_eq!(
        c["prefix"].as_str(),
        Some(refusal::CAP_UNAVAILABLE_PREFIX),
        "the stable prefix is what the controller matches on to offer --via; a crate with a \
         different one is invisible to it"
    );
    assert_eq!(
        c["build_id_max_bytes"].as_u64(),
        Some(refusal::BUILD_ID_MAX_BYTES as u64),
        "the build id is cut to this many bytes"
    );

    // Every cause token in the file must be a variant, and every variant must be
    // in the file: four coarse causes are a decision the contract records, and a
    // fifth invented here would be a finer distinction than the design allows.
    let file_causes: BTreeSet<&str> = c["causes"]
        .as_array()
        .expect("causes")
        .iter()
        .map(|v| v.as_str().expect("a cause token"))
        .collect();
    let crate_causes: BTreeSet<&str> = [
        Cause::NotBakedNoSource,
        Cause::ModuleUnavailable,
        Cause::SignatureInvalid,
        Cause::BakedOnly,
    ]
    .iter()
    .map(|c| c.token())
    .collect();
    assert_eq!(
        crate_causes, file_causes,
        "the causes this crate can name differ from the file's. Anything finer than these four \
         hands a peer a PSK-correctness oracle, and anything coarser loses the operator's next step"
    );

    // THE FILE'S OWN TEMPLATE FILLS TO THE FILE'S OWN TEXT, and that is all this
    // checks: the fields, the template and the text all come from the vector.
    // NO CRATE FORMATTING PARTICIPATES.
    //
    // The comment here used to claim it "catches a crate that reproduces every
    // vector by accident of its own formatting", which this cannot do — and the
    // failure message two lines below already said the opposite ("read this
    // failure as a problem with the FILE, not with the crate"). The message was
    // right and the comment was wrong. Review D-I9.
    //
    // THE CRATE IS DRIVEN BY `every_vector_text_is_reproduced_byte_for_byte`
    // above, which calls `refusal::refusal(...)` and compares its output to the
    // same `text`. That is the check this comment described; it exists, in this
    // file, and is named rather than located — a distance in lines is a claim
    // that goes stale the next time anything is inserted between the two.
    let v = &vf["vectors"][0];
    let filled = c["template"]
        .as_str()
        .expect("template")
        .replace("<prefix>", refusal::CAP_UNAVAILABLE_PREFIX)
        .replace("<cause>", v["cause"].as_str().unwrap())
        .replace("<command>", v["command"].as_str().unwrap())
        .replace("<group>", v["group"].as_str().unwrap())
        .replace("<profile>", v["profile"].as_str().unwrap())
        .replace("<build>", v["build_id"].as_str().unwrap());
    assert_eq!(
        filled,
        v["text"].as_str().unwrap(),
        "the file's own template does not fill to the file's own text — read this failure as a \
         problem with the FILE, not with the crate"
    );
}

#[test]
fn the_table_is_the_committed_one_in_both_directions() {
    let vf = vectors();
    let rows = vf["complete_table"].as_array().expect("complete_table");
    assert_eq!(
        rows.len(),
        67,
        "the file carries {} table rows; the committed classification is 67 (20 Tier A, 20 B, 27 C)",
        rows.len()
    );

    let mut from_file: BTreeMap<&str, (Tier, &str)> = BTreeMap::new();
    for r in rows {
        let name = r["command"].as_str().expect("command");
        from_file.insert(
            name,
            (
                tier_of(r["tier"].as_str().expect("tier")),
                r["group"].as_str().expect("group"),
            ),
        );
    }

    // Every row in the file, in the crate.
    for (name, (tier, group)) in &from_file {
        match refusal::classify(name) {
            None => panic!(
                "the table does not carry {name:?}, which Go classifies as Tier {}. A name the \
                 crate cannot classify is answered as an unknown command — the one answer that \
                 tells the operator to check their spelling when the truth is a missing capability",
                tier.as_str()
            ),
            Some((have_tier, have_group)) => {
                assert_eq!(
                    have_tier.as_str(),
                    tier.as_str(),
                    "{name:?} is Tier {} here and Tier {} in Go; the tier is what the not-carried \
                     refusal tells the operator",
                    have_tier.as_str(),
                    tier.as_str()
                );
                assert_eq!(
                    have_group.unwrap_or(""),
                    *group,
                    "{name:?} is gated by a different capability here than in Go, so the refusal \
                     would send the operator after the wrong one"
                );
            }
        }
    }

    // Every row in the crate, in the file. Without this direction a crate could
    // invent a name, and invented rows are how a refusal starts naming a
    // capability that does not exist.
    for (name, _, _) in refusal::table() {
        assert!(
            from_file.contains_key(name),
            "the table carries {name:?}, which is not in Go's classification at all"
        );
    }
}

#[test]
fn every_command_the_core_carries_is_tier_a_but_for_the_named_exceptions() {
    // The tie between this table and the dispatch: the core carries Tier A and
    // refuses the rest, so a carried name in Tier B or C is scope creep that
    // nothing else would notice.
    //
    // A NAMED SET, NOT A PREDICATE, and each name carries the reason it is in
    // it. The set was ONE name for the branch's whole life, and writing it as a
    // name rather than a rule is what makes widening it a decision.
    //
    // THE SENTENCE HERE USED TO CLAIM "a third Tier C command appearing in the
    // dispatch still fails here", AND IT DID NOT. Measured 2026-12-08 by adding
    // `socks` to `commands::CARRIED` and to this set with a long reason: the
    // loops below pass. What failed was `every_vector_text_is_reproduced_byte_
    // _for_byte` in this same file — because a carried name is answered rather
    // than refused, so a vector's text changes — and
    // `the_dispatch_carries_exactly_tier_a_plus_the_named_two` in
    // `tests/thin_commands.rs`, which pins the list exactly.
    //
    // SO THE FILE CAUGHT IT AND THIS GUARD DID NOT, which is worth separating:
    // the review reported "refusal.rs is GREEN" and that is also not what
    // happens. The indirect catches are real but incidental — regenerate the
    // vectors to match and only the other file is left. The set is pinned HERE
    // now, so the sentence above is true of the guard it sits in. Review D-I5.
    //
    // (And a third exception whose command is NOT carried already failed, on the
    // "a licence nobody is using" assertion further down. Both directions were
    // measured, not reasoned about.)
    //
    // THE RISK THIS GUARD NAMES — "carrying one means two implementations now
    // answer it and may disagree" — is answered by vectors or it is not
    // answered. `info` has none and does not need them: the reply is
    // host-derived and the contract says it is never refused. `tunnel` has
    // `testdata/tunnel-vectors.json`, which is why it could be carried at all.
    const NAMED_EXCEPTIONS: &[(&str, &str)] = &[
        (
            "info",
            "ungrouped and never refused: refusal-vectors.json's note says so, because a peer \
             that could not answer `info` would be a peer the controller cannot identify at all. \
             It carries no not-carried vector for the same reason.",
        ),
        (
            "tunnel",
            "carried by the operator's decision of 2026-11-27, which REVERSES the spec's \
             non-goal \"Any Tier B or Tier C command implemented in Rust\". Only the pure layer \
             is here — the verbs, the options, the path tables, the status rendering — all held \
             to testdata/tunnel-vectors.json; the Chrome work (DeployWithOptions, RevertProfile) \
             is refused BY NAME with its reason. Without those vectors this entry would be the \
             disagreement this guard exists to prevent.",
        ),
    ];

    // THE SET ITSELF, EXACTLY, so widening it is an edit here and not a silent
    // inheritance. `tests/thin_commands.rs` pins the dispatch side the same way
    // and the two must agree; this is the half that was missing.
    let names: Vec<&str> = NAMED_EXCEPTIONS.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        vec!["info", "tunnel"],
        "NAMED_EXCEPTIONS is {names:?}. TWO are expected, and each is a decision with its \
         reason beside it: `info`, never refused because a peer that cannot answer it is a peer \
         the controller cannot identify; and `tunnel`, carried deliberately with its pure layer \
         held to testdata/tunnel-vectors.json. A third name added here inherits a licence \
         nobody granted it"
    );

    for name in core_rs::commands::carried() {
        let excused = NAMED_EXCEPTIONS.iter().find(|(n, _)| n == name);
        match refusal::classify(name) {
            Some((Tier::A, _)) => {}
            Some((Tier::C, _)) if excused.is_some() => {}
            Some((t, _)) => panic!(
                "the dispatch carries {name:?}, which the table calls Tier {}. Tier B and C are \
                 what this core refuses by name; carrying one means two implementations now \
                 answer it and may disagree. If it is deliberate, add it to NAMED_EXCEPTIONS \
                 with the vectors that answer that risk and the reason it was carried.",
                t.as_str()
            ),
            None => panic!("the dispatch carries {name:?}, which the table does not classify"),
        }
    }

    // AND EVERY EXCEPTION IS STILL ONE: in the table, ungrouped, and actually in
    // the dispatch. An entry whose command left the dispatch is a licence
    // nobody is using, and the next Tier C name would inherit it.
    for (name, why) in NAMED_EXCEPTIONS {
        assert_eq!(
            refusal::classify(name).map(|(t, g)| (t.as_str(), g)),
            Some(("C", None)),
            "{name} must be an ungrouped Tier C command for its exception to hold. {why}"
        );
        assert!(
            core_rs::commands::carried().iter().any(|c| c == name),
            "NAMED_EXCEPTIONS excuses {name:?}, which the dispatch does not carry — a licence \
             nobody is using, and the next Tier C name would inherit it"
        );
        // A LENGTH FLOOR, AND THE MESSAGE SAYS SO. It used to read "has no real
        // reason written down", which no length check can judge: 61 characters
        // of hand-waving passes, and both current entries are 240 and 390, so it
        // cannot fail today at all. Overstating what a check does is the
        // wrong-reason-protecting-a-defect shape in miniature. Found by review
        // 2026-11-28.
        assert!(
            why.len() > 60,
            "{name}'s exception reason is {} characters, under the 60-character floor. The \
             floor is a floor and not a judgement: it catches an empty or one-line entry, \
             nothing more. Whether the reason is a real one is a reader's job",
            why.len()
        );
    }
}

#[test]
fn a_command_absent_from_the_tier_table_is_an_unknown_command() {
    // WHAT THESE SIX ACTUALLY ARE, and the framing used to flatten them into
    // one (review D-M8). The assertion is the same for all six — the table does
    // not classify them, so the honest answer is "unknown" and never a
    // capability claim — but the REASONS differ, and two of them are not "a
    // name this build has never heard of" at all:
    //
    //   ""                  the EMPTY command. `agent::unknown_command_reply`
    //                       answers it with nothing at all, as
    //                       pkg/command/executor.go does; the table must not
    //                       claim a capability for it either.
    //   "ls "               A CARRIED NAME, and carried after trimming — the
    //                       dispatch sees `ls`. This is the untrimmed spelling,
    //                       which the TABLE does not hold, so classify answers
    //                       None. It is here to pin that `classify` does no
    //                       trimming of its own: a second place that decides
    //                       what a name is would be a second answer.
    //   "quantum-exfil"     a controller NEWER than this build.
    //   "BOF"               the case rule: the table is case-SENSITIVE, so the
    //                       capitalised spelling of a real group member is not
    //                       one. `bof` IS in the table.
    //   "../../etc/passwd"  a path where a name belongs.
    //   "ps\u{0}"           a carried name with a trailing NUL, the shape a
    //                       C-string boundary produces.
    //
    // The core must not claim a capability gap it cannot know, and must not
    // panic.
    let cfg = cfg_with("minimal", "a1b2c3d4e5f6");
    for name in [
        "",
        "quantum-exfil",
        "ls ",
        "BOF",
        "../../etc/passwd",
        "ps\u{0}",
    ] {
        match refusal::dispatch_unclaimed(name, &cfg) {
            Unclaimed::Unknown => {}
            Unclaimed::Refused(text) => panic!(
                "{name:?} is not in the table and was refused with {text:?}. That tells the \
                 operator a capability is missing from this build, when the truth is that this \
                 build is older than their controller"
            ),
        }
    }
}

#[test]
fn a_tier_b_command_with_a_module_source_says_module_unavailable() {
    // The operator's next step differs: with no source wired, widen the profile
    // or use --via; with a source wired, the module could not be fetched or run,
    // and --via is the move while that is looked into.
    let mut cfg = cfg_with("minimal", "a1b2c3d4e5f6");
    let no_source = match refusal::dispatch_unclaimed("spray", &cfg) {
        Unclaimed::Refused(t) => t,
        Unclaimed::Unknown => panic!("spray is Tier B in the table and was called unknown"),
    };
    assert!(
        no_source.contains("not-baked-no-source"),
        "with no module source the cause must be not-baked-no-source; got {no_source:?}"
    );

    cfg.module_source = "/opt/modules".into();
    let with_source = match refusal::dispatch_unclaimed("spray", &cfg) {
        Unclaimed::Refused(t) => t,
        Unclaimed::Unknown => panic!("spray is Tier B in the table and was called unknown"),
    };
    assert!(
        with_source.contains("module-unavailable"),
        "with a module source wired the cause must be module-unavailable; got {with_source:?}"
    );
    assert!(
        !with_source.contains("/opt/modules"),
        "the refusal leaked the module source path to a peer: {with_source:?}"
    );
}

#[test]
fn a_command_with_no_group_still_refuses_and_names_no_empty_capability() {
    let cfg = cfg_with("minimal", "a1b2c3d4e5f6");
    // DERIVED FROM THE TABLE, NOT HAND-WRITTEN. The list used to be seven
    // literals and two of them — `tunnel` and `download` — ARE CARRIED by this
    // core, so the refusals this test pinned were text no peer can ever
    // provoke: `dispatch_unclaimed` is only reached from `Reply::NotMine`, and
    // a carried name never gets there. Review D-I4, 2026-11-30, which also
    // noted the shape: it is the escaped Critical of 2026-11-28 (a carried
    // command with a not-carried vector) two tests below the guard added to
    // stop it, and that guard only policed the `not_carried_vectors` loop.
    //
    // THE DERIVATION IS THE ASSERTION. Every ungrouped name in the table that
    // the dispatch does NOT carry is exactly the set a peer can provoke this
    // sentence with, so a command that becomes carried leaves the list by
    // itself and a new ungrouped Tier C name joins it without an edit here.
    let ungrouped: Vec<&str> = refusal::table()
        .iter()
        .filter(|(name, _, group)| group.is_none() && !core_rs::commands::carried().contains(name))
        .map(|(name, _, _)| *name)
        .collect();
    // AND THE SET IS NOT EMPTY, because a filter that happened to match nothing
    // would make every assertion below vacuous — the one failure a derived list
    // has that a literal one does not.
    assert!(
        ungrouped.len() >= 4,
        "only {} ungrouped names are refusable ({ungrouped:?}). The table carries the ungrouped \
         Tier C core commands and this core carries two of them by name, so a handful is \
         expected; near zero means the filter is wrong and the loop below checks nothing",
        ungrouped.len()
    );
    // AND THE TWO CARRIED ONES ARE OUT, named here because they are the finding:
    // a test that pins the wording of a refusal nobody can receive reads as
    // coverage of the refusal path and covers nothing.
    for carried in ["tunnel", "download"] {
        assert!(
            !ungrouped.contains(&carried),
            "{carried:?} is carried by this core and is in the refusable list, so this test \
             pins a refusal no peer can provoke"
        );
    }
    for name in ungrouped {
        let text = match refusal::dispatch_unclaimed(name, &cfg) {
            Unclaimed::Refused(t) => t,
            Unclaimed::Unknown => panic!(
                "{name:?} is in the table with no capability group and was called unknown; the \
                 operator would be told to check their spelling for a command that exists"
            ),
        };
        assert!(
            !text.contains("capability \"\""),
            "{name:?} refused with an empty capability named: {text:?}"
        );
        assert!(
            !text.contains("needs capability"),
            "{name:?} belongs to no capability group, so a text that names one is false. It must \
             name the TIER instead: {text:?}"
        );
        assert!(
            text.starts_with(refusal::CAP_UNAVAILABLE_PREFIX),
            "{name:?} refused without the stable prefix, so the controller cannot offer --via: \
             {text:?}"
        );
        assert!(
            text.contains("(--via)"),
            "{name:?} refused without naming the way out: {text:?}"
        );
    }
}

#[test]
fn the_refusal_carries_no_host_detail() {
    // This text travels to a peer. The Go side keeps the detail only the host
    // may see in capRefusal.local, reachable through errors.As and never
    // rendered; this side has no such field at all, and these are the shapes
    // that would show it had slipped in.
    let mut cfg = cfg_with("minimal", "a1b2c3d4e5f6");
    cfg.module_source = "/var/lib/rd/modules/capmod-recon.sealed".into();
    cfg.deployment_salt = "deadbeefdeadbeef".into();
    cfg.public_key_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIExample".into();
    cfg.caps = "core,recon,creds".into();

    let host = std::env::var("HOSTNAME").unwrap_or_default();
    for name in ["spray", "harvest", "socks", "screen"] {
        let text = match refusal::dispatch_unclaimed(name, &cfg) {
            Unclaimed::Refused(t) => t,
            Unclaimed::Unknown => panic!("{name:?} is in the table and was called unknown"),
        };
        for leak in [
            "/var/lib",
            ".sealed",
            "deadbeefdeadbeef",
            "AAAAC3NzaC1lZDI1NTE5",
            "os error",
            "errno",
            "no such file",
            "permission denied",
        ] {
            assert!(
                !text.to_lowercase().contains(&leak.to_lowercase()),
                "the refusal for {name:?} carries {leak:?}, which is host detail a peer may not \
                 see: {text:?}"
            );
        }
        if !host.is_empty() {
            assert!(
                !text.contains(&host),
                "the refusal for {name:?} carries this host's name: {text:?}"
            );
        }
        // The caps list is not secret, but it is inventory: the peer's own
        // `info` answers that question, and a refusal is not the place.
        assert!(
            !text.contains("core,recon,creds"),
            "the refusal for {name:?} enumerated this build's capabilities: {text:?}"
        );
        // One line, so it cannot carry an appended cause chain.
        assert_eq!(
            text.lines().count(),
            1,
            "the refusal for {name:?} is {} lines; a second line is where a wrapped local error \
             ends up: {text:?}",
            text.lines().count()
        );
    }
}

#[test]
fn an_unstamped_build_renders_the_defaults_rather_than_an_empty_field() {
    // A plain `cargo build` stamps neither profile nor build id. The vectors
    // pin both renderings, and the demo's `profile=… build=` pattern is
    // satisfied by an empty value too — so a divergence here is invisible to it.
    let cfg = cfg_with("", "");
    let text = match refusal::dispatch_unclaimed("spray", &cfg) {
        Unclaimed::Refused(t) => t,
        Unclaimed::Unknown => panic!("spray is in the table"),
    };
    // THE FILE'S OWN CONSTANTS, not literals. Review D-M6: these two lines
    // held `(profile=full build=-)` and `build=0123456789ab)` as text while
    // `unset_profile_renders_as`, `unset_build_id_renders_as` and
    // `build_id_max_bytes` sat in the vectors with nothing reading them — so a
    // reference that changed the rendering would leave this test green and the
    // constants unread.
    let v = vectors();
    let c = &v["constants"];
    let unset_profile = c["unset_profile_renders_as"]
        .as_str()
        .expect("unset_profile_renders_as");
    let unset_build = c["unset_build_id_renders_as"]
        .as_str()
        .expect("unset_build_id_renders_as");
    let max_bytes = c["build_id_max_bytes"]
        .as_u64()
        .expect("build_id_max_bytes") as usize;
    assert!(
        text.contains(&format!("(profile={unset_profile} build={unset_build})")),
        "an unstamped build must render profile={unset_profile} and build={unset_build}; got \
         {text:?}"
    );

    let long = cfg_with("minimal", "0123456789abcdef");
    let text = match refusal::dispatch_unclaimed("spray", &long) {
        Unclaimed::Refused(t) => t,
        Unclaimed::Unknown => panic!("spray is in the table"),
    };
    assert!(
        text.contains(&format!("build={})", &"0123456789abcdef"[..max_bytes])),
        "a build id longer than {max_bytes} bytes is cut to its first {max_bytes}; got {text:?}"
    );
}

/// AN UNKNOWN NAME NAMES THE WAY OUT, because a Go peer would have run it.
///
/// THE DEFECT THIS PINS: `pkg/command/executor.go` ends in
/// `e.fallback.Execute(ctx, payload)` with `NewShellCommand()` as the fallback
/// — pinned Go behaviour (`executor_test.go` asserts a pipeline returns `"2"`
/// and that `$HOME` expands) — and `controller/repl.go` sends the raw input
/// line for anything the REPL does not claim. So `cat /etc/hosts` works on a
/// Go peer and this core answered `unknown command: cat`, with no hint that
/// `run` exists. Half an operator's muscle memory stopped working and the
/// reply did not say why. Found by review 2026-11-30.
///
/// THE SHELL IS NOT ADDED, DELIBERATELY: an implicit `/bin/sh` on every typo is
/// a process-creation event on an EDR-watched host. What this pins is that the
/// refusal carries the remedy, because the spec's anti-goal is a SILENT
/// `unknown command` and this one was silent about the way out.
#[test]
fn an_unknown_name_is_refused_with_the_command_that_would_have_worked() {
    for name in ["cat", "uname", "id", "quantum-exfil"] {
        let got = core_rs::agent::unknown_command_reply(name);
        assert!(
            got.starts_with(&format!("unknown command: {name}")),
            "{name}: {got:?} does not open by naming what was not understood"
        );
        assert!(
            got.contains(&format!("run {name}")),
            "{name}: {got:?} does not tell the operator the one word that would have \
             worked. A Go peer runs this through its shell fallback; refusing is \
             defensible, refusing silently is the spec's anti-goal"
        );
        assert!(
            got.contains("no implicit shell"),
            "{name}: {got:?} does not say WHY it differs from a Go peer, so an operator \
             reads it as a broken core rather than as a narrower one"
        );
    }

    // AN EMPTY PAYLOAD ANSWERS NOTHING, as pkg/command/executor.go does. It
    // used to answer the literal "unknown command: " with a dangling colon,
    // which reads as a bug in the console rather than as nothing to do.
    assert_eq!(
        core_rs::agent::unknown_command_reply(""),
        "",
        "an empty payload must answer the empty string, the way the reference does"
    );
}

// ── the Tier-C capability boundary, over a WHOLE capability group ───────────
//
// WHAT THIS IS FOR. The spec's non-goal is that no Tier B or C command is
// implemented in Rust, and the thing that makes that non-goal honest rather
// than a hole is the refusal: every gated name must come back naming the
// capability, the profile, the build id and `--via`, and NEVER as
// `unknown command` — which would be indistinguishable from a typo, from an
// unsupported platform, and from a controller newer than the core.
//
// WHY A GROUP AND NOT A SAMPLE. `scripts/full-live-demo.sh` drives ONE bof
// command live (`bof-list`) and the crate's vector replay drives the rows the
// Go emitter chose. Neither answers "does the WHOLE group behave", and the group
// is where an operator's expectation lives: they did not ask for `bof-list`,
// they asked for BOFs. A name missing from the table answers
// `unknown command`, and a table row is the only thing standing between the two.
//
// `bof` IS THE GROUP THAT MATTERS MOST, because it is the one the demo's
// `minimal` profile KEEPS (`MIN_CAPS="core,bof"`), so it is the group an
// operator sees both halves of: a Go peer answers these for real and a Rust
// peer refuses them, on one mesh, in the same session.
#[test]
fn every_command_in_the_bof_group_answers_with_the_honest_refusal() {
    let cfg = cfg_with("minimal", "0123456789abcdef");

    let group: Vec<&str> = refusal::table()
        .iter()
        .filter(|(_, _, g)| *g == Some("bof"))
        .map(|(n, _, _)| *n)
        .collect();
    // THE GROUP'S MEMBERSHIP IS ITSELF ASSERTED, exactly, because a derived
    // list that shrank would make this test weaker while staying green — and
    // the table is generated from the Go emitter, so a row vanishing there is
    // precisely the drift to catch.
    assert_eq!(
        group,
        vec![
            "bof",
            "bof-flush",
            "bof-list",
            "bof-preload",
            "bof-run",
            "busybof",
            "getsystem",
            "runbof",
        ],
        "the bof capability group is {group:?}. It is generated from \
         pkg/command/testdata/refusal-vectors.json's complete_table; a name that left the group \
         is answered as an UNKNOWN COMMAND by this core, which reads as a typo"
    );

    for name in &group {
        // NOT CARRIED — the boundary itself, checked before its wording. The
        // spec's non-goal is that no Tier B or C command is implemented here,
        // and `bof` is the group a native loader would arrive in.
        assert!(
            !core_rs::commands::carried().contains(name),
            "{name:?} is in the bof capability group and this core CARRIES it. The approved \
             spec's non-goal is that no Tier B or C command is implemented in Rust; a native \
             BOF loader is its own milestone"
        );
        assert_eq!(
            refusal::classify(name).map(|(t, g)| (t.as_str(), g)),
            Some(("C", Some("bof"))),
            "{name:?} is no longer Tier C in the bof group"
        );

        let text = match refusal::dispatch_unclaimed(name, &cfg) {
            Unclaimed::Refused(t) => t,
            Unclaimed::Unknown => panic!(
                "{name:?} came back as an UNKNOWN COMMAND. That is the one answer the spec \
                 names as an anti-goal: it is indistinguishable from a typo, from an \
                 unsupported platform and from a controller newer than this build, and it \
                 tells the operator nothing about --via"
            ),
        };

        // THE SIX PROPERTIES, the same ones capset_smoke asserts of a Go peer
        // and the live demo asserts of this core. A near-miss passes five.
        assert!(
            text.starts_with(refusal::CAP_UNAVAILABLE_PREFIX),
            "{name:?}: without the stable prefix the controller cannot offer --via: {text:?}"
        );
        assert!(
            text.contains("needs capability \"bof\""),
            "{name:?}: the refusal does not name the MISSING CAPABILITY, so the operator \
             cannot tell which wider profile would help: {text:?}"
        );
        assert!(
            text.contains("profile=minimal"),
            "{name:?}: the refusal does not name the profile it came from: {text:?}"
        );
        assert!(
            text.contains("build=0123456789ab"),
            "{name:?}: the refusal does not name the build id (first twelve bytes): {text:?}"
        );
        assert!(
            text.contains("(--via)"),
            "{name:?}: the refusal does not point at --via, which is the one way out that \
             works without a rebuild: {text:?}"
        );
        assert!(
            !text.to_lowercase().contains("unknown command"),
            "{name:?}: the refusal contains `unknown command`: {text:?}"
        );
    }

    // AND THE SAME NAMES THROUGH THE DISPATCH, not only through the classifier:
    // `dispatch` must not claim any of them, or two implementations would
    // answer one command and may disagree.
    for name in &group {
        match core_rs::commands::dispatch(&cfg, core_rs::commands::LOCAL_SESSION, name, "") {
            core_rs::commands::Reply::NotMine => {}
            other => panic!(
                "the dispatch answered {name:?} with {other:?} instead of leaving it to the \
                 refusal. The capability boundary is what the spec's non-goal rests on"
            ),
        }
    }
}
