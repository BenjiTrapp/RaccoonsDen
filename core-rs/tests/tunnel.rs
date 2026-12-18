//! `tunnel`'s pure layer, held to the file the Go side emits.
//!
//! NORMATIVE: `core-rs/testdata/tunnel-vectors.json`.
//!
//! THIS FILE IS WHY THE COMMAND COULD BE CARRIED AT ALL. `tests/refusal.rs`
//! pins the dispatch at Tier A plus a named set, and its reason for naming them
//! rather than testing a property is the risk here: "carrying one means two
//! implementations now answer it and may disagree". Every string an operator
//! sees from `tunnel` — both usage lines, each option refusal, Go's own hex and
//! base64 faults, the status rendering — is compared against the reference's
//! bytes below. Nothing else answers that risk.

use std::fs;

use serde_json::Value;

use core_rs::tunnel;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tunnel-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/tunnel-vectors.json core-rs/testdata/tunnel-vectors.json"
        )
    });
    serde_json::from_str(&raw).expect("the tunnel vectors are JSON")
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// BOTH USAGE STRINGS, BYTE FOR BYTE.
///
/// AND THEY ARE *NOT* WHAT A CONSOLE OPERATOR SEES, which this comment claimed
/// until a live run on 2026-11-29 said otherwise. It read "the first thing an
/// operator sees when they get the shape wrong". MEASURED against a real Rust
/// peer from a real controller console: `tunnel`, `tunnel frobnicate` and
/// `tunnel DEPLOY` never reach the peer at all. `controller/repl.go`'s own
/// `tunnel` case has a `default:` arm and two `len(args)` arms that print the
/// CONSOLE's usage — different words, `<path_to_.swbn>` instead of
/// `<base64_swbn>`, because the console reads the file and base64-encodes it
/// before sending. So the peer's `USAGE_SHORT`, `USAGE_DEPLOY` and its
/// unknown-verb refusal are unreachable from that front end.
///
/// THEY STILL MATTER, and that is why this test stays: the peer answers whoever
/// delivers the raw command line — a script against the API, a relayed `--via`
/// line, a different controller build, or a console that stops duplicating
/// them. Two implementations answering the same raw line differently is still
/// the clearest sign one of them is not the thing it claims to be. What changed
/// is the AUDIENCE, and claiming the wrong one is how a test comes to protect
/// something it does not measure.
///
/// WORTH KNOWING SEPARATELY: the console and the peer now state two different
/// contracts for one command — the console advertises `tunnel revert [profile=
/// backupext=]` while the peer accepts five option keys. That is Go console
/// code, outside this port, and it is recorded in the ledger rather than fixed
/// here.
#[test]
fn both_usage_strings_are_the_references() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(tunnel::USAGE_SHORT, c["usage_short"].as_str().unwrap());
    assert_eq!(tunnel::USAGE_DEPLOY, c["usage_deploy"].as_str().unwrap());
    assert_eq!(tunnel::REVERT_REPLY, c["revert_reply"].as_str().unwrap());
    assert_eq!(
        tunnel::PROFILE_MODE_DEFAULT,
        c["default_mode"].as_str().unwrap(),
        "an absent mode token must mean what the reference means by it"
    );
}

/// EVERY OPTION TOKEN LIST, with the fields it sets or the error it earns.
///
/// INCLUDING `force`'s OWN TRUTHINESS, which is the row most worth having: "1"
/// and "true" in any case are true, and `yes` is NOT. A port that accepted
/// `yes` would force an install the operator did not ask to force, and nothing
/// else in the tree would notice.
#[test]
fn every_option_token_does_what_the_reference_says() {
    let v = vectors();
    for row in v["options"].as_array().expect("options") {
        let tokens: Vec<String> = strs(&row["tokens"]);
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        let why = row["why"].as_str().unwrap_or("");

        let mut opts = tunnel::InstallOptions::default();
        let got = tunnel::apply_opts(&mut opts, &refs);

        if let Some(want) = row["err"].as_str() {
            match got {
                Ok(()) => {
                    panic!("options {refs:?} were accepted; the reference says {want:?}. {why}")
                }
                Err(e) => assert_eq!(
                    e, want,
                    "options {refs:?}: this core says {e:?}, the reference says {want:?}. {why}"
                ),
            }
            continue;
        }
        got.unwrap_or_else(|e| panic!("options {refs:?} refused with {e:?}: {why}"));

        assert_eq!(
            opts.profile_name,
            row["profile_name"].as_str().unwrap_or(""),
            "options {refs:?}: profile"
        );
        let seed_hex: String = opts.seed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            seed_hex,
            row["seed_hex"].as_str().unwrap_or(""),
            "options {refs:?}: seed. {why}"
        );
        assert_eq!(
            opts.device_id,
            row["device_id"].as_str().unwrap_or(""),
            "options {refs:?}: sid"
        );
        assert_eq!(
            opts.backup_ext,
            row["backup_ext"].as_str().unwrap_or(""),
            "options {refs:?}: backupext"
        );
        assert_eq!(
            opts.force,
            row["force"].as_bool().unwrap_or(false),
            "options {refs:?}: force. {why}"
        );
    }
}

/// EVERY PROFILE MODE, and the refusal that lists the three legal ones.
#[test]
fn every_profile_mode_resolves_as_the_reference_resolves_it() {
    let v = vectors();
    for row in v["modes"].as_array().expect("modes") {
        let input = row["in"].as_str().expect("in");
        let why = row["why"].as_str().unwrap_or("");
        match tunnel::parse_profile_mode(input) {
            Ok(got) => {
                let want = row["mode"].as_str().unwrap_or_else(|| {
                    panic!("mode {input:?} was accepted as {got:?}; the reference refuses it")
                });
                assert_eq!(got, want, "mode {input:?}. {why}");
            }
            Err(e) => {
                let want = row["err"].as_str().unwrap_or_else(|| {
                    panic!("mode {input:?} was refused with {e:?}; the reference accepts it")
                });
                assert_eq!(e, want, "mode {input:?}. {why}");
            }
        }
    }
}

/// EVERY ARGUMENT LINE, through the verb, including the two Go faults.
///
/// GO'S OWN HEX AND BASE64 ERRORS are in here, and they are the rows that make
/// this file worth its weight: the WHICH and the WHERE. `"0aZ"` is both invalid
/// and of odd length and Go names the invalid byte; `"AAA"` reports byte 0 and
/// not byte 3, because an incomplete final quantum is reported at its start. An
/// operator hunting a typo in a long payload is told where to look, so getting
/// the offset right is not cosmetic.
#[test]
fn every_argument_line_answers_as_the_reference_answers() {
    let v = vectors();
    let deploy_refusal = v["constants"]["deploy_not_carried"]
        .as_str()
        .expect("deploy_not_carried");
    let revert_refusal = v["constants"]["revert_not_carried"]
        .as_str()
        .expect("revert_not_carried");
    let prefix = v["constants"]["second_impl_refusal_prefix"]
        .as_str()
        .expect("second_impl_refusal_prefix");

    for row in v["verbs"].as_array().expect("verbs") {
        let args = row["args"].as_str().expect("args");
        let want = row["err"].as_str().expect("err");
        let why = row["why"].as_str().unwrap_or("");

        let got = tunnel::verb(args);
        let msg = match got {
            Ok(out) => {
                panic!("tunnel {args:?} succeeded with {out:?}; the reference refuses: {want}")
            }
            Err(e) => e,
        };
        assert_eq!(
            msg, want,
            "tunnel {args:?}: this core says {msg:?}, the reference says {want:?}. {why}"
        );
    }

    // AND WHEN THE ARGUMENTS ARE RIGHT, THE REFUSAL IS THE WORK'S — not the
    // verb's. Refusing at the verb would be cheaper and worse: an operator with
    // a typo in `seed=` would fix nothing and learn nothing about the typo.
    //
    // `deploy` ONLY HERE. `revert` reads the host BEFORE the options — the
    // reference's order — so driving it needs the host forced, and that lives in
    // `tests/tunnel_host.rs` where it cannot race another test's `HOME`. These
    // two lines did drive `revert`, and on a machine with Chrome they passed
    // while measuring nothing about the refusal.
    for line in [
        "deploy QUJD ws://127.0.0.1:9000",
        "deploy QUJD ws://127.0.0.1:9000 real profile=Work force=1",
    ] {
        let e = tunnel::verb(line).expect_err("the Chrome work is not carried here");
        assert_eq!(
            e,
            format!("tunnel deploy: {}", tunnel::DEPLOY_NOT_CARRIED),
            "tunnel {line:?} must refuse with the verb and deploy's OWN sentence, unchanged"
        );
        assert!(
            !e.contains("unknown"),
            "tunnel {line:?} answered {e:?}, which reads as though the verb were unrecognised — \
             the parser above understood every argument"
        );
    }

    // AND THE SENTENCE IS THE REFERENCE'S, BYTE FOR BYTE — once, against the
    // constant, rather than by substring inside the loop.
    //
    // IT WAS THREE `contains` CHECKS AND A FOURTH ON THE FILE'S OWN TEXT, so
    // the file and this core were each checked against a LITERAL and never
    // against each other: both could have carried different sentences and all
    // four assertions would have passed. The controller matches this text and
    // the operator reads it. Found by review 2026-11-28.
    assert_eq!(
        tunnel::DEPLOY_NOT_CARRIED,
        deploy_refusal,
        "deploy's refusal and the one the reference declares for a second core have drifted. \
         The operator reads this sentence and it is the whole licence for carrying `tunnel`"
    );
    // AND REVERT'S IS ITS OWN, which is the finding this split answers: one
    // shared sentence told an operator running `revert` that the verb they just
    // invoked installs an Isolated Web App. It does not — `RevertProfile`
    // restores two preference files from their backups and removes them.
    assert_eq!(
        tunnel::REVERT_NOT_CARRIED,
        revert_refusal,
        "revert's refusal and the reference's have drifted"
    );
    assert_ne!(
        tunnel::DEPLOY_NOT_CARRIED,
        tunnel::REVERT_NOT_CARRIED,
        "the two verbs share one sentence again, so one of them is being described by the \
         other's work — the defect this split exists to prevent"
    );
    assert!(
        !tunnel::REVERT_NOT_CARRIED.contains("Isolated Web App"),
        "revert's refusal claims it installs an Isolated Web App; RevertProfile installs \
         nothing — it restores two preference files from backups and removes them"
    );
    assert!(
        tunnel::DEPLOY_NOT_CARRIED.contains("Isolated Web App"),
        "deploy's refusal no longer names the work that is actually missing"
    );
    assert_eq!(
        prefix, "tunnel <verb>: ",
        "the reference's refusal prefix changed shape, so the verb is no longer named the way \
         the two sides agreed"
    );
    for (verb, text) in [
        ("deploy", tunnel::DEPLOY_NOT_CARRIED),
        ("revert", tunnel::REVERT_NOT_CARRIED),
    ] {
        assert!(
            text.contains("--via") && text.contains("Run it from a peer"),
            "{verb}'s refusal does not tell the operator the way out"
        );
        assert!(
            !text.contains("lines of pkg/tunnel"),
            "{verb}'s refusal carries a line count again — a number a later commit falsifies, \
             inside a string an operator reads"
        );
    }
}

/// EVERY STATUS RENDERING, line for line.
///
/// `Chrome:` OPENS TWO DIFFERENT LINES — the path and the running state — and
/// the not-found arm has NO trailing newline while the others each do. Both are
/// in the reference and both are easy for a port to tidy into something that
/// looks right and reads differently.
#[test]
fn every_status_rendering_matches_the_reference() {
    let v = vectors();
    for row in v["status_lines"].as_array().expect("status_lines") {
        let path = row["chrome_path"].as_str().unwrap_or("");
        let running = row["chrome_running"].as_bool().unwrap_or(false);
        let data = row["user_data_path"].as_str().unwrap_or("");
        let want = row["text"].as_str().expect("text");
        let why = row["why"].as_str().unwrap_or("");
        let got = tunnel::status_text(path, running, data);
        assert_eq!(
            got, want,
            "status_text({path:?}, {running}, {data:?}) differs from the reference. {why}"
        );

        // AND THE TWO BOOLEAN FIELDS, WHICH NOTHING READ (review B-M2).
        // `chrome_found` and `user_data_found` are emitted on every row and
        // were consulted by neither side, so a row with `chrome_found: true`
        // and `chrome_path: ""` — self-contradictory, and the exact shape a
        // hand-edit produces — passed everything. They are the row's own
        // statement of what its two paths MEAN, so the check is that the
        // statement and the paths agree.
        assert_eq!(
            row["chrome_found"].as_bool(),
            Some(!path.is_empty()),
            "the row says chrome_found={:?} and carries chrome_path={path:?}; one of the two is \
             wrong, and a reader of this contract cannot tell which",
            row["chrome_found"]
        );
        assert_eq!(
            row["user_data_found"].as_bool(),
            Some(!data.is_empty()),
            "the row says user_data_found={:?} and carries user_data_path={data:?}",
            row["user_data_found"]
        );
        // AND THE TEXT AGREES WITH BOTH, which is what makes them worth
        // carrying: `Chrome: not found` is the whole answer when chrome_found
        // is false, and `User data: not found` is the third line when
        // user_data_found is false.
        if row["chrome_found"].as_bool() == Some(false) {
            assert_eq!(
                want, "Chrome: not found",
                "a row with chrome_found=false renders {want:?}; the reference returns early \
                 with one line and no trailing newline"
            );
        } else {
            assert!(
                want.contains(if row["user_data_found"].as_bool() == Some(true) {
                    data
                } else {
                    "User data: not found"
                }),
                "the row's user_data_found does not match its own text: {want:?}"
            );
        }
    }
}

/// ALL THREE PLATFORMS' PATH TABLES, FROM ANY HOST.
///
/// The tables are DATA — the same rule `persist`'s catalogues follow — so a Mac
/// verifies the Windows rows, which no host on this branch can run.
#[test]
fn every_platforms_path_table_matches_the_reference() {
    let v = vectors();

    for row in v["chrome_binaries"].as_array().expect("chrome_binaries") {
        let goos = row["goos"].as_str().expect("goos");
        let want = strs(&row["candidates"]);
        let got: Vec<String> = match goos {
            "darwin" => tunnel::DARWIN_CHROME
                .iter()
                .map(|s| s.to_string())
                .collect(),
            "linux" => tunnel::PATH_CHROME.iter().map(|s| s.to_string()).collect(),
            "windows" => tunnel::WINDOWS_CHROME
                .iter()
                .map(|s| s.to_string())
                .collect(),
            other => panic!("the reference carries a platform this core has no table for: {other}"),
        };
        assert_eq!(
            got,
            want,
            "{goos}: the Chrome candidates differ, and ORDER IS MEANING here — the first one \
             that exists is the one used. {}",
            row["why"].as_str().unwrap_or("")
        );
    }

    for row in v["user_data_dirs"].as_array().expect("user_data_dirs") {
        let goos = row["goos"].as_str().expect("goos");
        let want = strs(&row["candidates"]);
        assert_eq!(
            want.len(),
            1,
            "{goos}: the reference has exactly one user-data path"
        );
        let got = tunnel::USER_DATA_DIRS
            .iter()
            .find(|(g, _)| *g == goos)
            .map(|(_, p)| p.to_string())
            .unwrap_or_else(|| panic!("this core has no user-data row for {goos}"));
        assert_eq!(got, want[0], "{goos}: the user-data path differs");
    }

    assert_eq!(
        tunnel::USER_DATA_DIRS.len(),
        v["user_data_dirs"].as_array().unwrap().len(),
        "the two tables carry a different number of platforms, so one has a row the other \
         cannot answer for"
    );
}

/// THE OPTION KEYS ARE THE ONES THE PARSER KNOWS, asked of the parser.
///
/// A key the reference lists and this parser rejects is a flag an operator
/// believes exists; a key this parser accepts and the reference does not list is
/// a flag nobody documented. Both are checked, from the file's list.
#[test]
fn the_option_keys_are_exactly_the_ones_the_parser_accepts() {
    let v = vectors();
    let keys = strs(&v["constants"]["option_keys"]);
    assert!(!keys.is_empty(), "the reference lists no option keys");

    for k in &keys {
        let token = format!("{k}=1");
        let mut o = tunnel::InstallOptions::default();
        if let Err(e) = tunnel::apply_opts(&mut o, &[token.as_str()]) {
            assert!(
                !e.contains("unknown option"),
                "the reference lists {k:?} and this parser does not know it: {e}"
            );
        }
    }

    for bogus in ["colour", "mode", "proxy", "swbn"] {
        let token = format!("{bogus}=x");
        let mut o = tunnel::InstallOptions::default();
        let e = tunnel::apply_opts(&mut o, &[token.as_str()])
            .expect_err("an unlisted key must be refused, not ignored");
        assert!(
            e.contains("unknown option"),
            "{bogus}= was refused with {e:?}, which does not say the key is unknown"
        );
        assert!(
            !keys.iter().any(|k| k == bogus),
            "{bogus} is in the reference's key list after all, so this test's premise is wrong"
        );
    }
}

/// THE HEX QUOTED-CHARACTER RULE, OVER EVERY BYTE THE REFERENCE MEASURED.
///
/// THE DEFECT THIS PINS: this port appended the character to EVERY byte, with a
/// comment claiming Go uses `%q`. Go uses `%#U`, which appends ` 'c'` only when
/// `strconv.IsPrint` agrees — so the two differed for 68 of 256 bytes, and a
/// Rust peer put raw control bytes into an operator's console. Found by review
/// 2026-11-28.
///
/// THE WHOLE RANGE AND NOT A SAMPLE, because three of the five example rows
/// could not ride through the file at all: `json.Marshal` replaces invalid
/// UTF-8 with U+FFFD, so a token carrying raw 0xA0 would have measured the
/// encoder. The byte list is numbers for that reason.
#[test]
fn the_hex_quoted_character_rule_covers_every_byte() {
    let v = vectors();
    let unquoted: Vec<u64> = v["constants"]["hex_unquoted_bytes"]
        .as_array()
        .expect("hex_unquoted_bytes")
        .iter()
        .filter_map(|x| x.as_u64())
        .collect();
    assert_eq!(
        unquoted.len(),
        67,
        "the reference lists {} bytes with no quoted character; it measured 67",
        unquoted.len()
    );

    for b in 0u16..=255 {
        let byte = b as u8;
        let reference_quotes_it = !unquoted.contains(&u64::from(b));
        // Driven through the real error path, paired with a legal digit so the
        // fault is the byte and not the length.
        let token = format!("seed={}a", String::from_utf8_lossy(&[byte]).into_owned());
        // Only ASCII survives that round trip intact; for the rest, ask the
        // decoder directly with the byte itself.
        let msg = if byte.is_ascii() {
            match tunnel::apply_opts(&mut tunnel::InstallOptions::default(), &[token.as_str()]) {
                Err(e) => e,
                Ok(()) => continue,
            }
        } else {
            match tunnel::hex_decode_bytes(&[byte, b'a']) {
                Err(e) => e,
                Ok(_) => continue,
            }
        };
        let quotes_it = msg.contains('\'');
        assert_eq!(
            quotes_it,
            reference_quotes_it,
            "byte 0x{byte:02X}: this core {} a quoted character and the reference says it {} \
             — Go appends it only when strconv.IsPrint agrees, and a raw control byte in a \
             refusal reaches the operator's console",
            if quotes_it { "adds" } else { "omits" },
            if reference_quotes_it {
                "does"
            } else {
                "does not"
            }
        );
    }
}

/// THE TWO `*_is_ported` FLAGS, AND `deploy`'s STEP ORDER, DRIVEN.
///
/// WHY: `deploy_is_ported` and `revert_is_ported` sat in the file as `false`
/// with nothing on either side reading them — two of the thirteen constants a
/// review on 2026-11-28 found under the word NORMATIVE with no reader. They
/// describe THIS core, so this is where they belong: if either ever turns
/// `true`, the assertion below is what tells the next person that the refusal
/// must go.
///
/// AND THE ORDER IS CHECKED BY WHICH FAULT WINS. Every line here carries TWO
/// faults, so the answer names the step the reference reaches first. `revert`'s
/// order needs the host and lives in `tests/tunnel_host.rs`; `status` takes no
/// options at all, so there is nothing to order without the host either.
#[test]
fn the_ported_flags_and_deploys_step_order_are_the_references() {
    let v = vectors();
    let c = &v["constants"];

    assert_eq!(
        c["deploy_is_ported"].as_bool(),
        Some(false),
        "the file says `deploy` IS ported; then the refusal below is a lie and must be removed"
    );
    assert_eq!(
        c["revert_is_ported"].as_bool(),
        Some(false),
        "the file says `revert` IS ported; then the refusal in tests/tunnel_host.rs must go too"
    );

    let steps: Vec<&str> = v["verb_order"]
        .as_array()
        .expect("verb_order")
        .iter()
        .find(|r| r["verb"].as_str() == Some("deploy"))
        .map(|r| {
            r["steps"]
                .as_array()
                .expect("steps")
                .iter()
                .filter_map(|x| x.as_str())
                .collect()
        })
        .expect("deploy has an order row");
    assert_eq!(
        steps,
        vec![
            "decode_payload",
            "parse_mode",
            "parse_options",
            "chrome_work"
        ],
        "the reference's order for `deploy` changed; the lines below drive the old one"
    );

    // Each line is legal up to ONE step and broken at that step AND at a later
    // one, so the winner names where the reference stops.
    for (line, want_step, got) in [
        (
            "deploy !!!! ws://p:1 nosuchmode colour=blue",
            "decode_payload",
            "decode .swbn data: illegal base64 data at input byte 0",
        ),
        (
            "deploy QUJD ws://p:1 nosuchmode colour=blue",
            "parse_mode",
            "invalid profile mode \"nosuchmode\" (want temp|real|auto)",
        ),
        (
            "deploy QUJD ws://p:1 real colour=blue",
            "parse_options",
            "unknown option \"colour\"",
        ),
    ] {
        let e = tunnel::verb(line).expect_err("every one of these is broken somewhere");
        assert_eq!(
            e, got,
            "tunnel {line:?} answered {e:?}; `verb_order` puts {want_step} first among the \
             faults in that line, and an operator fixes the fault they are told about"
        );
    }

    // And with every step satisfied, the refusal is the work's.
    let e = tunnel::verb("deploy QUJD ws://p:1 real profile=Work force=1")
        .expect_err("chrome_work is the step this core does not have");
    assert_eq!(e, format!("tunnel deploy: {}", tunnel::DEPLOY_NOT_CARRIED));
}

/// THIS MODULE'S OWN PROSE IS HELD TO THE SAME RULE AS ITS CODE.
///
/// WHY: `src/tunnel.rs`'s module doc carried the sentence *"DeployWithOptions
/// and RevertProfile … install an Isolated Web App"* and the count *"1,339
/// lines of pkg/tunnel"* for three commits AFTER both were corrected on the
/// constants fifty lines below it — including through the commit that fixed the
/// count and the commit that fixed the attribution. `git log -S` shows it.
///
/// A DOC COMMENT IS THE ONE PLACE NOTHING CHECKS, and that is the whole reason
/// this defect class keeps coming back: every instance is corrected and the
/// next one lands, because correcting an instance adds no reader. So this reads
/// the file's own text and refuses the retired phrasings. The precedent is in
/// this tree — `TestEveryEmbeddedSVGIsInTheFlatnessTable` reads `data.go`'s
/// `//go:embed` lines for the same reason.
///
/// IT IS A BLACKLIST, AND THAT IS ITS LIMIT, said rather than left implied: it
/// catches these two sentences coming back, not the next false claim somebody
/// writes. What makes it worth having is that both of these DID come back, more
/// than once, in a file being edited to remove them.
#[test]
fn the_module_doc_does_not_carry_the_retired_claims() {
    let src = include_str!("../src/tunnel.rs");

    // The count. It was 1,339 and the branch's own StatusText extraction made
    // it 1,363 — a number falsified by the change that shipped it.
    for retired in ["1,339 lines", "1339 lines of pkg/tunnel"] {
        // The ledger entry and the constants' own docs quote the retired text
        // on purpose, to explain what was wrong. Those live below the first
        // `pub const`; the module doc is the part held here.
        let module_doc: String = src
            .lines()
            .take_while(|l| l.trim_start().starts_with("//!") || l.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !module_doc.contains(retired),
            "the module doc carries {retired:?} again. pkg/tunnel is not that size and will \
             not stay any size; name the work instead, and leave the dated count in the \
             ledger where a historical claim can stay true"
        );
    }

    // The attribution. `RevertProfile` restores two preference files from their
    // backups and removes them; it installs nothing. Telling an operator that
    // `revert` installs an Isolated Web App is the opposite of what it does, in
    // the text whose only job is honesty about what is missing.
    let module_doc: String = src
        .lines()
        .take_while(|l| l.trim_start().starts_with("//!") || l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let paired = module_doc.contains("RevertProfile edit")
        || module_doc.contains("and RevertProfile edit Chrome's Secure");
    assert!(
        !paired,
        "the module doc attributes both verbs' work to both functions again. RevertProfile \
         installs nothing — see pkg/tunnel/profile_install.go — and one shared sentence told \
         an operator running `tunnel revert` that the verb they just invoked installs an \
         Isolated Web App"
    );
}

/// EVERY BASE64 OFFSET THIS CORE REPORTS, AGAINST GO'S OWN ANSWERS.
///
/// `base64_decode` is `pub`, documents itself as
/// `base64.StdEncoding.DecodeString` "error offsets and all", and was pinned by
/// NOTHING: the vectors file carries no base64 rows, and the only existing check
/// reaches it through a verb and sees byte 0. Its doc table was the whole record
/// — and it said "this is the whole table" over eleven rows, not one of which
/// contained a newline, while newline support had been half-ported: the happy
/// path was fixed and the two OFFSET rules were not.
///
/// NINE OF THESE ROWS DISAGREED before the fix. The values below were MEASURED
/// with `base64.StdEncoding.DecodeString` on 2026-12-08, not derived from
/// reading Go's source, because the two offset rules are easy to state wrongly:
///
///   - an incomplete quantum reports `si - j` — the scan position minus the
///     bytes collected — so every skipped `\n` inside it MOVES the offset. The
///     port reported the quantum's start, which agrees only when nothing was
///     skipped.
///   - a non-pad where the second pad belongs reports `si - 1`, the byte BEFORE
///     the offender. The port reported the first pad, which is the same byte
///     only when nothing was skipped between them.
///
/// Review B-I2.
#[test]
fn every_base64_error_offset_is_the_one_go_reports() {
    // (input, Some(offset) for a refusal, None for a clean decode)
    let rows: &[(&str, Option<usize>)] = &[
        // No newlines: the rows the old table had.
        ("!!!!", Some(0)),
        ("a!bc", Some(1)),
        ("AAA", Some(0)),
        ("A", Some(0)),
        ("AB", Some(0)),
        ("AA=", Some(3)),
        ("AA=x", Some(2)),
        ("ab=c", Some(2)),
        ("AA==AA", Some(4)),
        ("=AAA", Some(0)),
        ("A===", Some(1)),
        ("A=AA", Some(1)),
        ("====", Some(0)),
        ("AA==", None),
        // The newline rows, which are the ones that disagreed.
        ("AA\n", Some(1)),
        ("A\n", Some(1)),
        ("AA\r", Some(1)),
        ("AAA\n", Some(1)),
        ("AA\n\n", Some(2)),
        ("A\n\nB", Some(2)),
        ("AB\n\n", Some(2)),
        ("AA\n\n\n", Some(3)),
        ("\nAAA", Some(1)),
        ("\n\nA", Some(2)),
        ("AA=\nx", Some(3)),
        ("AA=\n", Some(4)),
        ("AA=\n\n", Some(5)),
        ("AA\n=", Some(4)),
        ("A\n==", Some(2)),
        ("AA==\nAA", Some(5)),
        ("AA==\n", None),
        ("AA\nAA", None),
    ];

    for (input, want) in rows {
        let got = core_rs::tunnel::base64_decode(input);
        match (want, &got) {
            (Some(at), Err(e)) => {
                let expected = format!("illegal base64 data at input byte {at}");
                assert_eq!(
                    e, &expected,
                    "{input:?}: the offset is part of the message an operator reads and part of \
                     what a Go peer would have said. This decoder calls itself Go's, so a \
                     different byte number is a different answer to the same input"
                );
            }
            (None, Ok(_)) => {}
            (Some(at), Ok(v)) => panic!("{input:?} decoded to {v:?}; Go refuses it at byte {at}"),
            (None, Err(e)) => panic!("{input:?} was refused with {e:?}; Go decodes it"),
        }
    }
}

/// `status`'s host reads, in the reference's order and no more of them.
///
/// TWO FINDINGS IN ONE TEST, because they are one sequence.
///
/// B-M9: the port ran all three probes unconditionally where the reference
/// RETURNS the moment Chrome is absent (`pkg/tunnel/deploy.go:153`).
/// `chrome_is_running` spawns `pgrep -x chrome` or `tasklist`, so on a host
/// without Chrome a Rust peer made a process-creation event an EDR records and
/// a Go peer did not — for an answer the probe cannot change.
///
/// B-M1: `verb_order`'s `status` row said
/// `find_chrome, chrome_running, find_user_data_dir, render` and had been false
/// of the reference since the StatusText extraction: `userDataDir` is computed
/// on its own line BEFORE `IsChromeRunning()` is evaluated as StatusText's
/// second argument. The row was read by NOTHING, which is why it could drift;
/// this is its reader.
///
/// THE PROBES ARE COUNTED, NOT OBSERVED ON THE HOST. On darwin `find_chrome`
/// tries the app bundles before `$PATH`, and this development machine has
/// Google Chrome installed (measured 2026-12-08), so no environment this test
/// can build makes the real `status` answer "not found". The probes are
/// arguments for exactly that reason.
#[test]
fn status_reads_the_host_in_the_references_order_and_stops_when_chrome_is_absent() {
    use std::cell::RefCell;

    // THE ORDER COMES FROM THE FILE, so a reference that changes it fails here
    // rather than leaving this test driving a shape nobody has any more.
    let v = vectors();
    let steps: Vec<&str> = v["verb_order"]
        .as_array()
        .expect("verb_order")
        .iter()
        .find(|r| r["verb"].as_str() == Some("status"))
        .map(|r| {
            r["steps"]
                .as_array()
                .expect("steps")
                .iter()
                .filter_map(|x| x.as_str())
                .collect()
        })
        .expect("status has an order row");
    assert_eq!(
        steps,
        vec![
            "find_chrome",
            "return_early_if_absent",
            "find_user_data_dir",
            "chrome_running",
            "render",
        ],
        "the reference's order for `status` changed; this test drives the old one"
    );

    // ── Chrome absent: ONE probe, and the other two never run ───────────────
    let calls: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let out = tunnel::status_in_order_for_test(
        || {
            calls.borrow_mut().push("find_chrome");
            String::new()
        },
        || {
            calls.borrow_mut().push("find_user_data_dir");
            "/never/read".to_string()
        },
        || {
            calls.borrow_mut().push("chrome_running");
            true
        },
    );
    assert_eq!(
        *calls.borrow(),
        vec!["find_chrome"],
        "with Chrome absent the reference makes ONE host read and this core made {:?}. \
         `chrome_running` SPAWNS pgrep or tasklist: a process-creation event an EDR records, \
         that a Go peer does not make, for an answer no probe can change",
        calls.borrow()
    );
    assert_eq!(
        out, "Chrome: not found",
        "the early return must render the reference's single line, with no trailing newline"
    );

    // ── Chrome present: all three, user data BEFORE running ─────────────────
    let calls: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let out = tunnel::status_in_order_for_test(
        || {
            calls.borrow_mut().push("find_chrome");
            "/usr/bin/chromium-browser".to_string()
        },
        || {
            calls.borrow_mut().push("find_user_data_dir");
            "/root/.config/chromium".to_string()
        },
        || {
            calls.borrow_mut().push("chrome_running");
            false
        },
    );
    assert_eq!(
        *calls.borrow(),
        vec!["find_chrome", "find_user_data_dir", "chrome_running"],
        "the order is {:?}; the reference computes userDataDir on its own line BEFORE \
         IsChromeRunning() is evaluated as StatusText's second argument",
        calls.borrow()
    );
    assert_eq!(
        out,
        "Chrome: /usr/bin/chromium-browser\nChrome: not running\nUser data: /root/.config/chromium\n",
        "the three-line rendering changed"
    );
}

/// The running probe's argv, every platform, from the reference's own map.
///
/// Review B-M8: the Windows arm omitted `/NH` and ignored the exit status, and
/// nothing on either side carried the argv — so a Mac could see neither. Go
/// passes `/NH` because the header row `tasklist` prints without it is
/// locale-dependent text this check greps, and Go's `.Output()` errors on a
/// non-zero exit where Rust's `.output()` returns `Ok` with a failed status.
///
/// WINDOWS BEHAVIOUR STAYS UNVERIFIED and this test does not pretend otherwise:
/// no Windows host is reachable on this branch, so what is held is the argv and
/// the status rule, both read off `pkg/tunnel/chrome.go`. The platform is an
/// argument for the reason `persist::render_probes_for`'s doc gives.
#[test]
fn the_running_probes_argv_matches_the_reference_on_every_platform() {
    let v = vectors();
    let probe = v["constants"]["chrome_running_probe"]
        .as_object()
        .expect("chrome_running_probe is an object keyed by goos");
    assert_eq!(
        probe.len(),
        3,
        "the reference names {} platforms for this probe; three are expected",
        probe.len()
    );
    for (goos, argv) in probe {
        let want: Vec<&str> = argv
            .as_array()
            .expect("an argv array")
            .iter()
            .map(|x| x.as_str().expect("an argv word"))
            .collect();
        assert_eq!(
            tunnel::chrome_running_argv_for(goos),
            want.as_slice(),
            "the probe argv for {goos} differs from the reference. On Windows the missing word \
             is `/NH`: without it tasklist prints a locale-dependent header row that this check \
             greps, so the port read strictly more output than the reference"
        );
    }
    // AND THE STATUS RULE, which is the half an argv cannot carry — driven
    // rather than merely read, because a constant asserted against itself is a
    // guard that cannot fail.
    assert_eq!(
        v["constants"]["chrome_running_false_on_nonzero_exit"].as_bool(),
        Some(true),
        "the reference reaches this probe through exec.Command(...).Output(), which returns an \
         ERROR on a non-zero exit — so a failed probe is `false` and never a parse of its stdout"
    );
    for (goos, zero, out, want, why) in [
        (
            "windows",
            false,
            "chrome.exe  1234 Console",
            false,
            "a FAILED tasklist whose stdout still names chrome.exe: Go's .Output() errors and              answers false, and this arm used to parse it",
        ),
        (
            "windows",
            true,
            "chrome.exe  1234 Console",
            true,
            "a successful tasklist naming the image",
        ),
        (
            "windows",
            true,
            "INFO: No tasks are running which match the specified criteria.",
            false,
            "a successful tasklist with no match",
        ),
        (
            "linux",
            false,
            "",
            false,
            "pgrep exits 1 with nothing when no process matches",
        ),
        (
            "linux",
            false,
            "4711\n",
            false,
            "AND A NON-ZERO EXIT WITH OUTPUT IS STILL false off Windows: Go's rule is              `err == nil && len(out) > 0`, so the status comes first there too",
        ),
        ("linux", true, "4711\n", true, "a pid on stdout and a clean exit"),
        ("linux", true, "", false, "a clean exit with nothing is no process"),
    ] {
        assert_eq!(
            tunnel::chrome_running_verdict(goos, zero, out),
            want,
            "chrome_running_verdict({goos:?}, exited_zero={zero}, {out:?}) is not the              reference's answer. {why}"
        );
    }
}
