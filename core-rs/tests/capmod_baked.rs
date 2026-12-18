// The baked table: the group-to-verdict table an implant carries, and what it
// refuses to act on.
//
// An implant USES this table to decide what it may fetch, so the reader is
// strict: a malformed or ambiguous table is an error, never a best effort. The
// alternative is an implant that fetches a module for a group whose entry it
// half understood.
//
// WHY THE EMITTER IS NOT HERE. Each vector also carries an `emit` half — a list
// of group names and a signer KID that the BUILDER turns into the table text,
// sorting and de-duplicating so two builds of one profile bake identical bytes.
// Emitting requires the plan manifest, which knows each group's verdict, and
// that lives in the Go builder (`pkg/capmod/plan`): the Rust core is the
// implant, and it reads the table its builder stamped into the image. Porting
// the manifest would put a second copy of the verdicts in the tree, and two
// copies of a verdict table is exactly how an implant ends up believing a group
// is deliverable when the builder decided it was not.

use std::fs;

use core_rs::capmod::{self, BakedError, Class, Verdict};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/capmod-vectors.json");
    serde_json::from_str(&fs::read_to_string(p).expect("the vectors file")).expect("valid JSON")
}

#[test]
fn the_verdicts_and_classes_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];

    let file_verdicts: Vec<&str> = c["verdicts"]
        .as_array()
        .expect("verdicts")
        .iter()
        .map(|v| v.as_str().expect("a verdict"))
        .collect();
    let crate_verdicts: Vec<&str> = Verdict::ALL.iter().map(|v| v.token()).collect();
    assert_eq!(
        crate_verdicts, file_verdicts,
        "the verdicts this crate knows differ from the file's. An unknown verdict makes the whole \
         table invalid, so a missing one disables every capability in the build"
    );

    // The class NUMBERS, not their names: a baked table carries the number, and
    // two implementations that disagree would misread every entry.
    assert_eq!(c["class_none"].as_i64(), Some(Class::None.number()));
    assert_eq!(c["class_i"].as_i64(), Some(Class::I.number()));
    assert_eq!(c["class_ii"].as_i64(), Some(Class::II.number()));
}

#[test]
fn every_baked_vector_parses_or_is_refused_exactly_as_the_file_says() {
    let vf = vectors();
    let bs = vf["baked"].as_array().expect("baked is an array");
    assert_eq!(
        bs.len(),
        12,
        "the file carries {} baked vectors; Go emits 12",
        bs.len()
    );

    // THE ONE ROW THIS SIDE DELIBERATELY DOES NOT SATISFY, named here rather
    // than skipped quietly. Review A-M3: Go's ParseBakedForm has NO class check
    // — measured 2026-12-08, class 3, 7 and 255 all parse and a mixed table
    // keeps both groups — while `Class` here is an enum that cannot hold a
    // fourth value, so the WHOLE table is refused. The direction is the right
    // one ("an implant must not run code it cannot classify"); the POLARITY
    // differs, and a Go rascal would lose one group where this core loses the
    // module plane.
    //
    // NOT CHANGED TODAY, and the reason is a ruling rather than an oversight:
    // nothing in src/main.rs reads `module_table_b64`, so no Rust core parses a
    // baked table in production and nobody can be hurt by this yet. What a
    // dropped group means to everything downstream is the decision of the slice
    // that WIRES capmod, and taking it here would mean taking it in a hurry.
    //
    // THE DIVERGENCE IS ASSERTED, NOT ASSUMED: the row must be valid on the Go
    // side and refused here. If Go is ever changed to check the class, the
    // first assertion fails and this exception has to go — a stale "the two
    // sides disagree here" sends someone hunting an interop bug that is gone.
    const CLASS_DIVERGENCE_ROW: &str = "class-outside-the-three-is-accepted-here";
    {
        let row = bs
            .iter()
            .find(|b| b["name"].as_str() == Some(CLASS_DIVERGENCE_ROW))
            .unwrap_or_else(|| {
                panic!(
                    "the file no longer carries the {CLASS_DIVERGENCE_ROW:?} row. It is the only \
                     record that the two implementations disagree about an unknown class; \
                     without it this exception forgives a row nobody declared"
                )
            });
        assert_eq!(
            row["valid"].as_bool(),
            Some(true),
            "{CLASS_DIVERGENCE_ROW}: the reference now REFUSES an unknown class too, so the two \
             sides agree and this exception is false. Delete it and let the row be replayed"
        );
        let input = row["input"].as_str().expect("input");
        let err = capmod::parse_baked_table(input.as_bytes()).expect_err(
            "this core now ACCEPTS an unknown class, so it agrees with the reference and this \
             exception is stale",
        );
        assert!(
            matches!(err, BakedError::MalformedJson(_)),
            "the refusal is {err:?}; the class check reports a malformed table"
        );
    }

    let mut valid = 0;
    let mut refused = 0;
    for b in bs {
        let name = b["name"].as_str().expect("name");
        if name == CLASS_DIVERGENCE_ROW {
            continue; // asserted above, in both directions
        }
        let input = b["input"].as_str().expect("input");
        let want_valid = b["valid"].as_bool().expect("valid");

        match capmod::parse_baked_table(input.as_bytes()) {
            Err(e) => {
                assert!(
                    !want_valid,
                    "{name}: the file says this table is valid and this side refused it as {e:?}. \
                     An implant that cannot read its own table has no capabilities at all"
                );
                let token = match e {
                    BakedError::MalformedJson(_) => "malformed-json",
                    BakedError::NoGroup => "no-group",
                    BakedError::UnknownVerdict { .. } => "unknown-verdict",
                    BakedError::NoModule { .. } => "no-module",
                    BakedError::DuplicateGroup { .. } => "duplicate-group",
                };
                assert_eq!(
                    token,
                    b["error"].as_str().expect("error"),
                    "{name}: refused for the wrong reason. The operator reads this to fix their \
                     profile, and 'unknown verdict' and 'names no module' are different mistakes"
                );
                refused += 1;
            }
            Ok(table) => {
                assert!(
                    want_valid,
                    "{name}: the file says this table is INVALID and this side accepted it. An \
                     implant acting on a table the contract rejects may fetch a module for a \
                     group nobody approved"
                );
                let want_rows = b["table"].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
                assert_eq!(
                    table.len(),
                    want_rows.len(),
                    "{name}: parsed {} groups, the file says {}",
                    table.len(),
                    want_rows.len()
                );
                for w in want_rows {
                    let group = w["group"].as_str().expect("group");
                    let got = table
                        .get(group)
                        .unwrap_or_else(|| panic!("{name}: group {group:?} is missing"));
                    assert_eq!(
                        got.verdict.token(),
                        w["verdict"].as_str().expect("verdict"),
                        "{name}: group {group:?} has the wrong verdict"
                    );
                    assert_eq!(
                        got.class.number(),
                        w["class"].as_i64().expect("class"),
                        "{name}: group {group:?} has the wrong class"
                    );
                    assert_eq!(
                        got.module_id,
                        w["module_id"].as_str().unwrap_or(""),
                        "{name}: group {group:?} names the wrong module"
                    );
                    assert_eq!(
                        got.signer_kid,
                        w["signer_kid"].as_str().unwrap_or(""),
                        "{name}: group {group:?} pins the wrong signer. The pin decides which \
                         operator's signature may deliver this group"
                    );
                }
                valid += 1;
            }
        }
    }
    assert!(
        valid >= 4 && refused >= 6,
        "{valid} valid and {refused} refused; a strict reader tested only on good input is not \
         tested at all"
    );
}

#[test]
fn operator_prose_in_a_table_is_dropped_rather_than_carried() {
    // `reason` and `commands` belong to the builder's plan, not to the implant.
    // The file has a vector for it, and the reason is worth stating: an implant
    // that carried the operator's prose would hand it to whoever recovered the
    // binary, and `reason` is written for a human deciding what to deploy.
    let vf = vectors();
    let v = vf["baked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["name"].as_str() == Some("unknown-fields-are-dropped"))
        .expect("the unknown-fields vector");
    let table = capmod::parse_baked_table(v["input"].as_str().unwrap().as_bytes())
        .expect("the table is valid");
    let entry = table.get("media").expect("the media group");

    // Nothing in the parsed entry may contain the prose from the input.
    let rendered = format!("{entry:?}");
    for prose in ["operator prose", "screen"] {
        assert!(
            !rendered.contains(prose),
            "the parsed entry carries {prose:?} from the input's extra fields: {rendered}"
        );
    }
}

#[test]
fn an_empty_table_is_valid_and_means_no_capability_group_at_all() {
    // Distinct from a malformed one: a profile that bakes nothing is a real
    // build, and treating it as an error would make the narrowest profile the
    // one that cannot start.
    let table = capmod::parse_baked_table(b"[]").expect("an empty table is valid");
    assert!(table.is_empty());
    assert!(
        capmod::parse_baked_table(b"").is_err(),
        "an EMPTY INPUT is not an empty table: it is a stamp that did not happen, and a build \
         with no table must not be read as a build with no groups"
    );
}

#[test]
fn a_deliverable_group_without_a_module_id_invalidates_the_whole_table() {
    // Not just that entry: the reader is all-or-nothing on purpose. A table
    // half-applied would leave an implant with a set of capabilities neither
    // the operator nor the builder chose.
    let input = r#"[{"group":"media","verdict":"baked-only","class":0},
                    {"group":"recon","verdict":"deliverable","class":2}]"#;
    match capmod::parse_baked_table(input.as_bytes()) {
        Err(BakedError::NoModule { group }) => assert_eq!(group, "recon"),
        other => panic!(
            "a deliverable group naming no module gave {other:?}; the media entry beside it must \
             not survive either"
        ),
    }
}
