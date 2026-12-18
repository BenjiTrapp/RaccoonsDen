// The `file` stream protocol, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/file-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/file-vectors.json`; a Go test compares the two.
//
// WHY THE HEADER BYTES ARE COMPARED AND NOT JUST THE DECODED FIELDS: Go
// HTML-escapes its JSON and serde does not, so a plain serialiser produces
// different BYTES for the same path — and the header is read by a JSON decoder,
// so it still works. The difference would go unnoticed until something compared
// the streams, which is what this file does.

use std::fs;

use core_rs::{file, mesh};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/file-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/file-vectors.json \
             core-rs/testdata/file-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_protocol_ids_match_the_reference() {
    let v = vectors();
    assert_eq!(
        v["constants"]["static_protocol_id"].as_str().unwrap(),
        file::STATIC_PROTOCOL_ID
    );
    for row in v["protocol_ids"].as_array().expect("protocol_ids") {
        let psk = row["psk"].as_str().unwrap();
        let want = row["id"].as_str().unwrap();
        let got = mesh::protocol_id(psk, "file").expect("the file label exists");
        assert_eq!(
            got,
            want,
            "the file protocol id for psk {psk:?} differs from Go's. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE DIRECTION, asserted from the file because the names mislead: `download`
// sends `save` and `upload` sends `fetch`.
#[test]
fn each_command_sends_the_header_the_reference_says_it_does() {
    let v = vectors();
    let map = &v["constants"]["commands"];
    assert_eq!(
        map["download"].as_str().unwrap(),
        "save",
        "`download` must tell the operator to SAVE: the rascal reads the file and the operator \
         keeps it. A port that sent `fetch` would receive the operator's own file instead"
    );
    assert_eq!(
        map["upload"].as_str().unwrap(),
        "fetch",
        "`upload` must tell the operator to FETCH: the operator reads its file and the rascal \
         keeps it"
    );
    // And the prose rows agree, so a future edit cannot leave the two halves of
    // the file disagreeing.
    for row in v["flows"].as_array().expect("flows") {
        let cmd = row["command"].as_str().unwrap();
        assert_eq!(
            row["header_cmd"].as_str().unwrap(),
            map[cmd].as_str().unwrap(),
            "flows/{cmd} disagrees with constants.commands"
        );
        assert_eq!(
            row["runs_on"].as_str().unwrap(),
            "the rascal",
            "flows/{cmd}: both commands run on the rascal"
        );
        assert_eq!(
            row["dials"].as_str().unwrap(),
            "the operator",
            "flows/{cmd}: both commands dial the operator"
        );
    }
}

#[test]
fn every_header_is_encoded_byte_for_byte_as_go_does() {
    let v = vectors();
    let rows = v["headers"].as_array().expect("headers");
    assert_eq!(
        rows.len(),
        9,
        "{} header vectors; the file emits 9",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let got = file::header(row["cmd"].as_str().unwrap(), row["path"].as_str().unwrap());
        assert_eq!(
            to_hex(&got),
            row["wire_hex"].as_str().unwrap(),
            "headers/{name}:\n  got  {:?}\n  want {:?}\n  {}",
            String::from_utf8_lossy(&got),
            row["wire_text"].as_str().unwrap(),
            row["why"].as_str().unwrap_or("")
        );
        // EXACTLY ONE NEWLINE, and it is the last byte. The separator rule
        // depends on both halves of that.
        assert_eq!(
            got.iter().filter(|b| **b == b'\n').count(),
            1,
            "headers/{name}: the header carries more than one newline, so the responder's \
             single-byte discard would leave one in the file"
        );
        assert_eq!(
            *got.last().expect("a non-empty header"),
            b'\n',
            "headers/{name}: the header does not END with the separator"
        );
    }
}

#[test]
fn the_html_escaping_is_gos_and_not_serdes() {
    // Stated on its own, because this is the difference that still DECODES: a
    // plain serialiser writes the same meaning in different bytes, and nothing
    // notices until the streams are compared.
    let got = String::from_utf8(file::header("save", "/tmp/a<b>c&d")).expect("utf-8");
    assert!(
        got.contains("\\u003c") && got.contains("\\u003e") && got.contains("\\u0026"),
        "the header {got:?} does not HTML-escape; Go's encoder does by default"
    );
    assert!(
        !got.contains('<') && !got.contains('>') && !got.contains('&'),
        "the header {got:?} still carries a raw HTML character"
    );
    // And non-ASCII is NOT escaped — Go emits UTF-8 for anything outside its
    // HTML set, so a port that escaped everything would also diverge.
    let utf8 = String::from_utf8(file::header("save", "/tmp/Übergabe.txt")).expect("utf-8");
    assert!(
        utf8.contains('Ü'),
        "the header {utf8:?} escaped a non-ASCII character Go emits raw"
    );
}

#[test]
fn every_fetch_response_is_read_the_way_the_reference_reads_it() {
    let v = vectors();
    let rows = v["fetch_responses"].as_array().expect("fetch_responses");
    assert_eq!(
        rows.len(),
        7,
        "{} fetch-response vectors; the file emits 7",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let (ok, size) = file::fetch_verdict(row["line"].as_str().unwrap());
        assert_eq!(
            ok,
            row["ok"].as_bool().unwrap(),
            "fetch_responses/{name}: wrong verdict. {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            size,
            row["size"].as_i64().unwrap(),
            "fetch_responses/{name}: wrong size. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_save_body_keeps_exactly_what_the_reference_keeps() {
    let v = vectors();
    let rows = v["save_bodies"].as_array().expect("save_bodies");
    assert_eq!(
        rows.len(),
        6,
        "{} save-body vectors; the file emits 6",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let after = hex_to_bytes(row["after_json_hex"].as_str().unwrap_or(""));
        assert_eq!(
            to_hex(file::save_body(&after)),
            row["saved_hex"].as_str().unwrap(),
            "save_bodies/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE TWO HALVES TOGETHER, which is what makes "exactly one newline" mean
// something: a header written by this core, followed by a body, must leave the
// body intact after the responder's single-byte discard.
#[test]
fn a_header_this_core_writes_leaves_the_body_intact() {
    for body in [
        &b"hello"[..],
        &b"\nleading newline"[..],
        &b""[..],
        &[0x00, 0xFF, 0x0A][..],
    ] {
        let hdr = file::header("save", "/tmp/x");
        // The responder consumes the JSON object and is left with everything
        // from the separator onwards.
        let after_object = &hdr[hdr.iter().position(|b| *b == b'\n').expect("a separator")..];
        let stream: Vec<u8> = after_object.iter().chain(body.iter()).copied().collect();
        assert_eq!(
            file::save_body(&stream),
            body,
            "a {}-byte body did not survive this core's own header",
            body.len()
        );
    }
}

#[test]
fn the_operator_facing_strings_match_the_reference() {
    let v = vectors();
    let by_name: std::collections::HashMap<&str, &str> = v["replies"]
        .as_array()
        .expect("replies")
        .iter()
        .map(|r| (r["name"].as_str().unwrap(), r["text"].as_str().unwrap()))
        .collect();

    assert_eq!(by_name["download-usage"], file::DOWNLOAD_USAGE);
    assert_eq!(by_name["upload-usage"], file::UPLOAD_USAGE);
    assert_eq!(by_name["no-operator"], file::NO_OPERATOR);
    assert_eq!(
        by_name["download-complete"],
        file::download_complete(4096, "/tmp/loot.bin")
    );
    assert_eq!(
        by_name["upload-complete"],
        file::upload_complete(4096, "/tmp/payload.exe")
    );
    // THE TWO USAGE LINES ARE IN OPPOSITE ORDERS, which is the mistake an
    // operator makes and the one a port would "tidy".
    assert!(
        file::DOWNLOAD_USAGE.find("<remote_path>").unwrap()
            < file::DOWNLOAD_USAGE.find("<local_path>").unwrap(),
        "download takes the REMOTE path first"
    );
    assert!(
        file::UPLOAD_USAGE.find("<local_path>").unwrap()
            < file::UPLOAD_USAGE.find("<remote_path>").unwrap(),
        "upload takes the LOCAL path first"
    );
}

// ── The commands, resolved but not performed ─────────────────────────────────
//
// WHICH PATH GOES IN THE HEADER is the one thing a port gets backwards, and it
// is invisible without a peer on the other end — the far side answers correctly
// either way and the transfer looks successful. So the decision is a value
// (`file::Plan`) and these tests check the value.

use core_rs::file::{Direction, Plan};

const OPERATOR: &str = "12D3KooWKHCaD8nzg5KnH4fqifj2uGDuVRwZmCRPJFR98BssZJBp";

#[test]
fn download_reads_here_and_has_the_operator_save_there() {
    let plan = file::plan_download(OPERATOR, "/var/loot.bin /tmp/keep.bin").expect("a legal line");
    assert_eq!(
        plan,
        Plan {
            direction: Direction::Send,
            to: OPERATOR.parse().unwrap(),
            // THE OPERATOR'S path, which is what the header carries.
            peer_path: "/tmp/keep.bin".into(),
            // OURS, which is the file that is read.
            own_path: "/var/loot.bin".into(),
        },
        "download must read its FIRST argument here and send its SECOND as the header's path"
    );
    assert_eq!(plan.direction.header_cmd(), "save");
}

#[test]
fn upload_has_the_operator_read_there_and_saves_here() {
    let plan = file::plan_upload(OPERATOR, "/tmp/payload.exe /var/x.exe").expect("a legal line");
    assert_eq!(
        plan,
        Plan {
            direction: Direction::Receive,
            to: OPERATOR.parse().unwrap(),
            // THE OPERATOR'S path — and it is the FIRST argument here, the
            // opposite of download's.
            peer_path: "/tmp/payload.exe".into(),
            own_path: "/var/x.exe".into(),
        },
        "upload must send its FIRST argument as the header's path and write its SECOND here"
    );
    assert_eq!(plan.direction.header_cmd(), "fetch");
}

#[test]
fn the_two_commands_use_their_arguments_in_opposite_orders() {
    // Stated as its own claim, because it is the mistake an operator makes AND
    // the one a port would "tidy" into consistency.
    //
    // ABSOLUTE ARGUMENTS, so this test stays about the ORDER. It used to pass
    // bare names and assert `own_path == "FIRST"`, which also happened to assert
    // that download does not resolve its remote path — and that was the defect,
    // not a property. An absolute path resolves to itself, so the ordering claim
    // survives the fix untouched.
    let d = file::plan_download(OPERATOR, "/FIRST /SECOND").expect("legal");
    let u = file::plan_upload(OPERATOR, "/FIRST /SECOND").expect("legal");
    assert_eq!(
        d.own_path.to_string_lossy(),
        "/FIRST",
        "download reads its first argument"
    );
    assert_eq!(
        d.peer_path, "/SECOND",
        "and names its second to the operator"
    );
    assert_eq!(
        u.peer_path, "/FIRST",
        "upload names its FIRST to the operator"
    );
    assert_eq!(
        u.own_path.to_string_lossy(),
        "/SECOND",
        "and writes its second here"
    );
}

#[test]
fn a_missing_argument_is_the_usage_line() {
    for (args, want) in [
        ("", file::DOWNLOAD_USAGE),
        ("/only/one", file::DOWNLOAD_USAGE),
    ] {
        assert_eq!(
            file::plan_download(OPERATOR, args).expect_err("too few arguments"),
            want
        );
    }
    for args in ["", "/only/one"] {
        assert_eq!(
            file::plan_upload(OPERATOR, args).expect_err("too few arguments"),
            file::UPLOAD_USAGE
        );
    }
}

#[test]
fn a_session_that_is_not_a_peer_has_nobody_to_dial() {
    // THREE WAYS TO HAVE NO OPERATOR, and all three answer with the
    // reference's own sentence rather than a parse error: the operator's
    // problem is the same in each case.
    for session in ["local", "", "not-a-peer-id"] {
        assert_eq!(
            file::plan_download(session, "/a /b").expect_err("no operator"),
            file::NO_OPERATOR,
            "session {session:?} must not resolve to a peer"
        );
        assert_eq!(
            file::plan_upload(session, "/a /b").expect_err("no operator"),
            file::NO_OPERATOR
        );
    }
}

#[test]
fn the_usage_line_is_checked_before_the_operator() {
    // A command with BOTH faults reports the arguments, because that is the one
    // the operator can fix by typing. Go's order is the same: the argument
    // count is checked before the context is consulted.
    assert_eq!(
        file::plan_download("local", "").expect_err("both faults"),
        file::DOWNLOAD_USAGE,
        "a local caller with no arguments must be told about the arguments"
    );
}

#[test]
fn a_core_with_no_node_says_so_instead_of_failing_a_transfer() {
    // In this test binary no transport is installed, which is also true of any
    // build that has no node. The answer must name THAT rather than report a
    // transfer that failed — the operator's next step is different.
    assert!(
        !core_rs::file_service::available(),
        "a test binary must not have a transport installed; one of these tests installed one \
         and the others can no longer check this"
    );
    let e = file::download(OPERATOR, "/a /b").expect_err("no transport");
    assert_eq!(e, core_rs::file_service::NO_TRANSPORT);
    let e = file::upload(OPERATOR, "/a /b").expect_err("no transport");
    assert_eq!(e, core_rs::file_service::NO_TRANSPORT);
}

#[test]
fn the_success_lines_name_the_path_the_file_landed_at() {
    // Both lines name WHERE THE FILE LANDED — the operator's host for a
    // download and this one for an upload — which is why they look
    // inconsistent and are not. Checked through success_line rather than the
    // two formatters, because the CHOICE is the thing a port gets wrong and it
    // used to live in a branch no test could reach.
    let d = file::plan_download(OPERATOR, "/var/loot.bin /tmp/keep.bin").expect("legal");
    assert_eq!(
        file::success_line(&d, 7),
        "Download complete: 7 bytes transferred to /tmp/keep.bin",
        "download's line must name the OPERATOR'S path: that is where the file is now"
    );

    let u = file::plan_upload(OPERATOR, "/tmp/payload.exe /var/x.exe").expect("legal");
    assert_eq!(
        file::success_line(&u, 7),
        "Upload complete: 7 bytes transferred to /var/x.exe",
        "upload's line must name THIS host's path, for the same reason"
    );
}

/// `download` resolves its remote path against the SESSION's directory.
///
/// THE DEFECT THIS PINS: `plan_download` built `own_path` with
/// `PathBuf::from(parts[0])`, so after `cd /opt/app` an operator typing
/// `download config.yml /loot/config.yml` read `config.yml` from the PROCESS
/// directory — an error if nothing is there, and THE WRONG FILE EXFILTRATED if
/// something is. Go does `remotePath := ResolvePath(ctx, parts[0])`
/// (pkg/command/download.go:33).
///
/// commands.rs states the hazard in as many words and says the integration
/// tests check every command that takes a path; ls, hash, peek, mkdir and lsjson
/// were covered and `download` was not, because every case in this file used an
/// absolute path.
#[test]
fn download_resolves_its_remote_path_against_the_session_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session = OPERATOR;
    core_rs::commands::set_session_cwd(session, dir.path().to_path_buf());

    let plan = core_rs::file::plan_download(session, "config.yml /loot/config.yml")
        .expect("a two-argument download should plan");

    assert_eq!(
        plan.own_path,
        dir.path().join("config.yml"),
        "the remote path was not resolved against the session's directory, so this reads \
         the process directory and can exfiltrate a different file of the same name"
    );
}

/// `upload` does NOT resolve, and that is parity rather than an oversight.
///
/// Go's upload.go:35 is a bare `remotePath := parts[1]`. Resolving it here would
/// make the two implementations disagree about where an uploaded file lands,
/// which is worse than the asymmetry.
#[test]
fn upload_leaves_its_remote_path_unresolved_as_the_reference_does() {
    // IT SETS NO SESSION DIRECTORY, deliberately. The session cwd is PROCESS
    // state keyed by peer id, and the tests in this binary run in parallel
    // against the same OPERATOR constant — two of them setting it is a race, and
    // it showed up exactly that way: this pair passed under `--test file` and
    // failed in the full `cargo test`. Nothing here needs a directory, because
    // the claim is that upload does not resolve AT ALL: whatever the cwd is,
    // `payload.bin` must come back unchanged.
    let plan = core_rs::file::plan_upload(OPERATOR, "/loot/x.bin payload.bin")
        .expect("a two-argument upload should plan");

    assert_eq!(
        plan.own_path,
        std::path::PathBuf::from("payload.bin"),
        "upload's remote path was resolved; the reference does not resolve it, and a port \
         that does puts the file somewhere the Go side would not"
    );
}
