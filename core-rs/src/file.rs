//! The `file` stream protocol: the wire `download` and `upload` ride on.
//!
//! The contract is `core-rs/testdata/file-vectors.json`, a byte-identical copy
//! of `pkg/command/testdata/file-vectors.json`; a Go test compares the two.
//!
//! # Both commands run HERE and dial the OPERATOR
//!
//! And their headers are the opposite of their names: `download` sends `save`
//! and `upload` sends `fetch`. The names are from the operator's point of view
//! and the work is not. A port that read them as instructions would move files
//! the wrong way — and the far side would answer correctly, so the mistake would
//! look like a successful transfer of the wrong thing.
//!
//! # The header is JSON and exactly one newline
//!
//! Go writes it with `json.Encoder.Encode`, which appends exactly one `\n`, and
//! the responder discards exactly one separator byte. A sender that writes NONE
//! loses the first byte of every file; one that writes TWO adds a leading
//! `0x0a`. The reference carries a comment saying this corrupted downloads
//! before it was fixed, so it is a contract and not an implementation detail.
//!
//! # Go HTML-escapes its JSON and serde does not
//!
//! `<`, `>` and `&` become `\u003c`, `\u003e` and `\u0026`. The header is read
//! by a JSON decoder, so a plain serialiser's output still WORKS — which is
//! exactly why the difference would go unnoticed until something compared the
//! streams. [`header`] writes Go's bytes.

/// The no-PSK fallback. The real id is derived from the mesh key; see
/// [`crate::mesh::protocol_id`].
pub const STATIC_PROTOCOL_ID: &str = "/app/file/1.0.0";

pub const DOWNLOAD_USAGE: &str = "usage: download <remote_path> <local_path>";
pub const UPLOAD_USAGE: &str = "usage: upload <local_path> <remote_path>";
pub const NO_OPERATOR: &str = "could not determine operator peer ID";

/// `download`'s success line. `path` is the OPERATOR'S, which is where the file
/// landed.
pub fn download_complete(bytes: u64, path: &str) -> String {
    format!("Download complete: {bytes} bytes transferred to {path}")
}

/// `upload`'s success line. `path` is the RASCAL'S, for the same reason.
pub fn upload_complete(bytes: u64, path: &str) -> String {
    format!("Upload complete: {bytes} bytes transferred to {path}")
}

/// Encode a file header exactly as Go's `json.Encoder.Encode` does, newline
/// included.
///
/// The field order is `cmd` then `path`, because that is the struct's order and
/// Go's encoder follows it. Neither field has `omitempty`, so an empty path is
/// written rather than dropped.
pub fn header(cmd: &str, path: &str) -> Vec<u8> {
    let mut out = String::from("{\"cmd\":");
    go_json_string(&mut out, cmd);
    out.push_str(",\"path\":");
    go_json_string(&mut out, path);
    out.push('}');
    // THE ONE NEWLINE. See the module docs: none loses a byte, two add one.
    out.push('\n');
    out.into_bytes()
}

/// Append `s` as a JSON string with Go's escaping, HTML escaping included.
///
/// Go's `encodeState.string` escapes the backslash and the quote, every control
/// character below 0x20 — with short forms for `\n`, `\r` and `\t` and
/// `\u00XX` for the rest — and, because `SetEscapeHTML` defaults to true, the
/// three characters `<`, `>` and `&`. It also escapes U+2028 and U+2029, which
/// are line terminators in JavaScript and would break a JSONP consumer.
/// Everything else, including all other non-ASCII, is emitted as UTF-8.
fn go_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Read a `fetch` responder's first line.
///
/// THE RULES ARE LOOSER THAN THEY LOOK, and all three places where that matters
/// are the reference's:
///
/// - the OK token is compared case-INSENSITIVELY;
/// - a missing size is not an error, and the size is ADVISORY anyway, because
///   the body ends when the stream does;
/// - the ERROR check is a PREFIX test, and ANYTHING THAT IS NOT `ERROR...` IS
///   TREATED AS SUCCESS.
///
/// That last one is recorded rather than tightened: a stricter implementation
/// would refuse a transfer the reference completes.
pub fn fetch_verdict(line: &str) -> (bool, i64) {
    let line = line.trim();
    if line.starts_with("ERROR") {
        return (false, 0);
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("OK") {
        if let Ok(n) = parts[1].parse::<i64>() {
            return (true, n);
        }
    }
    (true, 0)
}

/// Strip the one separator byte from the bytes that follow a JSON header.
///
/// THE RESPONDER'S SIDE OF THE RULE. This core is the initiator for both
/// commands and never runs it in anger — it is here because it is the other
/// half of the contract [`header`] must satisfy, and because a test that pins
/// both halves is what makes "exactly one newline" mean something rather than
/// being a sentence in a comment.
///
/// Exactly ONE byte is examined: if it is `\n` it is dropped, and otherwise it
/// is kept, so a sender that emitted no separator loses nothing. A file whose
/// content legitimately begins with a newline therefore survives — the
/// separator is stripped and the content's newline is the next byte.
pub fn save_body(after_json: &[u8]) -> &[u8] {
    match after_json.first() {
        Some(b'\n') => &after_json[1..],
        _ => after_json,
    }
}

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `download`: our bytes go out and the operator saves them. Header: `save`.
    Send,
    /// `upload`: the operator's bytes come in and we save them. Header: `fetch`.
    Receive,
}

impl Direction {
    /// The header command this direction sends.
    ///
    /// THE OPPOSITE OF THE COMMAND'S NAME, which is the whole trap.
    pub fn header_cmd(self) -> &'static str {
        match self {
            Direction::Send => "save",
            Direction::Receive => "fetch",
        }
    }
}

/// What a file command resolved to, before any network.
///
/// IT EXISTS TO BE TESTABLE. Which path goes in the header and which is read or
/// written here is the one thing a port gets backwards, and it is invisible
/// without a peer on the other end — so the decision is a value, and the tests
/// check the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub direction: Direction,
    pub to: libp2p::PeerId,
    /// The path in the header: the file's place on the OPERATOR'S host.
    pub peer_path: String,
    /// The path on THIS host.
    pub own_path: std::path::PathBuf,
}

/// Resolve `download <remote_path> <local_path>`.
///
/// `remote_path` is read HERE and `local_path` is where the operator saves it,
/// so the header carries `local_path` — the operator's own.
///
/// `remote_path` GOES THROUGH `resolve_path`, which it did not before. Go does
/// `remotePath := ResolvePath(ctx, parts[0])` (pkg/command/download.go:33), so
/// after a `cd /opt/app` an operator typing `download config.yml …` means the
/// file in THAT directory. Without it the process directory was read instead:
/// an error if nothing is there, and THE WRONG FILE EXFILTRATED if something
/// is. commands.rs warns about exactly this hazard and says the integration
/// tests check every command that takes a path — `download` was the one they
/// missed.
///
/// `plan_upload` IS LEFT ALONE deliberately: Go's upload.go:35 is a bare
/// `remotePath := parts[1]` with no resolution either, so the Rust side is
/// parity there and "fixing" it would be the divergence.
pub fn plan_download(session: &str, args: &str) -> Result<Plan, String> {
    let parts: Vec<&str> = args.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(DOWNLOAD_USAGE.to_string());
    }
    Ok(Plan {
        direction: Direction::Send,
        to: operator_peer(session)?,
        peer_path: parts[1].to_string(),
        own_path: crate::commands::resolve_path(session, parts[0]),
    })
}

/// Resolve `upload <local_path> <remote_path>`.
///
/// THE ARGUMENTS ARE IN THE OPPOSITE ORDER to download's: `local_path` is the
/// operator's and goes in the header, `remote_path` is ours.
pub fn plan_upload(session: &str, args: &str) -> Result<Plan, String> {
    let parts: Vec<&str> = args.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(UPLOAD_USAGE.to_string());
    }
    Ok(Plan {
        direction: Direction::Receive,
        to: operator_peer(session)?,
        peer_path: parts[0].to_string(),
        own_path: std::path::PathBuf::from(parts[1]),
    })
}

/// `download <remote_path> <local_path>`.
///
/// `session` is the peer that sent the command, which is the operator this
/// dials. For a local caller there is no peer and the answer says so, exactly
/// as the reference does when its context carries no `source_peer`.
pub fn download(session: &str, args: &str) -> Result<String, String> {
    let plan = plan_download(session, args)?;
    let copied = crate::file_service::run(&plan)?;
    Ok(success_line(&plan, copied))
}

/// `upload <local_path> <remote_path>`.
pub fn upload(session: &str, args: &str) -> Result<String, String> {
    let plan = plan_upload(session, args)?;
    let copied = crate::file_service::run(&plan)?;
    Ok(success_line(&plan, copied))
}

/// The line an operator reads when a transfer finished.
///
/// A FUNCTION OF THE PLAN, not something each command formats for itself. Both
/// lines name WHERE THE FILE LANDED, which is the operator's host for a
/// download and this one for an upload — so they look inconsistent and are not.
/// Pulled out because the alternative was a branch inside `upload` that no test
/// could reach: a transfer needs a transport, and a test binary has none.
pub fn success_line(plan: &Plan, copied: u64) -> String {
    match plan.direction {
        Direction::Send => download_complete(copied, &plan.peer_path),
        Direction::Receive => upload_complete(copied, &plan.own_path.to_string_lossy()),
    }
}

/// The operator to dial, from the session a command arrived under.
///
/// `LOCAL_SESSION` is not a peer id, and neither is anything else that does not
/// parse — both answer with the reference's own sentence rather than a parse
/// error, because the operator's problem is the same either way: this command
/// has nobody to talk to.
fn operator_peer(session: &str) -> Result<libp2p::PeerId, String> {
    if session == crate::commands::LOCAL_SESSION || session.is_empty() {
        return Err(NO_OPERATOR.to_string());
    }
    session.parse().map_err(|_| NO_OPERATOR.to_string())
}
