//! The binary wire encoding: a mesh message, as it travels inside the
//! envelope.
//!
//! ```text
//! version(1) type(1) flags(1) timestamp(8, big-endian) ttl(1)
//! source   : u16 length + bytes
//! target   : u16 length + bytes
//! id       : u16 length + bytes
//! cmd_id   : u16 length + bytes   -- only when flags & 0x02
//! payload  : u32 length + bytes   -- FOUR bytes, not two
//! signature: u16 length + bytes   -- only when flags & 0x01
//! visited  : u8 count, then that many u16 length + bytes
//! ```
//!
//! # The two traps
//!
//! **The payload's length is four bytes and every other field's is two.** A port
//! that used two everywhere works perfectly until a payload passes 64 KiB —
//! which is a file transfer, not an edge case. `wire-vectors.json` carries a
//! payload of 65543 bytes for exactly this reason.
//!
//! **A flag bit's absence shifts every following field.** `cmd_id` and
//! `signature` are present only when their bit is set, so a port that always
//! read them would mis-parse every unsigned message — and most messages are
//! unsigned, because only commands are signed.
//!
//! # What this module does not decide
//!
//! The envelope around these bytes ([`crate::envelope`]), the signature over the
//! message's FIELDS rather than over these bytes
//! ([`crate::command_verify`]), and what `ttl` and `visited` mean to a router.
//! This is the codec.

use crate::command_verify;

/// The first byte of every encoded message.
pub const VERSION_BYTE: u8 = 1;

/// version, type, flags, 8-byte timestamp, ttl.
pub const FIXED_HEADER_BYTES: usize = 12;

/// A signature is present.
pub const FLAG_SIGNATURE: u8 = 0x01;

/// A `cmd_id` is present.
pub const FLAG_CMD_ID: u8 = 0x02;

/// The most visited entries the one-byte count can carry.
pub const MAX_VISITED: usize = 255;

/// A mesh message.
///
/// `payload` is BYTES. A command's output can carry a NUL, a tab, invalid UTF-8
/// from a host's `ps`, or the middle of a file, and a port that round-tripped it
/// through a string type would corrupt exactly the cases an operator notices
/// last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub msg_type: String,
    pub id: String,
    /// The command this is a response to. Empty when there is none.
    pub cmd_id: String,
    pub source: String,
    pub target: String,
    pub payload: Vec<u8>,
    pub timestamp: i64,
    pub ttl: u8,
    pub visited: Vec<String>,
    /// Base64, as Go carries it. Empty when unsigned.
    pub signature: String,
}

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The buffer ended inside the header or inside a field, or a declared
    /// length reaches past its end.
    ///
    /// A declared length is untrusted input and is never clamped to what is
    /// left: clamping would hand the caller a field the sender never sent — a
    /// truncated peer id, a payload missing its tail — with nothing saying so.
    ShortRead,
    /// A version byte this build does not speak. Checked before anything else
    /// is parsed, so a future format is refused rather than mis-read.
    UnsupportedVersion(u8),
    /// More visited entries than the one-byte count can carry. Refused rather
    /// than truncated: a visited list missing entries is a routing loop waiting
    /// to happen.
    TooManyVisited(usize),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::ShortRead => write!(f, "wire: short read"),
            WireError::UnsupportedVersion(v) => write!(f, "wire: unsupported version {v}"),
            WireError::TooManyVisited(n) => write!(f, "wire: too many visited nodes ({n})"),
        }
    }
}

impl std::error::Error for WireError {}

/// The wire byte for a message type.
///
/// A NUMBER, not the type's letter: `"c"` and `"r"` never appear on the wire. A
/// port that wrote the letter would emit 0x63, which Go reads as a command —
/// silently.
pub fn type_to_byte(msg_type: &str) -> u8 {
    match msg_type {
        "c" => 0,
        "r" => 1,
        "p" => 2,
        "q" => 3,
        "t" => 4,
        "u" => 5,
        "k" => 6,
        _ => 0xFF,
    }
}

/// The message type a wire byte means.
///
/// An UNKNOWN byte reads as a command, which is what Go's `wireToMsgType` does
/// in its default arm. Not obviously right — and reproduced deliberately,
/// because the two implementations have to agree even about a message neither
/// understands.
pub fn byte_to_type(b: u8) -> &'static str {
    match b {
        1 => "r",
        2 => "p",
        3 => "q",
        4 => "t",
        5 => "u",
        6 => "k",
        _ => "c",
    }
}

/// Encode a message.
pub fn marshal(m: &Message) -> Result<Vec<u8>, WireError> {
    if m.visited.len() > MAX_VISITED {
        return Err(WireError::TooManyVisited(m.visited.len()));
    }

    let mut flags = 0u8;
    if !m.signature.is_empty() {
        flags |= FLAG_SIGNATURE;
    }
    if !m.cmd_id.is_empty() {
        flags |= FLAG_CMD_ID;
    }

    let mut out = Vec::with_capacity(FIXED_HEADER_BYTES + 64 + m.payload.len());
    out.push(VERSION_BYTE);
    out.push(type_to_byte(&m.msg_type));
    out.push(flags);
    out.extend_from_slice(&(m.timestamp as u64).to_be_bytes());
    out.push(m.ttl);

    push_field16(&mut out, m.source.as_bytes());
    push_field16(&mut out, m.target.as_bytes());
    push_field16(&mut out, m.id.as_bytes());
    if flags & FLAG_CMD_ID != 0 {
        push_field16(&mut out, m.cmd_id.as_bytes());
    }
    push_field32(&mut out, &m.payload);
    if flags & FLAG_SIGNATURE != 0 {
        push_field16(&mut out, m.signature.as_bytes());
    }
    out.push(m.visited.len() as u8);
    for v in &m.visited {
        push_field16(&mut out, v.as_bytes());
    }
    Ok(out)
}

/// Decode a message.
pub fn unmarshal(data: &[u8]) -> Result<Message, WireError> {
    if data.len() < FIXED_HEADER_BYTES {
        return Err(WireError::ShortRead);
    }
    if data[0] != VERSION_BYTE {
        return Err(WireError::UnsupportedVersion(data[0]));
    }

    let msg_type = byte_to_type(data[1]).to_string();
    let flags = data[2];
    let timestamp = u64::from_be_bytes(data[3..11].try_into().expect("eight bytes")) as i64;
    let ttl = data[11];

    let mut off = FIXED_HEADER_BYTES;
    let source = read_string16(data, &mut off)?;
    let target = read_string16(data, &mut off)?;
    let id = read_string16(data, &mut off)?;
    let cmd_id = if flags & FLAG_CMD_ID != 0 {
        read_string16(data, &mut off)?
    } else {
        String::new()
    };
    let payload = read_field32(data, &mut off)?.to_vec();
    let signature = if flags & FLAG_SIGNATURE != 0 {
        read_string16(data, &mut off)?
    } else {
        String::new()
    };

    if off >= data.len() {
        return Err(WireError::ShortRead);
    }
    let count = data[off] as usize;
    off += 1;
    let mut visited = Vec::with_capacity(count.min(MAX_VISITED));
    for _ in 0..count {
        visited.push(read_string16(data, &mut off)?);
    }

    Ok(Message {
        msg_type,
        id,
        cmd_id,
        source,
        target,
        payload,
        timestamp,
        ttl,
        visited,
        signature,
    })
}

/// The view [`crate::command_verify::verify`] takes of a decoded message.
///
/// One place builds it, so the signature is never checked over a different set
/// of fields than the ones that arrived.
pub fn signable<'a>(m: &'a Message) -> command_verify::Message<'a> {
    command_verify::Message {
        msg_type: m.msg_type.as_bytes(),
        id: m.id.as_bytes(),
        cmd_id: m.cmd_id.as_bytes(),
        source: m.source.as_bytes(),
        target: m.target.as_bytes(),
        payload: &m.payload,
        timestamp: m.timestamp,
        signature: m.signature.as_bytes(),
    }
}

fn push_field16(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn push_field32(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn read_field16<'a>(data: &'a [u8], off: &mut usize) -> Result<&'a [u8], WireError> {
    if *off + 2 > data.len() {
        return Err(WireError::ShortRead);
    }
    let n = u16::from_be_bytes(data[*off..*off + 2].try_into().expect("two bytes")) as usize;
    *off += 2;
    if *off + n > data.len() {
        return Err(WireError::ShortRead);
    }
    let out = &data[*off..*off + n];
    *off += n;
    Ok(out)
}

fn read_field32<'a>(data: &'a [u8], off: &mut usize) -> Result<&'a [u8], WireError> {
    if *off + 4 > data.len() {
        return Err(WireError::ShortRead);
    }
    let n = u32::from_be_bytes(data[*off..*off + 4].try_into().expect("four bytes")) as usize;
    *off += 4;
    if *off + n > data.len() {
        return Err(WireError::ShortRead);
    }
    let out = &data[*off..*off + n];
    *off += n;
    Ok(out)
}

/// A field that is text on the Go side.
///
/// Lossy on invalid UTF-8, which is the right trade for these fields: a peer id,
/// a message id and a base64 signature are ASCII by construction, and refusing
/// the whole message because one of them is malformed would turn a corrupt id
/// into a dropped command. The PAYLOAD is not read through here — it stays
/// bytes.
fn read_string16(data: &[u8], off: &mut usize) -> Result<String, WireError> {
    Ok(String::from_utf8_lossy(read_field16(data, off)?).into_owned())
}
