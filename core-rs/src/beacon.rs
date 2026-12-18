//! `retime` and `reident`: the two commands that reconfigure a running HTTPS
//! beacon — on a core that has none.
//!
//! The contract is `core-rs/testdata/beacon-vectors.json`, a byte-identical copy
//! of `pkg/command/testdata/beacon-vectors.json`; a Go test compares the two.
//!
//! # Why these are carried at all, when this core has no beacon
//!
//! Because "carried" and "able" are different answers, and the operator's next
//! step differs. A rascal launched without `-poll-url` says
//!
//! > retime unavailable: this rascal has no HTTPS-polling beacon (launch with
//! > -poll-url or a profile poll_url)
//!
//! and that is the honest answer here too: the command exists, the beacon does
//! not. Refusing it with the capability stub instead would tell an operator to
//! rebuild a wider profile, which would not help — no profile of this core has a
//! beacon.
//!
//! # The arguments are validated before the beacon is consulted
//!
//! This is the ordering a port gets wrong, and it is worth stating plainly: on a
//! beaconless core the beacon check always fails, so testing it first is the
//! obvious shortcut — and then a mistyped flag answers "unavailable" and sends
//! the operator looking for a beacon instead of their own typo.
//!
//! # What is NOT ported, and could not be
//!
//! Everything a rascal WITH a beacon answers: the cadence report, the
//! applied-change summary, the hook's validation of the merged timing. The
//! vectors say so, and they carry no vector for it.

use std::collections::HashMap;

/// What a flag carries, which decides whether it consumes the next token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bool,
    Int,
    Float,
    Duration,
    Str,
    /// A flag that may be given more than once; each occurrence is kept.
    StrList,
}

const RETIME_USAGE: &str = "usage: retime [--poll-min 30s] [--poll-max 2m] [--poll-jitter 20] \
[--jitter-sigma 0.8] [--jitter-max 12] [--jitter-burst on|off] [--work-hours 9-17] \
[--sleep-hours 23-7]  (bare `retime` reports the current cadence)";

const REIDENT_USAGE: &str = "usage: reident [--user-agent \"Mozilla/5.0 …\"] \
[--tls-hello chrome|firefox|safari|edge|ios|randomized] [--header \"X-Foo: bar\" ...] \
[--clear-headers]  (bare `reident` reports the current identity; empty --header value deletes \
that header)";

const RETIME_UNAVAILABLE: &str = "retime unavailable: this rascal has no HTTPS-polling beacon \
(launch with -poll-url or a profile poll_url)";

const REIDENT_UNAVAILABLE: &str = "reident unavailable: this rascal has no HTTPS-polling beacon \
(launch with -poll-url or a profile poll_url)";

/// The `--tls-hello` tokens the reference accepts. The empty string is the
/// Chrome default and IS a member: `--tls-hello ""` is valid.
const TLS_HELLOS: &[&str] = &[
    "",
    "chrome",
    "chromium",
    "firefox",
    "safari",
    "edge",
    "ios",
    "randomized",
    "random",
];

/// `retime`, as this core answers it.
pub fn retime(args: &str) -> Result<String, String> {
    // RETIME SPLITS ON WHITESPACE and reident does not: retime's arguments are
    // all token-shaped, while a User-Agent or a header value contains spaces.
    // One rule for both would lose every multi-word identity.
    let tokens: Vec<String> = args.split_whitespace().map(str::to_string).collect();

    let spec: &[(&str, Kind)] = &[
        ("poll-min", Kind::Duration),
        ("poll-max", Kind::Duration),
        ("poll-jitter", Kind::Int),
        ("jitter-sigma", Kind::Float),
        ("jitter-max", Kind::Float),
        ("jitter-burst", Kind::Str),
        ("work-hours", Kind::Str),
        ("sleep-hours", Kind::Str),
    ];
    let set = parse_flags(&tokens, spec).map_err(|_| RETIME_USAGE.to_string())?;

    // Only flags the operator actually SET are validated: a default is never
    // checked, which is why a bare `retime` does not fail on an empty
    // --jitter-burst.
    for (name, values) in &set {
        let v = values.last().expect("a set flag has a value");
        match name.as_str() {
            "jitter-burst" => {
                parse_on_off(v)?;
            }
            "work-hours" => {
                parse_hour_window(v).map_err(|e| format!("--work-hours: {e}"))?;
            }
            "sleep-hours" => {
                parse_hour_window(v).map_err(|e| format!("--sleep-hours: {e}"))?;
            }
            _ => {}
        }
    }

    // And only now. There is no beacon in this core, in any profile.
    Err(RETIME_UNAVAILABLE.to_string())
}

/// `reident`, as this core answers it.
pub fn reident(args: &str) -> Result<String, String> {
    // QUOTE-AWARE, and its failure is NOT the usage line: the tokeniser runs
    // before the flag parser, so an unclosed quote names the quote character
    // rather than hiding a truncated argument behind a usage dump.
    let tokens = split_args(args)?;

    let spec: &[(&str, Kind)] = &[
        ("user-agent", Kind::Str),
        ("tls-hello", Kind::Str),
        ("clear-headers", Kind::Bool),
        ("header", Kind::StrList),
    ];
    let set = parse_flags(&tokens, spec).map_err(|_| REIDENT_USAGE.to_string())?;

    if let Some(values) = set.get("tls-hello") {
        let raw = values.last().expect("a set flag has a value");
        let tok = raw.trim().to_lowercase();
        if !TLS_HELLOS.contains(&tok.as_str()) {
            // The RAW value is quoted back, not the lower-cased one: the
            // operator sees what they typed.
            return Err(format!(
                "--tls-hello: want chrome|firefox|safari|edge|ios|randomized, got {raw:?}"
            ));
        }
    }

    // AFTER the --tls-hello check, because the reference validates the visited
    // flags first and the header list afterwards. Both come before the beacon.
    if let Some(values) = set.get("header") {
        for h in values {
            parse_header(h)?;
        }
    }

    Err(REIDENT_UNAVAILABLE.to_string())
}

/// Parse flags the way Go's `flag` package does, for the subset these commands
/// use. `Err(())` means "the usage line", which is all the reference reports.
///
/// THE SEMANTICS THAT ARE NOT OBVIOUS, each with a vector:
///
/// - PARSING STOPS at the first non-flag token, and the rest are positionals
///   rather than an error. So a stray word reaches the beacon check while an
///   unknown FLAG does not — `retime nonsense` and `retime --nope` give
///   different answers.
/// - A bare `--` ends flag parsing, so anything after it is never validated.
/// - ONE dash and two are the same flag.
/// - `name=value` and `name value` are both accepted; a bool takes neither and
///   never consumes the next token.
fn parse_flags(
    tokens: &[String],
    spec: &[(&str, Kind)],
) -> Result<HashMap<String, Vec<String>>, ()> {
    let kinds: HashMap<&str, Kind> = spec.iter().copied().collect();
    let mut set: HashMap<String, Vec<String>> = HashMap::new();

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !tok.starts_with('-') || tok == "-" {
            break; // a positional: parsing stops here
        }
        if tok == "--" {
            break;
        }
        let body = tok
            .strip_prefix("--")
            .unwrap_or_else(|| tok.strip_prefix('-').expect("starts with a dash"));
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            return Err(());
        }
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        let Some(&kind) = kinds.get(name) else {
            return Err(());
        };

        let value = if kind == Kind::Bool {
            // A BOOL NEVER CONSUMES THE NEXT TOKEN. `--clear-headers on` is the
            // flag plus a positional, not a flag with a value.
            match inline {
                Some(v) => {
                    parse_go_bool(&v)?;
                    v
                }
                None => "true".to_string(),
            }
        } else {
            match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match tokens.get(i) {
                        // Taken even when it begins with a dash: `--poll-jitter
                        // -5` is a negative count, not a missing value.
                        Some(v) => v.clone(),
                        None => return Err(()),
                    }
                }
            }
        };

        match kind {
            Kind::Int => parse_go_int(&value)?,
            Kind::Float => parse_go_float(&value)?,
            Kind::Duration => parse_go_duration(&value)?,
            Kind::Bool | Kind::Str | Kind::StrList => {}
        }

        set.entry(name.to_string()).or_default().push(value);
        i += 1;
    }
    Ok(set)
}

/// `strconv.ParseBool`'s accept set, exactly.
fn parse_go_bool(s: &str) -> Result<(), ()> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" | "0" | "f" | "F" | "FALSE" | "false"
        | "False" => Ok(()),
        _ => Err(()),
    }
}

/// `strconv.ParseInt(s, 0, 64)`: a base PREFIX is honoured and digit separators
/// are allowed.
///
/// Base 0 is what Go's `flag` uses, so `--poll-jitter 0x14` is a number and a
/// decimal-only parser would answer with the usage line instead. Only VALIDITY
/// matters here: the value is discarded, because there is no beacon to give it
/// to.
/// [`parse_go_int`]'s verdict, reachable from a test.
///
/// A `bool` RATHER THAN THE `Result<(), ()>` the private function uses: clippy's
/// `result_unit_err` is right that a public `Result<_, ()>` carries no
/// information a caller can act on, and the only thing outside this module
/// wants is whether the reference would have accepted the string.
pub fn parse_go_int_accepts(s: &str) -> bool {
    parse_go_int(s).is_ok()
}

fn parse_go_int(s: &str) -> Result<(), ()> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.is_empty() {
        return Err(());
    }
    // `had_prefix` IS WHAT DECIDES WHETHER A LEADING `_` IS LEGAL. Go's
    // `underscoreOK` allows an underscore between digits OR immediately after
    // a base prefix, and a bare leading `0` is a base prefix (octal).
    // MEASURED on Hackepeter-2.local 2026-12-09 against
    // `strconv.ParseInt(s, 0, 64)`, which this function's header claims to be:
    //
    //   "0x_FF"   -> 255        this used to refuse
    //   "0_600"   -> 384        this used to refuse
    //   "0b_1010" -> 10         this used to refuse
    //   "0o_17"   -> 15         this used to refuse
    //   "_1"      -> error      agreed
    //   "0x_"     -> error      agreed
    //
    // The value is discarded here — only validity matters — so the cost of
    // refusing one was the USAGE LINE where a Go peer answers `retime
    // unavailable: …`. Review E-M6.
    let (digits, radix, had_prefix) = match body.get(..2) {
        Some("0x") | Some("0X") => (&body[2..], 16, true),
        Some("0o") | Some("0O") => (&body[2..], 8, true),
        Some("0b") | Some("0B") => (&body[2..], 2, true),
        _ => {
            if body.len() > 1 && body.starts_with('0') {
                (&body[1..], 8, true)
            } else {
                (body, 10, false)
            }
        }
    };
    if digits.is_empty() {
        // "0" reaches here with an empty tail and is legal.
        return if body == "0" { Ok(()) } else { Err(()) };
    }
    // Underscores separate digits; they may not trail or double up, and they
    // may only LEAD when a base prefix precedes them.
    if digits.ends_with('_') || digits.contains("__") {
        return Err(());
    }
    if digits.starts_with('_') && !had_prefix {
        return Err(());
    }
    let cleaned: String = digits.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_digit(radix)) {
        return Err(());
    }
    Ok(())
}

/// `strconv.ParseFloat(s, 64)`'s accept set, for validity only.
///
/// Rust's own parser covers the decimal and exponent forms plus `NaN` and the
/// infinities. HEX FLOATS are the one shape it does not take and Go does
/// (`0x1p-2`), so they are recognised by shape here — nobody types one, and a
/// port that refused it would answer with the usage line where the reference
/// reaches the beacon check.
fn parse_go_float(s: &str) -> Result<(), ()> {
    if s.parse::<f64>().is_ok() {
        return Ok(());
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let lower = body.to_lowercase();
    if let Some(rest) = lower.strip_prefix("0x") {
        if let Some((mantissa, exp)) = rest.split_once('p') {
            let m = mantissa.replace('.', "");
            let e = exp.strip_prefix(['+', '-']).unwrap_or(exp);
            if !m.is_empty()
                && m.chars().all(|c| c.is_ascii_hexdigit())
                && !e.is_empty()
                && e.chars().all(|c| c.is_ascii_digit())
            {
                return Ok(());
            }
        }
    }
    Err(())
}

/// `time.ParseDuration`'s grammar, for validity only.
///
/// ```text
/// [-+]? ( "0" | ( decimals unit )+ )
/// decimals = digits [ "." digits ] | "." digits
/// unit     = ns | us | µs | μs | ms | s | m | h
/// ```
///
/// THE BARE ZERO IS THE ONLY UNITLESS VALUE: `0` parses and `5` does not, which
/// is the pair a port gets wrong in one direction or the other. The micro unit
/// has three spellings and two of them are non-ASCII, so a port matching bytes
/// rather than units misses `100µs`.
///
/// Overflow is NOT checked: the reference refuses a duration that does not fit
/// an int64 and this accepts it. Unreachable in practice — the value is
/// discarded here, so the only effect would be the usage line versus the
/// unavailable line for a number with nineteen digits.
fn parse_go_duration(s: &str) -> Result<(), ()> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.is_empty() {
        return Err(());
    }
    if body == "0" {
        return Ok(());
    }
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    let mut groups = 0;
    while i < chars.len() {
        // decimals: digits [. digits] | . digits, with at least one digit.
        let start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        let int_digits = i - start;
        let mut frac_digits = 0;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let fs = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            frac_digits = i - fs;
        }
        if int_digits == 0 && frac_digits == 0 {
            return Err(());
        }
        // unit: the longest match wins, so "ms" is not read as "m" then "s".
        let rest: String = chars[i..].iter().collect();
        let unit = ["ns", "us", "µs", "μs", "ms", "h", "m", "s"]
            .into_iter()
            .find(|u| rest.starts_with(u))
            .ok_or(())?;
        i += unit.chars().count();
        groups += 1;
    }
    if groups == 0 {
        return Err(());
    }
    Ok(())
}

/// `on|off|true|false|1|0|yes|no`, case-insensitively, after trimming.
fn parse_on_off(s: &str) -> Result<bool, String> {
    match s.trim().to_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        // The RAW value is quoted back, untrimmed and in the operator's own case.
        _ => Err(format!("--jitter-burst: want on|off, got {s:?}")),
    }
}

/// `START-END` as two hours in 0..=23.
///
/// `start == end` is a legal "disabled" window and a window that WRAPS midnight
/// (23-7) is fine; the scheduler handles it. A port that refused either would
/// reject a setting the reference takes.
fn parse_hour_window(s: &str) -> Result<(i64, i64), String> {
    let trimmed = s.trim();
    let Some((a, b)) = trimmed.split_once('-') else {
        return Err(format!("want START-END (0..23), got {s:?}"));
    };
    // The UNTRIMMED component is quoted back on failure, as the reference does.
    let start: i64 = a
        .trim()
        .parse()
        .map_err(|_| format!("bad start hour {a:?}"))?;
    let end: i64 = b
        .trim()
        .parse()
        .map_err(|_| format!("bad end hour {b:?}"))?;
    if !(0..=23).contains(&start) || !(0..=23).contains(&end) {
        return Err(format!("hours must be within 0..23 (got {start}-{end})"));
    }
    Ok((start, end))
}

/// `Name: value` or `Name=value`, split on whichever separator comes FIRST.
///
/// An empty value is legal and means delete, so only a missing separator or an
/// empty name is an error.
fn parse_header(s: &str) -> Result<(String, String), String> {
    let Some(sep) = s.find([':', '=']) else {
        return Err(format!(
            "--header {s:?}: want \"Name: value\" (empty value deletes)"
        ));
    };
    let name = s[..sep].trim().to_string();
    let value = s[sep + 1..].trim().to_string();
    if name.is_empty() {
        return Err(format!("--header {s:?}: empty header name"));
    }
    Ok((name, value))
}

/// Tokenise honouring single and double quotes.
///
/// Quoting does not START a token, so `"a""b"` is one token `ab` and an
/// explicitly empty `""` IS a token — which is how `--tls-hello ""` reaches the
/// parser at all. A tokeniser that dropped empties would turn it into a bare
/// `--tls-hello` and change the answer.
///
/// Nothing is escaped: a backslash is a literal character.
pub fn split_args(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote = '\0';

    for ch in raw.chars() {
        if quote != '\0' {
            if ch == quote {
                quote = '\0';
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = ch;
            in_tok = true;
        } else if ch == ' ' || ch == '\t' || ch == '\n' {
            if in_tok {
                out.push(std::mem::take(&mut cur));
                in_tok = false;
            }
        } else {
            cur.push(ch);
            in_tok = true;
        }
    }
    if quote != '\0' {
        return Err(format!("unclosed {quote} quote in arguments"));
    }
    if in_tok {
        out.push(cur);
    }
    Ok(out)
}
