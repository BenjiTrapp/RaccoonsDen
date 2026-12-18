//! `scan`: a TCP ping sweep over a CIDR range, with the OPSEC knobs.
//!
//! The contract is `core-rs/testdata/scan-vectors.json`, a byte-identical copy
//! of `pkg/command/testdata/scan-vectors.json`; a Go test compares the two.
//!
//! # What is pinned and what cannot be
//!
//! A scan's OUTPUT depends on the network it runs on. What the vectors pin is
//! everything upstream of the first packet — which ports, which hosts, how
//! fast, with what jitter, in which order the options compose — because that is
//! what decides whether a scan is a careful probe or a sweep that lights up
//! every monitor on the segment. A port that diverged there would be caught by
//! nothing: the JSON would still look right.
//!
//! # The composition order
//!
//! Defaults, then the `--stealth` preset, then explicit flags — REGARDLESS OF
//! POSITION. `--concurrency 64 --stealth` leaves concurrency at 64. A port that
//! applied flags in reading order would quietly turn a careful scan into a loud
//! one, and the operator would have no way to tell.
//!
//! # Go's parsers are lenient and this one matches them
//!
//! Ports and jitter are parsed with `fmt.Sscanf` in the reference, which stops
//! at the first character it cannot use and reports success: `80abc` is port 80
//! and `22-80x` is the range 22-80. MEASURED, not assumed — a stricter port
//! would refuse command lines the reference accepts.
//!
//! # What this core does NOT do
//!
//! A SYN scan. It needs raw sockets, Linux and `CAP_NET_RAW`, and the reference
//! itself falls back to a connect scan when it cannot have them — so `--syn`
//! here takes the same documented fallback every unprivileged Go rascal takes.
//! Recorded rather than silently ignored.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

/// The ports probed when the operator names none.
pub const DEFAULT_PORTS: &[u16] = &[22, 80, 135, 443, 445, 3389, 5985, 8080];
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1500);
pub const DEFAULT_CONCURRENCY: usize = 128;

/// The host cap. Not a port cap: the whole port space is a legal spec.
pub const MAX_HOSTS: usize = 65536;

/// The most OS threads one sweep will create, whatever `--concurrency` asked
/// for.
///
/// A THREAD IS NOT A GOROUTINE, which is the whole reason this constant exists
/// and why it is NOT a divergence in intent. The reference bounds nothing —
/// `pkg/command/scan.go:403` spawns `opts.concurrency` goroutines and a
/// goroutine starts on a few kilobytes of growable stack, so `--concurrency
/// 20000` is merely wasteful there. Here each worker is an OS thread with a
/// multi-megabyte stack reservation, and `std::thread::Scope::spawn` PANICS when
/// the OS refuses — inside a command worker with no `catch_unwind`, which is how
/// one scan could retire a quarter of this core's command capacity for good.
///
/// THE PARSED VALUE IS LEFT ALONE, deliberately: `scan-vectors.json` pins what
/// `--concurrency n` parses to, and an operator's number is their number. This
/// bounds only how many threads the sweep actually creates, which is the thing
/// the operating system has an opinion about. Several hundred connect probes in
/// flight is already past the point where more threads buy throughput.
pub const MAX_SWEEP_THREADS: usize = 512;

const USAGE: &str = "usage: scan <cidr> [ports] [--stealth] [--jitter min-max] [--shuffle] \
[--rand-src-port] [--syn] [--syn-drop-rst] [--timeout ms] [--concurrency n]";

/// Why a SYN scan cannot run. The reference's text, because the operator reads
/// it in the fallback note.
pub const SYN_UNSUPPORTED: &str = "SYN scan unavailable (needs Linux + CAP_NET_RAW/root)";

/// How a scan was asked to behave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub concurrency: usize,
    pub jitter_min: Duration,
    pub jitter_max: Duration,
    pub shuffle: bool,
    pub rand_src: bool,
    pub syn: bool,
    pub syn_drop_rst: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            ports: DEFAULT_PORTS.to_vec(),
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
            jitter_min: Duration::ZERO,
            jitter_max: Duration::ZERO,
            shuffle: false,
            rand_src: false,
            syn: false,
            syn_drop_rst: false,
        }
    }
}

/// The low-and-slow preset. Explicit flags still override it afterwards.
fn apply_stealth(o: &mut ScanOptions) {
    o.concurrency = 8;
    o.jitter_min = Duration::from_millis(250);
    o.jitter_max = Duration::from_millis(1200);
    o.shuffle = true;
    o.rand_src = true;
    // A FLOOR ON THE PRESET'S OWN VALUE, not on the operator's: an explicit
    // --timeout below this still wins, because it is applied afterwards.
    if o.timeout < Duration::from_secs(2) {
        o.timeout = Duration::from_secs(2);
    }
}

/// One host's result. The field names and the omissions are the JSON an
/// operator's console parses.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanResult {
    pub ip: String,
    pub alive: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
    /// Connect latency to the FASTEST open port, in milliseconds.
    #[serde(skip_serializing_if = "is_zero")]
    pub latency_ms: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hostname: String,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// Go's `fmt.Sscanf("%d")`: skip leading space, take an optional sign and the
/// digits that follow, and IGNORE whatever comes after.
///
/// The leniency is the contract. `80abc` is 80 in the reference, so refusing it
/// here would turn a working command line into an error.
fn leading_int(s: &str) -> Option<i64> {
    let b = s.trim_start().as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    let digits_from = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_from {
        // A sign with no digits behind it is not a number, which is what makes
        // `-5` fail the min-max branch in parse_jitter.
        return None;
    }
    std::str::from_utf8(&b[..i]).ok()?.parse().ok()
}

/// A port spec: `22`, `22,80`, `80-85`, or any mixture.
///
/// NOT SORTED and not deduplicated: the order is the probe order, and a port
/// that tidied it would leave a different pattern on the wire.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let (a, b) = part.split_once('-').expect("contains a dash");
            let lo = leading_int(a).ok_or_else(|| format!("bad range {part:?}"))?;
            let hi = leading_int(b).ok_or_else(|| format!("bad range {part:?}"))?;
            if lo > hi || lo < 1 || hi > 65535 {
                return Err(format!("bad range {lo}-{hi}"));
            }
            for p in lo..=hi {
                out.push(p as u16);
            }
        } else {
            let p = leading_int(part).ok_or_else(|| format!("bad port {part:?}"))?;
            if !(1..=65535).contains(&p) {
                return Err(format!("bad port {p}"));
            }
            out.push(p as u16);
        }
    }
    Ok(out)
}

/// `min-max`, or a single value which is the MAXIMUM with a minimum of zero.
pub fn parse_jitter(spec: &str) -> Result<(Duration, Duration), String> {
    if spec.contains('-') {
        let (a, b) = spec.split_once('-').expect("contains a dash");
        // A LEADING MINUS TAKES THIS BRANCH TOO, and then the first half is
        // empty and this fails — which is what the reference does, because
        // Sscanf cannot fill two numbers from "-5".
        let lo = leading_int(a)
            .ok_or_else(|| format!("invalid --jitter {spec:?} (want min-max in ms)"))?;
        let hi = leading_int(b)
            .ok_or_else(|| format!("invalid --jitter {spec:?} (want min-max in ms)"))?;
        if lo < 0 || hi < lo {
            return Err(format!("invalid --jitter range {spec:?}"));
        }
        return Ok((
            Duration::from_millis(lo as u64),
            Duration::from_millis(hi as u64),
        ));
    }
    let v = spec
        .parse::<i64>()
        .map_err(|_| format!("invalid --jitter {spec:?} (want ms or min-max)"))?;
    if v < 0 {
        return Err(format!("invalid --jitter {spec:?} (want ms or min-max)"));
    }
    Ok((Duration::ZERO, Duration::from_millis(v as u64)))
}

/// Parse `<cidr> [ports] [flags]`.
///
/// The composition is defaults, preset, then explicit flags; see the module
/// docs on why position must not matter.
pub fn parse_scan_args(args: &str) -> Result<(String, ScanOptions), String> {
    let toks: Vec<&str> = args.split_whitespace().collect();
    if toks.is_empty() {
        return Err(USAGE.to_string());
    }
    let cidr = toks[0].to_string();
    let mut opts = ScanOptions::default();

    let mut stealth = false;
    let mut ports_set = false;
    // Options collected separately so they can be applied AFTER the preset.
    let mut shuffle_p: Option<bool> = None;
    let mut rand_src_p: Option<bool> = None;
    let mut timeout_p: Option<Duration> = None;
    let mut conc_p: Option<usize> = None;
    let mut jitter_p: Option<(Duration, Duration)> = None;

    let mut i = 1;
    while i < toks.len() {
        let t = toks[i];
        if !t.starts_with("--") {
            if !ports_set {
                opts.ports = parse_ports(t).map_err(|e| format!("invalid ports: {e}"))?;
                ports_set = true;
                i += 1;
                continue;
            }
            return Err(format!("unexpected argument {t:?}"));
        }
        let need_val = |i: usize, flag: &str| -> Result<&str, String> {
            toks.get(i + 1)
                .copied()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match t {
            "--stealth" => stealth = true,
            "--syn" => opts.syn = true,
            "--syn-drop-rst" => {
                // Suppressing kernel RSTs is meaningless without a SYN scan.
                opts.syn = true;
                opts.syn_drop_rst = true;
            }
            "--shuffle" => shuffle_p = Some(true),
            "--no-shuffle" => shuffle_p = Some(false),
            "--rand-src-port" => rand_src_p = Some(true),
            "--ports" => {
                let v = need_val(i, t)?;
                opts.ports = parse_ports(v).map_err(|e| format!("invalid ports: {e}"))?;
                ports_set = true;
                i += 1;
            }
            "--timeout" => {
                let v = need_val(i, t)?;
                let ms: i64 = v
                    .parse()
                    .map_err(|_| format!("invalid --timeout {v:?} (want milliseconds)"))?;
                if ms <= 0 {
                    return Err(format!("invalid --timeout {v:?} (want milliseconds)"));
                }
                timeout_p = Some(Duration::from_millis(ms as u64));
                i += 1;
            }
            "--concurrency" | "--rate" => {
                let v = need_val(i, t)?;
                let n: i64 = v.parse().map_err(|_| format!("invalid {t} {v:?}"))?;
                if n < 1 {
                    return Err(format!("invalid {t} {v:?}"));
                }
                conc_p = Some(n as usize);
                i += 1;
            }
            "--jitter" => {
                let v = need_val(i, t)?;
                jitter_p = Some(parse_jitter(v)?);
                i += 1;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
        i += 1;
    }

    if stealth {
        apply_stealth(&mut opts);
    }
    if let Some(v) = shuffle_p {
        opts.shuffle = v;
    }
    if let Some(v) = rand_src_p {
        opts.rand_src = v;
    }
    if let Some(v) = timeout_p {
        opts.timeout = v;
    }
    if let Some(v) = conc_p {
        opts.concurrency = v;
    }
    if let Some((lo, hi)) = jitter_p {
        opts.jitter_min = lo;
        opts.jitter_max = hi;
    }
    Ok((cidr, opts))
}

/// Expand a CIDR, or accept a bare IP as one host.
///
/// THE HOST BITS ARE MASKED OFF FIRST, so `10.0.0.7/29` is the same range as
/// `10.0.0.0/29`. The first and last address are dropped ONLY when more than two
/// came out: a /30 yields 2 hosts, a /31 yields 2 untrimmed and a /32 yields 1.
/// A port that always trimmed would scan nothing on a /31 — a point-to-point
/// link, which is a real target.
pub fn expand_cidr(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
    let Some((addr, bits)) = spec.split_once('/') else {
        // Not a CIDR: a bare address is one host.
        let ip: Ipv4Addr = spec
            .parse()
            .map_err(|_| format!("invalid CIDR: {spec:?} is neither a prefix nor an address"))?;
        return Ok(vec![ip]);
    };
    let base: Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("invalid CIDR: {addr:?} is not an address"))?;
    let bits: u32 = bits
        .parse()
        .map_err(|_| format!("invalid CIDR: {bits:?} is not a prefix length"))?;
    if bits > 32 {
        return Err(format!("invalid CIDR: /{bits} is not a prefix length"));
    }

    let mask: u32 = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    let network = u32::from(base) & mask;
    let count: u64 = 1u64 << (32 - bits);

    // The cap is checked from the COUNT, before anything is allocated: a /8 is
    // 16 million addresses and building the list to then refuse it is how a
    // command becomes a denial of service against its own host.
    if count > MAX_HOSTS as u64 {
        return Err(format!(
            "CIDR range too large ({count} hosts, max {MAX_HOSTS})"
        ));
    }

    let mut ips: Vec<Ipv4Addr> = (0..count as u32)
        .map(|o| Ipv4Addr::from(network + o))
        .collect();
    if ips.len() > 2 {
        ips.remove(0);
        ips.pop();
    }
    Ok(ips)
}

/// Probe one port. Returns the connect latency in milliseconds.
///
/// `rand_src` binds a random ephemeral source port before connecting, which is
/// the one thing `std::net` cannot do — hence socket2. Accepting the flag and
/// ignoring it would give an operator less OPSEC than they asked for without
/// saying so.
fn probe_port(ip: Ipv4Addr, port: u16, opts: &ScanOptions) -> Option<i64> {
    let target = SocketAddr::new(IpAddr::V4(ip), port);
    let started = Instant::now();

    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?;
    if opts.rand_src {
        // Address reuse first: a randomly chosen port may be in TIME_WAIT.
        let _ = sock.set_reuse_address(true);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), random_source_port());
        if sock.bind(&local.into()).is_err() {
            // The port was taken. Fall back to an ephemeral one rather than
            // reporting the host as closed — a bind failure says nothing about
            // the target.
            let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            sock.bind(&any.into()).ok()?;
        }
    }
    match sock.connect_timeout(&target.into(), opts.timeout) {
        Ok(()) => Some(started.elapsed().as_millis() as i64),
        Err(e) if e.kind() == ErrorKind::TimedOut => None,
        Err(_) => None,
    }
}

/// A source port in the ephemeral range, from the OS entropy source.
fn random_source_port() -> u16 {
    let mut b = [0u8; 2];
    if getrandom::fill(&mut b).is_err() {
        return 0; // let the kernel choose
    }
    // 32768..=60999, the usual Linux ephemeral range.
    32768 + (u16::from_be_bytes(b) % (60999 - 32768 + 1))
}

/// Sleep the configured jitter before a probe.
fn jitter_sleep(opts: &ScanOptions) {
    if opts.jitter_max.is_zero() {
        return;
    }
    let lo = opts.jitter_min.as_millis() as u64;
    let hi = opts.jitter_max.as_millis() as u64;
    let span = hi.saturating_sub(lo);
    let extra = if span == 0 {
        0
    } else {
        let mut b = [0u8; 8];
        if getrandom::fill(&mut b).is_err() {
            span / 2
        } else {
            u64::from_be_bytes(b) % (span + 1)
        }
    };
    std::thread::sleep(Duration::from_millis(lo + extra));
}

/// Probe one host across every port.
fn probe_host(ip: Ipv4Addr, opts: &ScanOptions) -> ScanResult {
    let mut r = ScanResult {
        ip: ip.to_string(),
        alive: false,
        open_ports: Vec::new(),
        latency_ms: 0,
        hostname: String::new(),
    };
    for &port in &opts.ports {
        jitter_sleep(opts);
        if let Some(latency) = probe_port(ip, port, opts) {
            r.alive = true;
            r.open_ports.push(port);
            if r.latency_ms == 0 || latency < r.latency_ms {
                r.latency_ms = latency;
            }
        }
    }
    // REVERSE DNS IS NOT DONE, as in the reference: it generates queries that
    // every network monitor and EDR sees, which is a poor trade for a name.
    r
}

/// Run the scan and return the JSON an operator's console parses.
///
/// `--syn` TAKES THE DOCUMENTED FALLBACK, AND SAYS SO IN THE REPLY.
///
/// A SYN scan needs raw sockets, Linux and CAP_NET_RAW; this core has no
/// raw-socket path at all, so it does what every unprivileged Go rascal does —
/// a connect scan instead. The reference calls that "Honest fallback — never
/// claim a SYN scan ran when it didn't" and emits a note
/// (`pkg/command/scan.go`).
///
/// THE NOTE WAS BUILT AND DROPPED, into a `let _note`, and the comment here
/// excused it: "this core has no progress sink in the dispatch, so the note is
/// produced and goes nowhere, exactly as a Go rascal's does when its context
/// carries no callback." THAT COMPARISON PICKED THE ONE CASE THAT NEVER
/// HAPPENS: `pkg/command/handler.go` installs `progress_callback` on EVERY
/// mesh-delivered command, unconditionally. A context with no callback is a
/// unit test, not a peer. Found by review 2026-11-30.
///
/// What an operator got: `scan 10.0.0.0/24 --syn`, well-formed JSON, and the
/// belief that a half-open scan ran. A connect scan COMPLETES the handshake —
/// the target application logs the connection and an IDS scores it differently
/// — so a containment decision was made on a false belief. Against a Go peer
/// they are told.
///
/// THE SHAPE DIFFERS FROM THE REFERENCE AND THE CONTENT DOES NOT, which is the
/// trade this core can make. Go sends TWO messages: an out-of-band progress
/// note, then the reply. This core has one channel, so the note is the reply's
/// first line and the JSON follows. Safe because the controller does not
/// unmarshal a scan reply — it prints it (checked 2026-11-30: no `json.` call
/// on a scan payload in `controller/repl.go`). The alternative was refusing
/// `--syn` by name, which would have diverged in BEHAVIOUR rather than in
/// message shape; silently downgrading is the one option the reference
/// explicitly rejects.
pub fn syn_fallback_note() -> String {
    format!("{SYN_FALLBACK_PREFIX}{SYN_UNSUPPORTED}{SYN_FALLBACK_SUFFIX}")
}

/// What the reference's note opens with.
pub const SYN_FALLBACK_PREFIX: &str = "scan: ";

/// And what it closes with.
pub const SYN_FALLBACK_SUFFIX: &str = " — falling back to TCP connect scan";

/// Run the scan and return the JSON an operator's console parses.
pub fn scan(args: &str) -> Result<String, String> {
    let (cidr, opts) = parse_scan_args(args)?;
    let mut ips = expand_cidr(&cidr)?;

    // Carried to the end, because the JSON is built below and the note is its
    // first line.
    let note = opts.syn.then(syn_fallback_note);
    if opts.shuffle {
        shuffle(&mut ips);
    }

    let results = sweep(ips, &opts);
    // `null` AND NOT `[]` FOR AN EMPTY RESULT, which is what Go's json.Marshal
    // writes for a nil slice — and an empty result is the most common outcome of
    // a careful scan. serde has no nil slice, so it is written out here rather
    // than left as a divergence an operator's parser would see.
    if results.is_empty() {
        return Ok(match &note {
            Some(n) => format!("{n}\nnull"),
            None => "null".to_string(),
        });
    }
    let json = serde_json::to_string(&results).map_err(|e| format!("scan: {e}"))?;
    Ok(match &note {
        Some(n) => format!("{n}\n{json}"),
        None => json,
    })
}

/// A Fisher-Yates shuffle from the OS entropy source, to defeat the
/// sequential-sweep signature a monitor matches on.
fn shuffle(ips: &mut [Ipv4Addr]) {
    if ips.len() < 2 {
        return;
    }
    for i in (1..ips.len()).rev() {
        let mut b = [0u8; 8];
        let j = if getrandom::fill(&mut b).is_err() {
            0
        } else {
            (u64::from_be_bytes(b) % (i as u64 + 1)) as usize
        };
        ips.swap(i, j);
    }
}

/// How many workers a sweep of `hosts` addresses at `concurrency` actually runs.
///
/// PULLED OUT OF `sweep` SO IT CAN BE ASSERTED. It was three chained `min`/`max`
/// calls inside a private function, so no test could observe the result — and
/// the test that claimed to check the cap asserted
/// `MAX_SWEEP_THREADS >= 1 && MAX_SWEEP_THREADS <= 4096` instead: a comparison
/// between two literals, which clippy names `assertions_on_constants` and which
/// cannot fail for any input. The test's own name says "the sweep thread count
/// is capped"; that assertion said a constant is a number.
///
/// THREE CLAMPS, EACH FOR ITS OWN REASON, in this order:
///
///   - `max(1)`: a concurrency of 0 would spawn no workers and the sweep would
///     hang on a channel nobody reads.
///   - `min(hosts)`: more workers than addresses is threads that start, find an
///     empty queue and exit — cost with no parallelism bought.
///   - `min(MAX_SWEEP_THREADS)`: the ceiling itself. An operator asking for
///     20000 on a /16 would otherwise get 20000 OS threads, each with a stack;
///     Go's equivalent is a goroutine on a few kilobytes of growable stack, so
///     the same number is merely wasteful there and fatal here.
///
/// `hosts` of 0 still yields 1, because `min(0.max(1))` is 1 — a sweep of
/// nothing spawns one worker that finds an empty queue and exits, which is
/// cheaper than a branch for a case `expand_cidr` does not produce.
pub fn sweep_worker_count(concurrency: usize, hosts: usize) -> usize {
    concurrency.max(1).min(hosts.max(1)).min(MAX_SWEEP_THREADS)
}

/// Probe every host with at most `concurrency` threads in flight, and keep only
/// the hosts that answered.
///
/// THIS DOC WAS SPLIT IN HALF by the extraction of `sweep_worker_count` above:
/// its first line stayed on that function and its second stayed here, so
/// `cargo doc` rendered the worker-count helper under a summary about probing
/// hosts and this function under the fragment "the hosts that answered". Review
/// D-M3, and the finding worth keeping is that nobody had read the rendered
/// docs.
fn sweep(ips: Vec<Ipv4Addr>, opts: &ScanOptions) -> Vec<ScanResult> {
    let mut results = Vec::new();
    let workers = sweep_worker_count(opts.concurrency, ips.len());

    // A channel as the work queue, so a host that takes the whole timeout does
    // not hold up a worker that could be probing the next one.
    let (tx, rx) = mpsc::channel::<Ipv4Addr>();
    let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));

    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let rx = rx.clone();
            // Builder::spawn_scoped, NOT Scope::spawn: the latter panics when
            // the OS will not give out another thread, and this runs inside a
            // command worker that has nothing to catch it. Here a refusal just
            // means this sweep runs with the threads it already has — slower,
            // and still an answer.
            let spawned = std::thread::Builder::new()
                .name("rd-scan".into())
                .spawn_scoped(s, move || {
                    let mut mine = Vec::new();
                    loop {
                        // The lock is held only for the recv, never across a probe.
                        let next = {
                            let guard = rx.lock().expect("the queue mutex is never poisoned");
                            guard.recv()
                        };
                        match next {
                            Ok(ip) => {
                                let r = probe_host(ip, opts);
                                if r.alive {
                                    mine.push(r);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    mine
                });
            match spawned {
                Ok(h) => handles.push(h),
                Err(_) => break,
            }
        }
        if handles.is_empty() {
            // Nothing to sweep with and nothing to wait for: the queue would
            // never be drained and `join` would have nothing to join.
            return;
        }
        for ip in ips {
            // The receiver outlives this loop, so a send cannot fail.
            let _ = tx.send(ip);
        }
        drop(tx);
        for h in handles {
            if let Ok(mut part) = h.join() {
                results.append(&mut part);
            }
        }
    });

    results
}
