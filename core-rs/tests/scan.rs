// `scan`'s argument layer, CIDR expansion and result shape, against the Go
// reference's own vectors.
//
// The contract is `core-rs/testdata/scan-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/scan-vectors.json`; a Go test compares the two.
//
// WHY THE ARGUMENTS AND NOT THE SCAN: a scan's output depends on the network it
// runs on and cannot be committed to a file. What can be, and what a port gets
// wrong INVISIBLY, is everything upstream of the first packet — which ports,
// which hosts, how fast, with what jitter. A divergence there still produces
// well-formed JSON, so nothing would catch it.

use std::fs;
use std::time::Duration;

use core_rs::scan::{self, ScanOptions};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/scan-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/scan-vectors.json \
             core-rs/testdata/scan-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn ports_of(v: &Value) -> Vec<u16> {
    v.as_array()
        .map(|a| a.iter().map(|p| p.as_u64().unwrap() as u16).collect())
        .unwrap_or_default()
}

#[test]
fn the_defaults_and_the_preset_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    let d = ScanOptions::default();
    assert_eq!(
        ports_of(&c["default_ports"]),
        d.ports,
        "the default port list differs from Go's, so a bare `scan` probes a different surface"
    );
    assert_eq!(
        c["default_timeout_ms"].as_u64().unwrap(),
        d.timeout.as_millis() as u64
    );
    assert_eq!(
        c["default_concurrency"].as_u64().unwrap() as usize,
        d.concurrency
    );
    assert_eq!(c["max_hosts"].as_u64().unwrap() as usize, scan::MAX_HOSTS);
    assert_eq!(
        c["syn_unsupported_error"].as_str().unwrap(),
        scan::SYN_UNSUPPORTED,
        "the operator reads this inside the fallback note"
    );
    // Reverse DNS stays off: a name is a poor trade for a query every monitor
    // and EDR on the segment sees.
    assert!(!c["reverse_dns"].as_bool().unwrap());
}

#[test]
fn every_port_spec_matches_the_reference() {
    let v = vectors();
    let rows = v["ports"].as_array().expect("ports");
    assert_eq!(
        rows.len(),
        16,
        "{} port vectors; the file emits 16",
        rows.len()
    );
    for row in rows {
        let spec = row["spec"].as_str().unwrap();
        let want_err = row["error"].as_str().unwrap_or("");
        let why = row["why"].as_str().unwrap_or("");
        match scan::parse_ports(spec) {
            Ok(got) => {
                assert!(
                    want_err.is_empty(),
                    "ports {spec:?}: accepted and gave {} ports, the reference says {want_err:?}. {why}",
                    got.len()
                );
                assert_eq!(
                    got.len() as u64,
                    row["count"].as_u64().unwrap(),
                    "ports {spec:?}: wrong number of ports. {why}"
                );
                // A LIST LONGER THAN 64 IS NOT IN THE FILE — 65535 lines of
                // JSON are not readable in a diff — so count, first and last
                // pin it. The expansion is contiguous by construction and the
                // ends are where an off-by-one lives.
                match row["ports"].as_array() {
                    Some(_) => assert_eq!(got, ports_of(&row["ports"]), "ports {spec:?}: {why}"),
                    None if got.is_empty() => {}
                    None => {
                        assert_eq!(
                            got[0] as u64,
                            row["first"].as_u64().unwrap(),
                            "ports {spec:?}: wrong first port. {why}"
                        );
                        assert_eq!(
                            got[got.len() - 1] as u64,
                            row["last"].as_u64().unwrap(),
                            "ports {spec:?}: wrong last port. {why}"
                        );
                    }
                }
            }
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "ports {spec:?}: refused with {e:?} and the reference accepts it. {why}"
                );
                assert_eq!(e, want_err, "ports {spec:?}: wrong message. {why}");
            }
        }
    }
}

#[test]
fn every_jitter_spec_matches_the_reference() {
    let v = vectors();
    for row in v["jitter"].as_array().expect("jitter") {
        let spec = row["spec"].as_str().unwrap();
        let want_err = row["error"].as_str().unwrap_or("");
        let why = row["why"].as_str().unwrap_or("");
        match scan::parse_jitter(spec) {
            Ok((lo, hi)) => {
                assert!(
                    want_err.is_empty(),
                    "jitter {spec:?}: accepted {lo:?}-{hi:?}, the reference says {want_err:?}. {why}"
                );
                assert_eq!(lo.as_millis() as u64, row["min_ms"].as_u64().unwrap());
                assert_eq!(hi.as_millis() as u64, row["max_ms"].as_u64().unwrap());
            }
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "jitter {spec:?}: refused with {e:?}. {why}"
                );
                assert_eq!(e, want_err, "jitter {spec:?}: wrong message. {why}");
            }
        }
    }
}

// THE WHOLE OPTION SET per command line, which is what pins the composition
// order rather than only the individual parsers.
#[test]
fn every_command_line_composes_to_the_reference_options() {
    let v = vectors();
    let rows = v["args"].as_array().expect("args");
    assert_eq!(
        rows.len(),
        20,
        "{} args vectors; the file emits 20",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let args = row["args"].as_str().unwrap();
        let want_err = row["error"].as_str().unwrap_or("");
        let why = row["why"].as_str().unwrap_or("");

        match scan::parse_scan_args(args) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "args/{name}: refused with {e:?} and the reference accepts it. {why}"
                );
                assert_eq!(e, want_err, "args/{name}: wrong message. {why}");
            }
            Ok((cidr, o)) => {
                assert!(
                    want_err.is_empty(),
                    "args/{name}: accepted, the reference says {want_err:?}. {why}"
                );
                assert_eq!(cidr, row["cidr"].as_str().unwrap(), "args/{name}: cidr");
                assert_eq!(
                    o.ports,
                    ports_of(&row["ports"]),
                    "args/{name}: ports. {why}"
                );
                assert_eq!(
                    o.timeout.as_millis() as u64,
                    row["timeout_ms"].as_u64().unwrap(),
                    "args/{name}: timeout. {why}"
                );
                assert_eq!(
                    o.concurrency as u64,
                    row["concurrency"].as_u64().unwrap(),
                    "args/{name}: concurrency — this is the knob whose silent loss turns a \
                     careful scan into a loud one. {why}"
                );
                assert_eq!(
                    o.jitter_min.as_millis() as u64,
                    row["jitter_min_ms"].as_u64().unwrap(),
                    "args/{name}: jitter min. {why}"
                );
                assert_eq!(
                    o.jitter_max.as_millis() as u64,
                    row["jitter_max_ms"].as_u64().unwrap(),
                    "args/{name}: jitter max. {why}"
                );
                assert_eq!(
                    o.shuffle,
                    row["shuffle"].as_bool().unwrap(),
                    "args/{name}: shuffle. {why}"
                );
                assert_eq!(
                    o.rand_src,
                    row["rand_src_port"].as_bool().unwrap(),
                    "args/{name}: rand_src_port. {why}"
                );
                assert_eq!(
                    o.syn,
                    row["syn"].as_bool().unwrap(),
                    "args/{name}: syn. {why}"
                );
                assert_eq!(
                    o.syn_drop_rst,
                    row["syn_drop_rst"].as_bool().unwrap(),
                    "args/{name}: syn_drop_rst. {why}"
                );
            }
        }
    }
}

#[test]
fn every_cidr_expands_the_way_the_reference_does() {
    let v = vectors();
    let rows = v["cidr"].as_array().expect("cidr");
    assert_eq!(
        rows.len(),
        7,
        "{} cidr vectors; the file emits 7",
        rows.len()
    );
    for row in rows {
        let spec = row["spec"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let is_err = row["error"].as_bool().unwrap_or(false);

        match scan::expand_cidr(spec) {
            Err(e) => assert!(
                is_err,
                "cidr {spec:?}: refused with {e:?} and the reference expands it. {why}"
            ),
            Ok(ips) => {
                assert!(
                    !is_err,
                    "cidr {spec:?}: accepted, the reference refuses it. {why}"
                );
                assert_eq!(
                    ips.len() as u64,
                    row["count"].as_u64().unwrap(),
                    "cidr {spec:?}: wrong host count. {why}"
                );
                if let Some(list) = row["ips"].as_array() {
                    let want: Vec<String> = list
                        .iter()
                        .map(|s| s.as_str().unwrap().to_string())
                        .collect();
                    let got: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                    assert_eq!(got, want, "cidr {spec:?}: wrong addresses. {why}");
                }
            }
        }
    }
}

// THE COMPOSITION, asserted on its own because its breakage is silent: the scan
// still runs and still reports, only louder than the operator asked for.
#[test]
fn the_stealth_preset_is_not_weakened_by_flag_order() {
    for args in [
        "10.0.0.0/24 --stealth --concurrency 64",
        "10.0.0.0/24 --concurrency 64 --stealth",
    ] {
        let (_, o) = scan::parse_scan_args(args).expect("a legal command line");
        assert_eq!(
            o.concurrency, 64,
            "{args}: concurrency is {}, the operator asked for 64",
            o.concurrency
        );
        assert!(
            o.shuffle && !o.jitter_max.is_zero() && o.rand_src,
            "{args}: the preset's other knobs were lost (shuffle={} jitter_max={:?} rand_src={})",
            o.shuffle,
            o.jitter_max,
            o.rand_src
        );
    }
}

#[test]
fn a_single_host_is_never_trimmed_away() {
    // The off-by-one that would make a named target expand to nothing, and
    // report an empty network.
    for spec in ["10.0.0.5", "10.0.0.5/32", "10.0.0.4/31"] {
        let ips = scan::expand_cidr(spec).expect("a legal target");
        assert!(
            !ips.is_empty(),
            "{spec} expanded to no hosts at all, so the scan would report an empty network \
             for a target the operator named"
        );
    }
}

#[test]
fn a_range_past_the_cap_is_refused_before_anything_is_allocated() {
    // A /8 is sixteen million addresses. Building the list and THEN refusing it
    // is how a command becomes a denial of service against its own host, so the
    // cap is checked from the prefix length.
    let e = scan::expand_cidr("10.0.0.0/8").expect_err("past the cap");
    assert!(
        e.contains("too large") && e.contains("16777216"),
        "the refusal {e:?} does not name the size it refused"
    );
    // And the boundary is accepted: /16 is exactly the cap.
    let ips = scan::expand_cidr("10.0.0.0/16").expect("the cap itself is legal");
    assert_eq!(
        ips.len(),
        65534,
        "a /16 must expand to the cap minus the network and broadcast addresses"
    );
}

#[test]
fn the_result_json_matches_the_reference_shape() {
    let v = vectors();
    for row in v["result_shape"].as_array().expect("result_shape") {
        let name = row["name"].as_str().unwrap();
        let want = row["json"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");

        // Rebuilt from the file's own JSON, so the FIELD NAMES and the
        // omissions are compared and not only the values.
        let parsed: Value = serde_json::from_str(want).expect("the file's JSON parses");
        let rebuilt: Vec<core_rs::scan::ScanResult> = match parsed.as_array() {
            None => Vec::new(), // `null`: a scan that found nothing
            Some(rows) => rows
                .iter()
                .map(|r| core_rs::scan::ScanResult {
                    ip: r["ip"].as_str().unwrap().to_string(),
                    alive: r["alive"].as_bool().unwrap(),
                    open_ports: ports_of(&r["open_ports"]),
                    latency_ms: r["latency_ms"].as_i64().unwrap_or(0),
                    hostname: r["hostname"].as_str().unwrap_or("").to_string(),
                })
                .collect(),
        };
        let got = serde_json::to_string(&rebuilt).expect("serialises");
        // A SCAN THAT FOUND NOTHING IS `null`, because that is what Go's
        // json.Marshal writes for a nil slice. serde has no nil slice, so
        // scan() writes the literal — and this is the assertion that keeps it
        // from drifting back to `[]`, which an operator's parser reads
        // differently.
        if want == "null" {
            assert_eq!(
                scan::scan("127.0.0.1 1 --timeout 1").expect("a scan of a closed port"),
                "null",
                "an empty result must serialise as `null`, as Go's does"
            );
            continue;
        }
        assert_eq!(got, want, "result_shape/{name}: {why}");
    }
}

#[test]
fn a_connect_scan_finds_a_listener_on_this_host() {
    // The one end-to-end check that needs no network: a real listener on
    // loopback, found through the whole path from the argument string.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
    let port = listener.local_addr().expect("its address").port();

    let out = scan::scan(&format!("127.0.0.1 {port} --timeout 500")).expect("the scan runs");
    let parsed: Value = serde_json::from_str(&out).expect("the reply is JSON");
    let rows = parsed.as_array().expect("an array");
    assert_eq!(rows.len(), 1, "the listener was not found: {out}");
    assert_eq!(rows[0]["ip"].as_str().unwrap(), "127.0.0.1");
    assert!(rows[0]["alive"].as_bool().unwrap());
    assert_eq!(ports_of(&rows[0]["open_ports"]), vec![port]);
}

#[test]
fn a_closed_port_is_not_reported_at_all() {
    // Only hosts that answered are in the reply — a closed host is absent, not
    // present with alive=false. A port that reported every host would hand the
    // operator 65534 rows for a /16.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    drop(listener); // now nothing is listening there

    let out = scan::scan(&format!("127.0.0.1 {port} --timeout 300")).expect("the scan runs");
    assert_eq!(
        out, "null",
        "a closed port produced {out}; a host that did not answer must not appear, and an \
         empty result is `null` as Go writes it"
    );
}

#[test]
fn the_syn_flag_falls_back_instead_of_failing() {
    // This core has no raw-socket path, so --syn takes the same documented
    // fallback every unprivileged Go rascal takes: a connect scan. It must not
    // be an error, and it must still find a listener.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its address").port();

    let out = scan::scan(&format!("127.0.0.1 {port} --syn --timeout 500"))
        .expect("--syn must fall back, not fail");
    // THE NOTE LEADS NOW, and this test failing on it was the proof that it
    // arrives: it used to parse the whole reply as JSON, which is exactly how a
    // dropped note stayed invisible. The reference sends the note as a separate
    // out-of-band message; this core has one channel, so it is the first line.
    let (note, body) = out
        .split_once('\n')
        .unwrap_or_else(|| panic!("--syn must report its fallback before the JSON: {out}"));
    assert_eq!(
        note,
        scan::syn_fallback_note(),
        "the fallback note is not the reference's words"
    );
    let parsed: Value = serde_json::from_str(body).expect("JSON");
    assert_eq!(
        parsed.as_array().map(|a| a.len()),
        Some(1),
        "the fallback scan found nothing: {out}"
    );
}

#[test]
fn a_randomised_source_port_still_connects() {
    // The flag is implemented rather than accepted-and-ignored: accepting it
    // silently would give an operator less OPSEC than they asked for. This
    // checks the socket still reaches the target with a bound local port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its address").port();

    let out = scan::scan(&format!("127.0.0.1 {port} --rand-src-port --timeout 500"))
        .expect("the scan runs");
    let parsed: Value = serde_json::from_str(&out).expect("JSON");
    assert_eq!(
        parsed.as_array().map(|a| a.len()),
        Some(1),
        "binding a random source port broke the connect: {out}"
    );
}

#[test]
fn jitter_actually_delays_the_sweep() {
    // Otherwise the knob is decoration. Two ports with a 150 ms floor must take
    // at least 300 ms, and a port that parsed the flag and never slept would
    // finish instantly.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its address").port();

    let started = std::time::Instant::now();
    let _ = scan::scan(&format!(
        "127.0.0.1 {port},{port} --jitter 150-150 --timeout 300"
    ))
    .expect("the scan runs");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(280),
        "the sweep took {took:?} for two probes with a 150 ms jitter floor: the delay is not \
         being applied"
    );
}

/// The sweep's thread count is bounded, whatever `--concurrency` asked for.
///
/// THE DEFECT THIS PINS: `workers` was `concurrency.max(1).min(hosts)` with no
/// ceiling, and `--concurrency` only has to be at least 1 — so
/// `scan 10.0.0.0/16 --concurrency 20000` asked for twenty thousand OS threads
/// and `std::thread::Scope::spawn` PANICS when the OS refuses. That panic landed
/// in a command worker with nothing to catch it, so one scan could retire a
/// quarter of this core's command capacity for good.
///
/// A THREAD IS NOT A GOROUTINE, which is why this is not a divergence in intent:
/// `pkg/command/scan.go:403` spawns `opts.concurrency` goroutines and a
/// goroutine starts on a few kilobytes of growable stack, so the same number is
/// merely wasteful there.
///
/// THE PARSED VALUE IS UNCHANGED, and that is the half this test has to prove
/// too: `scan-vectors.json` pins what `--concurrency n` parses to, so the cap
/// belongs at the spawn site and an operator's number stays their number.
#[test]
fn the_sweep_thread_count_is_capped_but_the_parsed_concurrency_is_not() {
    let (_, opts) = scan::parse_scan_args("10.0.0.0/30 --concurrency 20000").expect("a legal line");
    assert_eq!(
        opts.concurrency, 20000,
        "the parsed value must survive untouched; the vectors pin it"
    );
    // AND THE CAP IS ASSERTED WHERE IT IS APPLIED, over inputs.
    //
    // THIS USED TO READ `assert!(MAX_SWEEP_THREADS >= 1 && <= 4096)` — a
    // comparison between two literals, which clippy flags as
    // `assertions_on_constants` and which cannot fail for any input. It said a
    // constant is a number, while this test's own name claims the thread count
    // is CAPPED. The clamp lived inline in a private `sweep`, so nothing could
    // observe it; `sweep_worker_count` exists now for exactly that reason.
    for (concurrency, hosts, want, why) in [
        (
            20000usize,
            1024usize,
            512usize,
            "the ceiling, which is the whole point",
        ),
        (
            scan::MAX_SWEEP_THREADS + 1,
            4096,
            scan::MAX_SWEEP_THREADS,
            "one over the ceiling is the ceiling, so the bound is <= and not <",
        ),
        (
            scan::MAX_SWEEP_THREADS,
            4096,
            scan::MAX_SWEEP_THREADS,
            "and exactly the ceiling is allowed through unchanged",
        ),
        (
            0,
            10,
            1,
            "a concurrency of 0 would spawn no workers and hang on a channel nobody reads",
        ),
        (
            8,
            3,
            3,
            "more workers than addresses is threads that start, find an empty queue and exit",
        ),
        (
            4,
            0,
            1,
            "no hosts still yields one worker, which exits — cheaper than a branch",
        ),
        (1, 1, 1, "the smallest real sweep"),
    ] {
        let got = scan::sweep_worker_count(concurrency, hosts);
        assert_eq!(
            got, want,
            "sweep_worker_count({concurrency}, {hosts}) = {got}, want {want}: {why}"
        );
    }

    // AND IT NEVER EXCEEDS THE CEILING, for any concurrency at all — the
    // property the table above samples.
    for concurrency in [1, 7, 511, 512, 513, 20000, usize::MAX] {
        let got = scan::sweep_worker_count(concurrency, usize::MAX);
        assert!(
            (1..=scan::MAX_SWEEP_THREADS).contains(&got),
            "sweep_worker_count({concurrency}, MAX) = {got}, outside 1..={}",
            scan::MAX_SWEEP_THREADS
        );
    }

    // AND THE SWEEP ACTUALLY RUNS with that line, which is the part a constant
    // alone cannot show: before the cap this either panicked or exhausted the
    // process's thread budget. /30 is four addresses, so this probes nothing
    // slow and still goes through the spawn path.
    let out = scan::scan("127.0.0.0/30 --concurrency 20000 --timeout 1");
    assert!(
        out.is_ok(),
        "a sweep with an absurd --concurrency must still answer: {out:?}"
    );
}

/// THE `--syn` FALLBACK NOTE REACHES THE OPERATOR, and its words are the
/// reference's.
///
/// THE DEFECT THIS PINS: the note was built into a `let _note` and dropped, so
/// `scan <cidr> --syn` returned well-formed JSON and the operator believed a
/// half-open scan had run. A connect scan COMPLETES the handshake — the target
/// application logs it and an IDS scores it differently — so a containment
/// decision rested on a false belief. Against a Go peer they are told:
/// `pkg/command/scan.go` calls it "Honest fallback — never claim a SYN scan ran
/// when it didn't".
///
/// AND THE EXCUSING COMMENT PICKED THE ONE CASE THAT NEVER HAPPENS — "exactly
/// as a Go rascal's does when its context carries no callback" — while
/// `pkg/command/handler.go` installs `progress_callback` on EVERY
/// mesh-delivered command. Found by review 2026-11-30.
///
/// THE TWO CONSTANTS ARE THE REFERENCE'S, read from the vectors rather than
/// from this crate: `syn_fallback_note_prefix` and `syn_fallback_note_suffix`
/// were in the contract file and read by NOTHING in the crate before today.
#[test]
fn the_syn_fallback_note_rides_in_the_reply_and_uses_the_references_words() {
    let v = vectors();
    let c = &v["constants"];
    let prefix = c["syn_fallback_note_prefix"]
        .as_str()
        .expect("syn_fallback_note_prefix");
    let suffix = c["syn_fallback_note_suffix"]
        .as_str()
        .expect("syn_fallback_note_suffix");
    let unsupported = c["syn_unsupported_error"]
        .as_str()
        .expect("syn_unsupported_error");

    assert_eq!(
        scan::syn_fallback_note(),
        format!("{prefix}{unsupported}{suffix}"),
        "the note this core builds is not the one the reference emits, so two peers tell an \
         operator different things about the same downgrade"
    );

    // AND IT IS IN THE REPLY. A loopback /32 keeps this off the network: one
    // host, one port, and the shape of the answer is what is under test.
    let out = scan::scan("127.0.0.1 9 --syn --timeout 300").expect("the fallback scan runs");
    let first = out.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        scan::syn_fallback_note(),
        "the reply's first line is {first:?}. The note must travel with the answer: this core \
         has one channel, where the reference sends an out-of-band progress message first"
    );
    assert!(
        out.lines().count() >= 2,
        "the note arrived without the JSON behind it"
    );
    let (_, body) = out.split_once('\n').expect("the note and the JSON");
    serde_json::from_str::<serde_json::Value>(body)
        .unwrap_or_else(|e| panic!("the body after the note is not JSON any more: {e}\n{body}"));

    // AND A SCAN WITHOUT --syn CARRIES NO NOTE, or every reply would start with
    // a line about a downgrade that did not happen.
    let plain = scan::scan("127.0.0.1 9 --timeout 300").expect("the plain scan runs");
    assert!(
        !plain.contains(suffix),
        "a scan without --syn reported a SYN fallback: {plain}"
    );
    serde_json::from_str::<serde_json::Value>(&plain)
        .unwrap_or_else(|e| panic!("a plain reply must be bare JSON: {e}"));
}
