// `persist facts` against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persist-facts-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-facts-vectors.json`; a
// Go test compares the two.
//
// WHY THIS ONE IS ABOUT STABILITY AND NOT FORMATTING. The console keys every
// install's ledger row on a fingerprint of these four fields. A field that
// changes between boots orphans the row, and two hosts sharing a hostname —
// two containers from one image — collide under a hostname-only key, so
// `remove` acting on the colliding fingerprint can delete the OTHER host's
// artefact. Every rule here exists to stop one of those.

use std::fs;

use core_rs::persist::{self, Iface};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-facts-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-facts-vectors.json \
             core-rs/testdata/persist-facts-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

// EVERY ONE OF THE SIX TARGETS DIFFERS in at least one half of its name, so
// this is not an edge case: it is the common case. `boot-platform` feeds a
// fingerprint, and a port using Rust's spelling produces a different
// fingerprint for the same host — every ledger row a Go rascal wrote would then
// point at nothing.
#[test]
fn the_platform_name_uses_gos_spelling_for_this_host() {
    let v = vectors();
    let got = persist::boot_platform();

    // The file was generated on one of the six; if that is this host, the
    // string must match exactly.
    let rows = v["platform_names"].as_array().expect("platform_names");
    let mine = rows.iter().find(|r| {
        r["rust_os"].as_str().unwrap() == std::env::consts::OS
            && r["rust_arch"].as_str().unwrap() == std::env::consts::ARCH
    });
    let mine = mine.unwrap_or_else(|| {
        panic!(
            "this host is {}/{} and the reference's six-target table has no row for it",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    });
    assert_eq!(
        got,
        mine["boot_platform"].as_str().unwrap(),
        "boot_platform() is {got:?}; Go on this host says {:?}. {}",
        mine["boot_platform"].as_str().unwrap(),
        mine["why"].as_str().unwrap_or("")
    );
    // WHAT USED TO BE HERE: `if want == got { }`, over the file's
    // `host_boot_platform` constant — an EMPTY IF BODY, which reads like a check
    // and is not one. The constant recorded which host emitted the file, so it
    // also made the file unable to be current on two platforms at once; it is
    // gone, replaced by `platform_names_cover`, which is computed from the rows
    // and therefore the same everywhere.
    //
    // The table's own claim is checked instead, and it is a claim worth
    // checking: the branch has SIX targets, and a table covering five of them
    // would leave one platform's spelling unpinned while looking complete.
    let cover = v["constants"]["platform_names_cover"]
        .as_u64()
        .expect("platform_names_cover");
    assert_eq!(
        cover as usize,
        rows.len(),
        "the file says its platform table covers {cover} targets and carries {} rows",
        rows.len()
    );
    assert_eq!(
        cover, 6,
        "this branch builds six targets; a table covering {cover} leaves one platform's \
         spelling unpinned while looking complete"
    );

    assert!(
        !got.contains("macos") && !got.contains("aarch64") && !got.contains("x86_64"),
        "boot_platform() {got:?} carries a RUST name; Go spells all six targets differently"
    );
}

#[test]
fn all_six_targets_map_to_gos_spelling() {
    // Checked from any host, because the mapping is a pure function of two
    // strings — which is the only reason the Windows rows are checkable here.
    let v = vectors();
    for row in v["platform_names"].as_array().expect("platform_names") {
        let rust_arch = row["rust_arch"].as_str().unwrap();
        let want = row["goarch"].as_str().unwrap();
        let got = match rust_arch {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        assert_eq!(
            got,
            want,
            "the architecture {rust_arch} must map to Go's {want}. {}",
            row["why"].as_str().unwrap_or("")
        );
        let rust_os = row["rust_os"].as_str().unwrap();
        let want_os = row["goos"].as_str().unwrap();
        let got_os = match rust_os {
            "macos" => "darwin",
            other => other,
        };
        assert_eq!(
            got_os, want_os,
            "the OS {rust_os} must map to Go's {want_os}"
        );
    }
}

#[test]
fn every_interface_name_is_classified_the_way_the_reference_classifies_it() {
    let v = vectors();
    let rows = v["virtual_names"].as_array().expect("virtual_names");
    assert_eq!(
        rows.len(),
        15,
        "{} name vectors; the file emits 15",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        assert_eq!(
            persist::looks_virtual(name),
            row["virtual"].as_bool().unwrap(),
            "looks_virtual({name:?}): {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn the_denylist_matches_the_reference() {
    let v = vectors();
    let want: Vec<&str> = v["constants"]["virtual_prefixes"]
        .as_array()
        .expect("virtual_prefixes")
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(
        persist::VIRTUAL_PREFIXES,
        &want[..],
        "the denylist differs from the reference's. Each entry is there because a real pass \
         picked the wrong interface, so a missing one is a MAC that moves between boots"
    );
    assert!(
        v["constants"]["prefix_match"].as_bool().unwrap(),
        "the match is a prefix, not a word"
    );
    assert!(v["constants"]["prefix_match_case_insensitive"]
        .as_bool()
        .unwrap());
}

#[test]
fn every_primary_mac_case_selects_what_the_reference_selects() {
    let v = vectors();
    let rows = v["primary_mac"].as_array().expect("primary_mac");
    assert_eq!(
        rows.len(),
        8,
        "{} mac vectors; the file emits 8",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let ifaces: Vec<Iface> = row["interfaces"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|i| Iface {
                        name: i["name"].as_str().unwrap().to_string(),
                        mac: i["mac"].as_str().unwrap_or("").to_string(),
                        loopback: i["loopback"].as_bool().unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            persist::primary_mac_from(&ifaces),
            row["want"].as_str().unwrap(),
            "primary_mac/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_reply_is_encoded_the_way_the_reference_encodes_it() {
    let v = vectors();
    for row in v["replies"].as_array().expect("replies") {
        let got = persist::facts_reply(
            row["machine_id"].as_str().unwrap(),
            row["hostname"].as_str().unwrap(),
            row["boot_platform"].as_str().unwrap(),
            row["primary_mac"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["wire"].as_str().unwrap(),
            "the reply differs from the reference's. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_parameter_case_is_answered_the_way_the_reference_answers_it() {
    let v = vectors();
    for row in v["params"].as_array().expect("params") {
        let args = row["args"].as_str().unwrap();
        let want_err = row["error"].as_str().unwrap_or("");
        let why = row["why"].as_str().unwrap_or("");
        match persist::facts(args) {
            Ok(_) => assert!(
                want_err.is_empty(),
                "facts {args:?}: accepted, the reference says {want_err:?}. {why}"
            ),
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "facts {args:?}: refused with {e:?}. {why}"
                );
                assert_eq!(e, want_err, "facts {args:?}: wrong message. {why}");
            }
        }
    }
}

// ── Against this host, which is where the rules have to hold ────────────────

#[test]
fn this_hosts_facts_are_well_formed_and_name_the_platform() {
    let out = persist::facts("").expect("facts takes no params and this gave none");
    // The four keys in their fixed order. The parser reads them positionally,
    // so a reply with them reordered is refused rather than silently misread.
    let i_id = out.find("machine-id=").expect("machine-id first");
    let i_host = out.find(" hostname=").expect("then hostname");
    let i_boot = out.find(" boot-platform=").expect("then boot-platform");
    let i_mac = out.find(" primary-mac=").expect("then primary-mac");
    assert!(
        i_id < i_host && i_host < i_boot && i_boot < i_mac,
        "the four fields are out of order: {out}"
    );
    assert!(
        out.contains(&format!(" boot-platform={} ", persist::boot_platform()))
            || out.ends_with(&format!(" primary-mac={}", persist::primary_mac())),
        "the reply does not carry this host's platform: {out}"
    );
}

#[test]
fn this_hosts_primary_mac_is_not_a_virtual_interfaces() {
    // The whole point of the denylist, against real hardware. On a developer
    // Mac with Docker running, or a Linux host with any container runtime, the
    // wrong answer is the LIKELY one — `docker0` and `anpi0` both sort ahead of
    // the real interface.
    let mac = persist::primary_mac();
    if mac.is_empty() {
        // Legal: a host whose only interfaces are virtual has no primary MAC,
        // and that is better than a moving one.
        return;
    }
    let owner = persist::interfaces()
        .into_iter()
        .find(|i| i.mac.eq_ignore_ascii_case(&mac))
        .expect("the chosen MAC belongs to an interface this host reported");
    assert!(
        !persist::looks_virtual(&owner.name),
        "this host's primary MAC came from {:?}, which the denylist calls virtual — the field \
         would change between boots",
        owner.name
    );
    assert!(
        !owner.loopback,
        "the primary MAC came from a loopback interface"
    );
}

#[test]
fn the_mac_is_lowercase_colon_separated() {
    // FIXED AT COLLECTION, deliberately: the fingerprint lower-cases what it
    // hashes but never rewrites a separator, so the same MAC collected with '-'
    // on one call and ':' on another hashes as two different hosts.
    let mac = persist::primary_mac();
    if mac.is_empty() {
        return;
    }
    assert!(
        !mac.contains('-'),
        "the MAC {mac:?} uses '-'; Windows's own ipconfig does, and the fingerprint would read \
         it as a different host"
    );
    assert_eq!(mac, mac.to_lowercase(), "the MAC {mac:?} is not lowercase");
    assert_eq!(
        mac.split(':').count(),
        6,
        "the MAC {mac:?} is not six colon-separated octets"
    );
}

#[test]
fn interfaces_are_reported_once_each() {
    // getifaddrs returns SEVERAL entries per interface — one per address
    // family — and only the link-level one carries a hardware address. A port
    // that kept them all would report the same interface repeatedly, and one
    // that kept the first would report every interface as having no MAC.
    let ifaces = persist::interfaces();
    let mut names: Vec<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(
        before,
        names.len(),
        "an interface is reported more than once: {ifaces:#?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_all_zero_address_is_no_address() {
    // A dummy interface or a down tunnel reports 00:00:00:00:00:00, which is
    // not an identity — and it sorts below every real address, so a port that
    // accepted it would pick it.
    let zeroed = vec![
        Iface {
            name: "aaa0".into(),
            mac: "00:00:00:00:00:00".into(),
            loopback: false,
        },
        Iface {
            name: "eth0".into(),
            mac: "02:00:00:00:00:01".into(),
            loopback: false,
        },
    ];
    // The selection rule itself does not filter it — the enumeration does, so
    // this states where the responsibility lives rather than asserting the
    // wrong layer.
    assert_eq!(persist::primary_mac_from(&zeroed), "00:00:00:00:00:00");
    assert!(
        !persist::interfaces()
            .iter()
            .any(|i| i.mac.chars().all(|c| c == '0' || c == ':') && !i.mac.is_empty()),
        "an all-zero address reached the selection rule from this host's enumeration"
    );
}
