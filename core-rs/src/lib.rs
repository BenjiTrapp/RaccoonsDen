//! The Rust core of the agent: a second implementation of what the Go tree does,
//! checked against vectors the Go side emits rather than against the Go code.

pub mod agent;
pub mod beacon;
pub mod capmod;
pub mod command_verify;
pub mod commands;
pub mod corecfg;
pub mod direct;
pub mod direct_service;
pub mod dll_family;
pub mod dll_proxy;
pub mod dylib_family;
pub mod dylib_proxy;
pub mod envelope;
pub mod exec;
pub mod file;
pub mod file_service;
pub mod fs_handshake;
pub mod gatekeeper;
// Go's `%q` with Go's own printable table, emitted by the Go side: a refusal
// that renders an invisible character invisibly reports the rejected value as
// identical to a legal one. (It sat above `envelope` until 2026-12-09 — review
// D-M2 — where it described a module that does none of this.)
pub mod go_quote;
// Go's `strings.EqualFold` with Go's own case-folding table: not "lowercase
// both and compare", which disagrees on 84 runes.
pub mod go_fold;
pub mod keyderiv;
pub mod mesh;
pub mod morph;
pub mod node;
pub mod persist;
pub mod persist_apply;
pub mod persist_linux;
pub mod persistwire;
pub mod refusal;
pub mod scan;
pub mod shaper;
pub mod stealth;
// `tunnel`'s pure layer: the verbs, the options, the path tables, the status
// rendering AND four host reads, held to
// pkg/command/testdata/tunnel-vectors.json. The Chrome work is refused by name
// — see the module doc. (It sat above `keyderiv` until 2026-12-09 — review
// D-M2 — where it described the key schedule.)
pub mod tunnel;
pub mod via;
pub mod via_service;
pub mod wire;
