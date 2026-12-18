//! rustprobe — the Task-2 toolchain gate's instrument.
//!
//! Not product code. It exists to make the Rust toolchain embed gate measure
//! something real: a `boring2` `SslConnector` is built and configured with the
//! same calls `spike-rust-mesh/rdspike/src/tlsmimic.rs` used to match Chrome
//! 133's JA4 fingerprint (see that spike's README, "Result 4"). Exercising
//! these calls — not just listing boring2 as a dependency — is what forces the
//! linker to keep boring-sys's BoringSSL rather than dead-code-eliminate it,
//! so the gate's five expensive moving parts (rustup target, mingw-w64, nasm,
//! the CMake toolchain file, bindgen's clang args) are all actually exercised.
//!
//! Deliberately excluded: keyderiv, the mesh, and everything else that is
//! product code reserved for Task 3 onward.

use boring2::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

fn main() {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("SslConnector::builder");
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .expect("set_min_proto_version");
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .expect("set_max_proto_version");
    builder.set_grease_enabled(true);
    let connector = builder.build();

    println!(
        "rustprobe: boring2 SslConnector built ({} ctx), BoringSSL is linked and live",
        std::mem::size_of_val(connector.context())
    );
}
