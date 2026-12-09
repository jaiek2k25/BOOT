// Smoke test for the binding crate.
//
//   cargo test --manifest-path executor/pybind/Cargo.toml --features test
//
// Verifies the binding crate can reach the verifier, without building the
// extension module itself (which needs maturin's feature set).
use boot_executor_core as core;

#[test]
fn core_is_reachable_from_the_binding_crate() {
    assert_eq!(
        core::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn hmac_is_reachable_from_the_binding_crate() {
    assert_eq!(
        core::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}
