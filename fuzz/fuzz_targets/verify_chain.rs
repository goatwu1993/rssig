//! The test-only `harness::verify_chain` (TEST-T028),
//! `harness::verify_chain_without_signer_usage` (PATH-T038) and, with policy
//! inputs taken from the input's last octet,
//! `harness::verify_chain_without_signer_usage_with_policy_inputs`
//! (PATH-T039): path validation
//! of untrusted certificates with no signature around them, as the x509-limbo
//! and NIST PKITS harnesses drive it. The input is a run of DER objects, the
//! first the leaf and the rest candidate intermediates, offered beside one
//! fixed CA (`path-ca-good-eku.der`). The store is fixed: the test roots
//! `root.der` and `path-root.der` with their CRLs. All of it, the calls
//! included, is `run` in `engine/tests/common/verify_chain_input.rs`, shared
//! with `engine/tests/chain_harness.rs`, which checks the seeds through it:
//! `path-leaf.der` reaches an accepted code-signing path and revocation
//! evaluation (`the_code_signing_seed_is_an_accepted_path`), and
//! `path-chain-leaf-no-eku.der`, a signer without an extKeyUsage then its
//! issuer, a path `verify_chain_without_signer_usage` accepts, and since
//! PATH-T054 `verify_chain` for codeSigning too, through PATH-007's rule
//! for a signer without an extKeyUsage
//! (`the_chain_seed_without_an_eku_is_an_accepted_path`, TEST-T037).
//! Offline: no system roots, clock, network or filesystem.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rssig_engine::TrustStore;

#[path = "../../engine/tests/common/verify_chain_input.rs"]
mod input;

static TRUST: LazyLock<TrustStore> = LazyLock::new(input::trust);

fuzz_target!(|data: &[u8]| {
    input::run(&TRUST, data, drop);
});
