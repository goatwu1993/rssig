//! TSA-006's matcher of a TSTInfo `tsa` name (TSA-T005), through the
//! engine's fuzzing-only `fuzz_tsa_name`, which the `verify_*` targets reach
//! only after a token's signature verifies. The input is a run of DER
//! objects: the `tsa` field, the TSA certificate's subject, then its
//! subjectAltName extensions' `extnValue` OCTET STRINGs (any other object
//! passes as the value as it is). The target only calls `run` in
//! `engine/tests/common/tsa_name_input.rs`, which holds the split, the calls
//! and the properties it asserts (the same input gives the same result; a
//! name matches the subject or subjectAltName built from it; matching is
//! symmetric whenever both ways are a match or a mismatch), and which
//! `engine/src/tests/tsa_name_seeds.rs` includes to check that the seeds
//! reach the matcher. Offline: no clock, network or filesystem.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::{VerificationError, fuzz_tsa_name};

#[path = "../../engine/tests/common/tsa_name_input.rs"]
mod input;

fuzz_target!(|data: &[u8]| {
    input::run(data, |_, _| {});
});
