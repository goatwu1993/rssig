//! The choice the `verify_retrieval` fuzz target makes of the inputs it pads
//! past the allowance (BUILD-T032).

#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/retrieval_padding.rs"]
mod padding;

use std::path::Path;

/// Padding is three bodies of megabytes, about half a second under the fuzz
/// build, so the target's seeds must reach it about one time in sixteen: all of them, DER
/// ones included, which start with one octet.
#[test]
fn the_padded_source_gets_about_one_seed_in_sixteen() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let targets = std::fs::read_to_string(root.join("fuzz/targets.txt")).unwrap();
    let extensions: Vec<&str> = targets
        .lines()
        .find_map(|line| line.strip_prefix("verify_retrieval "))
        .expect("fuzz/targets.txt lists verify_retrieval")
        .split_whitespace()
        .collect();
    let (mut seeds, mut padded, mut der, mut padded_der) = (0, 0, 0, 0);
    for entry in std::fs::read_dir(root.join("tests/fixtures")).unwrap() {
        let path = entry.unwrap().path();
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !extensions.contains(&extension) {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        // An input that starts `MZ` is the signed artifact, never padded.
        if data.starts_with(b"MZ") {
            continue;
        }
        let gets = usize::from(padding::gets_padded(&data));
        seeds += 1;
        padded += gets;
        if data.first() == Some(&0x30) {
            der += 1;
            padded_der += gets;
        }
    }
    for (what, padded, seeds) in [("seeds", padded, seeds), ("DER seeds", padded_der, der)] {
        assert!(
            padded > 0 && padded * 8 <= seeds,
            "{padded} of {seeds} {what} are padded"
        );
    }
}

/// The `Padded` source reads the envelope of a body for the issuer of the
/// certificate asked about (CRL-062), here the leaf of
/// `crl-leaf-crl-dp-multi.exe`, "SEC-06 issuer": a seed CRL of that issuer is
/// among those padded, or no seed reaches a claimed envelope there.
#[test]
fn a_padded_crl_seed_claims_the_padded_artifacts_issuer() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures");
    let claims = |data: &[u8]| data.windows(13).any(|w| w == b"SEC-06 issuer");
    assert!(claims(
        &std::fs::read(fixtures.join("crl-leaf-crl-dp-multi.exe")).unwrap()
    ));
    let padded = std::fs::read_dir(&fixtures)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "crl"))
        .map(|path| std::fs::read(path).unwrap())
        .filter(|data| padding::gets_padded(data) && claims(data))
        .count();
    assert!(padded > 0, "no padded seed CRL claims the issuer");
}

#[test]
fn the_verify_retrieval_target_pads_what_gets_padded_chooses() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/fuzz_targets/verify_retrieval.rs");
    let source = std::fs::read_to_string(path).unwrap();
    for line in [
        "#[path = \"../../engine/tests/common/retrieval_padding.rs\"]",
        "if padding::gets_padded(data) {",
    ] {
        assert!(
            source.lines().any(|found| found.trim() == line),
            "the target has no line `{line}`"
        );
    }
}
