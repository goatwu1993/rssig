//! What `verify` reports for an input that matches no supported format
//! (CLI candidate rule `format-detection`): `unsupported_format` at `input`,
//! naming a security catalog, and never `invalid_pe` for bytes without `MZ`.
use super::support::*;
use rssig_engine::{
    domain::{ErrorCode, Stage},
    parse::SignedData,
};

/// szOID_CTL, the eContentType of a certificate trust list; a security
/// catalog is one whose subjectUsage lists szOID_CATALOG_LIST.
const CTL: &str = "1.3.6.1.4.1.311.10.1";

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// The fixture is what the case assumes: a DER SignedData whose
/// eContentType is szOID_CTL and whose CTL subjectUsage, its first field,
/// lists szOID_CATALOG_LIST (1.3.6.1.4.1.311.12.1.1).
#[test]
fn the_catalog_fixture_is_signed_data_carrying_a_catalog_ctl() {
    let bytes = fixture_bytes("unsupported-format-catalog.cat");
    let signed = SignedData::parse(&bytes).unwrap();
    assert_eq!(signed.content_type().to_string(), CTL);
    assert_eq!(signed.signer_infos().len(), 1);
    // The CTL itself, `SEQUENCE { SEQUENCE { OID szOID_CATALOG_LIST } ...`,
    // with no `[0]` wrapper; the offset assumes a CTL under 128 bytes.
    let content = signed.content_der().unwrap();
    assert_eq!(content[0], 0x30);
    let usage = [
        0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01,
    ];
    assert_eq!(&content[2..2 + usage.len()], usage);
}

/// The text fixtures carry no binary magic, no signature marker and no
/// filename hint detection reads, so only the absence of a supported format
/// can decide their result: detection itself, given each file's name, says so.
#[test]
fn the_text_fixtures_match_no_supported_format() {
    for name in ["unsupported-format.mof", "not-pe.bin"] {
        let bytes = fixture_bytes(name);
        let error = rssig_engine::format::detect(&bytes, Some(name)).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedFormat, "{name}");
        assert!(error.details.is_empty(), "{name}");
    }
    let catalog = fixture_bytes("unsupported-format-catalog.cat");
    let error =
        rssig_engine::format::detect(&catalog, Some("unsupported-format-catalog.cat")).unwrap_err();
    assert_eq!(error.details["recognized_format"], "security_catalog");
}

#[test]
fn a_security_catalog_is_an_unsupported_format_named_as_a_catalog() {
    for arguments in [INTEGRITY, TRUSTED] {
        let output = run_fixture("unsupported-format-catalog.cat", arguments);
        expect_failure(
            &output,
            1,
            "unsupported_format",
            "Unsupported input format",
            Some("input"),
            Some("security catalog"),
        );
        let error = &output.json["results"][0]["error"];
        assert_eq!(
            error["details"],
            serde_json::json!({"recognized_format": "security_catalog"})
        );
        // The error is the file's, not a signature's: no signature is listed
        // beside it.
        assert!(output.json["results"][0].get("signatures").is_none());
        let typed = output.failure();
        assert_eq!(typed.code, ErrorCode::UnsupportedFormat);
        assert_eq!(typed.stage, Stage::Input);
        assert_eq!(typed.details["recognized_format"], "security_catalog");
    }
}

/// The same trust list with a root-list usage, as in authroot.stl, is not a
/// catalog: it is unsupported and unnamed.
#[test]
fn a_trust_list_of_another_usage_is_an_unsupported_format_without_a_name() {
    let output = run_fixture("unsupported-format-root-list.stl", INTEGRITY);
    expect_failure(
        &output,
        1,
        "unsupported_format",
        "Unsupported input format",
        Some("input"),
        Some("matches no supported format"),
    );
    assert_eq!(
        output.json["results"][0]["error"]["details"],
        serde_json::json!({})
    );
    assert!(output.failure().details.is_empty());
    // The fixture is a well-formed CTL whose usage, szOID_ROOT_LIST_SIGNER,
    // is all that keeps it from being named: the same bytes with that usage
    // replaced by szOID_CATALOG_LIST (an OID of the same length) are named.
    let root_list = fixture_bytes("unsupported-format-root-list.stl");
    let signed = SignedData::parse(&root_list).unwrap();
    assert_eq!(signed.content_type().to_string(), CTL);
    let usage = [0x06, 0x0a, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x0a, 3, 9];
    let catalog_usage = [0x06, 0x0a, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x0c, 1, 1];
    let content = signed.content_der().unwrap();
    assert_eq!(
        &content[2..2 + 2 + usage.len()],
        [&[0x30, 0x0c][..], &usage].concat()
    );
    let at = root_list
        .windows(usage.len())
        .position(|w| w == usage)
        .unwrap();
    let mut swapped = root_list.clone();
    swapped[at..at + usage.len()].copy_from_slice(&catalog_usage);
    let named = rssig_engine::format::detect(&swapped, None).unwrap_err();
    assert_eq!(named.details["recognized_format"], "security_catalog");
}

#[test]
fn text_of_no_supported_format_is_an_unsupported_format_without_a_name() {
    for name in ["unsupported-format.mof", "not-pe.bin"] {
        let output = run_fixture(name, INTEGRITY);
        expect_failure(
            &output,
            1,
            "unsupported_format",
            "Unsupported input format",
            Some("input"),
            Some("matches no supported format"),
        );
        let error = &output.json["results"][0]["error"];
        assert_eq!(error["details"], serde_json::json!({}), "{name}");
        assert!(!error["detail"].as_str().unwrap().contains("MZ"), "{name}");
        let typed = output.failure();
        assert_eq!(typed.code, ErrorCode::UnsupportedFormat);
        assert_eq!(typed.stage, Stage::Input);
        assert!(typed.details.is_empty());
    }
}

/// A file that starts with `MZ` is a PE to detection, however broken.
#[test]
fn a_broken_file_that_starts_with_mz_stays_invalid_pe() {
    let output = run_fixture("bad-truncated.exe", INTEGRITY);
    expect_failure(
        &output,
        1,
        "invalid_pe",
        "Invalid PE image",
        Some("pe"),
        Some("truncated optional header"),
    );
}

/// LIMIT-T014: through the CLI the host's per-file input limit decides
/// before detection, so input of no supported format past it is
/// `resource_limit_exceeded` (`input_bytes`) at `input`, not
/// `unsupported_format`. The limit's ceiling, 128 MiB, is the container
/// reservation (`detection_decides_before_the_container_reservation` in
/// `engine/tests/format_selection.rs`), so no CLI input reaches detection
/// past it; a higher ceiling is a configuration error.
#[test]
fn over_the_input_limit_the_host_limit_decides_before_detection() {
    let output = run_fixture(
        "not-pe.bin",
        &[INTEGRITY, &["--max-input-bytes", "24"]].concat(),
    );
    assert_eq!(output.exit_code, 1);
    let error = output.failure();
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.stage, Stage::Input);
    assert_eq!(error.details["resource"], "input_bytes");
    assert_eq!(error.details["limit"], 24);
    // The fixture is past the limit by one byte and matches no format.
    assert_eq!(fixture_bytes("not-pe.bin").len(), 25);
    let detected = rssig_engine::format::detect(&fixture_bytes("not-pe.bin"), None);
    assert_eq!(detected.unwrap_err().code, ErrorCode::UnsupportedFormat);
    let ceiling = (128 * 1024 * 1024).to_string();
    let at_ceiling = run_fixture(
        "not-pe.bin",
        &[INTEGRITY, &["--max-input-bytes", &ceiling]].concat(),
    );
    assert_eq!(at_ceiling.failure().code, ErrorCode::UnsupportedFormat);
    let past = (128 * 1024 * 1024 + 1).to_string();
    expect_command_error(
        "not-pe.bin",
        &[INTEGRITY, &["--max-input-bytes", &past]].concat(),
        "max-input-bytes",
    );
}
