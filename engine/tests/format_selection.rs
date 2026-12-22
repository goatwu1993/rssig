#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    VerifyOptions,
    domain::{ErrorCode, Stage},
    format::{self, Format},
};
#[test]
fn public_selection_preserves_magic_hints_and_explicit_dispatch() {
    assert_eq!(
        format::detect(b"MZ", Some("wrong.rdp")).unwrap(),
        Format::Pe
    );
    let unknown = format::detect(b"unknown", None).unwrap_err();
    assert_eq!(unknown.code, ErrorCode::UnsupportedFormat);
    assert_eq!(unknown.stage, Stage::Input);
    assert_eq!(
        format::detect(b"unknown", Some("file.PS1XML")).unwrap(),
        Format::PowershellXml
    );
    let bytes = include_bytes!("../../tests/fixtures/good-powershell.ps1");
    let options = VerifyOptions {
        trust: None,
        check_revocation: false,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: 1800000000,
        signatures: rssig_engine::domain::SignaturePolicy::All,
    };
    assert!(rssig_engine::verify::verify_as(bytes, Format::Powershell, &options).is_ok());
    assert!(rssig_engine::verify::verify_as(bytes, Format::Pe, &options).is_err());
    assert_eq!(
        rssig_engine::verify::verify_with_hint(bytes, Some("wrong.rdp"), &options)
            .unwrap_err()
            .stage,
        rssig_engine::domain::Stage::Rdp
    );
}

#[test]
fn library_dispatch_uses_the_msi_family_without_a_filename() {
    let bytes = include_bytes!("../../tests/fixtures/msp-good.msp");
    let options = VerifyOptions {
        trust: None,
        check_revocation: true,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: 1800000000,
        signatures: rssig_engine::domain::SignaturePolicy::All,
    };
    let auto = rssig_engine::verify(bytes, &options).unwrap();
    let explicit = rssig_engine::verify_msi(bytes, &options).unwrap();
    assert_eq!(
        serde_json::to_value(auto).unwrap(),
        serde_json::to_value(explicit).unwrap()
    );
}

/// Detection reports bytes of no supported format as `unsupported_format`,
/// naming a security catalog; selecting PE explicitly still runs the PE
/// parser, which reports `invalid_pe` for bytes without `MZ` (PE-005).
#[test]
fn unsupported_input_is_reported_by_detection_not_by_an_explicit_parser() {
    let options = VerifyOptions {
        trust: None,
        check_revocation: false,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: 1800000000,
        signatures: rssig_engine::domain::SignaturePolicy::All,
    };
    let catalog = include_bytes!("../../tests/fixtures/unsupported-format-catalog.cat");
    let detected = rssig_engine::verify(catalog, &options).unwrap_err();
    assert_eq!(detected.code, ErrorCode::UnsupportedFormat);
    assert_eq!(detected.stage, Stage::Input);
    assert_eq!(detected.details["recognized_format"], "security_catalog");
    let text = include_bytes!("../../tests/fixtures/unsupported-format.mof");
    let detected =
        rssig_engine::verify::verify_with_hint(text, Some("hello.mof"), &options).unwrap_err();
    assert_eq!(detected.code, ErrorCode::UnsupportedFormat);
    assert!(detected.details.is_empty());
    for bytes in [&catalog[..], &text[..]] {
        let explicit = rssig_engine::verify_pe(bytes, &options).unwrap_err();
        assert_eq!(explicit.code, ErrorCode::InvalidPe);
        assert_eq!(explicit.stage, Stage::Pe);
        assert!(explicit.message.contains("missing MZ"));
    }
}

/// LIMIT-009: detection decides first, whatever the input's size: input of
/// no supported format is `unsupported_format`, and input of a format is
/// judged by its parser. No limit of the engine's is on an input's bytes; the
/// CLI's per-file ceiling is 128 MiB, so no such input reaches the engine
/// through it (`over_the_input_limit_the_host_limit_decides_before_detection`).
#[test]
fn detection_decides_at_any_size() {
    let options = VerifyOptions::integrity_only(1800000000);
    let mut bytes = vec![0; 128 * 1024 * 1024 + 1];
    let unsupported = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(unsupported.code, ErrorCode::UnsupportedFormat);
    assert_eq!(unsupported.stage, Stage::Input);
    // `# SIG #` makes detection name PowerShell, whose parser refuses it.
    bytes[..7].copy_from_slice(b"# SIG #");
    let parsed = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(parsed.code, ErrorCode::InvalidPowershell);
    assert_eq!(parsed.stage, Stage::Powershell);
    // Detection's own failure wins too: mixed WSH styles are `invalid_wsh`.
    bytes[..22].copy_from_slice(b"'' SIG ''\r\n// SIG //\r\n");
    let mixed = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(mixed.code, ErrorCode::InvalidWsh);
    assert_eq!(mixed.stage, Stage::Wsh);
    // So does `verify_wsh`'s own style detection, the same scan.
    let explicit = rssig_engine::verify_wsh(&bytes, &options).unwrap_err();
    assert_eq!((explicit.code, explicit.stage), (mixed.code, mixed.stage));
}
