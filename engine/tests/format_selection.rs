#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    Include, VerifyOptions,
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
            .error()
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
    let everything = Include::none().certificates(true).crls(true);
    assert_eq!(
        serde_json::to_value(auto.answer(everything)).unwrap(),
        serde_json::to_value(explicit.answer(everything)).unwrap()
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
    assert_eq!(detected.error().code, ErrorCode::UnsupportedFormat);
    assert_eq!(detected.error().stage, Stage::Input);
    assert_eq!(
        detected.error().details["recognized_format"],
        "security_catalog"
    );
    let text = include_bytes!("../../tests/fixtures/unsupported-format.mof");
    let detected =
        rssig_engine::verify::verify_with_hint(text, Some("hello.mof"), &options).unwrap_err();
    assert_eq!(detected.error().code, ErrorCode::UnsupportedFormat);
    assert!(detected.error().details.is_empty());
    for bytes in [&catalog[..], &text[..]] {
        let explicit = rssig_engine::verify_pe(bytes, &options).unwrap_err();
        assert_eq!(explicit.error().code, ErrorCode::InvalidPe);
        assert_eq!(explicit.error().stage, Stage::Pe);
        assert!(explicit.error().message.contains("missing MZ"));
    }
}

/// LIMIT-T014: which result wins for library input past the container
/// reservation. Verification reserves four times the input's length from the
/// 512 MiB `decoded_bytes` budget, so the reservation is 128 MiB. Detection
/// runs first and is not charged: input of no supported format is
/// `unsupported_format` whatever its size, and only input detection names a
/// format reaches the reservation. The CLI's per-file ceiling equals the
/// reservation, so the CLI's host limit decides first
/// (`over_the_input_limit_the_host_limit_decides_before_detection`).
#[test]
fn detection_decides_before_the_container_reservation() {
    let options = VerifyOptions::integrity_only(1800000000);
    let len = 128 * 1024 * 1024 + 1;
    let mut bytes = vec![0; len];
    let unsupported = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(unsupported.error().code, ErrorCode::UnsupportedFormat);
    assert_eq!(unsupported.error().stage, Stage::Input);
    // `# SIG #` makes detection name PowerShell, so the reservation decides.
    bytes[..7].copy_from_slice(b"# SIG #");
    let reserved = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(reserved.error().code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(reserved.error().details["resource"], "decoded_bytes");
    assert_eq!(reserved.error().details["limit"], 512 * 1024 * 1024);
    // Nothing else is charged to `decoded_bytes` first, so the reservation
    // is exactly a quarter of the limit, the CLI's per-file ceiling.
    assert_eq!(reserved.error().details["used"], 3 * len);
    assert_eq!(reserved.error().details["requested"], len);
    // Detection's own failure wins too: mixed WSH styles are `invalid_wsh`.
    bytes[..22].copy_from_slice(b"'' SIG ''\r\n// SIG //\r\n");
    let mixed = rssig_engine::verify(&bytes, &options).unwrap_err();
    assert_eq!(mixed.error().code, ErrorCode::InvalidWsh);
    assert_eq!(mixed.error().stage, Stage::Wsh);
    // So does `verify_wsh`'s own style detection, the same uncharged scan.
    let explicit = rssig_engine::verify_wsh(&bytes, &options).unwrap_err();
    assert_eq!(
        (explicit.error().code, explicit.error().stage),
        (mixed.error().code, mixed.error().stage)
    );
}
