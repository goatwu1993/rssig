#![cfg(feature = "verify-core")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    Include, TrustStore, VerifyOptions,
    domain::{PolicyRevocation, PolicyTrust},
};
#[test]
fn core_checks_trust_revocation_and_integrity() {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let options = VerifyOptions::trusted(&trust, 1800000000);
    let report = rssig_engine::verify(
        include_bytes!("../../tests/fixtures/good-pe64.exe"),
        &options,
    )
    .unwrap();
    let json = serde_json::to_value(report.answer(Include::none())).unwrap();
    assert_eq!(json["policy"]["trust"], "roots");
    assert_eq!(json["policy"]["revocation"], "crl");
    assert_eq!(json["signatures"][0]["verified"], true);
    // TIME-013: a path always states whether its signer has the
    // lifetime-signing EKU, and an answer what gave the time the path was
    // judged at, so an answer without it is not one rssig writes and does
    // not read back.
    let path = report.signatures()[0].result().unwrap().path().unwrap();
    assert!(!path.lifetime_signing());
    assert_eq!(json["signatures"][0]["time"]["from"], "validation_time");
    serde_json::from_value::<rssig_engine::domain::Answer>(json.clone()).unwrap();
    let mut missing = json.clone();
    missing["signatures"][0]["time"]
        .as_object_mut()
        .unwrap()
        .remove("from");
    let error = serde_json::from_value::<rssig_engine::domain::Answer>(missing)
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing field `from`"), "{error}");
    assert_eq!(
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/bad-image-digest.exe"),
            &options
        )
        .unwrap_err()
        .error()
        .code,
        rssig_engine::domain::ErrorCode::ImageDigestMismatch
    );
}

#[test]
fn core_formats_and_timestamps_use_configured_trust() {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let options = VerifyOptions::trusted(&trust, 1800000000);
    for (bytes, format) in [
        (
            include_bytes!("../../tests/fixtures/good.cab").as_slice(),
            "cab_authenticode",
        ),
        (
            include_bytes!("../../tests/fixtures/good.navx").as_slice(),
            "navx_authenticode",
        ),
        (
            include_bytes!("../../tests/fixtures/good-powershell.ps1").as_slice(),
            "powershell_authenticode",
        ),
        (
            include_bytes!("../../tests/fixtures/good-psxml.ps1xml").as_slice(),
            "powershell_xml_authenticode",
        ),
        (
            include_bytes!("../../tests/fixtures/good-wsh.wsf").as_slice(),
            "wsf_authenticode",
        ),
        (
            include_bytes!("../../tests/fixtures/good.rdp").as_slice(),
            "rdp_signed_settings",
        ),
    ] {
        let report = rssig_engine::verify(bytes, &options).unwrap();
        assert_eq!(report.format().as_str(), format);
        assert_eq!(report.policy().trust, PolicyTrust::Roots);
        assert_eq!(report.policy().revocation, PolicyRevocation::Crl);
        let path = report.signatures()[0].result().unwrap().path().unwrap();
        assert_eq!(
            path.revocation().status,
            rssig_engine::domain::RevocationStatus::Good
        );
    }
    for bytes in [
        include_bytes!("../../tests/fixtures/good-rfc3161.exe").as_slice(),
        include_bytes!("../../tests/fixtures/good-countersignature.exe").as_slice(),
    ] {
        let report = rssig_engine::verify(bytes, &options).unwrap();
        let signature = report.signatures()[0].result().unwrap();
        let timestamp = signature.timestamp().unwrap();
        assert!(!timestamp.path().unwrap().certificates().is_empty());
    }
    let bad = rssig_engine::verify(
        include_bytes!("../../tests/fixtures/bad-timestamp-imprint.exe"),
        &options,
    )
    .unwrap_err();
    assert_eq!(
        bad.error().code,
        rssig_engine::domain::ErrorCode::TimestampImprintMismatch
    );
    let mut revoked = TrustStore::default();
    revoked
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    revoked
        .add_crl(include_bytes!("../../tests/fixtures/revoked.crl"))
        .unwrap();
    assert_eq!(
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &VerifyOptions::trusted(&revoked, 1800000000)
        )
        .unwrap_err()
        .error()
        .code,
        rssig_engine::domain::ErrorCode::CertificateRevoked
    );
}

#[cfg(not(feature = "appx"))]
#[test]
fn disabled_package_adapter_fails_closed() {
    let error = rssig_engine::verify(
        include_bytes!("../../tests/fixtures/good.msix"),
        &VerifyOptions::integrity_only(1800000000),
    )
    .unwrap_err()
    .into_error();
    assert_eq!(error.code, rssig_engine::domain::ErrorCode::Configuration);
    assert_eq!(error.stage, rssig_engine::domain::Stage::Configuration);
}
