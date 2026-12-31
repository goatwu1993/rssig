#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    Include, TrustStore, Verification,
    domain::{PolicyRevocation, PolicyTrust, RevocationStatus},
    verify::{RevocationPolicy, VerifyOptions},
};

/// The answer `rssig verify` prints of `verification`.
fn answer(verification: &Verification) -> serde_json::Value {
    serde_json::to_value(verification.answer(Include::none())).unwrap()
}

/// How the revocation of the first signature's path was decided.
fn revocation_status(verification: &Verification) -> RevocationStatus {
    let signature = verification.signatures()[0].result().unwrap();
    signature.path().unwrap().revocation().status
}
const NOW: u64 = 1800000000;
const FILE: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
#[test]
fn constructors_require_explicit_time_and_keep_trust_and_revocation_enabled() {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let options = VerifyOptions::trusted(&trust, NOW);
    assert!(options.trust.is_some());
    assert!(options.check_revocation);
    assert!(!options.allow_sha1);
    assert_eq!(options.now, NOW);
    assert_eq!(
        rssig_engine::verify(FILE, &options)
            .unwrap_err()
            .error()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let report = rssig_engine::verify(FILE, &VerifyOptions::trusted(&trust, NOW)).unwrap();
    assert_eq!(report.policy().validation_time, NOW);
    assert_eq!(report.policy().trust, PolicyTrust::Roots);
    assert_eq!(report.policy().revocation, PolicyRevocation::Crl);
    assert_eq!(revocation_status(&report), RevocationStatus::Good);
    let reduced = VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Disabled);
    let report = rssig_engine::verify(FILE, &reduced).unwrap();
    assert_eq!(report.policy().trust, PolicyTrust::Roots);
    assert_eq!(report.policy().revocation, PolicyRevocation::None);
    assert_eq!(revocation_status(&report), RevocationStatus::NotChecked);
    assert!(
        VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Required)
            .check_revocation
    );
}
#[test]
fn integrity_only_is_explicit_and_cannot_claim_revocation() {
    let options = VerifyOptions::integrity_only(NOW);
    assert!(options.trust.is_none());
    assert!(!options.check_revocation);
    assert!(!options.allow_sha1);
    let report = rssig_engine::verify(FILE, &options).unwrap();
    let json = answer(&report);
    assert_eq!(json["policy"]["validation_time"], NOW);
    assert_eq!(json["policy"]["trust"], "none");
    assert_eq!(json["policy"]["revocation"], "none");
    assert_eq!(json["signatures"][0]["verified"], true);
    assert!(json["signatures"][0].get("path").is_none());
    assert!(report.signatures()[0].result().unwrap().path().is_none());
    // Legacy public struct literals remain supported: revocation only applies with trust.
    let legacy = VerifyOptions {
        check_revocation: true,
        ..options
    };
    let legacy = rssig_engine::verify(FILE, &legacy).unwrap();
    assert_eq!(answer(&legacy), json);
    assert_eq!(format!("{legacy:?}"), format!("{report:?}"));
    let empty = TrustStore::default();
    assert!(rssig_engine::verify(FILE, &VerifyOptions::trusted(&empty, NOW)).is_err());
}
/// POLICY-001 through the library: every constructor selects `All`, and
/// `Any` is a field the caller sets; the result names the policy it was
/// verified under and gives every signature with its own result.
#[test]
fn constructors_require_every_signature_and_any_is_explicit() {
    use rssig_engine::verify::SignaturePolicy;
    let trust = TrustStore::default();
    for options in [
        VerifyOptions::integrity_only(NOW),
        VerifyOptions::trusted(&trust, NOW),
        VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Disabled),
    ] {
        assert_eq!(options.signatures, SignaturePolicy::All);
    }
    assert_eq!(SignaturePolicy::default(), SignaturePolicy::All);
    let file = include_bytes!("../../tests/fixtures/policy-bad-primary-good-nested.exe");
    let all = VerifyOptions::integrity_only(NOW);
    let rejection = rssig_engine::verify(file, &all).unwrap_err();
    assert_eq!(
        rejection.error().code,
        rssig_engine::domain::ErrorCode::InvalidSignature
    );
    assert_eq!(rejection.policy().signatures, SignaturePolicy::All);
    assert!(!rejection.signatures().is_empty());
    let any = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let report = rssig_engine::verify(file, &any).unwrap();
    assert_eq!(report.policy().signatures, SignaturePolicy::Any);
    assert_eq!(report.verified().count(), 1);
    let verified: Vec<_> = report
        .signatures()
        .iter()
        .filter(|s| s.is_verified())
        .collect();
    assert_eq!(verified[0].nested_depth(), 1);
    let outcomes: Vec<_> = report
        .signatures()
        .iter()
        .map(|o| (o.nested_depth(), o.parent(), o.is_verified()))
        .collect();
    assert_eq!(outcomes, [(0, None, false), (1, Some(0), true)]);
    let json = answer(&report);
    assert_eq!(json["policy"]["signatures"], "any");
    assert!(json["signatures"][0].get("parent").is_none());
    assert_eq!(json["signatures"][1]["parent"], 0);
}
/// TSA-003 through the library: every constructor leaves the critical-TSA-EKU
/// requirement off, a caller sets it on, and the result's policy reports the
/// requirement in force (POLICY-005). Integrity-only verification judges no TSA EKU,
/// so it reports the requirement off, and setting the field there changes
/// nothing, as with `check_revocation`.
#[test]
fn constructors_leave_the_critical_tsa_eku_off_and_the_bundle_reports_it() {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    for options in [
        VerifyOptions::integrity_only(NOW),
        VerifyOptions::trusted(&trust, NOW),
        VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Disabled),
    ] {
        assert!(!options.require_critical_tsa_eku);
    }
    let noncritical = include_bytes!("../../tests/fixtures/tsa-eku-noncritical.exe");
    let report = rssig_engine::verify(noncritical, &VerifyOptions::trusted(&trust, NOW)).unwrap();
    assert!(!report.policy().require_critical_tsa_eku);
    let json = answer(&report);
    assert_eq!(json["policy"]["require_critical_tsa_eku"], false);
    let strict = VerifyOptions {
        require_critical_tsa_eku: true,
        ..VerifyOptions::trusted(&trust, NOW)
    };
    let error = rssig_engine::verify(noncritical, &strict)
        .unwrap_err()
        .into_error();
    assert_eq!(error.code, rssig_engine::domain::ErrorCode::InvalidEku);
    assert_eq!(error.stage, rssig_engine::domain::Stage::Timestamp);
    let good = include_bytes!("../../tests/fixtures/tsa-good.exe");
    let report = rssig_engine::verify(good, &strict).unwrap();
    assert!(report.policy().require_critical_tsa_eku);
    assert_eq!(answer(&report)["policy"]["require_critical_tsa_eku"], true);
    let integrity = VerifyOptions::integrity_only(NOW);
    let report = rssig_engine::verify(noncritical, &integrity).unwrap();
    let json = answer(&report);
    assert_eq!(json["policy"]["require_critical_tsa_eku"], false);
    let legacy = VerifyOptions {
        require_critical_tsa_eku: true,
        ..integrity
    };
    let legacy = rssig_engine::verify(noncritical, &legacy).unwrap();
    assert_eq!(answer(&legacy), json);
    assert_eq!(format!("{legacy:?}"), format!("{report:?}"));
}

/// CMS-006 through the library: every constructor leaves
/// `allow_countersignature_content_type` off, so a legacy countersignature
/// carrying contentType fails `invalid_timestamp` with its own reason (CMS-026); a caller
/// sets it on and an id-data one verifies, the result's policy reporting the allowance
/// in force (POLICY-006). Any other value still fails with a distinct reason,
/// and a countersignature without contentType verifies either way.
#[test]
fn countersignature_content_type_is_allowed_only_by_the_option() {
    use rssig_engine::domain::{ErrorCode, Stage};
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    for options in [
        VerifyOptions::integrity_only(NOW),
        VerifyOptions::trusted(&trust, NOW),
        VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Disabled),
    ] {
        assert!(!options.allow_countersignature_content_type);
    }
    let data = include_bytes!("../../tests/fixtures/good-countersignature-content-type-data.exe");
    let other =
        include_bytes!("../../tests/fixtures/bad-countersignature-content-type-signed-data.exe");
    let none = include_bytes!("../../tests/fixtures/good-countersignature.exe");
    let default = VerifyOptions::trusted(&trust, NOW);
    let allowed = VerifyOptions {
        allow_countersignature_content_type: true,
        ..VerifyOptions::trusted(&trust, NOW)
    };
    let reason = |bytes: &[u8], options: &VerifyOptions<'_>| {
        let error = rssig_engine::verify(bytes, options)
            .unwrap_err()
            .into_error();
        assert_eq!(error.code, ErrorCode::InvalidTimestamp);
        assert_eq!(error.stage, Stage::Timestamp);
        error.details()["reason"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        reason(data, &default),
        "countersignature_content_type_not_allowed"
    );
    assert_eq!(
        reason(other, &default),
        "countersignature_content_type_not_allowed"
    );
    assert_eq!(
        reason(other, &allowed),
        "countersignature_content_type_not_id_data"
    );
    let report = rssig_engine::verify(data, &allowed).unwrap();
    assert!(report.policy().allow_countersignature_content_type);
    assert_eq!(
        answer(&report)["policy"]["allow_countersignature_content_type"],
        true
    );
    for options in [&default, &allowed] {
        let report = rssig_engine::verify(none, options).unwrap();
        assert_eq!(
            report.policy().allow_countersignature_content_type,
            options.allow_countersignature_content_type
        );
    }
    // RDP is not an Authenticode signer: the allowance does not reach it, and
    // its result never reports it.
    let rdp = include_bytes!("../../tests/fixtures/bad-rdp-countersignature-content-type-data.rdp");
    assert_eq!(
        reason(rdp, &allowed),
        "countersignature_content_type_not_allowed"
    );
    let rdp = include_bytes!("../../tests/fixtures/good-rdp-countersignature.rdp");
    let report = rssig_engine::verify(rdp, &allowed).unwrap();
    assert!(!report.policy().allow_countersignature_content_type);
}
