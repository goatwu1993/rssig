#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    TrustStore,
    verify::{RevocationPolicy, VerifyOptions},
};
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
        rssig_engine::verify(FILE, &options).unwrap_err().code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let report = rssig_engine::verify(FILE, &VerifyOptions::trusted(&trust, NOW)).unwrap();
    assert_eq!(report.validation_time, NOW);
    assert!(report.signatures[0].chain_trusted);
    assert!(report.signatures[0].revocation_checked);
    let reduced = VerifyOptions::trusted_with_revocation(&trust, NOW, RevocationPolicy::Disabled);
    let report = rssig_engine::verify(FILE, &reduced).unwrap();
    assert!(report.signatures[0].chain_trusted);
    assert!(!report.signatures[0].revocation_checked);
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
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["validation_time"], NOW);
    assert_eq!(json["signatures"][0]["chain_trusted"], false);
    assert_eq!(json["signatures"][0]["revocation_checked"], false);
    // Legacy public struct literals remain supported: revocation only applies with trust.
    let legacy = VerifyOptions {
        check_revocation: true,
        ..options
    };
    assert_eq!(
        serde_json::to_value(rssig_engine::verify(FILE, &legacy).unwrap()).unwrap(),
        json
    );
    let empty = TrustStore::default();
    assert!(rssig_engine::verify(FILE, &VerifyOptions::trusted(&empty, NOW)).is_err());
}
/// POLICY-001 through the library: every constructor selects `All`, and
/// `Any` is a field the caller sets; the bundle names the policy it was
/// verified under and every signature's outcome.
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
    let error = rssig_engine::verify(file, &all).unwrap_err();
    assert_eq!(
        error.code,
        rssig_engine::domain::ErrorCode::InvalidSignature
    );
    assert_eq!(error.signature_policy, Some(SignaturePolicy::All));
    let any = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let report = rssig_engine::verify(file, &any).unwrap();
    assert_eq!(report.signature_policy, SignaturePolicy::Any);
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.signatures[0].nested_depth, 1);
    let outcomes: Vec<_> = report
        .signature_outcomes
        .iter()
        .map(|o| (o.nested_depth, o.parent, o.verified))
        .collect();
    assert_eq!(outcomes, [(0, None, false), (1, Some(0), true)]);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["signature_policy"], "any");
    assert!(json["signature_outcomes"][0].get("parent").is_none());
    assert_eq!(json["signature_outcomes"][1]["parent"], 0);
}
