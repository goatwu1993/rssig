//! PATH-001 before PATH-013 and PATH-014: a store without a configured root
//! reports `untrusted_root` before the signer's extensions are judged, also
//! for a caller that judges them before `verify` (RDP-T005).
use crate::trust::*;

#[test]
fn check_signer_reports_untrusted_root_first() {
    let bytes = include_bytes!("../../../../tests/fixtures/bad-rdp-malformed-eku.rdp");
    let rdp = crate::parse::Rdp::parse(bytes).unwrap();
    let sd = crate::parse::SignedData::parse(rdp.signature()).unwrap();
    let leaf = DecodedCertificate::decode(sd.certificate_choices()[0].as_der()).unwrap();
    let error = TrustStore::default()
        .check_signer(&leaf, &Budget::default())
        .unwrap_err();
    let error = error.downcast_ref::<VerificationError>().unwrap();
    assert_eq!(error.code, ErrorCode::UntrustedRoot);
    assert_eq!(error.stage, Stage::CertificateChain);
    assert_eq!(error.message, "no trust anchors configured");
}
