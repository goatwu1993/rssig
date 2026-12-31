//! TSA-003 and PATH-008: what a signer's KeyUsage must hold.
use alloc::vec;

use crate::trust::revocation::tests::signer;
use crate::trust::signer::SignerRequirements;
use crate::trust::*;
use ::der::Encode;
use ::der::asn1::{ObjectIdentifier, OctetString};
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages};

/// nonRepudiation alone, which OpenSSL accepts of a TSA certificate
/// (`check_purpose_timestamp_sign`), is refused of a TSA and of a publisher;
/// beside digitalSignature it is not.
#[test]
fn a_key_usage_of_non_repudiation_alone_is_refused() {
    for eku in [TIME_STAMPING, CODE_SIGNING] {
        let judge = |usages: KeyUsage| {
            let mut cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            let mut set = |oid: &str, value: Vec<u8>| {
                let extension = extensions
                    .iter_mut()
                    .find(|e| e.extn_id.to_string() == oid)
                    .unwrap();
                extension.extn_value = OctetString::new(value).unwrap();
            };
            set("2.5.29.15", usages.to_der().unwrap());
            let purpose = ObjectIdentifier::from_bytes(eku).unwrap();
            set(
                "2.5.29.37",
                ExtendedKeyUsage(vec![purpose]).to_der().unwrap(),
            );
            let cert = DecodedCertificate::from_certificate(cert);
            SignerRequirements::check(&cert, eku, false, AbsentEku::Rejected, None, 0).map(|_| ())
        };
        let error = judge(KeyUsage(KeyUsages::NonRepudiation.into())).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidKeyUsage);
        assert_eq!(error.stage, Stage::Certificate);
        judge(KeyUsage(
            KeyUsages::NonRepudiation | KeyUsages::DigitalSignature,
        ))
        .unwrap();
    }
}
