//! TSA-003, PATH-007 and PATH-008: what a signer's KeyUsage and extKeyUsage
//! must hold.

use crate::trust::revocation::tests::signer;
use crate::trust::signer::SignerRequirements;
use crate::trust::*;
use ::der::Encode;
use ::der::asn1::{ObjectIdentifier, OctetString};
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages};

/// Judge a signer for `eku` whose KeyUsage, critical or not, is `usages` and
/// whose extKeyUsage lists `purposes`.
fn judge(eku: &'static [u8], critical: bool, usages: KeyUsage, purposes: &[&[u8]]) -> Result<()> {
    let mut cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    let mut set = |oid: &str, critical: Option<bool>, value: Vec<u8>| {
        let extension = extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == oid)
            .unwrap();
        extension.critical = critical.unwrap_or(extension.critical);
        extension.extn_value = OctetString::new(value).unwrap();
    };
    set("2.5.29.15", Some(critical), usages.to_der().unwrap());
    let purposes = purposes
        .iter()
        .map(|purpose| ObjectIdentifier::from_bytes(purpose).unwrap())
        .collect();
    set(
        "2.5.29.37",
        None,
        ExtendedKeyUsage(purposes).to_der().unwrap(),
    );
    let cert = DecodedCertificate::from_certificate(cert);
    SignerRequirements::check(&cert, eku, false, AbsentEku::Rejected, None, 0).map(|_| ())
}

/// nonRepudiation alone, which OpenSSL accepts of a TSA certificate
/// (`check_purpose_timestamp_sign`), is refused of a TSA and of a publisher;
/// beside digitalSignature it is not.
#[test]
fn a_key_usage_of_non_repudiation_alone_is_refused() {
    for eku in [TIME_STAMPING, CODE_SIGNING] {
        let judge = |usages: KeyUsage| judge(eku, true, usages, &[eku]);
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

/// PATH-008: a publisher's KeyUsage that is not critical, or has cRLSign
/// beside digitalSignature, is accepted; OpenSSL's code-signing purpose
/// (`check_purpose_code_sign`) refuses both.
#[test]
fn a_key_usage_that_is_not_critical_or_has_crl_sign_too_is_accepted() {
    let judge = |critical, usages| judge(CODE_SIGNING, critical, usages, &[CODE_SIGNING]);
    judge(false, KeyUsage(KeyUsages::DigitalSignature.into())).unwrap();
    judge(
        true,
        KeyUsage(KeyUsages::DigitalSignature | KeyUsages::CRLSign),
    )
    .unwrap();
}

/// PATH-007: a publisher that lists serverAuth beside codeSigning is
/// accepted, in either order, which `check_purpose_code_sign` refuses;
/// serverAuth alone is not.
#[test]
fn a_code_signer_may_list_server_authentication_too() {
    let server = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
    let server = server.as_bytes();
    let judge = |purposes: &[&[u8]]| {
        let usages = KeyUsage(KeyUsages::DigitalSignature.into());
        judge(CODE_SIGNING, true, usages, purposes)
    };
    judge(&[CODE_SIGNING, server]).unwrap();
    judge(&[server, CODE_SIGNING]).unwrap();
    let error = judge(&[server]).unwrap_err();
    let error = error.downcast_ref::<VerificationError>().unwrap();
    assert_eq!(error.code, ErrorCode::InvalidEku);
}
