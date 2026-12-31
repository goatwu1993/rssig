//! What a certificate of a file `rssig parse` does not read (MSI, MSIX,
//! PowerShell, RDP) holds, read through the library's certificate objects:
//! the signer of a verified signature (`VerifiedSignature::signer`) and the
//! certificates of its path (`CertificatePath::certificates`), which the
//! library's result gives, and a certificate an error names, which the
//! library's error gives (`VerificationError::certificate`). Each test
//! makes the checks of decoded fields that the `verify` cases it names make,
//! or made, of the same file (`tests/moved-assertions.tsv` for a check that
//! left its case).
use crate::support::{first_verified, named_by_the_error, run_fixture, verify_library_as};
use rssig_engine::{domain::UndecodedReason, inspect, x509::Certificate};
use serde_json::{Value, json};

const TRUSTED: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--crl",
    "fixtures/good.crl",
    "--time",
    "1800000000",
];
const NO_REVOCATION: &[&str] = &[
    "verify",
    "--no-system-roots",
    "--roots",
    "fixtures/root.der",
    "--no-revocation",
    "--time",
    "1800000000",
];
const INTEGRITY_ONLY: &[&str] = &["verify", "--integrity-only", "--time", "1800000000"];
/// Where a certificate sits in the first verified signature of a result.
#[derive(Clone, Copy)]
enum Place {
    /// The signer's certificate.
    Signer,
    /// The certificate at this position of the signer's path.
    Path(usize),
}
use Place::Signer;

/// The certificate at `place` in the library's result of `arguments` on
/// `input`, which the command accepts with the signer the result holds.
fn certificate(input: &str, arguments: &[&str], place: Place) -> Certificate {
    let output = run_fixture(input, arguments);
    assert_eq!(output.exit_code, 0, "{input}: {}", output.json);
    let verification = verify_library_as(input, arguments).unwrap();
    let verified = first_verified(&verification);
    let answered = &output.json["results"][0]["signatures"][0];
    assert_eq!(
        answered["signer"]["sha256"],
        verified.signer().sha256(),
        "{input}"
    );
    match place {
        Place::Signer => verified.signer().clone(),
        Place::Path(at) => {
            let held = &verified.path().unwrap().certificates()[at];
            assert_eq!(answered["path"][at]["sha256"], held.sha256(), "{input}");
            held.clone()
        }
    }
}

fn purposes(certificate: &Certificate) -> Value {
    let usage = certificate.extended_key_usage().unwrap().unwrap();
    serde_json::to_value(usage.usages).unwrap()
}

/// `msi-007-trusted-without-revocation` and `ps-007-script`.
#[test]
fn an_msi_and_a_powershell_signer_name_the_code_signing_purpose() {
    for (input, arguments) in [
        ("msi-good-pe64.msi", NO_REVOCATION),
        ("good-powershell.ps1", TRUSTED),
    ] {
        let signer = certificate(input, arguments, Signer);
        assert_eq!(
            purposes(&signer),
            json!([{"oid": "1.3.6.1.5.5.7.3.3", "name": "code_signing"}]),
            "{input}"
        );
    }
}

/// `rdp-003-code-signing-and-server-auth`.
#[test]
fn an_rdp_signer_lists_its_purposes_in_the_order_of_the_extension() {
    let signer = certificate("good-rdp-multiple-ekus.rdp", TRUSTED, Signer);
    assert!(!signer.extended_key_usage().unwrap().unwrap().critical);
    let purposes = purposes(&signer);
    assert_eq!(purposes.as_array().unwrap().len(), 2);
    assert_eq!(purposes[0]["oid"], "1.3.6.1.5.5.7.3.3");
    assert_eq!(purposes[1]["oid"], "1.3.6.1.5.5.7.3.1");
}

/// `path-013-bad-rdp-leaf-malformed-eku`, where the error names the
/// certificate, and `path-013-good-integrity-only-rdp-leaf-malformed-eku`,
/// where it is the signer.
#[test]
fn an_rdp_signer_marks_the_extended_key_usage_it_cannot_decode() {
    let input = "bad-rdp-malformed-eku.rdp";
    for signer in [
        named_by_the_error(input, "root.der", &["good.crl"]),
        certificate(input, INTEGRITY_ONLY, Signer),
    ] {
        assert_eq!(
            signer.extended_key_usage().unwrap_err(),
            UndecodedReason::MalformedExtension
        );
        assert_eq!(
            serde_json::to_value(inspect::certificate(&signer).undecoded_extensions).unwrap(),
            json!([{"oid": "2.5.29.37", "reason": "malformed_extension"}])
        );
    }
}

/// `cli-report-vocabulary-asn1-tags-of-a-signer-subject`.
#[test]
fn an_msix_signer_subject_keeps_the_string_type_of_each_attribute() {
    let signer = certificate("good-appx-publisher-keywords.msix", TRUSTED, Signer);
    let read: Vec<Value> = signer
        .subject()
        .rdns
        .iter()
        .map(|rdn| {
            assert_eq!(rdn.len(), 1);
            json!([rdn[0].oid, rdn[0].asn1_tag])
        })
        .collect();
    assert_eq!(
        Value::from(read),
        json!([
            ["2.5.4.3", "utf8_string"],
            ["2.5.4.5", "printable_string"],
            ["2.5.4.6", "printable_string"],
            ["2.5.4.7", "utf8_string"],
            ["2.5.4.8", "utf8_string"],
            ["2.5.4.9", "utf8_string"],
            ["2.5.4.10", "utf8_string"],
            ["2.5.4.11", "utf8_string"],
            ["2.5.4.12", "utf8_string"],
            ["2.5.4.13", "utf8_string"],
            ["2.5.4.17", "utf8_string"],
            ["2.5.4.18", "utf8_string"],
            ["2.5.4.20", "printable_string"],
            ["2.5.4.24", "numeric_string"],
            ["2.5.4.4", "utf8_string"],
            ["2.5.4.42", "utf8_string"],
            ["2.5.4.43", "utf8_string"],
            ["2.5.4.46", "printable_string"],
            ["1.2.840.113549.1.9.1", "ia5_string"],
            ["0.9.2342.19200300.100.1.25", "ia5_string"],
            ["2.5.4.97", "utf8_string"],
        ])
    );
}

/// `time-005-rdp-intermediate-not-after-fraction`, where the error names the
/// certificate, and `time-005-rdp-intermediate-not-after-fraction-rollover`,
/// where it is the second of the signer's path.
#[test]
fn an_rdp_path_certificate_gives_its_not_after_without_the_fraction() {
    let input = "time-rdp-intermediate-not-after-fraction.rdp";
    let expired = named_by_the_error(input, "root.der", &[]);
    assert_eq!(expired.not_after(), 1_799_998_000);
    let renewed = certificate(
        "time-rdp-intermediate-not-after-fraction-rollover.rdp",
        NO_REVOCATION,
        Place::Path(1),
    );
    assert_eq!(renewed.not_after(), 1_800_009_000);
}
