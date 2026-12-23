//! The objects beside the engine's own decoding: built certificates for each
//! answer a decoded extension has, and every committed `.der` certificate
//! and `.crl` CRL beside the engine's own decoding and report of it.
use super::*;
use crate::{
    domain::{KeyUsageName, OidName, UndecodedExtension},
    report::DecodedCertificate,
};
use ::der::asn1::{ObjectIdentifier, OctetString};
use alloc::vec::Vec;
use x509_cert::ext::Extension;

const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/root.der");
const GOOD_CRL: &[u8] = include_bytes!("../../../tests/fixtures/good.crl");

const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

/// `cA TRUE` with a path length of 3.
const CA: &[u8] = &[0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x03];
/// keyCertSign and cRLSign.
const SIGNS: &[u8] = &[0x03, 0x02, 0x01, 0x06];
/// codeSigning, then 1.2.3.4, which rssig has no name for.
const PURPOSES: &[u8] = &[
    0x30, 0x0f, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03, 0x06, 0x03, 0x2a, 0x03,
    0x04,
];
/// A purpose with a padded arc, `2a 80 01`: an OID const-oid holds and
/// X.690 8.19.2 forbids (PATH-033).
const PADDED_PURPOSE: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2a, 0x80, 0x01];
/// A NULL, which is none of the three extensions.
const NULL: &[u8] = &[0x05, 0x00];

/// `root.der` with `extensions` in place of its own, as an object. Its
/// signature no longer covers it, which no decoding reads.
fn with(extensions: &[(ObjectIdentifier, bool, &[u8])]) -> Certificate {
    let mut certificate = crate::oid::certificate_from_der(ROOT).unwrap();
    certificate.tbs_certificate.extensions = Some(
        extensions
            .iter()
            .map(|(oid, critical, value)| Extension {
                extn_id: *oid,
                critical: *critical,
                extn_value: OctetString::new(*value).unwrap(),
            })
            .collect(),
    );
    let der = crate::universal_string::certificate_der(&certificate).unwrap();
    Certificate::from_der(&der).unwrap()
}

/// PATH-015 for the readers: each of the three decoded extensions is absent
/// (`Ok(None)`), decoded, or present and not decodable, for a value that is
/// not the extension's and for an extension written twice, and the three
/// answers stay apart. The report of the object has no field for one that
/// is absent or does not decode, and lists those that do not decode in
/// `undecoded_extensions`, basicConstraints first, then keyUsage, then
/// extKeyUsage.
#[test]
fn each_decoded_extension_is_absent_decoded_or_the_reason() {
    let absent = with(&[]);
    assert_eq!(absent.basic_constraints().unwrap().map(|_| ()), None);
    assert_eq!(absent.key_usage().unwrap().map(|_| ()), None);
    assert_eq!(absent.extended_key_usage().unwrap().map(|_| ()), None);
    assert!(absent.extensions().is_empty());
    let report = crate::inspect::certificate(&absent);
    assert!(report.basic_constraints.is_none() && report.key_usage.is_none());
    assert!(report.extended_key_usage.is_none() && report.undecoded_extensions.is_empty());

    // Written in another order than the report lists them, and one critical.
    let decoded = with(&[
        (EXTENDED_KEY_USAGE, false, PURPOSES),
        (KEY_USAGE, true, SIGNS),
        (BASIC_CONSTRAINTS, false, CA),
    ]);
    let basic_constraints = decoded.basic_constraints().unwrap().unwrap();
    assert!(!basic_constraints.critical && basic_constraints.ca);
    assert_eq!(basic_constraints.path_length, Some(3));
    let key_usage = decoded.key_usage().unwrap().unwrap();
    assert!(key_usage.critical);
    assert_eq!(
        key_usage.usages,
        [KeyUsageName::KeyCertSign, KeyUsageName::CrlSign]
    );
    let extended_key_usage = decoded.extended_key_usage().unwrap().unwrap();
    assert!(!extended_key_usage.critical);
    let purposes: Vec<_> = extended_key_usage
        .usages
        .iter()
        .map(|purpose| (purpose.oid.as_str(), purpose.name))
        .collect();
    assert_eq!(
        purposes,
        [
            ("1.3.6.1.5.5.7.3.3", Some(OidName::CodeSigning)),
            ("1.2.3.4", None)
        ]
    );
    let listed: Vec<_> = decoded
        .extensions()
        .into_iter()
        .map(|extension| (extension.oid, extension.critical, extension.value_der_hex))
        .collect();
    assert_eq!(
        listed,
        [
            ("2.5.29.37".into(), false, hex(PURPOSES)),
            ("2.5.29.15".into(), true, hex(SIGNS)),
            ("2.5.29.19".into(), false, hex(CA)),
        ]
    );
    assert!(
        crate::inspect::certificate(&decoded)
            .undecoded_extensions
            .is_empty()
    );

    let undecoded = |reason| {
        ["2.5.29.19", "2.5.29.15", "2.5.29.37"].map(|oid| UndecodedExtension {
            oid: oid.into(),
            reason,
        })
    };
    let malformed = with(&[
        (EXTENDED_KEY_USAGE, false, NULL),
        (KEY_USAGE, false, NULL),
        (BASIC_CONSTRAINTS, false, NULL),
    ]);
    // A repeat is the reason whether or not an instance also decodes.
    let repeated = with(&[
        (EXTENDED_KEY_USAGE, false, PURPOSES),
        (EXTENDED_KEY_USAGE, false, PURPOSES),
        (KEY_USAGE, false, SIGNS),
        (KEY_USAGE, false, NULL),
        (BASIC_CONSTRAINTS, false, NULL),
        (BASIC_CONSTRAINTS, false, CA),
    ]);
    for (certificate, reason) in [
        (&malformed, UndecodedReason::MalformedExtension),
        (&repeated, UndecodedReason::RepeatedExtension),
    ] {
        assert_eq!(certificate.basic_constraints().unwrap_err(), reason);
        assert_eq!(certificate.key_usage().unwrap_err(), reason);
        assert_eq!(certificate.extended_key_usage().unwrap_err(), reason);
        let report = crate::inspect::certificate(certificate);
        assert!(report.basic_constraints.is_none() && report.key_usage.is_none());
        assert!(report.extended_key_usage.is_none());
        assert_eq!(report.undecoded_extensions, undecoded(reason));
        // Each instance stays among the extensions.
        assert_eq!(
            certificate.extensions().len(),
            if reason == UndecodedReason::RepeatedExtension {
                6
            } else {
                3
            }
        );
    }

    // One that does not decode leaves the others read.
    let one = with(&[(KEY_USAGE, false, NULL), (BASIC_CONSTRAINTS, true, CA)]);
    assert!(one.basic_constraints().unwrap().unwrap().critical);
    assert_eq!(
        one.key_usage().unwrap_err(),
        UndecodedReason::MalformedExtension
    );
    assert_eq!(one.extended_key_usage().unwrap().map(|_| ()), None);

    // A purpose that is no DER OID is an extKeyUsage that does not decode.
    let padded = with(&[(EXTENDED_KEY_USAGE, false, PADDED_PURPOSE)]);
    assert_eq!(
        padded.extended_key_usage().unwrap_err(),
        UndecodedReason::MalformedExtension
    );
    assert_eq!(
        crate::inspect::certificate(&padded).undecoded_extensions,
        [UndecodedExtension {
            oid: "2.5.29.37".into(),
            reason: UndecodedReason::MalformedExtension,
        }]
    );
}

/// What no committed fixture tells apart. Each committed certificate and CRL
/// that decodes names one signature algorithm in its signed part and outside
/// it, so the comparisons over the fixtures pass a reader that takes the
/// inner one. A built certificate and a built CRL name two: a reader gives
/// the outer algorithm, `signatureAlgorithm`, which is the report's.
#[test]
fn a_reader_gives_the_outer_signature_algorithm() {
    const OUTER: &str = "1.2.840.113549.1.1.12";
    let outer = ObjectIdentifier::new_unwrap(OUTER);

    let mut certificate = crate::oid::certificate_from_der(ROOT).unwrap();
    assert_ne!(certificate.tbs_certificate.signature.oid, outer);
    certificate.signature_algorithm.oid = outer;
    let der = crate::universal_string::certificate_der(&certificate).unwrap();
    let object = Certificate::from_der(&der).unwrap();
    assert_eq!(object.signature_algorithm().oid, OUTER);
    let report = CertificateReport::parse(&DecodedCertificate::decode(&der).unwrap());
    assert_eq!(report.signature_algorithm.oid, OUTER);

    let mut crl = crate::oid::crl_from_der(GOOD_CRL).unwrap();
    assert_ne!(crl.tbs_cert_list.signature.oid, outer);
    crl.signature_algorithm.oid = outer;
    let der = crate::universal_string::crl_der(&crl).unwrap();
    let object = Crl::from_der(&der).unwrap();
    assert_eq!(object.signature_algorithm().oid, OUTER);
    let report = crate::domain::CrlReport::parse(&der).unwrap();
    assert_eq!(report.signature_algorithm.oid, OUTER);
}

/// An object is made of exactly the DER verification decodes as a
/// certificate, and its report is the one verification makes of it: over
/// every committed `.der` file, `from_der` and the engine's own decoding
/// agree on whether it is one, and on every member of its report.
#[test]
fn an_object_reports_as_the_decoded_certificate_does() {
    let (mut certificates, mut others) = (0, 0);
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"))
        .expect("the fixture directory reads")
    {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|e| e != "der") {
            continue;
        }
        let der = std::fs::read(&path).expect("a fixture reads");
        let object = Certificate::from_der(&der);
        let Ok(decoded) = DecodedCertificate::decode(&der) else {
            assert!(object.is_err(), "{}", path.display());
            others += 1;
            continue;
        };
        let object = object.unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert_eq!(
            serde_json::to_value(object.report()).unwrap(),
            serde_json::to_value(CertificateReport::parse(&decoded)).unwrap(),
            "{}",
            path.display()
        );
        assert_eq!(object.der(), decoded.der());
        assert_eq!(*object.subject().display, *decoded.subject());
        certificates += 1;
    }
    assert!(certificates > 50, "only {certificates} certificates");
    assert!(others > 5, "only {others} files that are no certificate");
}

/// A CRL object reads the header of the CRL as the engine decodes it: over
/// every committed `.crl` file that is DER, `from_der`
/// and the engine's decoding agree on whether it is a CRL and on each
/// member of the report a result lists it by (CRL-065).
#[test]
fn a_crl_object_holds_the_header_the_engine_decodes() {
    let (mut crls, mut others) = (0, 0);
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"))
        .expect("the fixture directory reads")
    {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|e| e != "crl") {
            continue;
        }
        let der = std::fs::read(&path).expect("a fixture reads");
        let object = Crl::from_der(&der);
        let Ok(report) = crate::domain::CrlReport::parse(&der) else {
            assert!(object.is_err(), "{}", path.display());
            others += 1;
            continue;
        };
        let object = object.unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert_eq!(
            serde_json::json!({
                "sha256": object.sha256(),
                "issuer": object.issuer(),
                "this_update": object.this_update(),
                "next_update": object.next_update(),
                "signature_algorithm": object.signature_algorithm(),
                "role": "supplied",
                "extensions": object.extensions(),
            }),
            {
                let mut report = serde_json::to_value(report).unwrap();
                // The report leaves an absent nextUpdate out.
                report
                    .as_object_mut()
                    .unwrap()
                    .entry("next_update")
                    .or_insert(serde_json::Value::Null);
                report
            },
            "{}",
            path.display()
        );
        crls += 1;
    }
    assert!(crls > 100, "only {crls} CRLs");
    assert!(others > 5, "only {others} files that are no DER CRL");
}
