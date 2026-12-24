//! Parsing gives untrusted structure; only verification establishes integrity/trust.
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/whole.rs"]
mod whole;
use rssig_engine::{
    VerifyOptions,
    domain::{ErrorCode, PolicyTrust},
    parse::{Pe, SignedData},
    verify_parsed_pe,
};
use whole::Whole;

const GOOD: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");

fn options() -> VerifyOptions<'static> {
    VerifyOptions {
        trust: None,
        check_revocation: false,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: 1800000000,
        signatures: rssig_engine::domain::SignaturePolicy::All,
    }
}

#[test]
fn parsing_does_not_claim_integrity_and_verification_reuses_the_parsed_pe() {
    let good = Pe::parse(GOOD).unwrap();
    assert_eq!(good.as_bytes(), GOOD);
    let cms = SignedData::parse(good.signature().unwrap()).unwrap();
    assert_eq!(cms.content_type().to_string(), "1.3.6.1.4.1.311.2.1.4");
    assert_eq!(
        cms.digest_algorithms()[0].oid().to_string(),
        "2.16.840.1.101.3.4.2.1"
    );
    assert_eq!(cms.certificate_choices().len(), 2);
    assert_eq!(cms.signer_infos().len(), 1);
    assert!(cms.content_der().is_some());
    let report = verify_parsed_pe(good, &options()).unwrap();
    assert_eq!(report.policy().trust, PolicyTrust::None);
    assert!(report.signatures()[0].result().unwrap().path().is_none());
    assert_eq!(
        report.whole(),
        rssig_engine::verify_pe(GOOD, &options()).unwrap().whole()
    );
    for (bytes, code) in [
        (
            include_bytes!("../../tests/fixtures/bad-image-digest.exe").as_slice(),
            ErrorCode::ImageDigestMismatch,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-cms-signature.exe").as_slice(),
            ErrorCode::InvalidSignature,
        ),
    ] {
        let pe = Pe::parse(bytes).unwrap();
        SignedData::parse(pe.signature().unwrap()).unwrap();
        assert_eq!(
            verify_parsed_pe(pe, &options()).unwrap_err().error().code,
            code
        );
    }
}

#[test]
fn parser_preserves_unknown_algorithms_but_verifier_rejects_them() {
    let bytes = include_bytes!("../../tests/fixtures/unsupported-digest-algorithm.exe");
    let pe = Pe::parse(bytes).unwrap();
    let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
    assert_eq!(cms.as_der(), pe.signature().unwrap());
    assert!(
        cms.as_der()
            .windows(11)
            .any(|b| b == [6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 127])
    );
    assert_eq!(
        verify_parsed_pe(pe, &options()).unwrap_err().error().code,
        ErrorCode::UnsupportedAlgorithm
    );
}

#[test]
fn parser_preserves_certificate_choices_separately_from_x509() {
    let pe = Pe::parse(include_bytes!(
        "../../tests/fixtures/good-pe-certificate-choice.exe"
    ))
    .unwrap();
    let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
    let choices = cms.certificate_choices();
    assert_eq!(choices.len(), 3);
    assert_eq!(choices.iter().filter(|c| c.x509().is_some()).count(), 2);
    let opaque = &choices[2];
    assert_eq!(opaque.tag(), 0xa1);
    assert_eq!(
        opaque.as_der(),
        include_bytes!("../../tests/fixtures/attribute-certificate-v1.der")
    );
    assert!(opaque.x509().is_none());
}

#[test]
fn parser_enforces_container_and_der_bounds() {
    assert!(Pe::parse(include_bytes!("../../tests/fixtures/bad-truncated.exe")).is_err());
    let pe = Pe::parse(GOOD).unwrap();
    let bytes = pe.signature().unwrap();
    for end in 0..bytes.len() {
        assert!(
            SignedData::parse(&bytes[..end]).is_err(),
            "truncation at {end}"
        );
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(SignedData::parse(&trailing).is_err());
}

#[test]
fn parsed_cab_and_navx_preserve_all_fixture_reports_and_policy() {
    use rssig_engine::{
        TrustStore,
        parse::{Cab, Navx},
        verify::{verify_parsed_cab, verify_parsed_navx},
    };
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    trust
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let mut revoked = TrustStore::default();
    revoked
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    revoked
        .add_crl(include_bytes!("../../tests/fixtures/revoked.crl"))
        .unwrap();
    let empty = TrustStore::default();
    let policies = [
        options(),
        VerifyOptions {
            trust: Some(&trust),
            check_revocation: true,
            ..options()
        },
        VerifyOptions {
            trust: Some(&revoked),
            check_revocation: true,
            ..options()
        },
        VerifyOptions {
            trust: Some(&empty),
            check_revocation: true,
            ..options()
        },
        VerifyOptions {
            allow_sha1: true,
            ..options()
        },
    ];
    let directory =
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).join("tests/fixtures");
    let mut count = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let Some(extension) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if !matches!(extension, "cab" | "navx") {
            continue;
        }
        count += 1;
        let bytes = std::fs::read(&path).unwrap();
        for policy in &policies {
            let (parsed, raw) = if extension == "cab" {
                (
                    Cab::parse(&bytes).map(|cab| verify_parsed_cab(cab, policy)),
                    rssig_engine::verify_cab(&bytes, policy),
                )
            } else {
                (
                    Navx::parse(&bytes).map(|navx| verify_parsed_navx(navx, policy)),
                    rssig_engine::verify_navx(&bytes, policy),
                )
            };
            let whole = |result: &Result<rssig_engine::Verification, rssig_engine::Rejection>| {
                result.as_ref().map(Whole::whole).map_err(Whole::whole)
            };
            match parsed {
                Ok(parsed) => assert_eq!(whole(&parsed), whole(&raw), "{}", path.display()),
                // The bytes do not parse: verifying them gives the parser's
                // error, which is no signature's.
                Err(error) => {
                    let raw = raw.unwrap_err();
                    assert_eq!(
                        serde_json::to_value(rssig_engine::VerificationError::from(error)).unwrap(),
                        serde_json::to_value(raw.error()).unwrap(),
                        "{}",
                        path.display()
                    );
                    assert!(raw.signatures().is_empty(), "{}", path.display());
                }
            }
        }
    }
    assert!(
        count >= 50,
        "the complete CAB/NAVX corpus must be exercised"
    );
}

#[test]
fn parsed_cab_and_navx_do_not_bypass_integrity_or_trust_checks() {
    use rssig_engine::{
        parse::{Cab, Navx},
        verify_parsed_cab, verify_parsed_navx,
    };
    for (bytes, expected) in [
        (
            include_bytes!("../../tests/fixtures/bad-cab-digest.cab").as_slice(),
            ErrorCode::CabDigestMismatch,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-cab-cms-signature.cab").as_slice(),
            ErrorCode::InvalidSignature,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-cab-framing-and-digest.cab").as_slice(),
            ErrorCode::MalformedCms,
        ),
    ] {
        let parsed = Cab::parse(bytes).unwrap();
        assert_eq!(
            verify_parsed_cab(parsed, &options())
                .unwrap_err()
                .error()
                .code,
            expected
        );
    }
    for (bytes, expected) in [
        (
            include_bytes!("../../tests/fixtures/bad-navx-digest.navx").as_slice(),
            ErrorCode::NavxDigestMismatch,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-navx-cms-signature.navx").as_slice(),
            ErrorCode::InvalidSignature,
        ),
        (
            include_bytes!("../../tests/fixtures/bad-navx-framing-and-digest.navx").as_slice(),
            ErrorCode::MalformedCms,
        ),
    ] {
        let parsed = Navx::parse(bytes).unwrap();
        assert_eq!(
            verify_parsed_navx(parsed, &options())
                .unwrap_err()
                .error()
                .code,
            expected
        );
    }
    let empty = rssig_engine::TrustStore::default();
    let policy = VerifyOptions {
        trust: Some(&empty),
        check_revocation: true,
        ..options()
    };
    assert_eq!(
        verify_parsed_cab(
            Cab::parse(include_bytes!("../../tests/fixtures/good.cab")).unwrap(),
            &policy
        )
        .unwrap_err()
        .error()
        .code,
        ErrorCode::UntrustedRoot
    );
    assert_eq!(
        verify_parsed_navx(
            Navx::parse(include_bytes!("../../tests/fixtures/good.navx")).unwrap(),
            &policy
        )
        .unwrap_err()
        .error()
        .code,
        ErrorCode::UntrustedRoot
    );
}

/// PATH-034: a certificate that writes a name value as a UniversalString
/// parses, and `CertificateChoice::x509()` holds the value under the private
/// tag number 28 (0xDC) with the file's octets; the choice's own bytes are the
/// file's, where x509-cert writes 0xDC back (`docs/library.md`).
#[test]
fn parsing_a_universal_string_name_holds_it_under_the_private_28_tag() {
    use der::{Encode, Tagged};
    const UNIVERSAL: &[u8] = include_bytes!("../../tests/fixtures/good-universal-names.exe");
    let pe = Pe::parse(UNIVERSAL).unwrap();
    let cms = SignedData::parse(pe.signature().unwrap()).unwrap();
    let choices = cms.certificate_choices();
    assert_eq!(choices.len(), 2);
    for choice in choices {
        let certificate = choice.x509().unwrap();
        let issuer = &certificate.tbs_certificate.issuer.0[0].0.as_slice()[0].value;
        assert_eq!(u8::from(issuer.tag()), 0xdc);
        // UCS-4: four octets a character.
        assert_eq!(issuer.value().len() % 4, 0);
        assert!(
            choice
                .as_der()
                .windows(2)
                .any(|w| w == [0x1c, issuer.value().len() as u8])
        );
        // x509-cert writes the tag it holds, which is not the file's.
        assert_ne!(certificate.to_der().unwrap(), choice.as_der());
    }
}
