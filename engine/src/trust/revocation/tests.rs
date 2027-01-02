//! Which CRL decides a certificate's status, and what a failure reports.
use crate::trust::crl_reading::{CrlReading, Unjudged};
use crate::trust::issuer_key::{CertificateName, RootCrlSign};
use crate::trust::loaded_crl::{
    CrlScope, PointName, ScopeNames, comparable, crl_issuer, read_name, signed_by,
};
use crate::trust::path::{Decisive, PathRejection, SearchFailure};
use crate::trust::path_check::PathState;
use crate::trust::revocation::*;
use crate::trust::*;
use crate::x509_model::CertificateList;
use ::der::{Decode, Encode};
use alloc::boxed::Box;
use alloc::vec;

/// A timestamped signer's signing time `at` (TIME-015).
fn signer_at(at: u64) -> SignedAt {
    SignedAt { at, tsa: false }
}

fn evidence(sha: &str, outcome: Outcome) -> CertificateEvidence {
    on_path(0, sha, outcome)
}
pub(in crate::trust) fn on_path(path: usize, sha: &str, outcome: Outcome) -> CertificateEvidence {
    let der = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let certificate = DecodedCertificate::decode(der).unwrap();
    CertificateEvidence {
        path,
        path_viable: true,
        ignored_listings: 0,
        released: false,
        revoked_after_signing: None,
        other_discounted: 0,
        sha256: sha.into(),
        certificate,
        outcome,
        role_set_aside: false,
        reads_otherwise: false,
        named: None,
        by_another_key: Vec::new(),
        crl_signer: None,
        unused: None,
    }
}
/// The certificate a failure made here is about.
fn affected() -> DecodedCertificate {
    let der = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    DecodedCertificate::decode(der).unwrap()
}
/// The failure of these outcomes where no loaded CRL is reported.
fn revocation_failure(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
    super::revocation_failure(outcomes, &[])
}
fn completable_path(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
    super::completable_path(outcomes, &[])
}
fn failed(rank: u8, code: ErrorCode) -> Outcome {
    Outcome::Missing(Some((rank, revocation_error(&affected(), code, "test"))))
}

/// `crl` as an error names it, one whose issuer is not cut (`NamedCrl`): by its
/// digest, issuer and dates, an absent nextUpdate left out.
pub(in crate::trust) fn crl_name(crl: &crate::x509::Crl) -> serde_json::Value {
    let mut name = serde_json::json!({
        "sha256": crl.sha256(),
        "issuer": crl.issuer().display,
        "this_update": crl.this_update(),
    });
    if let Some(next_update) = crl.next_update() {
        name["next_update"] = next_update.into();
    }
    name
}

/// What the readers of `crl` give of its header.
pub(in crate::trust) fn crl_header(crl: &crate::x509::Crl) -> serde_json::Value {
    let mut header = serde_json::json!({
        "sha256": crl.sha256(),
        "issuer": crl.issuer(),
        "this_update": crl.this_update(),
        "signature_algorithm": crl.signature_algorithm(),
        "extensions": crl.extensions(),
    });
    if let Some(next_update) = crl.next_update() {
        header["next_update"] = next_update.into();
    }
    header
}

/// What a search asks of a code-signing signer without a timestamp, judged
/// at 1,800,000,000: the requirements `SignerRequirements::check` makes of
/// `path-leaf.der`, with `lifetime_signing` as given.
pub(in crate::trust) fn code_signer(lifetime_signing: bool) -> SignerRequirements {
    let leaf =
        DecodedCertificate::decode(include_bytes!("../../../../tests/fixtures/path-leaf.der"))
            .unwrap();
    let mut requirements = SignerRequirements::check(
        &leaf,
        CODE_SIGNING,
        false,
        AbsentEku::Rejected,
        None,
        1_800_000_000,
    )
    .unwrap();
    assert_eq!(requirements.eku_oid.to_string(), "1.3.6.1.5.5.7.3.3");
    assert!(!requirements.lifetime_signing && !requirements.eku_free);
    assert_eq!(requirements.validation_time, 1_800_000_000);
    assert_eq!(requirements.lifetime_signed_at, None);
    assert_eq!(requirements.now, 1_800_000_000);
    requirements.lifetime_signing = lifetime_signing;
    requirements
}

/// A search the builder stopped at one of its limits is reported as that
/// limit, even beside a path a CRL could complete: the search did not
/// finish, so no other path's status is final. The same evidence with
/// the builder's own failure reports the completable path.
#[test]
fn a_search_limit_is_never_replaced_by_a_completable_path() {
    let state = PathState {
        outcomes: vec![evidence("a", Outcome::Missing(None))],
        ..PathState::default()
    };
    let requirements = code_signer(false);
    let leaf =
        DecodedCertificate::decode(include_bytes!("../../../../tests/fixtures/path-leaf.der"))
            .unwrap();
    let reported = |decisive| {
        let failure = SearchFailure {
            rejections: Vec::new(),
            decisive,
            report: VerificationError::new(
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                "the builder's report",
            ),
            too_deep: false,
        };
        path_error(&failure, &state, &[], &requirements, None, &leaf)
    };
    let limit = reported(Decisive::SearchLimit);
    assert_eq!(limit.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(limit.message, "the builder's report");
    let finished = reported(Decisive::Builder);
    assert_eq!(finished.code, ErrorCode::RevocationUnknown);
}

/// TIME-014: the expiry within the second of a fractional signing time is
/// reported over the builder's failure, but neither over a path a CRL could
/// complete nor over a search limit.
#[test]
fn a_fractional_expiry_gives_way_to_a_completable_path_and_a_search_limit() {
    let requirements = code_signer(false);
    let leaf =
        DecodedCertificate::decode(include_bytes!("../../../../tests/fixtures/path-leaf.der"))
            .unwrap();
    let at = 1_800_000_000;
    let reported = |outcomes, decisive| {
        let state = PathState {
            outcomes,
            ..PathState::default()
        };
        let failure = SearchFailure {
            rejections: vec![PathRejection::ExpiredAtFraction {
                certificate: Box::new(affected()),
                at,
            }],
            decisive,
            report: VerificationError::new(
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                "the builder's report",
            ),
            too_deep: false,
        };
        let signing_time = Some(SigningTime {
            seconds: at,
            fraction: Some("5"),
        });
        path_error(&failure, &state, &[], &requirements, signing_time, &leaf).code
    };
    let missing = || vec![evidence("a", Outcome::Missing(None))];
    for (outcomes, decisive, code) in [
        (vec![], Decisive::Builder, ErrorCode::CertificateExpired),
        (missing(), Decisive::Builder, ErrorCode::RevocationUnknown),
        (
            vec![],
            Decisive::SearchLimit,
            ErrorCode::CertificateChainInvalid,
        ),
    ] {
        assert_eq!(reported(outcomes, decisive), code);
    }
}

/// TIME-013: what a failed search adds for a lifetime signer is said to the
/// engine as it is to a caller (`asked_as_listed`), and for no other signer.
#[test]
fn a_failed_search_says_its_signer_signs_for_its_lifetime() {
    for lifetime_signing in [true, false] {
        let requirements = code_signer(lifetime_signing);
        let error = revocation_error(&affected(), ErrorCode::CertificateNotYetValid, "test");
        let error = requirements.lifetime_details(error);
        assert_eq!(error.is_of_a_lifetime_signer(), lifetime_signing);
        crate::asked::tests::asked_as_listed(&error);
    }
}

/// PATH-035: a search left with an unknown issuer is reported as the
/// missing keyCertSign when any path rssig's check rejected lacked it,
/// wherever that rejection stands among the others, naming the CA of the
/// first such path beside the signer. Without such a rejection, when the search kept another
/// failure, or when a search limit decided, the builder's report stands.
#[test]
fn a_missing_key_cert_sign_on_any_rejected_path_replaces_an_unknown_issuer() {
    use PathRejection::{AnchorWithoutRoot, LacksCertSign};
    let requirements = code_signer(false);
    let leaf =
        DecodedCertificate::decode(include_bytes!("../../../../tests/fixtures/path-leaf.der"))
            .unwrap();
    let ca = |der: &[u8]| Box::new(DecodedCertificate::decode(der).unwrap());
    let issuer = ca(include_bytes!("../../../../tests/fixtures/path-issuer.der"));
    let upper = ca(include_bytes!("../../../../tests/fixtures/path-upper.der"));
    let lacks = LacksCertSign(issuer.clone());
    let reported = |rejections: &[PathRejection], decisive| {
        let failure = SearchFailure {
            rejections: rejections.to_vec(),
            decisive,
            report: VerificationError::new(
                ErrorCode::UntrustedRoot,
                Stage::CertificateChain,
                "the builder's report",
            ),
            too_deep: false,
        };
        path_error(
            &failure,
            &PathState::default(),
            &[],
            &requirements,
            None,
            &leaf,
        )
    };
    for (rejections, named) in [
        (vec![lacks.clone()], &issuer),
        (vec![AnchorWithoutRoot, lacks.clone()], &issuer),
        (vec![lacks.clone(), AnchorWithoutRoot], &issuer),
        (vec![lacks.clone(), LacksCertSign(upper.clone())], &issuer),
        (vec![LacksCertSign(upper.clone()), lacks.clone()], &upper),
    ] {
        let rejections = &rejections;
        let error = reported(rejections, Decisive::UnknownIssuer);
        assert_eq!(error.code, ErrorCode::InvalidKeyUsage, "{rejections:?}");
        assert_eq!(error.stage, Stage::CertificateChain);
        assert_eq!(
            error.message,
            "intermediate certificate KeyUsage lacks keyCertSign"
        );
        let details = serde_json::to_value(error.details()).unwrap();
        assert_eq!(details["certificate"]["sha256"], leaf.scope().sha256(&leaf));
        assert_eq!(details["certificate_sha256"], named.scope().sha256(named));
        for key in ["failure", "reason"] {
            assert!(details.get(key).is_none(), "{key}: {details}");
        }
    }
    for (rejections, decisive) in [
        (&[][..], Decisive::UnknownIssuer),
        (&[AnchorWithoutRoot], Decisive::UnknownIssuer),
        (core::slice::from_ref(&lacks), Decisive::Builder),
        (core::slice::from_ref(&lacks), Decisive::SearchLimit),
    ] {
        let error = reported(rejections, decisive);
        assert_eq!(error.code, ErrorCode::UntrustedRoot, "{rejections:?}");
        assert_eq!(error.message, "the builder's report");
    }
}

/// A revocation's entries are those of the CRL the error names, read at
/// their place in that CRL (LIMIT-T044): a rejected path keeps the place
/// alone, and here another CRL, as new and smaller so tried first, lists
/// the certificate at another place.
#[test]
fn a_revocations_entries_are_read_from_the_crl_it_names() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let serial = cert.tbs_certificate.serial_number.clone();
    const REMOVED: &[u8] =
        include_bytes!("../../../../tests/fixtures/crl-root-remove-from-crl.crl");
    let revoking = edited(REMOVED, |crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        entries[0].crl_entry_extensions = Some(vec![reason(1)]);
        let mut other = entries[0].clone();
        other.serial_number =
            crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(0u32));
        entries.insert(0, other);
    });
    let crls = [LoadedCrl::load(REMOVED).unwrap(), revoking];
    assert!(crls[0].bytes < crls[1].bytes);
    assert_ne!(
        crls[0].place_of(serial.as_bytes()),
        crls[1].place_of(serial.as_bytes())
    );
    let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
    let Outcome::Revoked(error) = &evidence.outcome else {
        panic!("not revoked");
    };
    assert_eq!(evidence.named.unwrap().index, 1);
    let error = reported(error, evidence.named, &crls);
    let entries = error.details()[CRL_ENTRIES].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["serial_number"],
        crate::domain::hex(serial.as_bytes())
    );
}

/// CRL-086 (CRL-T078): a usable CRL whose entries for the certificate are
/// all removeFromCRL releases it when no other CRL is usable and no other
/// listing counts, whatever the order of the CRLs; any revoking entry for
/// the serial (CRL-064), another usable CRL, or a counting listing elsewhere keeps
/// it revoked (CRL-T022).
#[test]
fn a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    const REMOVED: &[u8] =
        include_bytes!("../../../../tests/fixtures/crl-root-remove-from-crl.crl");
    let removed = || LoadedCrl::load(REMOVED).unwrap();
    let good = |crls: &[LoadedCrl]| matches!(evaluated(&cert, true, crls), Outcome::Good(0));
    let revoked = |crls: &[LoadedCrl]| matches!(evaluated(&cert, true, crls), Outcome::Revoked(_));
    // The fixtures' ages, which the cases below rest on.
    let this_update = |crl: &LoadedCrl| crl.tbs.this_update.to_unix_duration();
    let listing = LoadedCrl::load(REVOKING).unwrap();
    assert_eq!(this_update(&removed()), this_update(&listing));
    assert!(listing.tbs.next_update.is_none());
    assert!(good(&[removed()]));
    // The same CRL loaded twice is not another CRL.
    assert!(good(&[removed(), removed()]));
    // A reason other than removeFromCRL revokes.
    let held = edited(REMOVED, |crl| {
        crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
            Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 6])]);
    });
    assert!(revoked(&[held]));
    // A critical extension on the entry, the reasonCode itself or
    // another, keeps it revoking: OpenSSL fails such a CRL.
    let critical = edited(REMOVED, |crl| {
        crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
            Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
    });
    assert!(revoked(&[critical]));
    let invalidity = edited(REMOVED, |crl| {
        crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0]
            .crl_entry_extensions
            .as_mut()
            .unwrap()
            .push(crl_extension(
                "2.5.29.24",
                true,
                &[
                    0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
                    b'0', b'0', b'0', b'Z',
                ],
            ));
    });
    assert!(revoked(&[invalidity]));
    // Any critical entry extension blocks a release, certificateIssuer
    // included: no usable CRL has one (CRL-090).
    let issuer_entry = edited(REMOVED, |crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        let mut other = entries[0].clone();
        other.serial_number =
            crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(3u32));
        other.crl_entry_extensions = Some(vec![crl_extension("2.5.29.29", true, &[0x30, 0])]);
        entries.insert(0, other);
    });
    let serial = cert.tbs_certificate.serial_number.as_bytes();
    assert!(lists_releasing(&removed(), serial));
    assert!(!lists_releasing(&issuer_entry, serial));
    assert!(lists_revoking(&issuer_entry, serial));
    // So does a critical extension on another serial's entry: OpenSSL
    // fails the whole CRL.
    let beside_critical = edited(REMOVED, |crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        let mut other = entries[0].clone();
        other.serial_number =
            crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(3u32));
        other.crl_entry_extensions = Some(vec![crl_extension(
            "2.5.29.24",
            true,
            &[
                0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
                b'0', b'0', b'Z',
            ],
        )]);
        entries.push(other);
    });
    assert!(revoked(&[beside_critical]));
    // A second entry for the serial that revokes counts.
    let twice = edited(REMOVED, |crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        let mut plain = entries[0].clone();
        plain.crl_entry_extensions = None;
        entries.push(plain);
    });
    assert!(revoked(&[twice]));
    // A listing as new in a CRL without nextUpdate counts beside it
    // (CRL-016), in either order.
    assert!(revoked(&[removed(), LoadedCrl::load(REVOKING).unwrap()]));
    assert!(revoked(&[LoadedCrl::load(REVOKING).unwrap(), removed()]));
    // An older one is superseded (CRL-016), but it is usable (CRL-002):
    // beside another usable CRL the removeFromCRL listing counts and
    // revokes, as beside `revoked.crl` below (CRL-T022).
    let older = || edited(REVOKING, |crl| crl.tbs_cert_list.this_update = at(AT - 80));
    assert!(revoked(&[removed(), older()]));
    assert!(revoked(&[older(), removed()]));
    // Another usable CRL, listing the certificate or not, keeps the
    // listing counting (CRL-T022).
    for beside in [
        include_bytes!("../../../../tests/fixtures/good.crl").as_slice(),
        include_bytes!("../../../../tests/fixtures/revoked.crl").as_slice(),
    ] {
        assert!(revoked(&[removed(), LoadedCrl::load(beside).unwrap()]));
        assert!(revoked(&[LoadedCrl::load(beside).unwrap(), removed()]));
    }
    // The error names the newest counting listing, preferring one that
    // revokes to a removeFromCRL one as new, in either order.
    let named = |crls: &[LoadedCrl]| {
        let evidence = evidence_signed_at(&cert, true, crls, &[], None);
        assert_eq!(
            evidence.named.is_some(),
            matches!(evidence.outcome, Outcome::Revoked(_))
        );
        evidence.named.map(|named| named.index)
    };
    let as_new = || LoadedCrl::load(REVOKING).unwrap();
    assert_eq!(named(&[removed(), as_new()]), Some(1));
    assert_eq!(named(&[as_new(), removed()]), Some(0));
    // A critical removeFromCRL listing as new revokes, so it is named.
    let critical_as_new = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
        })
    };
    assert_eq!(named(&[removed(), critical_as_new()]), Some(1));
    assert_eq!(named(&[critical_as_new(), removed()]), Some(0));
    // An older usable CRL's listing is superseded (CRL-016), so the
    // removeFromCRL listing, counting beside it, is the cause.
    let older =
        || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/revoked.crl")).unwrap();
    assert_eq!(named(&[removed(), older()]), Some(0));
    assert_eq!(named(&[older(), removed()]), Some(1));
    // A newer usable CRL decides on its own (CRL-016): good when it
    // leaves the certificate out, revoked when it lists it.
    let newer = |base: &[u8]| edited(base, |crl| crl.tbs_cert_list.this_update = at(AT - 10));
    assert!(matches!(
        evaluated(
            &cert,
            true,
            &[
                removed(),
                newer(include_bytes!("../../../../tests/fixtures/good.crl"))
            ]
        ),
        Outcome::Good(1)
    ));
    assert!(revoked(&[
        removed(),
        newer(include_bytes!("../../../../tests/fixtures/revoked.crl"))
    ]));
    // An unusable CRL beside it is not used (CRL-012).
    let expired =
        LoadedCrl::load(include_bytes!("../../../../tests/fixtures/expired.crl")).unwrap();
    assert!(good(&[removed(), expired]));
}

/// CRL-016: a listing that does not count beside the CRL that releases the
/// certificate is counted for the log. The releasing CRL's own is not, nor
/// that of a copy of it: the release is logged apart.
#[test]
fn a_listing_beside_the_crl_that_releases_is_logged_as_ignored() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let removed = || {
        LoadedCrl::load(include_bytes!(
            "../../../../tests/fixtures/crl-root-remove-from-crl.crl"
        ))
        .unwrap()
    };
    let expired = || {
        LoadedCrl::load(include_bytes!(
            "../../../../tests/fixtures/crl-root-expired-revoked.crl"
        ))
        .unwrap()
    };
    for (crls, ignored) in [
        (vec![removed()], 0),
        (vec![removed(), removed()], 0),
        (vec![removed(), expired()], 1),
        (vec![expired(), removed()], 1),
    ] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
        assert!(matches!(evidence.outcome, Outcome::Good(_)));
        assert!(evidence.released);
        assert_eq!(evidence.ignored_listings, ignored);
    }
}

/// A CRL's certificateIssuer, critical as RFC 5280 has it, of these
/// GeneralNames.
fn certificate_issuer(names: &[u8]) -> crate::x509_model::Extension {
    let value = ::der::asn1::AnyRef::new(::der::Tag::Sequence, names).unwrap();
    crl_extension("2.5.29.29", true, &value.to_der().unwrap())
}

/// A directoryName of `CN=<name>`, as a GeneralName.
fn directory(name: &str) -> Vec<u8> {
    use core::str::FromStr as _;
    let name = crate::x509_model::Name::from_str(&format!("CN={name}")).unwrap();
    let name = name.to_der().unwrap();
    assert!(name.len() < 126);
    [&[0xa4, u8::try_from(name.len()).unwrap()], name.as_slice()].concat()
}

/// The same of a commonName of this tag and value.
fn common_name(tag: u8, value: &[u8]) -> Vec<u8> {
    let tlv = |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()], body].concat();
    let attribute = [&[6, 3, 0x55, 4, 3][..], &tlv(tag, value)].concat();
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute))))
}

/// `revoked.crl` with these entries (serial, extensions) and these CRL
/// extensions more, newer than `good.crl`.
fn listing_crl(
    extensions: &[crate::x509_model::Extension],
    entries: &[(u32, Vec<crate::x509_model::Extension>)],
) -> LoadedCrl {
    edited(
        include_bytes!("../../../../tests/fixtures/revoked.crl"),
        |crl| {
            let tbs = &mut crl.tbs_cert_list;
            tbs.this_update = at(AT - 10);
            tbs.crl_extensions
                .as_mut()
                .unwrap()
                .extend_from_slice(extensions);
            let first = tbs.revoked_certificates.as_ref().unwrap()[0].clone();
            let entry = |(serial, extensions): &(u32, Vec<_>)| crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    x509_cert::serial_number::SerialNumber::from(*serial),
                ),
                crl_entry_extensions: (!extensions.is_empty()).then(|| extensions.clone()),
                ..first.clone()
            };
            tbs.revoked_certificates = Some(entries.iter().map(entry).collect());
        },
    )
}

/// CRL-087: an entry whose certificateIssuer is the CRL's issuer only as
/// OpenSSL compares names is its own CA's, and counts. X.680 has no underscore
/// in a PrintableString.
#[test]
fn an_entry_naming_its_crls_issuer_as_openssl_alone_compares_it_is_its_own() {
    use core::str::FromStr as _;
    let indirect = || crl_extension("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff]);
    for (tag, value, apart) in [
        (0x13, b"Acme_CA", false),
        (0x0c, b"Acme_CA", false),
        (0x13, b"Acme_CB", true),
        (0x0c, b"Acme_CB", true),
    ] {
        let named = vec![certificate_issuer(&common_name(tag, value))];
        let crl = edited(&listing_crl(&[indirect()], &[(2, named)]).bytes, |crl| {
            crl.tbs_cert_list.issuer = crate::x509_model::Name::from_str("CN=Acme_CA").unwrap();
        });
        assert_eq!(
            crate::trust::loaded_crl::lists_apart(&crl, &[2]),
            apart,
            "{tag:#x} {value:?}"
        );
    }
}

/// CRL-087: beside a usable full CRL that leaves the certificate good, a delta
/// CRL's removeFromCRL entry and an indirect CRL's entry of another CA do not
/// revoke it, and every near miss does. Alone, no such CRL clears or revokes.
#[test]
fn a_listing_that_revokes_nothing_of_the_issuer_does_not_count_beside_a_full_crl() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let full = || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let delta = || crl_extension("2.5.29.27", true, &[2, 1, 1]);
    let point = |fields: &[u8]| {
        let length = u8::try_from(fields.len()).unwrap();
        crl_extension("2.5.29.28", true, &[&[0x30, length], fields].concat())
    };
    let indirect = || point(&[0x84, 1, 0xff]);
    let removed = || vec![reason(8)];
    let other = || vec![certificate_issuer(&directory("other CA"))];
    let own = || vec![certificate_issuer(&directory("rssig test root"))];
    let critical = |oid, value: &[u8]| crl_extension(oid, true, value);
    let uri = [0x86, 1, b'a'];
    // (what, CRL extensions, entries, whether the listing counts)
    let rows = [
        (
            "removed by a delta",
            vec![delta()],
            vec![(2, removed())],
            false,
        ),
        (
            "removed twice by a delta",
            vec![delta()],
            vec![(2, removed()), (2, removed())],
            false,
        ),
        ("another CA's", vec![indirect()], vec![(2, other())], false),
        (
            "another CA's by the entry before",
            vec![indirect()],
            vec![(9, other()), (2, vec![reason(1)]), (2, vec![])],
            false,
        ),
        (
            "another CA's, named by a URI too",
            vec![indirect()],
            vec![(
                2,
                vec![certificate_issuer(
                    &[&uri[..], &directory("other CA")].concat(),
                )],
            )],
            false,
        ),
        (
            "removed and another CA's, by an indirect delta",
            vec![delta(), indirect()],
            vec![(2, removed()), (2, other())],
            false,
        ),
        (
            "its own CA's, removed by an indirect delta",
            vec![delta(), indirect()],
            vec![(2, [removed(), own()].concat())],
            false,
        ),
        (
            "removed by a delta for user certificates",
            vec![delta(), point(&[0x81, 1, 0xff])],
            vec![(2, removed())],
            false,
        ),
        (
            "held by a delta",
            vec![delta()],
            vec![(2, vec![reason(6)])],
            true,
        ),
        ("listed by a delta", vec![delta()], vec![(2, vec![])], true),
        // CRL-076: not read to the end.
        (
            "removed by a delta with a long value",
            vec![delta(), crl_extension("1.2.3.4", false, &[0; 65_535])],
            vec![(2, removed())],
            true,
        ),
        (
            "another CA's, by an indirect CRL with a long value",
            vec![indirect(), crl_extension("1.2.3.4", false, &[0; 65_535])],
            vec![(2, other())],
            true,
        ),
        (
            "removed and listed by a delta",
            vec![delta()],
            vec![(2, removed()), (2, vec![])],
            true,
        ),
        (
            "removed by a delta, critically",
            vec![delta()],
            vec![(2, vec![critical("2.5.29.21", &[0x0a, 1, 8])])],
            true,
        ),
        (
            "removed by a delta with a critical entry extension elsewhere",
            vec![delta()],
            vec![
                (2, removed()),
                (9, vec![critical("2.5.29.21", &[0x0a, 1, 1])]),
            ],
            true,
        ),
        (
            "removed and compromised in one entry",
            vec![delta()],
            vec![(2, vec![reason(8), reason(1)])],
            true,
        ),
        (
            "removed by a delta with an unknown critical extension",
            vec![delta(), critical("1.2.3.4", &[5, 0])],
            vec![(2, removed())],
            true,
        ),
        (
            "removed by a delta with a malformed BaseCRLNumber",
            vec![crl_extension("2.5.29.27", true, &[5, 0])],
            vec![(2, removed())],
            true,
        ),
        (
            "removed by a delta for some reasons",
            vec![delta(), point(&[0x83, 2, 6, 0x40])],
            vec![(2, removed())],
            true,
        ),
        (
            "removed by an indirect full CRL",
            vec![indirect()],
            vec![(2, removed())],
            true,
        ),
        ("no CA named", vec![indirect()], vec![(2, vec![])], true),
        ("its own CA's", vec![indirect()], vec![(2, own())], true),
        (
            "its own CA's again",
            vec![indirect()],
            vec![(9, other()), (8, own()), (2, vec![])],
            true,
        ),
        (
            "its own CA's before another",
            vec![indirect()],
            vec![(2, vec![]), (9, other())],
            true,
        ),
        (
            "removed by an indirect delta, the CA named by what does not read",
            vec![delta(), indirect()],
            vec![(
                2,
                [removed(), vec![crl_extension("2.5.29.29", true, &[5, 0])]].concat(),
            )],
            true,
        ),
        (
            "another CA's, and another serial's CA named by what does not read",
            vec![indirect()],
            vec![
                (2, other()),
                (9, vec![crl_extension("2.5.29.29", true, &[5, 0])]),
            ],
            true,
        ),
        (
            "removed by an indirect delta, and another serial's CA named by what does not read",
            vec![delta(), indirect()],
            vec![
                (9, vec![crl_extension("2.5.29.29", true, &[5, 0])]),
                (8, other()),
                (2, removed()),
            ],
            true,
        ),
        (
            "removed by an indirect delta, the CA named by a URI alone",
            vec![delta(), indirect()],
            vec![(2, [removed(), vec![certificate_issuer(&uri)]].concat())],
            true,
        ),
        (
            "another CA's, and another serial's CA named by a URI alone",
            vec![indirect()],
            vec![(2, other()), (9, vec![certificate_issuer(&uri)])],
            true,
        ),
        (
            "removed by an indirect delta, and another serial's CA named by a URI alone",
            vec![delta(), indirect()],
            vec![
                (9, vec![certificate_issuer(&uri)]),
                (8, other()),
                (2, removed()),
            ],
            true,
        ),
        (
            "another CA's and its own",
            vec![indirect()],
            vec![(2, other()), (2, own())],
            true,
        ),
        (
            "both CAs' in one entry",
            vec![indirect()],
            vec![(
                2,
                vec![certificate_issuer(
                    &[directory("other CA"), directory("rssig test root")].concat(),
                )],
            )],
            true,
        ),
        (
            "its own CA's, in another case",
            vec![indirect()],
            vec![(2, vec![certificate_issuer(&directory("RSSIG  Test Root"))])],
            true,
        ),
        (
            "another CA's, critically compromised",
            vec![indirect()],
            vec![(
                2,
                [other(), vec![critical("2.5.29.21", &[0x0a, 1, 1])]].concat(),
            )],
            true,
        ),
        (
            "named by a URI alone",
            vec![indirect()],
            vec![(2, vec![certificate_issuer(&uri)])],
            true,
        ),
        (
            "named by nothing",
            vec![indirect()],
            vec![(2, vec![certificate_issuer(&[])])],
            true,
        ),
        (
            "named by what does not read",
            vec![indirect()],
            vec![(2, vec![crl_extension("2.5.29.29", true, &[5, 0])])],
            true,
        ),
        (
            "named twice",
            vec![indirect()],
            vec![(2, [other(), other()].concat())],
            true,
        ),
        (
            "another CA's, by a UniversalString (PATH-034)",
            vec![indirect()],
            vec![(
                2,
                vec![certificate_issuer(&common_name(0x1c, &[0, 0, 0, b'Z']))],
            )],
            false,
        ),
        (
            "named by no Unicode text (CRL-041)",
            vec![indirect()],
            vec![(2, vec![certificate_issuer(&common_name(0x0c, b"\xc3("))])],
            true,
        ),
        (
            "another CA's in a CRL without a point",
            vec![],
            vec![(2, other())],
            true,
        ),
        (
            "another CA's in a CRL that says it is not indirect",
            vec![point(&[0x81, 1, 0xff])],
            vec![(2, other())],
            true,
        ),
        (
            "removed by a delta that names a CA and is not indirect",
            vec![delta()],
            vec![(2, removed()), (9, other())],
            true,
        ),
        (
            "another CA's in a delta that says it is not indirect",
            vec![delta(), point(&[0x81, 1, 0xff])],
            vec![(2, other())],
            true,
        ),
    ];
    for (what, extensions, entries, counts) in rows {
        let listing = || listing_crl(&extensions, &entries);
        for (at, crls) in [[full(), listing()], [listing(), full()]]
            .iter()
            .enumerate()
        {
            match evaluated(&cert, true, crls) {
                Outcome::Good(index) => assert!(!counts && index == at, "{what}"),
                Outcome::Revoked(_) => assert!(counts, "{what}"),
                Outcome::Missing(_) => panic!("{what}: unknown"),
            }
        }
        assert!(
            matches!(
                evaluated(&cert, true, &[listing()]),
                Outcome::Missing(Some(_))
            ),
            "{what}, alone"
        );
        // Without nextUpdate it is read as with one.
        let undated = edited(&listing().bytes, |crl| crl.tbs_cert_list.next_update = None);
        let good = matches!(evaluated(&cert, true, &[full(), undated]), Outcome::Good(0));
        assert_eq!(good, !counts, "{what}, without nextUpdate");
    }
    // A critical cRLNumber is a defect of its own (CRL-052).
    let numbered = edited(&listing_crl(&[delta()], &[(2, removed())]).bytes, |crl| {
        mark_crl_number_critical(&mut crl.tbs_cert_list);
    });
    assert!(matches!(
        evaluated(&cert, true, &[full(), numbered]),
        Outcome::Revoked(_)
    ));
    // The full CRL's own listing still revokes, and still releases alone.
    let removal = || listing_crl(&[delta()], &[(2, removed())]);
    let revoked =
        LoadedCrl::load(include_bytes!("../../../../tests/fixtures/revoked.crl")).unwrap();
    assert!(matches!(
        evaluated(&cert, true, &[revoked, removal()]),
        Outcome::Revoked(_)
    ));
    // A full CRL that lists it, only with removeFromCRL or, for a timestamped
    // signer, dated after the signing time, clears nothing beside the entry
    // (CRL-016, TIME-015).
    let released = LoadedCrl::load(include_bytes!(
        "../../../../tests/fixtures/crl-root-remove-from-crl.crl"
    ))
    .unwrap();
    assert!(matches!(
        evaluated(&cert, true, &[released, removal()]),
        Outcome::Revoked(_)
    ));
    let superseded = || {
        edited(
            include_bytes!("../../../../tests/fixtures/revoked.crl"),
            |crl| {
                crl.tbs_cert_list.this_update = at(AT - 20);
                let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
                entry.crl_entry_extensions = Some(vec![reason(4)]);
            },
        )
    };
    let signed = superseded().tbs.revoked_certificates.as_ref().unwrap()[0]
        .revocation_date
        .to_unix_duration()
        .as_secs()
        - 1;
    let timestamped = |crls: &[LoadedCrl]| evidence_signed_at(&cert, true, crls, &[], Some(signed));
    let outcome = timestamped(&[superseded()]).outcome;
    assert!(matches!(outcome, Outcome::Good(0)));
    let outcome = timestamped(&[superseded(), removal()]).outcome;
    assert!(matches!(outcome, Outcome::Revoked(_)));
    // Beside one that does not list it, the entry is logged as not deciding.
    let evidence = timestamped(&[full(), removal()]);
    assert!(matches!(evidence.outcome, Outcome::Good(0)));
    assert_eq!(evidence.ignored_listings, 1);
    // A malformed authorityKeyIdentifier is a defect of its own (CRL-005).
    let mut unnamed = removal();
    unnamed.authority_key = Err(());
    assert!(matches!(
        evaluated(&cert, true, &[full(), unnamed]),
        Outcome::Revoked(_)
    ));
}

/// CRL-087: the names of a certificateIssuer are read once for a serial,
/// however many of its entries they stand for.
#[test]
fn a_named_issuer_is_read_once_for_a_serial() {
    use crate::trust::counts::crl_entry_issuers_read;
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let other = || vec![certificate_issuer(&directory("other CA"))];
    let mut entries = vec![(9, other())];
    entries.extend((0..50).map(|_| (2, vec![])));
    entries.push((2, other()));
    entries.extend((0..50).map(|_| (2, vec![])));
    let indirect = crl_extension("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff]);
    let crls = [
        LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap(),
        listing_crl(&[indirect], &entries),
    ];
    crl_entry_issuers_read();
    for _ in 0..3 {
        assert!(matches!(evaluated(&cert, true, &crls), Outcome::Good(0)));
    }
    assert_eq!(crl_entry_issuers_read(), 2);
}

/// A CRL without nextUpdate revokes alone under webpki's other rules and
/// CRL-052: not when it is a delta, indirect or reason-partitioned CRL,
/// carries another critical extension or a critical cRLNumber, or its
/// entry is critical or removeFromCRL (which releases, CRL-016).
#[test]
fn a_crl_without_next_update_revokes_only_when_usable() {
    use ::der::Decode;
    let crl = crate::x509_model::CertificateList::from_der(include_bytes!(
        "../../../../tests/fixtures/crl-root-no-next-update-revoked.crl"
    ))
    .unwrap();
    let outer = crl.clone();
    let base = crl.tbs_cert_list;
    // Whether the test signer, listed by the CRL, is revoked by it alone:
    // `evaluate_crls` decides, with every condition it applies.
    let signer_cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let load = |tbs: &crate::x509_model::TbsCertList| {
        let mut list = outer.clone();
        list.tbs_cert_list = tbs.clone();
        LoadedCrl::load(&list.to_der().unwrap()).unwrap()
    };
    let revokes_without_next_update = |tbs: &crate::x509_model::TbsCertList| {
        matches!(
            evaluated(&signer_cert, true, &[load(tbs)]),
            Outcome::Revoked(_)
        )
    };
    // Whether the CRL is usable apart from the missing nextUpdate
    // (webpki's rules and CRL-052). A scoped CRL is judged this way: the signer lists no
    // point, so it would be a scope miss before it could revoke.
    let admitted = |tbs: &crate::x509_model::TbsCertList| load(tbs).admits();
    assert!(revokes_without_next_update(&base));
    let extension = |oid: &str, critical: bool, value: &[u8]| crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid).into(),
        critical,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let with_crl_extension = |e: crate::x509_model::Extension| {
        let mut tbs = base.clone();
        tbs.crl_extensions.get_or_insert_with(Vec::new).push(e);
        tbs
    };
    // Delta, indirect, reasons partition, another critical extension.
    for (oid, critical, value) in [
        ("2.5.29.27", true, &[2u8, 1, 1][..]),
        ("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff][..]),
        ("2.5.29.28", true, &[0x30, 4, 0x83, 2, 0x07, 0x80][..]),
        ("1.2.3.4", true, &[5, 0][..]),
    ] {
        let tbs = with_crl_extension(extension(oid, critical, value));
        assert!(!revokes_without_next_update(&tbs), "{oid} {value:?}");
    }
    // A v1 CRL with extensions (CRL-077).
    let mut v1 = base.clone();
    v1.version = x509_cert::Version::V1;
    assert!(!revokes_without_next_update(&v1));
    // Each issuingDistributionPoint condition on its own, with a fullName
    // point: plain is accepted; indirect, reasons, attribute-only are not.
    let point = [
        0xa0, 0x0c, 0xa0, 0x0a, 0x86, 0x08, b'h', b't', b't', b'p', b':', b'/', b'/', b'a',
    ];
    let idp = |extra: &[u8]| {
        let mut body = point.to_vec();
        body.extend_from_slice(extra);
        let mut der = vec![0x30, body.len() as u8];
        der.extend(body);
        der
    };
    let plain = with_crl_extension(extension("2.5.29.28", true, &idp(&[])));
    assert!(admitted(&plain));
    for extra in [
        &[0x84u8, 1, 0xff][..],
        &[0x83, 2, 0x07, 0x80][..],
        &[0x85, 1, 0xff][..],
    ] {
        let tbs = with_crl_extension(extension("2.5.29.28", true, &idp(extra)));
        assert!(!admitted(&tbs), "{extra:?}");
    }
    // A malformed cRLNumber.
    let mut number = base.clone();
    for e in number.crl_extensions.iter_mut().flatten() {
        if e.extn_id.to_string() == "2.5.29.20" {
            e.extn_value = ::der::asn1::OctetString::new([0x02, 1, 0xff]).unwrap();
        }
    }
    assert!(!revokes_without_next_update(&number));
    // A well-formed cRLNumber marked critical, which webpki accepts
    // (CRL-052).
    let mut critical_number = base.clone();
    mark_crl_number_critical(&mut critical_number);
    assert!(!revokes_without_next_update(&critical_number));
    // Another entry webpki rejects makes the whole CRL unusable.
    let mut other = base.clone();
    let mut indirect_entry = other.revoked_certificates.as_ref().unwrap()[0].clone();
    indirect_entry.serial_number =
        crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(4242u32));
    indirect_entry.crl_entry_extensions = Some(vec![extension("2.5.29.29", false, &[0x30, 0])]);
    other
        .revoked_certificates
        .as_mut()
        .unwrap()
        .push(indirect_entry);
    assert!(!revokes_without_next_update(&other));
    // No crlExtensions at all, in a v1 CRL too (CRL-077).
    let mut bare = base.clone();
    bare.crl_extensions = None;
    assert!(revokes_without_next_update(&bare));
    bare.version = x509_cert::Version::V1;
    assert!(revokes_without_next_update(&bare));
    // A tbsCertList signature algorithm that differs from the outer one.
    let mut mismatched = base.clone();
    mismatched.signature.oid =
        ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").into();
    assert!(!revokes_without_next_update(&mismatched));
    // A duplicate issuingDistributionPoint.
    let mut twice = with_crl_extension(extension("2.5.29.28", true, &idp(&[])));
    twice
        .crl_extensions
        .as_mut()
        .unwrap()
        .push(extension("2.5.29.28", true, &idp(&[])));
    assert!(!revokes_without_next_update(&twice));
    // An issuingDistributionPoint without a point: one scoped by role is used
    // (CRL-006), one whose flag is FALSE is not.
    let unnamed = |flag| extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, flag]);
    assert!(admitted(&with_crl_extension(unnamed(0xff))));
    assert!(!admitted(&with_crl_extension(unnamed(0))));
    // A non-critical unknown extension is ignorable.
    let tbs = with_crl_extension(extension("1.2.3.4", false, &[5, 0]));
    assert!(revokes_without_next_update(&tbs));
    let with_entry_extension = |e: crate::x509_model::Extension| {
        let mut tbs = base.clone();
        tbs.revoked_certificates.as_mut().unwrap()[0]
            .crl_entry_extensions
            .get_or_insert_with(Vec::new)
            .push(e);
        tbs
    };
    let removed = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 8]));
    assert!(!revokes_without_next_update(&removed));
    let held = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 6]));
    assert!(revokes_without_next_update(&held));
    let critical = with_entry_extension(extension("1.2.3.4", true, &[5, 0]));
    assert!(!revokes_without_next_update(&critical));
    // webpki understands a critical reasonCode and invalidityDate.
    let compromised = with_entry_extension(extension("2.5.29.21", true, &[0x0a, 1, 1]));
    assert!(revokes_without_next_update(&compromised));
    let invalidity = with_entry_extension(extension(
        "2.5.29.24",
        true,
        &[
            0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
            b'0', b'Z',
        ],
    ));
    assert!(revokes_without_next_update(&invalidity));
    // An undefined reason, and a certificateIssuer (indirect), do not.
    let unused = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 7]));
    assert!(!revokes_without_next_update(&unused));
    let indirect = with_entry_extension(extension("2.5.29.29", false, &[0x30, 0]));
    assert!(!revokes_without_next_update(&indirect));
}

/// A revocation beside a path with a replaceable CRL names that path's
/// certificate, and not one beside a path whose CRL cannot be replaced.
#[test]
fn a_revocation_names_a_path_with_a_replaceable_crl() {
    let revoked = || {
        Outcome::Revoked(revocation_error(
            &affected(),
            ErrorCode::CertificateRevoked,
            "revoked",
        ))
    };
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "u", failed(NOT_YET_VALID, ErrorCode::CrlNotYetValid)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert!(error.details().contains_key(Gap::Replaceable.key()));
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "f", failed(FORGED, ErrorCode::InvalidCrlSignature)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert!(!error.details().contains_key(Gap::Replaceable.key()));
}

#[test]
fn only_a_replaceable_crl_failure_names_its_certificate() {
    for (rank, code) in [
        (NOT_YET_VALID, ErrorCode::CrlNotYetValid),
        (REPLACEABLE, ErrorCode::InvalidCrl),
    ] {
        let error = revocation_failure(&[evidence("a", failed(rank, code))]).unwrap();
        assert_eq!(error.code, code);
        assert!(error.details().contains_key(Gap::Replaceable.key()));
        assert!(
            !error
                .details()
                .contains_key("certificates_with_expired_crl")
        );
        assert!(completable_path(&[evidence("a", failed(rank, code))]).is_some());
    }
    for (rank, code) in [
        (UNUSABLE, ErrorCode::InvalidCrl),
        (NO_CRL_SIGN, ErrorCode::InvalidCrl),
        (FORGED, ErrorCode::InvalidCrlSignature),
    ] {
        let error = revocation_failure(&[evidence("a", failed(rank, code))]).unwrap();
        assert_eq!(error.code, code);
        assert!(!error.details().contains_key(Gap::Replaceable.key()));
        assert!(completable_path(&[evidence("a", failed(rank, code))]).is_none());
    }
    // A certificate without a CRL beside one with a replaceable CRL:
    // unknown status naming both.
    let error = revocation_failure(&[
        evidence("a", Outcome::Missing(None)),
        evidence("b", failed(REPLACEABLE, ErrorCode::InvalidCrl)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    assert!(error.details().contains_key("certificates_without_crl"));
    assert!(error.details().contains_key(Gap::Replaceable.key()));
}

#[test]
fn a_path_a_source_could_complete_is_reported_over_a_stuck_paths_failure() {
    let expired = || failed(EXPIRED, ErrorCode::CrlExpired);
    let forged = || failed(FORGED, ErrorCode::InvalidCrlSignature);
    // Path 0's CRL is forged (no refresh fixes it); path 1 only has an
    // expired CRL: path 1 is reported, so a source can refresh it.
    let outcomes = [on_path(0, "f", forged()), on_path(1, "e", expired())];
    let error = revocation_failure(&outcomes).unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    assert!(
        error
            .details()
            .contains_key("certificates_with_expired_crl")
    );
    let error = completable_path(&outcomes).unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    // A stuck path's certificate without a CRL is not named.
    let outcomes = [
        on_path(0, "f", forged()),
        on_path(0, "m", Outcome::Missing(None)),
        on_path(1, "e", expired()),
    ];
    let error = revocation_failure(&outcomes).unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    // Every path stuck: the most specific failure decides, as before.
    let error = revocation_failure(&[on_path(0, "f", forged())]).unwrap();
    assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
    assert!(completable_path(&[on_path(0, "f", forged())]).is_none());
}

#[test]
fn a_revocation_names_only_paths_a_source_could_complete() {
    let revoked = || {
        Outcome::Revoked(revocation_error(
            &affected(),
            ErrorCode::CertificateRevoked,
            "x",
        ))
    };
    let expired = || failed(EXPIRED, ErrorCode::CrlExpired);
    // Path 1 only lacks or has expired CRLs: both named.
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "m", Outcome::Missing(None)),
        on_path(1, "e", expired()),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert!(error.details().contains_key("certificates_without_crl"));
    assert!(
        error
            .details()
            .contains_key("certificates_with_expired_crl")
    );
    // Path 1 also has a forged CRL that no refresh fixes: nothing on it
    // is named, so no source is asked.
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "m", Outcome::Missing(None)),
        on_path(1, "e", expired()),
        on_path(1, "f", failed(FORGED, ErrorCode::InvalidCrlSignature)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert!(!error.details().contains_key("certificates_without_crl"));
    assert!(
        !error
            .details()
            .contains_key("certificates_with_expired_crl")
    );
}

#[test]
fn a_revocation_then_a_missing_crl_then_the_most_specific_failure_decides() {
    // A certificate without any CRL outranks one whose CRL is unusable, so
    // that it can still be retrieved.
    let error = revocation_failure(&[
        evidence("a", failed(FORGED, ErrorCode::InvalidCrlSignature)),
        evidence("b", Outcome::Missing(None)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    assert_eq!(
        error.details()["certificates_without_crl"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // The unusable CRL is not hidden: it is reported beside the gap.
    assert_eq!(
        error.details()["unusable_crl"]["code"],
        "invalid_crl_signature"
    );
    // Without one, the highest-ranked failure decides.
    let error = revocation_failure(&[
        evidence("a", failed(EXPIRED, ErrorCode::CrlExpired)),
        evidence("b", failed(UNUSABLE, ErrorCode::InvalidCrl)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::InvalidCrl);
    // A revocation outranks everything.
    let revoked = reported_revocation_error(&affected(), RevocationFailure::Revoked);
    let error = revocation_failure(&[
        evidence("a", Outcome::Missing(None)),
        evidence("c", Outcome::Revoked(revoked)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(
        error.affected_certificate().unwrap().der(),
        affected().der()
    );
}

/// CRL-032: beside a CRL that a source can replace, a certificate whose CRL of
/// another role was set aside is one without a CRL; beside one no source can
/// replace, it is not. Of two failures of one rank the first is reported.
#[test]
fn a_role_set_aside_counts_as_no_crl_beside_a_replaceable_one() {
    for (rank, code) in [
        (REPLACEABLE, ErrorCode::RevocationUnknown),
        (FORGED, ErrorCode::InvalidCrl),
    ] {
        let set_aside = CertificateEvidence {
            role_set_aside: true,
            ..evidence("c", Outcome::Missing(None))
        };
        let error = revocation_failure(&[
            evidence("a", failed(rank, ErrorCode::InvalidCrl)),
            evidence("b", failed(rank, ErrorCode::CrlNotYetValid)),
            set_aside,
        ])
        .unwrap();
        assert_eq!(error.code, code);
        let unusable = error.details().get("unusable_crl");
        let expected = (rank == REPLACEABLE).then(|| "invalid_crl".into());
        assert_eq!(unusable.map(|crl| crl["code"].clone()), expected);
    }
}

#[test]
fn a_revocation_decides_and_names_what_another_path_still_lacks() {
    let revoked = || {
        Outcome::Revoked(reported_revocation_error(
            &affected(),
            RevocationFailure::Revoked,
        ))
    };
    let without = |error: &VerificationError| {
        error
            .details()
            .get("certificates_without_crl")
            .map(|v| v.as_array().unwrap().len())
    };
    // One path revoked, another only lacking a CRL: the revocation
    // decides, and the other path's gap is named for a CRL source.
    let error = revocation_failure(&[
        on_path(0, "leaf", Outcome::Good(0)),
        on_path(0, "r", revoked()),
        on_path(1, "leaf", Outcome::Good(0)),
        on_path(1, "m", Outcome::Missing(None)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(without(&error), Some(1));
    // Every path revoked: nothing is named.
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "m", Outcome::Missing(None)),
        on_path(1, "r", revoked()),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(without(&error), None);
    // A path that only lacks a CRL but fails other path checks (here,
    // keyCertSign) could not be completed: nothing is named.
    let mut blocked = on_path(1, "m", Outcome::Missing(None));
    blocked.path_viable = false;
    let error = revocation_failure(&[on_path(0, "r", revoked()), blocked]).unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(without(&error), None);
    // A path with no revocation problem (rejected for another reason)
    // names nothing either.
    let error = revocation_failure(&[
        on_path(0, "r", revoked()),
        on_path(1, "leaf", Outcome::Good(0)),
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(without(&error), None);
}

#[test]
fn only_paths_that_pass_other_checks_decide_an_unknown_status() {
    let revoked = || {
        Outcome::Revoked(reported_revocation_error(
            &affected(),
            RevocationFailure::Revoked,
        ))
    };
    // Path 0 could verify but its CRL is unusable; path 1 fails other
    // path checks and lacks a CRL. The usable path's failure decides,
    // and path 1's certificate is not offered for retrieval.
    let mut blocked = on_path(1, "m", Outcome::Missing(None));
    blocked.path_viable = false;
    let error = revocation_failure(&[
        on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired)),
        blocked,
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    // When no path passes other checks, every tried path decides.
    let mut first = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
    first.path_viable = false;
    let mut second = on_path(1, "m", Outcome::Missing(None));
    second.path_viable = false;
    let error = revocation_failure(&[first, second]).unwrap();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    // ... but names nothing for retrieval: no CRL could make it verify.
    assert_eq!(
        error.details()["certificates_without_crl"],
        serde_json::json!([])
    );
    // A specific CRL failure on such paths carries no such list.
    let mut first = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
    first.path_viable = false;
    let error = revocation_failure(&[first]).unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    assert!(!error.details().contains_key("certificates_without_crl"));
    // A revocation on a path failing other checks does not hide the
    // usable path's own failure.
    let mut blocked = on_path(1, "r", revoked());
    blocked.path_viable = false;
    let error = revocation_failure(&[
        on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired)),
        blocked,
    ])
    .unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
}

#[test]
fn a_crl_issuer_written_out_of_der_order_still_matches_the_chain() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }
    let atv = |oid_last: u8, value: &[u8]| {
        tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, oid_last]), tlv(0x0c, value)].concat(),
        )
    };
    // One RDN with O before CN: valid BER, not DER order.
    let (cn, o) = (atv(0x03, b"b"), atv(0x0a, b"a"));
    let raw = tlv(0x30, &tlv(0x31, &[o.clone(), cn.clone()].concat()));
    let sorted = tlv(0x30, &tlv(0x31, &[cn, o].concat()));
    // tbsCertList: version, signature algorithm, issuer.
    let algorithm = tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let tbs = tlv(0x30, &[tlv(0x02, &[1]), algorithm, raw.clone()].concat());
    let crl = tlv(0x30, &tbs);
    // The chain's names are re-encoded, so sorted.
    let reencoded = crate::x509_model::Name::from_der(&raw)
        .unwrap()
        .to_der()
        .unwrap();
    assert_eq!(reencoded, sorted);
    let issuer = crl_issuer(&crl);
    assert!(issuer.is_some());
    let issuer = issuer.map(|issuer| issuer.openssl_digest());
    for (name, applies) in [(sorted, true), (b"other".to_vec(), false)] {
        let name = CanonicalName::new(name).openssl_digest();
        assert_eq!(
            crl_may_apply(issuer.as_ref(), &BTreeSet::from([&name])),
            applies
        );
    }
    assert!(crl_may_apply(None, &BTreeSet::new()));
}

/// The signer of a committed PE fixture.
pub(in crate::trust) fn signer(pe: &[u8]) -> Certificate {
    let pe = crate::parse::Pe::parse(pe).unwrap();
    let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
    sd.certificate_choices()[0].x509().unwrap().clone()
}
/// What a CRL of these fields says of a certificate where a name only OpenSSL
/// finds equal is one too: what is asked last ([`Reading::OpenSsl`]).
fn coverage(
    tbs: &crate::x509_model::TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> Coverage {
    let issuer = read_name(&tbs.issuer);
    let cert = DecodedCertificate::from_certificate(cert.clone());
    let scope = CrlScope::of(tbs, &issuer);
    let coverage = listed_points::Coverages::of(&scope, &issuer, &cert, end_entity).openssl;
    assert!(!coverage.too_many);
    coverage
}
/// Whether a listing in a CRL of these fields counts.
fn listing_in_scope(
    tbs: &crate::x509_model::TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> bool {
    coverage(tbs, cert, end_entity).covers
}
/// Whether a CRL of these fields decides alone.
fn authority_for(
    tbs: &crate::x509_model::TbsCertList,
    cert: &Certificate,
    end_entity: bool,
) -> Option<bool> {
    coverage(tbs, cert, end_entity).authority
}
fn tbs(crl: &[u8]) -> crate::x509_model::TbsCertList {
    CertificateList::from_der(crl).unwrap().tbs_cert_list
}

/// The validation time of the direct `evaluate_crls` tests below.
const AT: u64 = 1_800_000_000;
pub(in crate::trust) const REVOKING: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl");

pub(in crate::trust) fn at(seconds: u64) -> x509_cert::time::Time {
    x509_cert::time::Time::UtcTime(
        ::der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(seconds)).unwrap(),
    )
}
fn crl_extension(oid: &str, critical: bool, value: &[u8]) -> crate::x509_model::Extension {
    crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid).into(),
        critical,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    }
}
/// A committed CRL after `edit`, loaded as production loads it. Its
/// signature no longer verifies; these tests stand in for that check.
pub(in crate::trust) fn edited(base: &[u8], edit: impl FnOnce(&mut CertificateList)) -> LoadedCrl {
    let mut crl = CertificateList::from_der(base).unwrap();
    edit(&mut crl);
    LoadedCrl::load(&crl.to_der().unwrap()).unwrap()
}
/// The outcome for `cert` as an end entity, every CRL counting as
/// authenticated under its issuer's key.
fn evaluated(cert: &Certificate, crl_sign: bool, crls: &[LoadedCrl]) -> Outcome {
    evaluated_with(cert, crl_sign, crls, &[])
}
/// [`evaluated`] with the bodies a source returned that did not load.
fn evaluated_with(
    cert: &Certificate,
    crl_sign: bool,
    crls: &[LoadedCrl],
    refused: &[RefusedCrl],
) -> Outcome {
    evidence_signed_at(cert, crl_sign, crls, refused, None).outcome
}
/// The evidence for `cert` as an end entity, timestamped at `signed_at`
/// if given (TIME-015).
pub(in crate::trust) fn evidence_signed_at(
    cert: &Certificate,
    crl_sign: bool,
    crls: &[LoadedCrl],
    refused: &[RefusedCrl],
    signed_at: Option<u64>,
) -> CertificateEvidence {
    evidence_verified(
        cert,
        crl_sign,
        crls,
        refused,
        signed_at.map(signer_at),
        &mut |_: usize, _: &LoadedCrl| Ok(Some(true)),
    )
}
/// [`evidence_signed_at`] with each CRL's signature check given.
fn evidence_verified(
    cert: &Certificate,
    crl_sign: bool,
    crls: &[LoadedCrl],
    refused: &[RefusedCrl],
    signed_at: Option<SignedAt>,
    verify: &mut dyn CrlKeys,
) -> CertificateEvidence {
    let issuer = IssuerKey {
        spki: Vec::new().into(),
        key_id: None,
        certificates: Vec::new(),
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    let cert = DecodedCertificate::from_certificate(cert.clone());
    evaluate_crls(
        &cert,
        Position::Signer { signed_at },
        &issuer,
        crls,
        loading::RefusedCrls {
            bodies: refused,
            names: &Default::default(),
        },
        AT,
        verify,
    )
    .unwrap()
}

/// A REVOKING CRL issued at `this_update` whose one entry, for the
/// signer, is dated `revoked_at` with these entry extensions.
fn listing(
    this_update: u64,
    revoked_at: u64,
    extensions: Vec<crate::x509_model::Extension>,
) -> LoadedCrl {
    edited(REVOKING, |crl| {
        crl.tbs_cert_list.this_update = at(this_update);
        let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
        entry.revocation_date = at(revoked_at);
        entry.crl_entry_extensions = (!extensions.is_empty()).then_some(extensions);
    })
}
pub(in crate::trust) fn reason(code: u8) -> crate::x509_model::Extension {
    crl_extension("2.5.29.21", false, &[0x0a, 1, code])
}
fn invalid_at(seconds: u64) -> crate::x509_model::Extension {
    let time =
        ::der::asn1::GeneralizedTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .unwrap();
    crl_extension("2.5.29.24", false, &time.to_der().unwrap())
}

/// TIME-015: only affiliationChanged, superseded and cessationOfOperation
/// dated after the signing time set a listing aside; the revocationDate
/// and an invalidityDate must both be later; every entry for the serial
/// must qualify (CRL-064); a reasonCode of another shape revokes.
#[test]
fn listed_after_signing_reads_every_reason_and_both_dates() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let serial = cert.tbs_certificate.serial_number.as_bytes().to_vec();
    let read = |crl: &LoadedCrl, signed: u64| listed_after_signing(crl, &serial, signer_at(signed));
    for code in [0u8, 1, 2, 3, 4, 5, 6, 8, 9, 10] {
        let crl = listing(AT - 50, AT - 60, vec![reason(code)]);
        let expected = [3, 4, 5].contains(&code).then_some(DiscountedEntry {
            revoked_at: AT - 60,
            reason: code,
            invalid_at: None,
        });
        assert_eq!(read(&crl, AT - 61), expected, "reasonCode {code}");
        // A TSA's own certificate at its token's time reads unspecified
        // by date too (TIME-017), and every other reason alike.
        let tsa = SignedAt {
            at: AT - 61,
            tsa: true,
        };
        let tsa_expected = [0, 3, 4, 5].contains(&code).then_some(DiscountedEntry {
            revoked_at: AT - 60,
            reason: code,
            invalid_at: None,
        });
        assert_eq!(
            listed_after_signing(&crl, &serial, tsa),
            tsa_expected,
            "TSA reasonCode {code}"
        );
        assert_eq!(
            listed_after_signing(&crl, &serial, SignedAt { at: AT - 60, ..tsa }),
            None,
            "TSA reasonCode {code}"
        );
        // At the signing time, and before it, every reason revokes.
        assert_eq!(read(&crl, AT - 60), None, "reasonCode {code}");
        assert_eq!(read(&crl, AT - 59), None, "reasonCode {code}");
    }
    // No reasonCode revokes whatever the date.
    assert_eq!(read(&listing(AT - 50, AT - 60, vec![]), AT - 61), None);
    // An invalidityDate at or before the signing time revokes; a later
    // one does not.
    for (invalid, expected) in [
        (AT - 62, None),
        (AT - 61, None),
        (
            AT - 60,
            Some(DiscountedEntry {
                revoked_at: AT - 60,
                reason: 4,
                invalid_at: Some(AT - 60),
            }),
        ),
        // The last date the CRL can attest: that of its own issue.
        (
            AT - 50,
            Some(DiscountedEntry {
                revoked_at: AT - 60,
                reason: 4,
                invalid_at: Some(AT - 50),
            }),
        ),
        (AT - 49, None),
    ] {
        let crl = listing(AT - 50, AT - 60, vec![reason(4), invalid_at(invalid)]);
        assert_eq!(read(&crl, AT - 61), expected, "invalidityDate {invalid}");
    }
    // CRL-071: a date before 1970 is after no signing time, and its stand-in
    // is not read for it.
    for (revoked, extensions) in [
        (b"500101000000Z", vec![reason(4)]),
        (
            b"300101000000Z",
            vec![
                reason(4),
                crl_extension("2.5.29.24", false, b"\x18\x0f19691231235959Z"),
            ],
        ),
    ] {
        let mut der = listing(2_000_000_000, 1_893_456_000, extensions)
            .bytes
            .clone();
        let date = der
            .windows(13)
            .position(|at| at == b"300101000000Z")
            .unwrap();
        let dated = LoadedCrl::load(&der).unwrap();
        // With the later date alone it is read as dated after.
        assert_eq!(read(&dated, AT).is_some(), revoked[0] == b'5');
        der[date..date + 13].copy_from_slice(revoked);
        assert_eq!(read(&LoadedCrl::load(&der).unwrap(), AT), None);
    }
    // A reasonCode of another shape is not read as superseded.
    let long = crl_extension("2.5.29.21", false, &[0x0a, 2, 0, 4]);
    let crl = edited(REVOKING, |crl| {
        let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
        entry.revocation_date = at(AT - 60);
        entry.crl_entry_extensions = Some(vec![long]);
    });
    assert_eq!(
        listed_after_signing(&crl, &serial, signer_at(AT - 61)),
        None
    );
    // Two entries for the serial: both must qualify.
    let twice = |second: u8| {
        edited(REVOKING, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            entries[0].revocation_date = at(AT - 60);
            entries[0].crl_entry_extensions = Some(vec![reason(4)]);
            let mut other = entries[0].clone();
            other.crl_entry_extensions = Some(vec![reason(second)]);
            entries.push(other);
        })
    };
    assert_eq!(
        listed_after_signing(&twice(5), &serial, signer_at(AT - 61)).map(|e| e.reason),
        Some(4)
    );
    assert_eq!(
        listed_after_signing(&twice(1), &serial, signer_at(AT - 61)),
        None
    );
    // Another serial's entry is not read.
    assert_eq!(
        listed_after_signing(&twice(5), &[0x7f], signer_at(AT - 61)),
        None
    );
    // An entry is read only as the rule reads it, or it revokes: a
    // repeated reasonCode (keyCompromise, then superseded), a repeated
    // invalidityDate, a critical reasonCode, and another critical entry
    // extension each revoke, though the reader admits the critical
    // reasonCode (CRL-072).
    let read_with = |extensions: Vec<crate::x509_model::Extension>| {
        read(&listing(AT - 50, AT - 60, extensions), AT - 61)
    };
    assert_eq!(read_with(vec![reason(1), reason(4)]), None);
    assert_eq!(read_with(vec![reason(4), reason(4)]), None);
    assert_eq!(
        read_with(vec![reason(4), invalid_at(AT - 62), invalid_at(AT - 60)]),
        None
    );
    assert_eq!(
        read_with(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 4])]),
        None
    );
    assert_eq!(
        read_with(vec![reason(4), crl_extension("1.2.3.4", true, &[5, 0])]),
        None
    );
    // An entry dated after its own CRL's thisUpdate revokes, by its
    // revocationDate or its invalidityDate; one at thisUpdate does not.
    assert_eq!(
        read(&listing(AT - 60, AT - 59, vec![reason(4)]), AT - 61),
        None
    );
    assert!(read(&listing(AT - 60, AT - 60, vec![reason(4)]), AT - 61).is_some());
    assert_eq!(
        read(
            &listing(AT - 60, AT - 60, vec![reason(4), invalid_at(AT - 59)]),
            AT - 61
        ),
        None
    );
    // A critical extension on another serial's entry: nothing in that
    // CRL is discounted, as CRL-016 releases nothing from it.
    let beside_critical = edited(REVOKING, |crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        entries[0].revocation_date = at(AT - 60);
        entries[0].crl_entry_extensions = Some(vec![reason(4)]);
        let mut other = entries[0].clone();
        other.serial_number =
            crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(0x7f_u8));
        other.crl_entry_extensions = Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 1])]);
        entries.push(other);
    });
    assert_eq!(read(&beside_critical, AT - 61), None);
    // A non-critical extension the rule does not read is left alone.
    assert!(read_with(vec![reason(4), crl_extension("1.2.3.4", false, &[5, 0])]).is_some());
}

/// TIME-015 and TIME-016: a CRL whose listing is discounted decides the
/// status as one that does not list the certificate, and is named. Any
/// other listing that counts keeps every listing counting: a newer or an
/// older keyCompromise one, and one in a CRL that is not usable (a
/// repeated reasonCode, which the reader rejects, or another entry's
/// critical extension). Without a signing time the listing revokes.
#[test]
fn a_listing_after_the_signing_time_clears_and_is_named() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let signed = Some(AT - 61);
    let after = || listing(AT - 50, AT - 60, vec![reason(4)]);
    let evidence = evidence_signed_at(&cert, true, &[after()], &[], signed);
    assert!(matches!(evidence.outcome, Outcome::Good(0)));
    let discounted = evidence.revoked_after_signing.expect("named");
    assert_eq!(
        (
            discounted.crl,
            discounted.entry.revoked_at,
            discounted.entry.reason
        ),
        (0, AT - 60, 4)
    );
    // Untimestamped: the same listing revokes.
    let evidence = evidence_signed_at(&cert, true, &[after()], &[], None);
    assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    assert!(evidence.revoked_after_signing.is_none());
    // TIME-017: an unspecified listing after the time clears a TSA, at
    // its token's time, and is named; it revokes a timestamped signer.
    let unspecified = || listing(AT - 50, AT - 60, vec![reason(0)]);
    let tsa = Some(SignedAt {
        at: AT - 61,
        tsa: true,
    });
    let evidence = evidence_verified(
        &cert,
        true,
        &[unspecified()],
        &[],
        tsa,
        &mut |_: usize, _: &LoadedCrl| Ok(Some(true)),
    );
    assert!(matches!(evidence.outcome, Outcome::Good(0)));
    assert_eq!(
        evidence
            .revoked_after_signing
            .map(|named| named.entry.reason),
        Some(0)
    );
    let evidence = evidence_signed_at(&cert, true, &[unspecified()], &[], signed);
    assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    assert!(evidence.revoked_after_signing.is_none());
    // A newer CRL listing it for keyCompromise revokes, in either order.
    let compromised = || listing(AT - 40, AT - 60, vec![reason(1)]);
    for crls in [[after(), compromised()], [compromised(), after()]] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        assert!(evidence.revoked_after_signing.is_none());
    }
    // An older keyCompromise listing keeps the newer CRL's listing
    // counting, so it revokes, in either order, though CRL-016 would
    // not count the older listing beside a newer CRL that left the
    // certificate out.
    let older = || listing(AT - 70, AT - 80, vec![reason(1)]);
    for crls in [[after(), older()], [older(), after()]] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        assert!(evidence.revoked_after_signing.is_none());
    }
    // A CRL the reader rejects for a repeated reasonCode (keyCompromise,
    // then superseded) beside a usable CRL that leaves the certificate
    // out still revokes, as before TIME-015 (CRL-T022), in either order.
    let clear_at = |this_update: u64| {
        edited(REVOKING, move |crl| {
            crl.tbs_cert_list.this_update = at(this_update);
            crl.tbs_cert_list.revoked_certificates = None;
        })
    };
    let repeated = || listing(AT - 50, AT - 60, vec![reason(1), reason(4)]);
    assert!(repeated().rejection().is_some());
    for crls in [
        [clear_at(AT - 50), repeated()],
        [repeated(), clear_at(AT - 50)],
    ] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    }
    // A CRL whose own listing qualifies but that is not usable, for a
    // critical cRLNumber (CRL-052), keeps it counting too.
    let unusable = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 50);
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(AT - 60);
            entry.crl_entry_extensions = Some(vec![reason(4)]);
            // A critical cRLNumber, which CRL-052 makes unusable.
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.retain(|e| crate::oid::dotted(&e.extn_id) != "2.5.29.20");
            extensions.push(crl_extension("2.5.29.20", true, &[0x02, 0x01, 0x05]));
        })
    };
    assert!(unusable().rejection().is_some());
    assert!(
        listed_after_signing(
            &unusable(),
            cert.tbs_certificate.serial_number.as_bytes(),
            signer_at(AT - 61)
        )
        .is_some()
    );
    for crls in [
        [clear_at(AT - 50), unusable()],
        [unusable(), clear_at(AT - 50)],
    ] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    }
    // Beside an equally new aACompromise listing, the revocation names
    // that CRL, not the one TIME-015 would have discounted, in either
    // order, though the discounted one is the smaller encoding (CRL-059).
    let compromised_alike = || listing(AT - 50, AT - 60, vec![reason(10)]);
    assert!(after().bytes < compromised_alike().bytes);
    for (crls, cause) in [
        ([after(), compromised_alike()], 1),
        ([compromised_alike(), after()], 0),
    ] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        assert_eq!(evidence.named.unwrap().index, cause);
    }
    // An authenticated, current keyCompromise listing in a CRL whose
    // issuingDistributionPoint does not decode, so that its scope cannot
    // be read and the listing does not count, still keeps the other
    // listing counting, in either order.
    let unscoped = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 70);
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(AT - 80);
            entry.crl_entry_extensions = Some(vec![reason(1)]);
            crl.tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new)
                .push(crl_extension("2.5.29.28", true, &[0x30, 0x02, 0xff, 0x00]));
        })
    };
    for crls in [[after(), unscoped()], [unscoped(), after()]] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    }
    // A CRL of the issuer's name that another of its keys signed (its
    // authorityKeyIdentifier names that key, so CRL-018 leaves it to that
    // key's path) and that lists the signer for keyCompromise keeps the
    // listing counting on this path, in either order.
    let other_key = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 70);
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(AT - 80);
            entry.crl_entry_extensions = Some(vec![reason(1)]);
            crl.tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new)
                .push(crl_extension(
                    "2.5.29.35",
                    false,
                    &[0x30, 0x03, 0x80, 0x01, 0x02],
                ));
        })
    };
    let issuer = IssuerKey {
        spki: Vec::new().into(),
        key_id: Some(vec![1]),
        certificates: Vec::new(),
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    let decoded = DecodedCertificate::from_certificate(cert.clone());
    let judged = |crls: &[LoadedCrl], other: usize| {
        evaluate_crls(
            &decoded,
            Position::Signer {
                signed_at: signed.map(signer_at),
            },
            &issuer,
            crls,
            loading::RefusedCrls {
                bodies: &[],
                names: &Default::default(),
            },
            AT,
            &mut |j: usize, _: &LoadedCrl| Ok(Some(j != other)),
        )
        .unwrap()
        .outcome
    };
    for (crls, other) in [([after(), other_key()], 1), ([other_key(), after()], 0)] {
        assert!(matches!(judged(&crls, other), Outcome::Revoked(_)));
    }
    // Without its listing, the other key's CRL leaves the discount alone.
    let other_clear = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 70);
            crl.tbs_cert_list.revoked_certificates = None;
            crl.tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new)
                .push(crl_extension(
                    "2.5.29.35",
                    false,
                    &[0x30, 0x03, 0x80, 0x01, 0x02],
                ));
        })
    };
    assert!(matches!(
        judged(&[after(), other_clear()], 1),
        Outcome::Good(0)
    ));
    // Nothing is discounted beside a listing rssig cannot read: an older
    // CRL of the issuer that lists it and cannot be authenticated (an
    // algorithm the engine cannot verify, or forged), or an older,
    // current body a source returned that did not load and claims the
    // issuer; the discounted listing then revokes, in either order.
    for check in [None, Some(false)] {
        for (crls, unread) in [([after(), older()], 1), ([older(), after()], 0)] {
            let evidence = evidence_verified(
                &cert,
                true,
                &crls,
                &[],
                signed.map(signer_at),
                &mut |j: usize, _: &LoadedCrl| Ok(if j == unread { check } else { Some(true) }),
            );
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)), "{check:?}");
        }
    }
    let issuer = after().tbs.issuer.to_der().unwrap();
    let body = |this_update: u64, next_update: u64| RefusedCrl {
        issuer: issuer.clone(),
        this_update: Some(this_update),
        next_update: Some(next_update),
        blocks: None,
        joined: false,
    };
    let evidence = evidence_signed_at(&cert, true, &[after()], &[body(AT - 70, AT + 1000)], signed);
    assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
    // An expired body says nothing current, as CRL-061 reads it.
    let evidence = evidence_signed_at(&cert, true, &[after()], &[body(AT - 70, AT - 1)], signed);
    assert!(matches!(evidence.outcome, Outcome::Good(0)));
    // An older CRL of the issuer that cannot be authenticated and does
    // not list the certificate leaves the discounted listing alone.
    let evidence = evidence_verified(
        &cert,
        true,
        &[after(), clear_at(AT - 70)],
        &[],
        signed.map(signer_at),
        &mut |j: usize, _: &LoadedCrl| Ok(if j == 1 { None } else { Some(true) }),
    );
    assert!(matches!(evidence.outcome, Outcome::Good(0)));
    // A newer CRL that does not list it decides; the older discounted
    // listing is not named.
    let evidence = evidence_signed_at(&cert, true, &[after(), clear_at(AT - 40)], &[], signed);
    assert!(matches!(evidence.outcome, Outcome::Good(1)));
    assert!(evidence.revoked_after_signing.is_none());
    // ... and is logged as a listing that did not decide; the named one
    // is not.
    assert_eq!(
        (evidence.ignored_listings, evidence.other_discounted),
        (1, 0)
    );
    let evidence = evidence_signed_at(&cert, true, &[after()], &[], signed);
    assert_eq!(
        (evidence.ignored_listings, evidence.other_discounted),
        (0, 0)
    );
    // Two equally new CRLs whose listings are both discounted: the
    // smaller encoding is named, the other is logged as discounted too,
    // not as one that did not decide, in either order.
    let cessation = || listing(AT - 50, AT - 60, vec![reason(5)]);
    let smaller = if after().bytes < cessation().bytes {
        4
    } else {
        5
    };
    for crls in [[after(), cessation()], [cessation(), after()]] {
        let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Good(_)));
        let named = evidence.revoked_after_signing.expect("named");
        assert_eq!(named.entry.reason, smaller);
        assert_eq!(
            (evidence.ignored_listings, evidence.other_discounted),
            (0, 1)
        );
    }
}
/// CRL-061: a body that did not load but claims the certificate's issuer
/// leaves a status that a usable CRL decided unknown, unless the deciding
/// CRL is newer than it; with no usable CRL, or a revocation, nothing
/// changes.
#[test]
fn a_refused_crl_makes_a_good_status_unknown_unless_a_newer_crl_decides() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let good = || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let decided = good().tbs.this_update.to_unix_duration().as_secs();
    let issuer = good().tbs.issuer.to_der().unwrap();
    let body = |this_update: Option<u64>| RefusedCrl {
        issuer: issuer.clone(),
        this_update,
        next_update: Some(AT + 1000),
        blocks: None,
        joined: false,
    };
    let outcome = |refused: &[RefusedCrl]| evaluated_with(&cert, true, &[good()], refused);
    assert!(matches!(outcome(&[]), Outcome::Good(0)));
    // No newer than the deciding CRL: unknown, as with no CRL at all.
    for this_update in [Some(decided), Some(decided + 1), Some(AT), None] {
        assert!(
            matches!(outcome(&[body(this_update)]), Outcome::Missing(None)),
            "{this_update:?}"
        );
    }
    // Older: the deciding CRL is newer and decides.
    assert!(matches!(
        outcome(&[body(Some(decided - 1))]),
        Outcome::Good(0)
    ));
    // Any one body that counts is enough, in any order.
    let older = body(Some(decided - 1));
    assert!(matches!(
        outcome(&[older.clone(), body(Some(decided))]),
        Outcome::Missing(None)
    ));
    assert!(matches!(
        outcome(&[body(Some(decided)), older]),
        Outcome::Missing(None)
    ));
    // No usable CRL: the status was unknown already, and keeps its reason.
    assert!(matches!(
        evaluated_with(&cert, true, &[], &[body(Some(decided))]),
        Outcome::Missing(None)
    ));
}

/// CRL-032: a CRL of another role is the reason a certificate has none only
/// where the issuer's own key signed no usable one; a body that leaves that
/// one's status unknown is another.
#[test]
fn a_role_set_aside_is_no_reason_beside_a_usable_crl_of_the_issuers_own() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let load = |der: &[u8]| LoadedCrl::load(der).unwrap();
    let good = || load(include_bytes!("../../../../tests/fixtures/good.crl"));
    let of_cas = || {
        load(include_bytes!(
            "../../../../tests/fixtures/crl-root-idp-ca-certs.crl"
        ))
    };
    let body = RefusedCrl {
        issuer: good().tbs.issuer.to_der().unwrap(),
        this_update: Some(AT),
        next_update: Some(AT + 1000),
        blocks: None,
        joined: false,
    };
    for (crls, expected) in [(vec![of_cas()], true), (vec![good(), of_cas()], false)] {
        let refused = std::slice::from_ref(&body);
        let evidence = evidence_signed_at(&cert, true, &crls, refused, None);
        assert!(matches!(evidence.outcome, Outcome::Missing(None)));
        assert_eq!(evidence.role_set_aside, expected);
    }
}

/// CRL-061: a body counts only while a loaded CRL's listing would (current
/// at the validation time) and only for the issuer it claims.
#[test]
fn a_refused_crl_counts_only_while_it_is_current_and_for_its_issuer() {
    use core::str::FromStr;
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let good = || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let decided = good().tbs.this_update.to_unix_duration().as_secs();
    let issuer = good().tbs.issuer.to_der().unwrap();
    let refused = |issuer: &[u8], this_update, next_update| RefusedCrl {
        issuer: issuer.to_vec(),
        this_update,
        next_update,
        blocks: None,
        joined: false,
    };
    let outcome = |body: RefusedCrl| evaluated_with(&cert, true, &[good()], &[body]);
    // Expired, or not yet current: no listing of it would count.
    assert!(matches!(
        outcome(refused(&issuer, Some(decided), Some(AT))),
        Outcome::Good(0)
    ));
    assert!(matches!(
        outcome(refused(&issuer, Some(AT + 1), Some(AT + 1000))),
        Outcome::Good(0)
    ));
    // One that never expires, or whose nextUpdate does not read, counts.
    assert!(matches!(
        outcome(refused(&issuer, Some(decided), None)),
        Outcome::Missing(None)
    ));
    // Another issuer's name: not this certificate's issuer's.
    let other = crate::x509_model::Name::from_str("CN=another issuer").unwrap();
    assert!(matches!(
        outcome(refused(&other.to_der().unwrap(), Some(decided), None)),
        Outcome::Good(0)
    ));
    // The issuer's name written another way, as CRL-041 compares names.
    let upper = crate::x509_model::Name::from_str("CN=RSSIG TEST ROOT").unwrap();
    assert!(matches!(
        outcome(refused(&upper.to_der().unwrap(), Some(decided), None)),
        Outcome::Missing(None)
    ));
}

/// CRL-T122: a body that claims the issuer only with its constructed strings
/// joined makes the status unknown by the reading of the verification made last
/// alone, and the search says that one is to be made.
#[test]
fn a_joined_claim_counts_in_the_last_verification_alone() {
    struct ReadBy(Reading);
    impl CrlKeys for ReadBy {
        fn path_issuer(&mut self, _: usize, _: &LoadedCrl) -> SignatureCheck {
            Ok(Some(true))
        }
        fn another(&mut self, _: usize, _: &LoadedCrl) -> AnotherKey {
            unreachable!("signed by the issuer's key")
        }
        fn awaits_own(&self, _: &DecodedCertificate) -> bool {
            false
        }
        fn reading(&self) -> Reading {
            self.0
        }
    }
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let good = || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let decided = good().tbs.this_update.to_unix_duration().as_secs();
    let body = |joined, this_update| RefusedCrl {
        issuer: good().tbs.issuer.to_der().unwrap(),
        this_update: Some(this_update),
        next_update: None,
        blocks: None,
        joined,
    };
    // A listing that TIME-015 discounts, unless a body that counts is unread.
    let signed = AT - 500;
    let after = || listing(AT - 100, signed + 100, vec![reason(1 + 3)]);
    for (joined, reading, counts) in [
        (false, Reading::Own, true),
        (false, Reading::OpenSsl, true),
        (true, Reading::Own, false),
        (true, Reading::OpenSsl, true),
    ] {
        let evidence = |crl: LoadedCrl, this_update, signed_at: Option<u64>| {
            evidence_verified(
                &cert,
                true,
                &[crl],
                &[body(joined, this_update)],
                signed_at.map(signer_at),
                &mut ReadBy(reading),
            )
        };
        let on = evidence(good(), decided, None);
        assert_eq!(matches!(on.outcome, Outcome::Missing(None)), counts);
        assert_eq!(matches!(on.outcome, Outcome::Good(0)), !counts);
        assert_eq!(on.reads_otherwise, joined);
        // Superseded by the deciding CRL, as any such body is.
        let on = evidence(good(), decided - 1, None);
        assert!(matches!(on.outcome, Outcome::Good(0)));
        let on = evidence(after(), 0, Some(signed));
        assert_eq!(matches!(on.outcome, Outcome::Revoked(_)), counts);
    }
}

/// The name a refused body claims is prepared once for a verification,
/// however many certificates it is compared with (LIMIT-T048).
#[test]
fn the_issuer_a_refused_body_claims_is_prepared_once() {
    let name = |text: &str| CanonicalName::new(crate::trust::rssig_path::tests::forge::name(text));
    let body = |claimed: &str| RefusedCrl {
        issuer: name(claimed).der().to_vec(),
        this_update: None,
        next_update: None,
        blocks: None,
        joined: false,
    };
    let refused = loading::RefusedCrls {
        bodies: &[body("CN=A"), body("CN= a"), body("CN=B")],
        names: &Default::default(),
    };
    // Two of the bodies' and one of the certificate's; then the last's.
    for (issuer, counts, prepared) in [
        ("CN=a", true, 2),
        ("CN=C", false, 3),
        ("CN=b", true, 1),
        ("CN=C", false, 1),
    ] {
        let issuer = name(issuer);
        names_prepared();
        assert_eq!(refused.could_count(&issuer, 0, AT, Reading::Own), counts);
        assert_eq!(names_prepared(), prepared);
    }
}

/// A name that does not encode is kept as one of no bytes: no certificate
/// that decodes has one, and each caller that meets one fails, where two of
/// them, or none, would match.
#[test]
fn a_name_that_does_not_encode_fails_every_caller_closed() {
    let nameless = || {
        let der = include_bytes!("../../../../tests/fixtures/root.der");
        let cert = DecodedCertificate::decode(der).unwrap();
        cert.scope().without_names();
        cert
    };
    let cert = nameless();
    // The CRLs of its issuer, and what names an issuer's certificate.
    let issuer = IssuerKey::of(&DecodedCertificate::decode(cert.der()).unwrap(), true).unwrap();
    let good = LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let bodies = [RefusedCrl {
        issuer: Vec::new(),
        this_update: None,
        next_update: None,
        blocks: None,
        joined: false,
    }];
    let refused = loading::RefusedCrls {
        bodies: &bodies,
        names: &Default::default(),
    };
    let evidence = evaluate_crls(
        &cert,
        Position::Ca,
        &issuer,
        &[good],
        refused,
        AT,
        &mut |_: usize, _: &LoadedCrl| Ok(Some(true)),
    );
    assert!(evidence.is_none());
    assert!(CertificateName::of(&cert).is_err());
    assert!(IssuerKey::of(&cert, false).is_err());
    // The anchor's roots: as the one the path ends at, and beside it.
    let whole = DecodedCertificate::decode(cert.der()).unwrap();
    let without_subject = DecodedCertificate::decode(cert.der()).unwrap();
    without_subject.scope().without_subject();
    for (roots, reads) in [
        ([nameless(), whole.clone()], false),
        ([without_subject, whole.clone()], false),
        ([whole, nameless()], true),
    ] {
        let budget = Budget::default();
        let evaluator = PathEvaluator {
            signer: &cert,
            embedded: &[],
            eku_free: false,
            roots_with_eku: &[],
            anchor_certificates: &roots,
            anchor_crl_sign: &[RootCrlSign::of(&roots[0]), RootCrlSign::of(&roots[1])],
            crls: &[],
            crl_signers: crate::trust::crl_signer::CrlSigners::new(
                &[],
                Builder::candidates(&[], &budget.trust),
                &[],
            ),
            refused,
            now: AT,
            revocation: true,
            lifetime_signed_at: None,
            signer_signed_at: None,
            fractional_at: None,
            policy_inputs: &PolicyInputs::RSSIG,
            policy_steps: Default::default(),
            reads_otherwise: Default::default(),
            without_bodies: Default::default(),
            budget: &budget,
            state: Default::default(),
        };
        assert_eq!(evaluator.anchor_key(&[0]).is_ok(), reads);
    }
}

/// CRL-061: a body that did not load never turns a revocation into
/// unknown, nor a revoked certificate good.
#[test]
fn a_refused_crl_never_overrides_a_revocation() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let listing = LoadedCrl::load(REVOKING).unwrap();
    let issuer = listing.tbs.issuer.to_der().unwrap();
    let body = RefusedCrl {
        issuer,
        this_update: None,
        next_update: None,
        blocks: None,
        joined: false,
    };
    assert!(matches!(
        evaluated_with(&cert, true, &[listing], &[body]),
        Outcome::Revoked(_)
    ));
}

/// CRL-061: the bodies kept for one issuer are bounded; past the bound they
/// become one that always counts, so the status stays unknown.
#[cfg(feature = "retrieval")]
#[test]
fn refused_bodies_are_bounded_per_issuer_and_then_always_count() {
    let mut store = TrustStore::default();
    let body = |issuer: &[u8], this_update| RefusedCrl {
        issuer: issuer.to_vec(),
        this_update: Some(this_update),
        next_update: Some(AT + 1000),
        blocks: None,
        joined: false,
    };
    for t in 0..MAX_REFUSED_PER_ISSUER as u64 {
        store.note_refused(body(b"a", t));
        store.note_refused(body(b"a", t));
    }
    store.note_refused(body(b"b", 1));
    assert_eq!(store.refused().len(), MAX_REFUSED_PER_ISSUER + 1);
    store.note_refused(body(b"a", 1_000));
    let always =
        |refused: &RefusedCrl| refused.this_update.is_none() && refused.next_update.is_none();
    assert_eq!(
        store.refused().iter().filter(|r| r.issuer == b"a").count(),
        1
    );
    assert!(
        store
            .refused()
            .iter()
            .filter(|r| r.issuer == b"a")
            .all(always)
    );
    // Another issuer keeps its own; later ones add nothing to the one
    // that always counts.
    assert_eq!(
        store.refused().iter().filter(|r| r.issuer == b"b").count(),
        1
    );
    store.note_refused(body(b"a", 2_000));
    assert_eq!(store.refused().len(), 2);
    // CRL-062: noting says whether more of that issuer's bodies can still
    // change anything, which the reader of a body it did not load stops on.
    let mut markers = Vec::new();
    for t in 0..MAX_REFUSED_PER_ISSUER as u64 {
        assert!(note_refused_in(&mut markers, body(b"a", t)), "{t}");
    }
    assert!(!note_refused_in(&mut markers, body(b"a", 1_000)));
    assert!(!note_refused_in(&mut markers, body(b"a", 2_000)));
    assert!(note_refused_in(&mut markers, body(b"b", 1)));
    // CRL-T122: those that count in the last verification alone are bounded
    // apart. Once they are one, more bodies can still count before it.
    let joined = |t| RefusedCrl {
        joined: true,
        ..body(b"a", t)
    };
    let mut markers = vec![body(b"a", 1)];
    for t in 0..=MAX_REFUSED_PER_ISSUER as u64 + 1 {
        assert!(note_refused_in(&mut markers, joined(t)), "{t}");
    }
    let counted = |markers: &[RefusedCrl], joined| {
        let of = markers.iter().filter(|held| held.joined == joined);
        of.map(always).collect::<Vec<_>>()
    };
    assert_eq!(counted(&markers, true), [true]);
    assert_eq!(counted(&markers, false), [false]);
    for t in 2..=MAX_REFUSED_PER_ISSUER as u64 {
        assert!(note_refused_in(&mut markers, body(b"a", t)), "{t}");
    }
    assert!(!note_refused_in(&mut markers, body(b"a", 1_000)));
    assert_eq!(counted(&markers, false), [true]);
    assert!(!note_refused_in(&mut markers, joined(1_000)));
    // It counts against any deciding CRL while it is current.
    let counts = store.refused().iter().find(|r| r.issuer == b"a").unwrap();
    assert!(counts.could_count(i64::MAX - 1, 5));
}

/// CRL-061: one marker stands for each block that shares its times; it goes
/// when every one of those has loaded, and never when it stands for more
/// than `MAX_BLOCKS_PER_MARKER`.
#[cfg(feature = "retrieval")]
#[test]
fn a_marker_stands_for_each_of_its_blocks_until_all_have_loaded() {
    let digest = |der: &[u8]| crate::crypto::Hash::Sha256.digest(der);
    let (a, b) = (b"first".to_vec(), b"second".to_vec());
    let body = |der: &[u8]| RefusedCrl {
        issuer: b"i".to_vec(),
        this_update: Some(7),
        next_update: None,
        blocks: Some(vec![digest(der)]),
        joined: false,
    };
    let mut store = TrustStore::default();
    store.note_refused(body(&a));
    store.note_refused(body(&b));
    store.note_refused(body(&b));
    assert_eq!(store.refused().len(), 1);
    assert_eq!(store.refused()[0].blocks.as_ref().unwrap().len(), 2);
    // One of them loads: the marker still stands for the other.
    store.crls.push(a.clone().into());
    store.forget_loaded(0);
    assert_eq!(store.refused().len(), 1);
    // The other loads: nothing is left to guess at.
    store.crls.push(b.clone().into());
    store.forget_loaded(1);
    assert!(store.refused().is_empty());
    // Past the bound a marker is never cleared by a load.
    for i in 0..=MAX_BLOCKS_PER_MARKER {
        store.note_refused(body(format!("block {i}").as_bytes()));
    }
    assert_eq!(store.refused().len(), 1);
    assert_eq!(store.refused()[0].blocks, None);
    for i in 0..=MAX_BLOCKS_PER_MARKER {
        store.crls.push(format!("block {i}").into_bytes().into());
    }
    store.forget_loaded(2);
    assert_eq!(store.refused().len(), 1);
}

/// The rank and `details.reason` (or the code) of an unusable-CRL outcome.
fn unusable(outcome: &Outcome) -> (u8, String) {
    match outcome {
        Outcome::Missing(Some((rank, error))) => (
            *rank,
            error
                .details()
                .get("reason")
                .and_then(|r| r.as_str())
                .map_or_else(
                    || String::from(serde_json::to_value(error.code).unwrap().as_str().unwrap()),
                    String::from,
                ),
        ),
        Outcome::Missing(None) => panic!("no CRL failure was recorded"),
        Outcome::Good(_) => panic!("good"),
        Outcome::Revoked(_) => panic!("revoked"),
    }
}
/// An issuingDistributionPoint whose fullName is one URI.
fn named_point(uri: &str) -> Vec<u8> {
    let der = |tag: u8, body: &[u8]| {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    };
    der(0x30, &der(0xa0, &der(0xa0, &der(0x86, uri.as_bytes()))))
}

/// A CRL whose issuer equals the certificate's only under CRL-041 and
/// whose signature algorithm cannot be verified is set aside, not this
/// issuer's unsupported CRL; an exactly named one is reported unusable.
#[test]
fn a_loosely_named_crl_that_cannot_be_verified_is_set_aside() {
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    let issuer = IssuerKey {
        spki: Vec::new().into(),
        key_id: None,
        certificates: Vec::new(),
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    let outcome = |bytes: &[u8]| {
        let crls = [LoadedCrl::load(bytes).unwrap()];
        evaluate_crls(
            &cert,
            Position::Signer { signed_at: None },
            &issuer,
            &crls,
            loading::RefusedCrls {
                bodies: &[],
                names: &Default::default(),
            },
            AT,
            &mut |_: usize, _: &LoadedCrl| Ok(None),
        )
        .unwrap()
        .outcome
    };
    let loose = outcome(include_bytes!(
        "../../../../tests/fixtures/crl-root-issuer-case-space.crl"
    ));
    assert!(matches!(loose, Outcome::Missing(None)));
    let exact = outcome(include_bytes!("../../../../tests/fixtures/good.crl"));
    assert_eq!(unusable(&exact).0, UNUSABLE);
}

/// CRL-003: a CRL whose signature algorithm cannot be verified is set aside
/// where its authorityKeyIdentifier names a key identifier the issuer does not
/// have. Any other is the issuer's, and stays unusable: one that names its key
/// or none, one the issuer cannot disprove (CRL-042), and one that names
/// another certificate by issuer and serial number alone (CRL-T164).
#[test]
fn a_crl_that_cannot_be_verified_is_set_aside_only_where_it_names_another_key() {
    let good = include_bytes!("../../../../tests/fixtures/good.crl");
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    let certificates = vec![CertificateName {
        issuer: CanonicalName::new(tbs(good).issuer.to_der().unwrap()).into(),
        serial: vec![1],
    }];
    let judged_beside = |crls: &[LoadedCrl], issuer: IssuerKey| {
        let refused = loading::RefusedCrls {
            bodies: &[],
            names: &Default::default(),
        };
        let position = Position::Signer { signed_at: None };
        // The first cannot be verified; any other is the issuer's own.
        let verify = &mut |index: usize, _: &LoadedCrl| Ok((index > 0).then_some(true));
        let evidence = evaluate_crls(&cert, position, &issuer, crls, refused, AT, verify);
        evidence.unwrap().outcome
    };
    let judged = |crl, issuer| judged_beside(&[crl], issuer);
    let issuer = || IssuerKey {
        certificates: certificates.clone(),
        ..key_named(&[1])
    };
    for lists in [false, true] {
        let another = judged(naming(Some(OTHER_KEY), AT - 10, lists), issuer());
        assert!(matches!(another, Outcome::Missing(None)));
        // The issuer's expired CRL beside it is what a source is asked for.
        let expired = edited(good, |crl| {
            crl.tbs_cert_list.next_update = Some(at(AT - 1));
        });
        let crls = [naming(Some(OTHER_KEY), AT - 10, lists), expired];
        let beside = judged_beside(&crls, issuer());
        assert!(matches!(beside, Outcome::Missing(Some((EXPIRED, _)))));
    }
    let bare = IssuerKey {
        key_id: None,
        ..issuer()
    };
    // authorityCertIssuer, the CRL's own issuer, and a serial number of 2.
    let by_serial = edited(good, |crl| {
        let name = crl.tbs_cert_list.issuer.to_der().unwrap();
        let der = |tag: u8, body: &[u8]| [&[tag, body.len() as u8], body].concat();
        let fields = [der(0xa1, &der(0xa4, &name)), der(0x82, &[2])].concat();
        crl.tbs_cert_list.crl_extensions =
            Some(vec![crl_extension("2.5.29.35", false, &der(0x30, &fields))]);
    });
    assert!(names_another_certificate(
        None,
        by_serial.authority_cert.as_ref(),
        &issuer()
    ));
    for (crl, issuer) in [
        (naming(Some(&[1]), AT - 10, false), issuer()),
        (naming(None, AT - 10, false), issuer()),
        (naming(Some(OTHER_KEY), AT - 10, false), bare),
        (by_serial, issuer()),
    ] {
        let expected = (UNUSABLE, "unsupported_signature_algorithm".into());
        assert_eq!(unusable(&judged(crl, issuer)), expected);
    }
}

/// CRL-003 and TIME-015: a CRL set aside for the key it names, that cannot be
/// verified, still keeps a listing after the signing time from being
/// discounted where it lists the signer, and decides nothing else.
#[test]
fn a_listing_that_cannot_be_verified_keeps_time_015_from_discounting() {
    let judged = |lists: bool| {
        let discounted = edited(&naming(Some(&[1]), AT - 10, true).bytes, |crl| {
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(AT - 50);
            entry.crl_entry_extensions = Some(vec![reason(4)]);
        });
        let crls = [discounted, naming(Some(OTHER_KEY), AT - 10, lists)];
        let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
            "../../../../tests/fixtures/good-pe64.exe"
        )));
        let refused = loading::RefusedCrls {
            bodies: &[],
            names: &Default::default(),
        };
        let position = Position::Signer {
            signed_at: Some(signer_at(AT - 100)),
        };
        let verify = &mut |index: usize, _: &LoadedCrl| Ok((index == 0).then_some(true));
        let issuer = key_named(&[1]);
        let evidence = evaluate_crls(&cert, position, &issuer, &crls, refused, AT, verify);
        evidence.unwrap().outcome
    };
    assert!(matches!(judged(false), Outcome::Good(0)));
    assert!(matches!(judged(true), Outcome::Revoked(_)));
}

/// A CRL without nextUpdate is judged as one with nextUpdate still to
/// come (CRL-002): one that lists the certificate revokes alone only when
/// every condition holds; with another defect, that defect is reported
/// as it would be with nextUpdate present, and is replaceable.
#[test]
fn a_crl_without_next_update_is_judged_by_its_other_defects() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let alone = |edit: &dyn Fn(&mut CertificateList)| {
        evaluated(&cert, true, &[edited(REVOKING, |crl| edit(crl))])
    };
    assert!(matches!(alone(&|_| {}), Outcome::Revoked(_)));
    // From an issuer without cRLSign nothing revokes.
    let unsigned = evaluated(&cert, false, &[edited(REVOKING, |_| {})]);
    assert_eq!(unusable(&unsigned).0, NO_CRL_SIGN);
    // A delta CRL: webpki would reject it with nextUpdate too.
    let delta = alone(&|crl| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
    });
    assert_eq!(unusable(&delta), (REPLACEABLE, "delta_crl".into()));
    // The entry is removeFromCRL: no other defect, so the CRL is usable
    // (CRL-002) and alone it releases the certificate (CRL-016).
    let released = alone(&|crl| {
        crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
            Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
    });
    assert!(matches!(released, Outcome::Good(0)));
    // A critical removeFromCRL, or a critical extension on another
    // entry, does not release (CRL-016): the listing revokes.
    let critical = alone(&|crl| {
        crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
            Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
    });
    assert!(matches!(critical, Outcome::Revoked(_)));
    let beside_critical = alone(&|crl| {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        entries[0].crl_entry_extensions =
            Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
        let mut other = entries[0].clone();
        other.serial_number =
            crate::x509_model::tests::listed(x509_cert::serial_number::SerialNumber::from(3u32));
        other.crl_entry_extensions = Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 1])]);
        entries.push(other);
    });
    assert!(matches!(beside_critical, Outcome::Revoked(_)));
    // Beside another CRL without nextUpdate, as new and revoking,
    // the released listing does not stop the revocation, in either order.
    let releasing = || {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
        })
    };
    let revoking = || LoadedCrl::load(REVOKING).unwrap();
    for crls in [[releasing(), revoking()], [revoking(), releasing()]] {
        assert!(matches!(evaluated(&cert, true, &crls), Outcome::Revoked(_)));
    }
    // Not yet valid.
    let early = alone(&|crl| crl.tbs_cert_list.this_update = at(AT + 100));
    assert_eq!(
        unusable(&early),
        (NOT_YET_VALID, "crl_not_yet_valid".into())
    );
    // Scoped to a point, for a certificate that lists none.
    let scoped = alone(&|crl| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension(
            "2.5.29.28",
            true,
            &named_point("http://crl.invalid/root.crl"),
        ));
    });
    assert_eq!(
        unusable(&scoped),
        (REPLACEABLE, "distribution_point_scope".into())
    );
    // A malformed authorityKeyIdentifier is another defect: reported and
    // replaceable, as for the same CRL with nextUpdate, which alone does
    // not revoke either.
    let malformed = |crl: &mut CertificateList| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension("2.5.29.35", false, &[0x04, 0x00]));
    };
    assert_eq!(
        unusable(&alone(&malformed)),
        (REPLACEABLE, "malformed_authority_key_identifier".into())
    );
    let with_next_update = alone(&|crl| {
        crl.tbs_cert_list.next_update = Some(at(AT + 1000));
        malformed(crl);
    });
    assert_eq!(
        unusable(&with_next_update),
        (REPLACEABLE, "malformed_authority_key_identifier".into())
    );
}

/// CRL-069 (CRL-T098): `decided_without_next_update` names each
/// certificate of the accepted path whose deciding CRL lacks nextUpdate,
/// in path order, signer first, and nothing from another path or from a
/// CRL with nextUpdate.
#[test]
fn the_report_names_each_certificate_a_crl_without_next_update_decided() {
    let without = || LoadedCrl::load(REVOKING).unwrap();
    let dated = || LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let crls = [without(), dated()];
    let crl_sha = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&crls[0].bytes));
    let state = PathState {
        outcomes: vec![
            crate::trust::revocation::tests::on_path(0, "other", Outcome::Good(0)),
            crate::trust::revocation::tests::on_path(1, "leaf", Outcome::Good(0)),
            crate::trust::revocation::tests::on_path(1, "middle", Outcome::Good(1)),
            crate::trust::revocation::tests::on_path(1, "issuer", Outcome::Good(0)),
        ],
        accepted_path: Some(1),
        ..PathState::default()
    };
    let named: Vec<(String, String)> = state
        .decided_without_next_update(&crls)
        .into_iter()
        .map(|d| (d.certificate_sha256, d.crl_sha256))
        .collect();
    assert_eq!(
        named,
        [
            (String::from("leaf"), crl_sha.clone()),
            (String::from("issuer"), crl_sha)
        ]
    );
}

/// CRL-059 (CRL-T101): among usable CRLs with one thisUpdate that agree on
/// naming the issuer's key, the one without nextUpdate and then the
/// smallest DER decides, and the CRL a revocation names is the smallest
/// of the equally new listings that revoke, in every order.
#[test]
fn equally_new_crls_are_chosen_by_content_not_by_order() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let tied = |crl: &mut CertificateList, next_update: Option<u64>, other_serial: u32| {
        crl.tbs_cert_list.this_update = at(AT - 50);
        crl.tbs_cert_list.next_update = next_update.map(at);
        crl.tbs_cert_list.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::from(other_serial),
            ),
            revocation_date: at(AT - 60),
            crl_entry_extensions: None,
        }]);
    };
    // Four CRLs of one instant that list another certificate, so each
    // is a distinct usable CRL that does not revoke the signer.
    let make = || {
        [
            edited(REVOKING, |crl| tied(crl, Some(AT + 1000), 9)),
            edited(REVOKING, |crl| tied(crl, None, 10)),
            edited(REVOKING, |crl| tied(crl, None, 11)),
            edited(REVOKING, |crl| tied(crl, Some(AT + 2000), 12)),
        ]
    };
    let expected = {
        let crls = make();
        // Without nextUpdate first, then the smaller bytes.
        let mut without: Vec<&Vec<u8>> = crls[1..3].iter().map(|c| &c.bytes).collect();
        without.sort();
        without[0].clone()
    };
    for order in orders(4) {
        let crls: Vec<LoadedCrl> = {
            let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
            order.iter().map(|&i| made[i].take().unwrap()).collect()
        };
        match evaluated(&cert, true, &crls) {
            Outcome::Good(index) => assert_eq!(crls[index].bytes, expected, "{order:?}"),
            _ => panic!("the signer is not listed: {order:?}"),
        }
    }
    // Equally new listings that revoke: the error names the smallest.
    let revoking = || {
        [
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 50);
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                    at(AT - 61);
            }),
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 50);
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                    at(AT - 62);
            }),
        ]
    };
    let smallest = revoking().iter().map(|c| c.bytes.clone()).min().unwrap();
    for order in orders(2) {
        let mut made: Vec<Option<LoadedCrl>> = revoking().into_iter().map(Some).collect();
        let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
        let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
        assert!(
            matches!(evidence.outcome, Outcome::Revoked(_)),
            "a listing that revokes must revoke: {order:?}"
        );
        let named = evidence.named.unwrap().index;
        assert_eq!(crls[named].bytes, smallest, "{order:?}");
    }
}

/// A CRL of the `REVOKING` issuer from one instant, listing only other
/// certificates (`serials`), so it is usable and does not revoke the
/// signer. It names `key` in an authorityKeyIdentifier when given.
fn tied_crl(next_update: Option<u64>, serials: &[u32], key: Option<&[u8]>) -> LoadedCrl {
    edited(REVOKING, |crl| {
        crl.tbs_cert_list.this_update = at(AT - 50);
        crl.tbs_cert_list.next_update = next_update.map(at);
        crl.tbs_cert_list.revoked_certificates = Some(
            serials
                .iter()
                .map(|&serial| crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(
                        x509_cert::serial_number::SerialNumber::from(serial),
                    ),
                    revocation_date: at(AT - 60),
                    crl_entry_extensions: None,
                })
                .collect(),
        );
        if let Some(key) = key {
            let mut value = vec![0x30, key.len() as u8 + 2, 0x80, key.len() as u8];
            value.extend_from_slice(key);
            crl.tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new)
                .push(crl_extension("2.5.29.35", false, &value));
        }
    })
}

/// Every order of `0..n`.
fn orders(n: usize) -> Vec<Vec<usize>> {
    fn go(rest: &mut Vec<usize>, built: &mut Vec<usize>, all: &mut Vec<Vec<usize>>) {
        if rest.is_empty() {
            all.push(built.clone());
        }
        for i in 0..rest.len() {
            let next = rest.remove(i);
            built.push(next);
            go(rest, built, all);
            built.pop();
            rest.insert(i, next);
        }
    }
    let mut all = Vec::new();
    go(&mut (0..n).collect(), &mut Vec::new(), &mut all);
    all
}

/// CRL-058 and CRL-059 (CRL-T101): the CRL that names no key, and then the
/// one without nextUpdate, decide whatever their encodings' order, so the
/// preferred CRL is the larger one here: an order by bytes alone, or one
/// that drops either preference, picks the other.
#[test]
fn the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes() {
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    const KEY: &[u8] = &[1, 2, 3, 4];
    let issuer = IssuerKey {
        spki: Vec::new().into(),
        key_id: Some(KEY.to_vec()),
        certificates: Vec::new(),
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    let decided = |make: &dyn Fn() -> [LoadedCrl; 2], preferred: usize| {
        let [first, second] = make();
        let expected = [&first, &second][preferred].bytes.clone();
        let other = [&first, &second][1 - preferred].bytes.clone();
        // The preferred CRL is the larger one, so bytes alone would not
        // choose it.
        assert!(expected > other);
        for order in orders(2) {
            let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
            let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
            let outcome = evaluate_crls(
                &cert,
                Position::Signer { signed_at: None },
                &issuer,
                &crls,
                loading::RefusedCrls {
                    bodies: &[],
                    names: &Default::default(),
                },
                AT,
                &mut |_: usize, _: &LoadedCrl| Ok(Some(true)),
            )
            .unwrap()
            .outcome;
            match outcome {
                Outcome::Good(index) => assert_eq!(crls[index].bytes, expected, "{order:?}"),
                _ => panic!("the signer is not listed: {order:?}"),
            }
        }
    };
    // One names the issuer's key, one names none: the one that names none
    // decides, though it is larger.
    decided(
        &|| {
            [
                tied_crl(None, &[9, 10, 11, 12, 13], None),
                tied_crl(None, &[9], Some(KEY)),
            ]
        },
        0,
    );
    let [naming, silent] = [tied_crl(None, &[9], Some(KEY)), tied_crl(None, &[9], None)];
    assert!(names_issuer_key(&naming, &issuer) && !names_issuer_key(&silent, &issuer));
    // Alike on the key, one with nextUpdate and one without: the one
    // without decides, though it is larger.
    decided(
        &|| {
            [
                tied_crl(None, &[9, 10, 11, 12, 13], None),
                tied_crl(Some(AT + 1000), &[9], None),
            ]
        },
        0,
    );
}

/// CRL-059 (CRL-T101): equally new listings that all release the signer
/// by removeFromCRL, beside each other, revoke (CRL-016) and the error
/// names the smallest encoding, in either order.
#[test]
fn equally_new_remove_from_crl_listings_name_the_smallest() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    const REMOVED: &[u8] =
        include_bytes!("../../../../tests/fixtures/crl-root-remove-from-crl.crl");
    let make = || {
        [
            edited(REMOVED, |crl| {
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                    at(AT - 61);
            }),
            edited(REMOVED, |crl| {
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                    at(AT - 62);
            }),
        ]
    };
    let [first, second] = make();
    assert_ne!(first.bytes, second.bytes);
    assert_eq!(first.tbs.this_update, second.tbs.this_update);
    let smallest = first.bytes.clone().min(second.bytes.clone());
    for order in orders(2) {
        let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
        let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
        let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
        assert!(
            matches!(evidence.outcome, Outcome::Revoked(_)),
            "two usable CRLs beside each other do not release: {order:?}"
        );
        let named = evidence.named.unwrap().index;
        assert_eq!(crls[named].bytes, smallest, "{order:?}");
    }
}

/// CRL-059 (CRL-T102): with no usable CRL, the error names the equally
/// ranked CRL with the smallest encoding in every order. (That a higher
/// ranked failure still wins over a smaller CRL is guarded by the spec
/// cases that pair CRLs of different ranks.)
#[test]
fn the_error_of_a_certificate_with_no_usable_crl_names_the_smallest() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let expired = |lag: u64| {
        edited(REVOKING, move |crl| {
            crl.tbs_cert_list.next_update = Some(at(AT - lag));
            crl.tbs_cert_list.revoked_certificates = None;
        })
    };
    let make = || [expired(10), expired(11)];
    let [first, second] = make();
    assert_ne!(first.bytes, second.bytes);
    let smallest = first.bytes.clone().min(second.bytes.clone());
    for order in orders(2) {
        let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
        let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
        let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
        let Outcome::Missing(Some((rank, error))) = evidence.outcome else {
            panic!("expired CRLs leave the certificate without one: {order:?}");
        };
        assert_eq!(rank, EXPIRED, "{order:?}");
        assert_eq!(error.code, ErrorCode::CrlExpired, "{order:?}");
        let named = evidence.named.unwrap().index;
        assert_eq!(crls[named].bytes, smallest, "{order:?}");
    }
}

/// CRL-059 names, of equally ranked unusable CRLs, the one with the smallest
/// encoding, and the test above shows it for one rank. This one makes every
/// rank have a spec case with a `-reversed` twin (CRL-T107): a rank constant
/// added to the list above `FORGED` without an entry here fails, naming the
/// constant, so that the new rank is not left to share the code path unpinned.
#[test]
fn every_failure_rank_has_a_case_naming_the_smallest_crl_in_both_orders() {
    // The rank constants as the source declares them.
    let source = include_str!("../revocation.rs");
    let block = source
        .split("// The ranks of unusable-CRL failures")
        .nth(1)
        .and_then(|rest| rest.split("const _: () = assert!(").next())
        .expect("the rank block");
    let declared: Vec<&str> = block
        .lines()
        .filter_map(|line| line.strip_prefix("const "))
        .filter_map(|rest| rest.split_once(": u8 = ").map(|(name, _)| name))
        .collect();
    // Rank, the error code and `details.reason` its failure reports (the
    // reason where two ranks share a code), and its case.
    let pinned = [
        (
            "EXPIRED",
            EXPIRED,
            "crl_expired",
            None,
            "crl-059-expired-crls-name-the-smallest",
        ),
        (
            "NOT_YET_VALID",
            NOT_YET_VALID,
            "crl_not_yet_valid",
            None,
            "crl-059-not-yet-valid-crls-name-the-smallest",
        ),
        (
            "REPLACEABLE",
            REPLACEABLE,
            "invalid_crl",
            Some("malformed_authority_key_identifier"),
            "crl-059-unusable-crls-of-one-rank-name-the-smallest-with-its-reason",
        ),
        (
            "UNUSABLE",
            UNUSABLE,
            "invalid_crl",
            Some("unsupported_signature_algorithm"),
            "crl-059-unsupported-signature-crls-name-the-smallest",
        ),
        (
            "NO_CRL_SIGN",
            NO_CRL_SIGN,
            "invalid_key_usage",
            None,
            "crl-059-crls-of-an-issuer-without-crl-sign-name-the-smallest",
        ),
        (
            "FORGED",
            FORGED,
            "invalid_crl_signature",
            None,
            "crl-059-forged-crls-name-the-smallest",
        ),
    ];
    assert_eq!(
        declared,
        pinned.map(|(name, ..)| name),
        "a rank was added, removed or moved: pin it with a case and its -reversed twin"
    );
    // Whatever form a declaration takes, a rank a failure is recorded
    // with is one of them.
    let call = concat!("fail(", "index, ");
    for used in source.split(call).skip(1) {
        let rank = used.split(',').next().unwrap().trim();
        assert!(
            declared.contains(&rank),
            "a failure is recorded with `{rank}`, which is no pinned rank constant"
        );
    }
    assert!(pinned.windows(2).all(|pair| pair[0].1 < pair[1].1));
    let cases: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../../tests/cases.json")).unwrap();
    let find = |id: &str| {
        cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap_or_else(|| panic!("no case {id}"))
    };
    let crls = |case: &serde_json::Value| -> Vec<String> {
        let command = case["command"].as_array().unwrap();
        command
            .windows(2)
            .filter(|pair| pair[0] == "--crl")
            .map(|pair| pair[1].as_str().unwrap().to_string())
            .collect()
    };
    for (name, _, code, reason, id) in pinned {
        let (first, second) = (find(id), find(&format!("{id}-reversed")));
        for case in [first, second] {
            assert_eq!(case["decision"], "CRL-059", "{id}");
            let error = &case["expect"]["json"]["results"][0]["error"];
            assert_eq!(error["code"], code, "{name}: {id}");
            if let Some(reason) = reason {
                assert_eq!(error["details"]["reason"], reason, "{name}: {id}");
            }
            assert!(error["details"]["crl"]["sha256"].is_string(), "{id}");
        }
        // The twin is the case with the two tied CRLs swapped and nothing
        // else moved: exactly two positions differ, each holding the
        // other's CRL, so each order shows the verifier the tie both ways.
        let (straight, swapped) = (crls(first), crls(second));
        assert_eq!(straight.len(), swapped.len(), "{id}");
        let moved: Vec<usize> = (0..straight.len())
            .filter(|&i| straight[i] != swapped[i])
            .collect();
        assert_eq!(moved.len(), 2, "{id}: the twin swaps the two tied CRLs");
        let (x, y) = (moved[0], moved[1]);
        assert!(
            straight[x] == swapped[y] && straight[y] == swapped[x],
            "{id}"
        );
        // The same CRL is named in both orders.
        assert_eq!(
            first["expect"]["json"]["results"][0]["error"]["details"],
            second["expect"]["json"]["results"][0]["error"]["details"],
            "{id}: the same CRL named in both orders"
        );
    }
}

/// A newer CRL clears an older listing in a CRL without nextUpdate only
/// if it is current, covers the certificate, and is otherwise usable
/// (CRL-002, CRL-016).
#[test]
fn only_a_usable_covering_crl_clears_a_listing_without_next_update() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let beside = |edit: &dyn Fn(&mut CertificateList)| {
        let newer = edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates = None;
            crl.tbs_cert_list.this_update = at(AT - 10);
            edit(crl);
        });
        evaluated(&cert, true, &[edited(REVOKING, |_| {}), newer])
    };
    // A newer CRL without nextUpdate is usable (CRL-002): it decides.
    let cleared = beside(&|_| {});
    assert!(matches!(cleared, Outcome::Good(1)));
    // Not current.
    let early = beside(&|crl| crl.tbs_cert_list.this_update = at(AT + 100));
    assert!(matches!(early, Outcome::Revoked(_)));
    // One webpki would reject apart from nextUpdate.
    let delta = beside(&|crl| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
    });
    assert!(matches!(delta, Outcome::Revoked(_)));
    // A malformed authorityKeyIdentifier.
    let malformed = beside(&|crl| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension("2.5.29.35", false, &[0x04, 0x00]));
    });
    assert!(matches!(malformed, Outcome::Revoked(_)));
    // A partition for a point, when the certificate lists none.
    let scoped = beside(&|crl| {
        let extensions = crl
            .tbs_cert_list
            .crl_extensions
            .get_or_insert_with(Vec::new);
        extensions.push(crl_extension(
            "2.5.29.28",
            true,
            &named_point("http://crl.invalid/root.crl"),
        ));
    });
    assert!(matches!(scoped, Outcome::Revoked(_)));

    // A partition whose match cannot be read (the certificate's own
    // points do not decode) cannot clear a listing in a full CRL.
    let mut leaf = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
    ));
    let serial = leaf.tbs_certificate.serial_number.clone();
    let listing = |crl: &mut CertificateList| {
        crl.tbs_cert_list.next_update = None;
        crl.tbs_cert_list.this_update = at(AT - 50);
        crl.tbs_cert_list.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(serial.clone()),
            revocation_date: at(AT - 60),
            crl_entry_extensions: None,
        }]);
    };
    let full = include_bytes!("../../../../tests/fixtures/path-issuer.crl");
    let partition = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-other.crl");
    let newer_partition = |crl: &mut CertificateList| {
        crl.tbs_cert_list.next_update = None;
        crl.tbs_cert_list.this_update = at(AT - 10);
    };
    // Readable points: the partition is for another point and is set
    // aside, so the listing revokes.
    let readable = evaluated(
        &leaf,
        true,
        &[edited(full, listing), edited(partition, newer_partition)],
    );
    assert!(matches!(readable, Outcome::Revoked(_)));
    leaf.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.31")
        .unwrap()
        .extn_value = ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap();
    let unreadable = evaluated(
        &leaf,
        true,
        &[edited(full, listing), edited(partition, newer_partition)],
    );
    assert!(matches!(unreadable, Outcome::Revoked(_)));
}

/// PATH-033: the partition that revokes is the signer's where the two name the
/// point alike but for its case, with a padded OID too, which x509-cert reads in
/// an extension, and relative to an issuer's name with an OID it cannot hold: a
/// full CRL that lists nothing does not clear the signer.
#[test]
fn a_point_named_with_a_padded_oid_in_another_case_is_the_same_point() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        [&[tag, body.len() as u8][..], body].concat()
    }
    let attribute = |oid: &[u8], text: &[u8]| tlv(0x30, &[tlv(6, oid), tlv(0x0c, text)].concat());
    let point = |relative: bool, oid: &[u8], text: &[u8]| {
        let named = match relative {
            true => tlv(0xa1, &attribute(oid, text)),
            false => {
                let name = tlv(0x30, &tlv(0x31, &attribute(oid, text)));
                tlv(0xa0, &tlv(0xa4, &name))
            }
        };
        tlv(0x30, &tlv(0xa0, &named))
    };
    let replace = |extensions: &mut Vec<crate::x509_model::Extension>, oid: &str, value: &[u8]| {
        let extension = extensions.iter_mut().find(|e| e.extn_id.to_string() == oid);
        extension.unwrap().extn_value = ::der::asn1::OctetString::new(value).unwrap();
    };
    let partition = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-match-revoked.crl");
    let full = include_bytes!("../../../../tests/fixtures/path-issuer.crl");
    let (plain, padded, short) = (&[0x55, 4, 3][..], &[0x55, 4, 0x80, 3][..], &[0x2a, 3][..]);
    for (issuer, relative, oid) in [
        (plain, false, plain),
        (plain, false, padded),
        (plain, true, plain),
        (plain, true, padded),
        (short, false, padded),
        (short, true, plain),
        (short, true, padded),
    ] {
        let name = tlv(0x30, &tlv(0x31, &attribute(issuer, b"Issuer")));
        let name = crate::x509_model::Name::from_der(&name).unwrap();
        let mut leaf = signer(include_bytes!(
            "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
        ));
        leaf.tbs_certificate.issuer = name.clone();
        let extensions = leaf.tbs_certificate.extensions.as_mut().unwrap();
        let points = tlv(0x30, &point(relative, oid, b"Acme"));
        replace(extensions, "2.5.29.31", &points);
        for (named, revoked) in [(&b"Acme"[..], true), (b"ACME", true), (b"Other", false)] {
            let partition = edited(partition, |crl| {
                crl.tbs_cert_list.issuer = name.clone();
                let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
                replace(extensions, "2.5.29.28", &point(relative, oid, named));
            });
            let full = edited(full, |crl| crl.tbs_cert_list.issuer = name.clone());
            let outcome = evaluated(&leaf, true, &[partition, full]);
            assert_eq!(
                matches!(outcome, Outcome::Revoked(_)),
                revoked,
                "{issuer:02x?} {relative} {oid:02x?} {named:?}"
            );
        }
    }
}

/// A CRL without nextUpdate known to cover another point is set aside
/// like one with nextUpdate, but only if webpki would otherwise admit it
/// (CRL-002, CRL-030).
#[test]
fn a_crl_without_next_update_for_another_point_is_set_aside_if_admitted() {
    let leaf = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
    ));
    let partition = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-other.crl");
    let set_aside = evaluated(
        &leaf,
        true,
        &[edited(partition, |crl| {
            crl.tbs_cert_list.next_update = None
        })],
    );
    assert!(matches!(set_aside, Outcome::Missing(None)));
    let delta = evaluated(
        &leaf,
        true,
        &[edited(partition, |crl| {
            crl.tbs_cert_list.next_update = None;
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
        })],
    );
    assert_eq!(unusable(&delta), (REPLACEABLE, "delta_crl".into()));
}

/// CRL-056: a CRL's authorityKeyIdentifier is read whatever its critical
/// flag: a well-formed one leaves the CRL usable, a malformed one does not.
#[test]
fn a_critical_authority_key_identifier_is_judged_as_one_that_is_not() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    for critical in [false, true] {
        let alone = |value: &[u8]| {
            let crl = edited(REVOKING, |crl| {
                crl.tbs_cert_list.next_update = Some(at(AT + 1000));
                let extensions = crl
                    .tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new);
                extensions.push(crl_extension("2.5.29.35", critical, value));
            });
            evaluated(&cert, true, &[crl])
        };
        // A keyIdentifier of one octet.
        let well_formed = alone(&[0x30, 0x03, 0x80, 0x01, 0x01]);
        assert!(
            matches!(well_formed, Outcome::Revoked(_)),
            "critical: {critical}"
        );
        assert_eq!(
            unusable(&alone(&[0x04, 0x00])),
            (REPLACEABLE, "malformed_authority_key_identifier".into()),
            "critical: {critical}"
        );
    }
}

/// CRL-052: a CRL that marks its cRLNumber critical is unusable, though
/// webpki accepts it: alone it is replaceable `unknown_critical_extension`
/// whatever its nextUpdate, its listing does not revoke alone, it does
/// not clear an older listing as a newer usable CRL would, and a
/// partition for another point is still set aside.
#[test]
fn a_crl_marking_its_crl_number_critical_is_unusable() {
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let critical_number =
        |crl: &mut CertificateList| mark_crl_number_critical(&mut crl.tbs_cert_list);
    let current = |crl: &mut CertificateList| {
        crl.tbs_cert_list.next_update = Some(at(AT + 1000));
    };
    // webpki accepts both forms, with or without nextUpdate: the
    // rejection is rssig's own.
    let listing = edited(REVOKING, |crl| {
        current(crl);
        critical_number(crl);
    });
    assert_eq!(listing.reading, CrlReading::Admitted);
    assert!(!listing.admits());
    let without_next_update = edited(REVOKING, critical_number);
    assert_eq!(without_next_update.reading, CrlReading::Admitted);
    assert!(!without_next_update.admits());
    let reason = (REPLACEABLE, String::from("unknown_critical_extension"));
    assert_eq!(unusable(&evaluated(&cert, true, &[listing])), reason);
    assert_eq!(
        unusable(&evaluated(&cert, true, &[without_next_update])),
        reason
    );
    // A newer CRL that does not list the certificate clears an older
    // listing only when it is usable.
    let older = || edited(REVOKING, current);
    let newer = |critical: bool| {
        edited(REVOKING, |crl| {
            current(crl);
            crl.tbs_cert_list.this_update = at(AT - 10);
            crl.tbs_cert_list.revoked_certificates = None;
            if critical {
                critical_number(crl);
            }
        })
    };
    assert!(matches!(
        evaluated(&cert, true, &[older(), newer(false)]),
        Outcome::Good(_)
    ));
    assert!(matches!(
        evaluated(&cert, true, &[older(), newer(true)]),
        Outcome::Revoked(_)
    ));
    // The same for an older listing without nextUpdate (CRL-002).
    let older_without_next_update = || edited(REVOKING, |_| {});
    assert!(matches!(
        evaluated(&cert, true, &[older_without_next_update(), newer(false)]),
        Outcome::Good(_)
    ));
    assert!(matches!(
        evaluated(&cert, true, &[older_without_next_update(), newer(true)]),
        Outcome::Revoked(_)
    ));
    // A partition for another point is set aside, as a usable one is: a
    // critical cRLNumber does not make its scope untrusted. One with an
    // unknown critical extension, which webpki rejects, is reported.
    let leaf = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
    ));
    let partition = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-other.crl");
    let other_point = |edit: &dyn Fn(&mut CertificateList)| {
        evaluated(&leaf, true, &[edited(partition, |crl| edit(crl))])
    };
    assert!(matches!(other_point(&|_| {}), Outcome::Missing(None)));
    assert!(matches!(
        other_point(&critical_number),
        Outcome::Missing(None)
    ));
    let unknown = other_point(&|crl| {
        let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
        extensions.push(crl_extension("1.2.3.4", true, &[5, 0]));
    });
    assert_eq!(unusable(&unknown), reason);
}

/// CRL-057 (CRL-T094): a CRL without nextUpdate whose stand-in copy does not
/// encode is not judged, and is reported as what it is, not as a CRL that
/// does not re-encode. The verdict is the same: malformed, replaceable.
/// The reading is set here; `a_crl_too_large_for_its_stand_in_is_not_judged_for_that`
/// (`rssig_crl/tests.rs`) reaches it from a real CRL.
#[test]
fn a_crl_whose_stand_in_does_not_encode_is_reported_as_such() {
    let mut crl = LoadedCrl::load(REVOKING).unwrap();
    assert_eq!(crl.reading, CrlReading::Admitted);
    crl.reading = CrlReading::NotJudged(Unjudged::StandInDoesNotEncode);
    assert!(!crl.admits());
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let outcome = evaluated(&cert, true, &[crl]);
    assert_eq!(
        unusable(&outcome),
        (REPLACEABLE, "unsupported_or_malformed".into())
    );
    let Outcome::Missing(Some((_, error))) = &outcome else {
        unreachable!()
    };
    assert_eq!(error.code, ErrorCode::InvalidCrl);
    assert_eq!(
        error.message,
        "CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate \
         does not encode as DER"
    );
}

/// webpki judges a CRL without nextUpdate on a re-encoded copy, so one
/// that does not re-encode to its own bytes is not judged: here a
/// cRLNumber extension with an explicitly encoded `critical FALSE`,
/// which x509-cert accepts and drops when encoding (CRL-088).
#[test]
fn a_crl_that_does_not_reencode_to_its_bytes_is_not_judged() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(body);
        out
    }
    let outer = crate::der::one(REVOKING, 0x30).unwrap().children().unwrap();
    let fields = crate::der::one(outer[0].full, 0x30)
        .unwrap()
        .children()
        .unwrap();
    let (wrapper, before) = fields.split_last().unwrap();
    assert_eq!(wrapper.tag, 0xa0);
    let extensions = crate::der::one(wrapper.body, 0x30)
        .unwrap()
        .children()
        .unwrap();
    let mut rebuilt = Vec::new();
    for extension in &extensions {
        let parts = extension.children().unwrap();
        // extnID, then an explicit BOOLEAN FALSE, then extnValue.
        let mut body = parts[0].full.to_vec();
        body.extend([0x01, 0x01, 0x00]);
        body.extend(parts[1..].iter().flat_map(|p| p.full.to_vec()));
        rebuilt.extend(tlv(0x30, &body));
    }
    let mut tbs: Vec<u8> = before.iter().flat_map(|f| f.full.to_vec()).collect();
    tbs.extend(tlv(0xa0, &tlv(0x30, &rebuilt)));
    let mut whole = tlv(0x30, &tbs);
    whole.extend(outer[1..].iter().flat_map(|p| p.full.to_vec()));
    let bytes = tlv(0x30, &whole);
    assert_ne!(bytes, REVOKING);

    let crl = LoadedCrl::load(&bytes).unwrap();
    assert_eq!(crl.reading, CrlReading::NotJudged(Unjudged::NotCanonical));
    assert!(!crl.admits());
    // Its object is still that of its own bytes (LIMIT-T044).
    let object = crl.object(bytes.as_slice().into());
    let decoded = crate::x509::Crl::from_der(&bytes).unwrap();
    assert_eq!(crl_header(&object), crl_header(&decoded));
    assert_eq!(object.der(), bytes);
    // The canonical CRL is judged and revokes; this one does neither, and
    // is reported as malformed (replaceable), as it would be with
    // nextUpdate.
    assert_eq!(
        LoadedCrl::load(REVOKING).unwrap().reading,
        CrlReading::Admitted
    );
    let cert = signer(include_bytes!("../../../../tests/fixtures/good-pe64.exe"));
    let outcome = evaluated(&cert, true, &[crl]);
    assert_eq!(
        unusable(&outcome),
        (REPLACEABLE, "unsupported_or_malformed".into())
    );
    let Outcome::Missing(Some((_, error))) = &outcome else {
        unreachable!()
    };
    assert_eq!(
        error.message,
        "CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged"
    );
}

#[test]
fn a_listing_counts_only_on_a_positive_scope_match() {
    // The signer lists http://crl.invalid/sec10-a.crl.
    let listed = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
    ));
    let plain = signer(include_bytes!(
        "../../../../tests/fixtures/good-path-basic.exe"
    ));
    let matching = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-match-revoked.crl"
    ));
    let other = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-other-revoked.crl"
    ));
    let relative = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-relative.crl"
    ));
    let role_only = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-root-idp-user-certs-revoked.crl"
    ));
    let full = tbs(include_bytes!("../../../../tests/fixtures/path-issuer.crl"));
    assert!(listing_in_scope(&full, &listed, true));
    assert!(listing_in_scope(&matching, &listed, true));
    assert!(!listing_in_scope(&other, &listed, true));
    // An issuer-relative name expanded is CN=SEC-06 issuer, CN=sec10,
    // which no name of the signer's point is.
    assert!(!listing_in_scope(&relative, &listed, true));
    // A certificate that lists no point is in a partition named after
    // its issuer only (`a_listing_counts_on_every_name_rfc_5280_matches`).
    assert!(!listing_in_scope(&matching, &plain, true));
    // A role-only partition admits its role and nothing else.
    assert!(listing_in_scope(&role_only, &plain, true));
    assert!(!listing_in_scope(&role_only, &plain, false));
}

#[test]
fn a_listing_counts_on_every_name_rfc_5280_matches() {
    // CRL-010: the forms the spec cases run, and the ones they cannot.
    let crl = |bytes: &[u8]| tbs(bytes);
    let relative = crl(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-relative-revoked.crl"
    ));
    let expanded = crl(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-relative-expanded-revoked.crl"
    ));
    let issuer_named = crl(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-issuer-name-revoked.crl"
    ));
    let matching = crl(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-match-revoked-forms.crl"
    ));
    let dirname = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp-dirname.exe"
    ));
    let relative_point = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp-relative.exe"
    ));
    let plain = signer(include_bytes!(
        "../../../../tests/fixtures/good-path-basic.exe"
    ));
    for (partition, cert) in [
        (&relative, &dirname),
        (&relative, &relative_point),
        (&expanded, &dirname),
        (&expanded, &relative_point),
        (&issuer_named, &plain),
        // A certificate that lists points is in a partition named after
        // its issuer too (OpenSSL `idp_check_issuer`).
        (&issuer_named, &dirname),
    ] {
        assert!(listing_in_scope(partition, cert, true));
    }
    // The role flags still decide first.
    let mut ca_only = issuer_named.clone();
    let idp = ca_only
        .crl_extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.28")
        .unwrap();
    let mut value = idp.extn_value.as_bytes().to_vec();
    value.extend([0x82, 0x01, 0xff]);
    value[1] += 3;
    idp.extn_value = ::der::asn1::OctetString::new(value).unwrap();
    assert!(!listing_in_scope(&ca_only, &plain, true));
    assert!(listing_in_scope(&ca_only, &plain, false));
    // A point's cRLIssuer: a directoryName naming the CRL's issuer
    // matches, as does a point with only such a cRLIssuer and no name;
    // one naming another issuer, or holding no directoryName, does not.
    let with_points = |points: Vec<u8>| {
        let mut cert = plain.clone();
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(crate::x509_model::Extension {
                extn_id: "2.5.29.31".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(points).unwrap(),
            });
        // Read, so that no match below rests on unreadable points
        // failing closed.
        assert!(matches!(
            cert.tbs_certificate
                .get::<crate::x509_model::extensions::CrlDistributionPoints>(),
            Ok(Some(_))
        ));
        cert
    };
    let seq = |body: &[u8]| [&[0x30, u8::try_from(body.len()).unwrap()][..], body].concat();
    let ctx = |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
    let issuer = plain.tbs_certificate.issuer.to_der().unwrap();
    let other = <crate::x509_model::Name as core::str::FromStr>::from_str("CN=SEC-06 upper")
        .unwrap()
        .to_der()
        .unwrap();
    let uri = ctx(0x86, b"http://crl.invalid/sec10-a.crl");
    let named_point = |crl_issuer: Vec<u8>| {
        seq(&seq(
            &[ctx(0xa0, &ctx(0xa0, &uri)), ctx(0xa2, &crl_issuer)].concat()
        ))
    };
    assert!(listing_in_scope(
        &matching,
        &with_points(named_point(ctx(0xa4, &issuer))),
        true
    ));
    // Another issuer first, then this one: any of its directoryNames.
    assert!(listing_in_scope(
        &matching,
        &with_points(named_point(
            [ctx(0xa4, &other), ctx(0xa4, &issuer)].concat()
        )),
        true
    ));
    assert!(!listing_in_scope(
        &matching,
        &with_points(named_point(ctx(0xa4, &other))),
        true
    ));
    assert!(!listing_in_scope(
        &matching,
        &with_points(named_point(ctx(0x86, b"http://crl.invalid/sec10-a.crl"))),
        true
    ));
    assert!(listing_in_scope(
        &matching,
        &with_points(seq(&seq(&ctx(0xa2, &ctx(0xa4, &issuer))))),
        true
    ));
    // An issuer-relative point under a cRLIssuer expands under it: CN=sec10
    // under the issuer is the expanded partition's name, under another
    // issuer it is not (that point is not this CRL's in any case).
    let rdn = [0x31, 0x0e, 0x30, 0x0c, 6, 3, 0x55, 4, 3, 0x0c, 5]
        .iter()
        .copied()
        .chain(*b"sec10")
        .collect::<Vec<u8>>();
    let relative_under = |crl_issuer: &[u8]| {
        with_points(seq(&seq(&[
            ctx(0xa0, &ctx(0xa1, &rdn[2..])),
            ctx(0xa2, &ctx(0xa4, crl_issuer)),
        ]
        .concat())))
    };
    assert!(listing_in_scope(&expanded, &relative_under(&issuer), true));
    assert!(!listing_in_scope(&expanded, &relative_under(&other), true));
    // An issuerAltName that does not decode here fails closed: the
    // issuer's own name still matches, and any other named partition's
    // listing counts, as a match with an entry cannot be ruled out; it
    // never decides on it.
    let mut broken_alt = plain.clone();
    broken_alt
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(crate::x509_model::Extension {
            extn_id: "2.5.29.18".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap(),
        });
    assert!(listing_in_scope(&issuer_named, &broken_alt, true));
    assert!(listing_in_scope(&matching, &broken_alt, true));
    assert_eq!(authority_for(&issuer_named, &broken_alt, true), Some(true));
    assert_eq!(authority_for(&matching, &broken_alt, true), Some(false));
}

#[test]
fn a_partition_decides_on_a_plain_point_or_the_issuer_name() {
    // CRL-010 and CRL-009 (owner, CRL-T126 and CRL-T132).
    let fixture = |name: &str| {
        std::fs::read(alloc::format!(
            "{}/../tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let crl = |name: &str| tbs(&fixture(name));
    let cert = |name: &str| signer(&fixture(name));
    let decides =
        |partition: &str, signer: &str| authority_for(&crl(partition), &cert(signer), true);
    for (partition, signer) in [
        ("crl-issuer-idp-dns.crl", "crl-leaf-crl-dp-dns.exe"),
        (
            "crl-issuer-idp-relative-expanded.crl",
            "crl-leaf-crl-dp-dirname.exe",
        ),
        (
            "crl-issuer-idp-relative-expanded.crl",
            "crl-leaf-crl-dp-relative.exe",
        ),
        (
            "crl-issuer-idp-relative.crl",
            "crl-leaf-crl-dp-relative.exe",
        ),
        ("crl-issuer-idp-relative.crl", "crl-leaf-crl-dp-dirname.exe"),
        ("crl-issuer-idp-issuer-name.crl", "good-path-basic.exe"),
        ("crl-issuer-idp-issuer-name.crl", "crl-leaf-crl-dp.exe"),
        ("crl-issuer-idp-issuer-alt.crl", "crl-leaf-issuer-alt.exe"),
    ] {
        assert_eq!(
            decides(partition, signer),
            Some(true),
            "{partition} {signer}"
        );
    }
    // A point with reasons or a cRLIssuer, even one naming this CRL's
    // issuer, never makes its partition decide; nor does another point,
    // nor an issuerAltName partition for a certificate without one.
    for (partition, signer) in [
        ("crl-issuer-idp-match.crl", "crl-leaf-crl-dp-reasons.exe"),
        ("crl-issuer-idp-match.crl", "crl-leaf-crl-dp-crl-issuer.exe"),
        (
            "crl-issuer-idp-match.crl",
            "crl-leaf-crl-dp-crl-issuer-self.exe",
        ),
        ("crl-issuer-idp-other.crl", "crl-leaf-crl-dp.exe"),
        ("crl-issuer-idp-issuer-alt.crl", "good-path-basic.exe"),
        ("crl-issuer-idp-relative.crl", "crl-leaf-crl-dp.exe"),
        ("crl-issuer-idp-relative.crl", "good-path-basic.exe"),
    ] {
        assert_eq!(
            decides(partition, signer),
            Some(false),
            "{partition} {signer}"
        );
    }
    // An issuer-relative name decides by an issuerAltName entry as well: the
    // directoryName it is under the CRL's issuer.
    let mut alternative = cert("good-path-basic.exe");
    let in_full = crl("crl-issuer-idp-relative-expanded.crl");
    let extensions = in_full.crl_extensions.unwrap();
    let point = extensions
        .iter()
        .find(|e| e.extn_id.to_string() == "2.5.29.28")
        .unwrap();
    // SEQUENCE, distributionPoint and fullName, each a header of two octets;
    // then the GeneralName.
    let name = &point.extn_value.as_bytes()[6..];
    assert_eq!(name[0], 0xa4);
    let names = [&[0x30, u8::try_from(name.len()).unwrap()][..], name].concat();
    let own = alternative.tbs_certificate.extensions.as_mut().unwrap();
    own.push(crl_extension("2.5.29.18", false, &names));
    let relative = crl("crl-issuer-idp-relative.crl");
    assert_eq!(authority_for(&relative, &alternative, true), Some(true));
}

/// CRL-010 (CRL-T132): a partition that names its point relative to its issuer
/// is a usable CRL as any other is, so it clears an older listing (CRL-016),
/// releases the certificate it lists with removeFromCRL alone and, no newer
/// than another CRL, keeps that one from releasing it (CRL-016), and its
/// listing after the signing
/// time is discounted (TIME-015).
#[test]
fn a_relative_partition_counts_beside_other_crls_as_any_usable_crl_does() {
    let cert = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp-relative.exe"
    ));
    let relative = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-relative.crl");
    let full = include_bytes!("../../../../tests/fixtures/path-issuer.crl");
    let crl = |base: &[u8], this_update: u64, reasons: &[Option<u8>]| {
        edited(base, |crl| {
            crl.tbs_cert_list.this_update = at(this_update);
            let entries = reasons.iter().map(|code| crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    cert.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: at(AT - 90),
                crl_entry_extensions: code.map(|code| vec![reason(code)]),
            });
            let entries: Vec<_> = entries.collect();
            crl.tbs_cert_list.revoked_certificates = (!entries.is_empty()).then_some(entries);
        })
    };
    let good = |crls: [LoadedCrl; 2], by: usize| {
        let [first, second] = crls;
        let outcome = evaluated(&cert, true, &[first, second]);
        assert!(matches!(outcome, Outcome::Good(index) if index == by));
    };
    let revoked = |crls: &[LoadedCrl]| {
        assert!(matches!(evaluated(&cert, true, crls), Outcome::Revoked(_)));
    };
    let (older, newer) = (AT - 80, AT - 50);
    // The newer CRL decides, whichever of the two it is.
    good([crl(full, older, &[None]), crl(relative, newer, &[])], 1);
    revoked(&[crl(full, newer, &[None]), crl(relative, older, &[])]);
    good([crl(full, newer, &[]), crl(relative, older, &[None])], 0);
    revoked(&[crl(full, older, &[]), crl(relative, newer, &[None])]);
    // removeFromCRL, in the only usable CRL and beside another.
    let released = evaluated(&cert, true, &[crl(relative, newer, &[Some(8)])]);
    assert!(matches!(released, Outcome::Good(0)));
    let released = evaluated(&cert, true, &[crl(full, newer, &[Some(8)])]);
    assert!(matches!(released, Outcome::Good(0)));
    revoked(&[crl(full, newer, &[Some(8)]), crl(relative, older, &[])]);
    good([crl(full, older, &[Some(8)]), crl(relative, newer, &[])], 1);
    // A listing after the signing time.
    let superseded = [crl(relative, newer, &[Some(4)])];
    for (signed_at, discounted) in [(AT - 91, true), (AT - 90, false)] {
        let evidence = evidence_signed_at(&cert, true, &superseded, &[], Some(signed_at));
        assert_eq!(matches!(evidence.outcome, Outcome::Good(0)), discounted);
        assert_eq!(evidence.revoked_after_signing.is_some(), discounted);
    }
}

/// CRL-010 (CRL-T132, CRL-T130): a CRL whose nameRelativeToCRLIssuer does not
/// decode as a name is admitted by the CRL reader, which reads no name, and
/// decides nothing, whether it lists the certificate or not: its scope cannot
/// be read, or, like any other CRL's, its expiry is reported first.
#[test]
fn a_relative_name_that_does_not_decode_decides_nothing() {
    let cert = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp-relative.exe"
    ));
    let bases: [&[u8]; 2] = [
        include_bytes!("../../../../tests/fixtures/crl-issuer-idp-relative.crl"),
        include_bytes!("../../../../tests/fixtures/crl-issuer-idp-relative-revoked.crl"),
    ];
    let mut readable = tbs(bases[0]).crl_extensions.unwrap();
    let scope = readable
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.28")
        .unwrap();
    // The one RDN of the committed name, the content of its `a1`.
    let fragment = scope.extn_value.as_bytes()[6..].to_vec();
    let after = [&fragment[..], &[5, 0]].concat();
    for name in [&[5, 0][..], &[0x31, 0], &after] {
        let length = |body: &[u8]| u8::try_from(body.len()).unwrap();
        let mut value = name.to_vec();
        for tag in [0xa1, 0xa0, 0x30] {
            value = [&[tag, length(&value)][..], &value].concat();
        }
        for base in bases {
            for (expired, code) in [
                (false, ErrorCode::InvalidCrl),
                (true, ErrorCode::CrlExpired),
            ] {
                let crl = edited(base, |crl| {
                    let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
                    let scope = extensions
                        .iter_mut()
                        .find(|e| e.extn_id.to_string() == "2.5.29.28")
                        .unwrap();
                    *scope = crl_extension("2.5.29.28", true, &value);
                    if expired {
                        crl.tbs_cert_list.next_update = Some(at(AT - 1));
                    }
                });
                assert!(crl.rejection().is_none(), "{name:02x?}");
                let Outcome::Missing(Some((_, error))) = evaluated(&cert, true, &[crl]) else {
                    panic!("{name:02x?} decided");
                };
                assert_eq!(error.code, code, "{name:02x?}");
                if !expired {
                    let details = serde_json::to_value(error.details()).unwrap();
                    assert_eq!(details["reason"], "issuing_distribution_point");
                }
            }
        }
    }
}

#[test]
fn a_matched_point_keeps_the_issuer_name_from_deciding() {
    // CRL-010, CRL-009 (CRL-T126 review): a point that matches the
    // partition with reasons limits what it covers, so the issuer or
    // issuerAltName point RFC 5280 6.3.3 assumes, which is only for a
    // CRL no point names, does not make it decide (OpenSSL reaches
    // `idp_check_issuer` only when no point matched). Its listing counts.
    let issuer_named = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-issuer-name.crl"
    ));
    let reasons_point = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp-issuer-name-reasons.exe"
    ));
    assert_eq!(
        authority_for(&issuer_named, &reasons_point, true),
        Some(false)
    );
    assert!(listing_in_scope(&issuer_named, &reasons_point, true));
    // The issuerAltName signer with a point naming its issuerAltName URI
    // with reasons.
    let alt_named = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-issuer-alt.crl"
    ));
    let alt = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-issuer-alt.exe"
    ));
    assert_eq!(authority_for(&alt_named, &alt, true), Some(true));
    let seq = |body: &[u8]| [&[0x30, u8::try_from(body.len()).unwrap()][..], body].concat();
    let ctx = |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
    let uri = ctx(0x86, b"http://crl.invalid/sec10-issuer-alt.crl");
    let points = seq(&seq(&[
        ctx(0xa0, &ctx(0xa0, &uri)),
        alloc::vec![0x81, 2, 6, 0x40],
    ]
    .concat()));
    let mut with_reasons = alt.clone();
    with_reasons
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(crate::x509_model::Extension {
            extn_id: "2.5.29.31".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(points).unwrap(),
        });
    assert!(matches!(
        with_reasons
            .tbs_certificate
            .get::<crate::x509_model::extensions::CrlDistributionPoints>(),
        Ok(Some(_))
    ));
    assert_eq!(authority_for(&alt_named, &with_reasons, true), Some(false));
    assert!(listing_in_scope(&alt_named, &with_reasons, true));
}

/// CRL-010 (CRL-T126, CRL-T130): an issuerAltName x509-cert does not decode
/// has the names OpenSSL reads in it: a partition named by one of them decides
/// and its listing counts, one named by none covers nothing. A malformed or
/// repeated one fails closed: every named partition's listing counts and none
/// decides on it. The signer lists another point.
#[test]
fn an_issuer_alt_name_x509_cert_does_not_decode_is_matched_and_a_malformed_one_fails_closed() {
    let ctx = |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
    let alternative = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-issuer-alt-revoked.crl"
    ));
    let other = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-other-revoked.crl"
    ));
    let directory = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-relative-expanded.crl"
    ));
    let listed = ctx(0x86, b"http://crl.invalid/sec10-b.example");
    let points = ctx(0x30, &ctx(0x30, &ctx(0xa0, &ctx(0xa0, &listed))));
    let signer_with = |alternatives: &[Vec<u8>]| {
        let mut cert = signer(include_bytes!(
            "../../../../tests/fixtures/crl-leaf-issuer-alt.exe"
        ));
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != "2.5.29.18");
        for value in alternatives {
            extensions.push(crl_extension("2.5.29.18", false, value));
        }
        extensions.push(crl_extension("2.5.29.31", false, &points));
        let alternatives = crate::set_order::extension::<
            crate::x509_model::extensions::IssuerAltName,
        >(&cert.tbs_certificate);
        assert!(alternatives.is_err());
        DecodedCertificate::from_certificate(cert)
    };
    let x400 = ctx(0xa3, &ctx(0x30, &[]));
    let uri = ctx(0x86, b"http://crl.invalid/sec10-issuer-alt.crl");
    let names = |names: &[&[u8]]| ctx(0x30, &names.concat());
    let said = |crl: &crate::x509_model::TbsCertList, cert: &DecodedCertificate| {
        (
            listing_in_scope(crl, cert, true),
            authority_for(crl, cert, true),
        )
    };
    let (covers, sets_aside) = ((true, Some(true)), (false, Some(false)));
    let beside = signer_with(&[names(&[&x400, &uri])]);
    assert_eq!(said(&alternative, &beside), covers);
    assert_eq!(said(&other, &beside), sets_aside);
    assert_eq!(said(&directory, &beside), sets_aside);
    // The directoryName of the partition, its last commonName a
    // UniversalString.
    let ucs4: Vec<u8> = "sec10".bytes().flat_map(|b| [0, 0, 0, b]).collect();
    let rdn = |tag: u8, value: &[u8]| {
        let attribute = [&[6, 3, 0x55, 4, 3][..], &ctx(tag, value)].concat();
        ctx(0x31, &ctx(0x30, &attribute))
    };
    let name = [rdn(0x0c, b"SEC-06 issuer"), rdn(0x1c, &ucs4)].concat();
    let universal = signer_with(&[names(&[&ctx(0xa4, &ctx(0x30, &name))])]);
    assert_eq!(said(&directory, &universal), covers);
    assert_eq!(said(&alternative, &universal), sets_aside);
    let fails_closed = (true, Some(false));
    let not_utf8 = ctx(0xa4, &ctx(0x30, &rdn(0x0c, &[b'a', 0xff])));
    for malformed in [
        signer_with(&[names(&[&x400, &uri, &ctx(0x89, &[])])]),
        signer_with(&[names(&[&ctx(0xa3, &[0xff; 3]), &uri])]),
        signer_with(&[names(&[
            &x400,
            &ctx(
                0xa0,
                &[&[6, 1, 0x2a][..], &ctx(0xa0, &ctx(8, &[2, 1, 2]))].concat(),
            ),
        ])]),
        // No Unicode text, beside names that are read (PATH-T069).
        signer_with(&[names(&[&uri, &not_utf8])]),
        signer_with(&[names(&[&x400, &not_utf8, &uri])]),
        signer_with(&[names(&[&x400, &uri]), names(&[&uri])]),
        signer_with(&[names(&[&uri]), names(&[&uri])]),
    ] {
        for partition in [&alternative, &other, &directory] {
            assert_eq!(said(partition, &malformed), fails_closed);
        }
    }
}

/// CRL-010 (CRL-T130): where OpenSSL 3a3f1356 finds two names equal that rssig
/// keeps apart (`GENERAL_NAME_cmp`, each pair measured), a signer whose
/// issuerAltName x509-cert does not decode is no longer known to match no name
/// of the partition: its listing counts, and it does not decide. Text both fold
/// alike sets the partition aside.
#[test]
fn a_name_openssl_compares_more_loosely_does_not_set_a_partition_aside() {
    let tlv = |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
    let attribute =
        |tag: u8, value: &[u8]| tlv(0x30, &[&[6, 3, 0x55, 4, 3][..], &tlv(tag, value)].concat());
    let name = |tag: u8, value: &[u8]| tlv(0x30, &tlv(0x31, &attribute(tag, value)));
    let directory = |tag: u8, value: &[u8]| tlv(0xa4, &name(tag, value));
    let other = |value: &[u8]| tlv(0xa0, &[&[6, 1, 0x2a][..], &tlv(0xa0, value)].concat());
    let uri = |value: &[u8]| tlv(0x86, value);
    let full = |name: &[u8]| tlv(0xa0, &tlv(0xa0, name));
    let signer_of = |issuer: &[u8], alternative: &[u8], point: &[u8]| {
        let mut cert = signer(include_bytes!(
            "../../../../tests/fixtures/crl-leaf-issuer-alt.exe"
        ));
        cert.tbs_certificate.issuer = crate::x509_model::Name::from_der(issuer).unwrap();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != "2.5.29.18");
        // A whole extension's value, or a name after an x400Address.
        if alternative.first() == Some(&0x30) {
            extensions.push(crl_extension("2.5.29.18", false, alternative));
        } else if !alternative.is_empty() {
            let names = tlv(0x30, &[&tlv(0xa3, &tlv(0x30, &[])), alternative].concat());
            extensions.push(crl_extension("2.5.29.18", false, &names));
        }
        // Beside a point for no partition here.
        let second = tlv(0x30, &full(&uri(b"http://second/")));
        let points = tlv(0x30, &[tlv(0x30, point), second].concat());
        extensions.push(crl_extension("2.5.29.31", false, &points));
        DecodedCertificate::from_certificate(cert)
    };
    let said = |issuer: &[u8], alternative: &[u8], point: &[u8], scope: &[u8]| {
        let mut crl = tbs(include_bytes!(
            "../../../../tests/fixtures/crl-issuer-idp-other-revoked.crl"
        ));
        crl.issuer = crate::x509_model::Name::from_der(issuer).unwrap();
        crl.crl_extensions = Some(vec![crl_extension("2.5.29.28", true, &tlv(0x30, scope))]);
        let cert = signer_of(issuer, alternative, point);
        (
            listing_in_scope(&crl, &cert, true),
            authority_for(&crl, &cert, true),
        )
    };
    let (ca, elsewhere) = (name(0x0c, b"CA"), full(&uri(b"http://a/")));
    let (loose, exact) = (directory(0x13, b"Acme_CA"), directory(0x0c, b"Acme_CA"));
    let external = |tag: u8, value: &[u8]| other(&tlv(tag, value));
    let two = tlv(
        0xa0,
        &tlv(
            0xa1,
            &[attribute(0x0c, b"a"), attribute(0x0c, b"b")].concat(),
        ),
    );
    let apart = [&b"CA"[..], b"a", b"b"].map(|value| tlv(0x31, &attribute(0x0c, value)));
    let apart = tlv(0xa4, &tlv(0x30, &apart.concat()));
    let relative = |tag: u8| tlv(0xa0, &tlv(0xa1, &attribute(tag, b"Acme_CA")));
    let issued = name(0x13, b"Acme_CA");
    let unlike_issuer = |point: &[u8]| tlv(0xa2, point);
    for (at, (issuer, alternative, point, scope)) in [
        // An entry of the issuerAltName, on either side.
        (&ca, loose.clone(), &elsewhere, full(&exact)),
        (&ca, exact.clone(), &elsewhere, full(&loose)),
        (
            &ca,
            directory(0x16, &[0xe9]),
            &elsewhere,
            full(&directory(0x0c, "\u{e9}".as_bytes())),
        ),
        (
            &ca,
            other(&[3, 2, 3, 0xf8]),
            &elsewhere,
            full(&other(&[3, 2, 0, 0xf8])),
        ),
        (
            &ca,
            external(0x28, &[2, 1, 0]),
            &elsewhere,
            full(&external(0x28, &[3, 1, 0])),
        ),
        (
            &ca,
            external(0x2b, &[2, 1, 0]),
            &elsewhere,
            full(&external(0x2b, &[3, 1, 0])),
        ),
        (
            &ca,
            external(0x3d, &[2, 1, 0]),
            &elsewhere,
            full(&external(0x3d, &[3, 1, 0])),
        ),
        // One of the attributes a relative name appends, an RDN each there.
        (&ca, apart, &elsewhere, two.clone()),
        // One name of several.
        (
            &ca,
            loose.clone(),
            &elsewhere,
            tlv(
                0xa0,
                &tlv(0xa0, &[exact.clone(), uri(b"http://c/")].concat()),
            ),
        ),
        (
            &ca,
            exact.clone(),
            &elsewhere,
            tlv(
                0xa0,
                &tlv(0xa0, &[loose.clone(), uri(b"http://c/")].concat()),
            ),
        ),
        // The issuer, a listed point, a relative one and a cRLIssuer.
        (&issued, uri(b"http://b/"), &elsewhere, full(&exact)),
        (&ca, uri(b"http://b/"), &full(&loose), full(&exact)),
        (&ca, uri(b"http://b/"), &relative(0x13), full(&exact)),
        (
            &name(0x0c, b"Acme_CA"),
            uri(b"http://b/"),
            &[elsewhere.clone(), unlike_issuer(&loose)].concat(),
            elsewhere.clone(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let fails_closed = (true, Some(false));
        assert_eq!(
            said(issuer, &alternative, point, &scope),
            fails_closed,
            "{at}"
        );
    }
    // A name that is no Unicode text leaves the scope unread (CRL-013).
    assert_eq!(
        said(
            &ca,
            &uri(b"http://b/"),
            &elsewhere,
            &full(&directory(0x0c, &[0xff])),
        ),
        (false, None)
    );
    // What a partition decides only since CRL-T130, by a name of its own or of
    // the issuerAltName that x509-cert does not decode, it decides only where
    // each name compared is plain: OpenSSL may match another point first, one
    // with reasons or one for whose cRLIssuer it counts too many relative names.
    let reasons = |name: &[u8]| [name, &tlv(0x81, &[6, 0x40])[..]].concat();
    let (b, x400) = (uri(b"http://b/"), tlv(0xa3, &tlv(0x30, &[])));
    let scope_of = |names: &[&[u8]]| tlv(0xa0, &tlv(0xa0, &names.concat()));
    let by_alternative = scope_of(&[&exact, &b]);
    let by_issuer = scope_of(&[&x400, &exact, &tlv(0xa4, &ca)]);
    let both = [&loose[..], &b].concat();
    let for_issuer = |name: &[u8]| tlv(0xa2, name);
    let elsewhere_for = |name: &[u8]| [elsewhere.clone(), for_issuer(name)].concat();
    let first = [(0x13, &b"Acme_CA"[..]), (0x0c, b"x")];
    let first = first.map(|(tag, value)| tlv(0x31, &attribute(tag, value)));
    let first = tlv(0xa4, &tlv(0x30, &first.concat()));
    for (at, (alternative, point, scope, decides)) in [
        (&b[..], reasons(&full(&loose)), &by_alternative, false),
        (&[], reasons(&full(&loose)), &by_issuer, false),
        (&b, reasons(&full(&exact)), &scope_of(&[&loose, &b]), false),
        (&b, full(&loose), &by_alternative, false),
        (&b, elsewhere_for(&loose), &by_alternative, false),
        (&[], elsewhere_for(&loose), &by_issuer, false),
        (&b, relative(0x13), &by_alternative, false),
        (&b, reasons(&elsewhere), &by_alternative, true),
        (&[], reasons(&elsewhere), &by_issuer, true),
        (&[], elsewhere_for(&tlv(0xa4, &ca)), &by_issuer, true),
        // A plain point that matches: in a scope of such a name, and in one
        // x509-cert decodes, which decided before.
        (&[], full(&b), &scope_of(&[&x400, &b]), true),
        (&[], full(&b), &scope_of(&[&x400, &loose, &b]), false),
        (&b, full(&b), &scope_of(&[&loose, &b]), true),
        // Such a name in the issuerAltName alone keeps nothing from deciding:
        // it is read only where no point matches.
        (&both, full(&b), &scope_of(&[&x400, &exact, &b]), true),
        (&both, elsewhere.clone(), &by_alternative, true),
        // A name only whose first RDN is no text to rssig.
        (&[], reasons(&full(&first)), &by_issuer, false),
        // Nor does the issuer's name in one x509-cert decodes, or an entry of
        // an issuerAltName it decodes (CRL-T147).
        (
            &tlv(0x30, &b),
            reasons(&full(&loose)),
            &by_alternative,
            false,
        ),
        (
            &b,
            reasons(&full(&loose)),
            &scope_of(&[&exact, &tlv(0xa4, &ca)]),
            false,
        ),
        (
            &[],
            reasons(&full(&loose)),
            &scope_of(&[&exact, &tlv(0xa4, &ca)]),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let expected = (true, Some(decides));
        assert_eq!(said(&ca, alternative, &point, scope), expected, "{at}");
    }
    // The issuer itself, spelled so.
    let scope = scope_of(&[&x400, &loose]);
    let expected = (true, Some(false));
    assert_eq!(said(&issued, &[], &elsewhere, &scope), expected);
    let sets_aside = (false, Some(false));
    for (at, (alternative, scope)) in [
        (
            directory(0x13, b"Acme CA"),
            full(&directory(0x0c, b"other")),
        ),
        (uri(b"http://b/"), full(&directory(0x0c, b"Acme_CA"))),
        (other(&[2, 1, 1]), full(&other(&[2, 1, 2]))),
        (other(&[0x30, 0]), full(&uri(b"http://c/"))),
    ]
    .into_iter()
    .enumerate()
    {
        for point in [&elsewhere, &relative(0x0c)] {
            assert_eq!(said(&ca, &alternative, point, &scope), sets_aside, "{at}");
        }
    }
}

#[test]
fn a_partition_naming_the_issuer_in_a_private_tag_does_not_cover() {
    // CRL-T126 review, round 2: the issuer's commonName as UCS-4 bytes
    // under the tag that stands for a UniversalString once a name is read
    // (0xdc), in the partition's own name: not the issuer's.
    let partition = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-issuer-name-private.crl"
    ));
    let plain = signer(include_bytes!(
        "../../../../tests/fixtures/good-path-basic.exe"
    ));
    assert!(!listing_in_scope(&partition, &plain, true));
    assert_eq!(authority_for(&partition, &plain, true), Some(false));
}

#[test]
fn a_name_that_could_not_be_encoded_matches_nothing() {
    // CRL-T126 review, round 5: names that failed to encode are held as
    // no bytes; two of them must not match each other.
    let failed = || PointName::Directory(CanonicalName::new(Vec::new()));
    assert!(!failed().matches(&failed()));
    let kept = || ScopeNames::from_iter([failed()]);
    assert!(!kept().meets(&kept()) && !kept().names(&CanonicalName::new(Vec::new())));
    let issuer = signer(include_bytes!(
        "../../../../tests/fixtures/good-path-basic.exe"
    ))
    .tbs_certificate
    .issuer;
    assert!(!failed().matches(&PointName::Directory(read_name(&issuer))));
    assert!(
        PointName::Directory(read_name(&issuer)).matches(&PointName::Directory(read_name(&issuer)))
    );
}

/// CRL-010.
#[test]
fn a_universal_string_issuer_matches_its_scope_names() {
    // CRL-T126 review: the signer's issuer holds a UniversalString, kept
    // as a placeholder once decoded (PATH-034); the CRL's issuer spells
    // the same name in UTF8String. They match as `evaluate_crls` matches
    // a CRL to the certificate, and so as a scope name.
    let crl = tbs(include_bytes!(
        "../../../../tests/fixtures/good-intermediate.crl"
    ));
    let universal = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-universal-names.exe"
    )));
    assert!(
        CanonicalName::new(crate::universal_string::name_der(&crl.issuer).unwrap()).matches(
            &CanonicalName::new(
                crate::universal_string::name_der(&universal.tbs_certificate.issuer).unwrap()
            )
        )
    );
    assert_ne!(
        crl.issuer.to_der().unwrap(),
        universal.tbs_certificate.issuer.to_der().unwrap()
    );
    let scope = ScopeNames::from_iter([PointName::Directory(read_name(&crl.issuer))]);
    assert_eq!(
        listed_points::names_issuer(&scope, &universal, Reading::Own),
        Some(true)
    );
    assert!(read_name(&crl.issuer).matches(&read_name(&universal.tbs_certificate.issuer)));
    // The same name in an extension, its value tagged as the placeholder
    // (0xdc, PRIVATE 28), was never read as a UniversalString: it is not
    // the issuer's name (round 2 of the CRL-T126 review).
    let mut placeholder = universal.tbs_certificate.issuer.to_der().unwrap();
    assert!(placeholder.contains(&0xdc));
    let restored = crate::universal_string::name_der(&universal.tbs_certificate.issuer).unwrap();
    assert_ne!(placeholder, restored);
    let as_extension_name = ::der::Decode::from_der(&placeholder).unwrap();
    let scope = ScopeNames::from_iter([PointName::Directory(comparable(&as_extension_name))]);
    assert_eq!(
        listed_points::names_issuer(&scope, &universal, Reading::Own),
        Some(false)
    );
    placeholder.clear();
}

/// A signer whose cRLDistributionPoints does not decode.
fn signer_with_unreadable_points() -> Certificate {
    let mut cert = signer(include_bytes!(
        "../../../../tests/fixtures/crl-leaf-crl-dp.exe"
    ));
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == "2.5.29.31")
        .unwrap()
        .extn_value = ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap();
    cert
}

#[test]
fn unreadable_certificate_points_never_discard_a_partition() {
    // One name that does not decode fails the whole extension: the
    // match is unknown, so the partition is neither set aside as out of
    // scope nor are its listings dropped.
    let cert = signer_with_unreadable_points();
    let matching = tbs(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-match-revoked.crl"
    ));
    assert_eq!(authority_for(&matching, &cert, true), None);
    assert!(listing_in_scope(&matching, &cert, true));
}

/// The certificate is the cause where its own points cannot be read, not the
/// CRL scoped to one, and no source is asked: no CRL it returns would mend it.
#[test]
fn unreadable_certificate_points_are_named_and_no_source_is_asked() {
    let partition = LoadedCrl::load(include_bytes!(
        "../../../../tests/fixtures/crl-issuer-idp-match.crl"
    ))
    .unwrap();
    let cert = signer_with_unreadable_points();
    let evidence = evidence_signed_at(&cert, true, &[partition], &[], None);
    assert_eq!(
        unusable(&evidence.outcome),
        (UNUSABLE, "certificate_distribution_points".into())
    );
    assert!(completable_path(&[evidence]).is_none());
}

#[test]
fn a_crl_algorithm_identifier_the_adapter_rejects_is_unsupported() {
    let good = include_bytes!("../../../../tests/fixtures/good.crl");
    assert!(LoadedCrl::load(good).unwrap().algorithm_accepted);
    // The same ECDSA OID with NULL parameters, inner and outer: webpki's
    // adapter matches the whole identifier and rejects it, so it must
    // not be ranked as a verifiable CRL.
    let mut crl = CertificateList::from_der(good).unwrap();
    let null = ::der::Any::from_der(&[0x05, 0x00]).unwrap();
    crl.signature_algorithm.parameters = Some(null.clone());
    crl.tbs_cert_list.signature.parameters = Some(null);
    let loaded = LoadedCrl::load(&crl.to_der().unwrap()).unwrap();
    assert!(!loaded.algorithm_accepted);
}

#[test]
fn a_crl_signature_that_is_not_whole_octets_is_invalid_not_unsupported() {
    let crl = LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap();
    let spki = Certificate::from_der(include_bytes!("../../../../tests/fixtures/root.der"))
        .unwrap()
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let digest = &mut |hash: crate::crypto::Hash| hash.digest(&crl.signed);
    assert_eq!(
        signed_by(&spki, &crl.algorithm, &crl.signature, digest),
        Some(true)
    );
    let bits = ::der::asn1::BitString::new(3, crl.signature.raw_bytes()).unwrap();
    assert_eq!(signed_by(&spki, &crl.algorithm, &bits, digest), Some(false));
}

/// The first CRL of a list.
const FIRST: Option<CrlPlace> = Some(CrlPlace {
    index: 0,
    listed_at: None,
});

/// The failure of a path whose one CRL, the one `named` among `crls`, has
/// expired: as the error returned, and beside a certificate without a CRL, in
/// that error's `unusable_crl`. Each as its `details`.
fn details_naming(named: Option<CrlPlace>, crls: &[LoadedCrl]) -> [serde_json::Value; 2] {
    let expired = || CertificateEvidence {
        named,
        ..evidence("a", failed(EXPIRED, ErrorCode::CrlExpired))
    };
    let details = |outcomes: &[CertificateEvidence]| {
        serde_json::to_value(super::revocation_failure(outcomes, crls).unwrap()).unwrap()["details"]
            .take()
    };
    let beside = details(&[expired(), evidence("b", Outcome::Missing(None))]);
    assert!(beside.get("crl").is_none(), "{beside}");
    [
        details(&[expired()]),
        beside["unusable_crl"]["details"].clone(),
    ]
}

#[test]
fn a_named_crl_is_reported_in_the_returned_error() {
    let crls = [LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap()];
    for details in details_naming(FIRST, &crls) {
        assert!(details["crl"]["sha256"].is_string(), "{details}");
    }
}

/// A revocation reports the CRL that revokes the certificate it is about, and
/// its entries, wherever that certificate is on the path: here the CA's, whose
/// signer another CRL finds good.
#[test]
fn a_revocation_reports_the_crl_of_the_certificate_it_revokes() {
    let crls = [
        include_bytes!("../../../../tests/fixtures/good.crl").as_slice(),
        REVOKING,
    ]
    .map(|crl| LoadedCrl::load(crl).unwrap());
    let serial = crls[1].tbs.revoked_certificates.as_ref().unwrap()[0]
        .serial_number
        .clone();
    let revoked = reported_revocation_error(&affected(), RevocationFailure::Revoked);
    let revoked = CertificateEvidence {
        named: Some(CrlPlace {
            index: 1,
            listed_at: crls[1].place_of(serial.as_bytes()),
        }),
        ..evidence("ca", Outcome::Revoked(revoked))
    };
    let path = [evidence("signer", Outcome::Good(0)), revoked];
    let error = super::revocation_failure(&path, &crls).unwrap();
    assert_eq!(
        error.affected_certificate().unwrap().der(),
        affected().der()
    );
    let sha256 = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(REVOKING));
    assert_eq!(error.details()["crl"]["sha256"], sha256, "{error:?}");
    assert_eq!(
        error.details()[CRL_ENTRIES][0]["serial_number"],
        crate::domain::hex(serial.as_bytes())
    );
}

#[test]
fn a_crl_report_that_does_not_serialize_is_recorded_as_a_marker() {
    // LIB-T025: a report whose serialization fails is no absent report:
    // `crl` holds the `serialization_error` marker, never nothing and never
    // `null`. The unusable CRL's error is made by the same call.
    struct Fails;
    impl serde::Serialize for Fails {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("refused"))
        }
    }
    let crls = [LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap()];
    let error = revocation_error(&affected(), ErrorCode::CrlExpired, "x");
    let error = reported_with(&error, FIRST, &crls, |_| Fails);
    let marker = serde_json::json!({"serialization_error": "refused"});
    assert_eq!(error.details().get("crl"), Some(&marker));
}

#[test]
fn a_crl_index_with_no_report_leaves_crl_out() {
    // LIB-T012: an index no loaded CRL answers writes no `crl: null`. (A
    // loaded CRL always reports: its report is made from its loaded form and
    // cannot fail.)
    let crls = [LoadedCrl::load(include_bytes!("../../../../tests/fixtures/good.crl")).unwrap()];
    let past = Some(CrlPlace {
        index: 7,
        listed_at: Some(0),
    });
    for named in [past, None] {
        for details in details_naming(named, &crls) {
            for key in ["crl", CRL_ENTRIES, CRL_ENTRIES_OMITTED] {
                assert!(details.get(key).is_none(), "{details}");
            }
        }
    }
}

#[test]
fn a_path_needing_only_a_fresh_crl_is_completable() {
    // An expired CRL on the path that otherwise verifies: retrieval can
    // refresh it, so it is reported ahead of another path's error.
    let error =
        completable_path(&[on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired))]).unwrap();
    assert_eq!(error.code, ErrorCode::CrlExpired);
    assert!(
        error
            .details()
            .contains_key("certificates_with_expired_crl")
    );
    // A CRL that cannot be replaced is not something a source fixes.
    assert!(
        completable_path(&[on_path(0, "a", failed(UNUSABLE, ErrorCode::InvalidCrl))]).is_none()
    );
    // Nor is a path that fails other path checks.
    let mut blocked = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
    blocked.path_viable = false;
    assert!(completable_path(&[blocked]).is_none());
}

/// CRL-042: only a key identifier the issuer is known not to have shows that
/// a CRL whose signature fails is another key's.
#[test]
fn only_a_differing_key_identifier_sets_a_failed_crl_aside() {
    let named = vec![1u8, 2];
    let issuer = |key_id: Option<Vec<u8>>, others: Vec<Vec<u8>>| IssuerKey {
        spki: Vec::new().into(),
        key_id,
        certificates: Vec::new(),
        other_key_ids: others,
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    assert!(names_another_key(
        Some(&named),
        &issuer(Some(vec![3]), vec![])
    ));
    assert!(!names_another_key(
        Some(&named),
        &issuer(Some(vec![1, 2]), vec![])
    ));
    // An issuer without a subjectKeyIdentifier cannot disprove the match.
    assert!(!names_another_key(Some(&named), &issuer(None, vec![])));
    assert!(!names_another_key(None, &issuer(Some(vec![3]), vec![])));
    assert!(!names_another_key(None, &issuer(None, vec![])));
    // Another configured root with the same key may carry the identifier
    // the CRL names.
    let same_key = issuer(Some(vec![3]), vec![vec![1, 2]]);
    assert!(!names_another_key(Some(&named), &same_key));
    assert!(same_key.names(&[3]) && same_key.names(&[1, 2]) && !same_key.names(&[9]));
    // One same-key root with no identifier: a different one cannot be
    // disproved, but the identifiers that are known still match.
    let mut partial = issuer(Some(vec![3]), vec![vec![1, 2]]);
    partial.undisprovable = true;
    assert!(!names_another_key(Some(&vec![9]), &partial));
    assert!(partial.names(&[1, 2]));
    // The first root has no identifier but a later one does.
    let mut first_bare = issuer(None, vec![vec![1, 2]]);
    first_bare.undisprovable = true;
    assert!(first_bare.names(&[1, 2]));
    // Either order of a bare root and one with an identifier gives the
    // same answer: a CRL naming a different key is not disproved.
    assert!(!names_another_key(Some(&vec![9]), &first_bare));
    let mut bare_later = issuer(Some(vec![1, 2]), vec![]);
    bare_later.undisprovable = true;
    assert!(!names_another_key(Some(&vec![9]), &bare_later));
    assert!(bare_later.names(&[1, 2]));
}

#[test]
fn a_failed_crl_naming_another_certificate_by_issuer_and_serial_is_set_aside() {
    use crate::x509_model::Name;
    use core::str::FromStr;
    let name = |text: &str| CanonicalName::new(Name::from_str(text).unwrap().to_der().unwrap());
    let issuer = IssuerKey {
        spki: Vec::new().into(),
        key_id: Some(vec![1]),
        certificates: vec![CertificateName {
            issuer: name("CN=Root").into(),
            serial: vec![1],
        }],
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    };
    let names = |issuer: Option<CanonicalName>, serial: Option<Vec<u8>>| AuthorityCert {
        issuers: issuer.into_iter().map(PointName::Directory).collect(),
        serial,
    };
    let another = |named: &AuthorityCert, key: Option<&Vec<u8>>| {
        names_another_certificate(key, Some(named), &issuer)
    };
    // The certificate itself, the name compared as in CRL-041: not another's.
    assert!(!another(&names(Some(name("CN=Root")), Some(vec![1])), None));
    assert!(!another(&names(Some(name("CN=root")), Some(vec![1])), None));
    // Another serial or another issuer name is.
    assert!(another(&names(Some(name("CN=Root")), Some(vec![2])), None));
    assert!(another(&names(Some(name("CN=Other")), Some(vec![1])), None));
    // With several issuer names, any one may be the issuer's.
    let several = AuthorityCert {
        issuers: [name("CN=Other"), name("CN=Root")]
            .into_iter()
            .map(PointName::Directory)
            .collect(),
        serial: Some(vec![1]),
    };
    assert!(!another(&several, None));
    // Only one of the two fields, which RFC 5280 forbids, names nothing.
    assert!(!another(&names(None, Some(vec![2])), None));
    assert!(!another(&names(Some(name("CN=Other")), None), None));
    // Nothing named, or a key identifier named, is judged elsewhere.
    assert!(!another(&names(None, None), None));
    assert!(!another(&names(None, Some(vec![2])), Some(&vec![9])));
    assert!(!names_another_certificate(None, None, &issuer));
    // A configured root that is the same anchor may be the one named.
    let mut same_anchor = issuer.clone();
    same_anchor.certificates.push(CertificateName {
        issuer: name("CN=Root").into(),
        serial: vec![2],
    });
    assert!(!names_another_certificate(
        None,
        Some(&names(Some(name("CN=Root")), Some(vec![2]))),
        &same_anchor
    ));
    assert!(names_another_certificate(
        None,
        Some(&names(Some(name("CN=Root")), Some(vec![3]))),
        &same_anchor
    ));
}

/// Who signed each CRL, by index: the path's issuer, or what is known of
/// another key of the issuer; and which CRLs the other keys were asked about.
struct Signed {
    by: Vec<Result<(), AnotherKey>>,
    asked: Vec<usize>,
}
impl CrlKeys for Signed {
    fn path_issuer(&mut self, index: usize, _: &LoadedCrl) -> SignatureCheck {
        Ok(Some(self.by[index].is_ok()))
    }
    fn another(&mut self, index: usize, _: &LoadedCrl) -> AnotherKey {
        self.asked.push(index);
        self.by[index].clone().unwrap_err()
    }
    fn awaits_own(&self, _: &DecodedCertificate) -> bool {
        false
    }
}
/// The issuer's key on the path has the key identifier 1, its other key 2.
const OTHER_KEY: &[u8] = &[2];
fn key_named(key_id: &[u8]) -> IssuerKey {
    IssuerKey {
        spki: key_id.to_vec().into(),
        key_id: Some(key_id.to_vec()),
        certificates: Vec::new(),
        other_key_ids: Vec::new(),
        undisprovable: false,
        crl_sign: true,
        key_usage_malformed: None,
        key_usage_omits: false,
    }
}
fn certified() -> Result<(), AnotherKey> {
    Err(AnotherKey::Certified {
        key: alloc::rc::Rc::new(key_named(OTHER_KEY)),
        openssl_only: false,
        own_path: None,
    })
}
/// The evidence for the `REVOKING` signer from CRLs and who signed each, and
/// which of them the other keys were asked about.
fn evidence_by(
    signed: Vec<(LoadedCrl, Result<(), AnotherKey>)>,
) -> (CertificateEvidence, Vec<usize>, Vec<LoadedCrl>) {
    evidence_by_at(signed, None, &[])
}
/// [`evidence_by`] of a signer timestamped at `signed_at`, beside the bodies
/// `refused` that did not load.
fn evidence_by_at(
    signed: Vec<(LoadedCrl, Result<(), AnotherKey>)>,
    signed_at: Option<SignedAt>,
    bodies: &[RefusedCrl],
) -> (CertificateEvidence, Vec<usize>, Vec<LoadedCrl>) {
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    let (crls, by): (Vec<_>, Vec<_>) = signed.into_iter().unzip();
    let mut keys = Signed { by, asked: vec![] };
    let refused = loading::RefusedCrls {
        bodies,
        names: &Default::default(),
    };
    let position = Position::Signer { signed_at };
    let issuer = key_named(&[1]);
    let evidence = evaluate_crls(&cert, position, &issuer, &crls, refused, AT, &mut keys).unwrap();
    (evidence, keys.asked, crls)
}
/// A CRL of the `REVOKING` issuer from `this_update` that names `key`, and
/// lists the signer or no one.
fn naming(key: Option<&[u8]>, this_update: u64, lists: bool) -> LoadedCrl {
    let named = tied_crl(Some(AT + 1000), &[], key);
    edited(&named.bytes, |crl| {
        crl.tbs_cert_list.this_update = at(this_update);
        let listed = tbs(REVOKING).revoked_certificates.unwrap();
        crl.tbs_cert_list.revoked_certificates = lists.then_some(listed);
    })
}

/// CRL-007: where a CRL of the issuer's own key is usable it decides, however
/// much newer another key's is and in either order; and another key's CRL is
/// then asked about only for a listing at least as new, which revokes.
#[test]
fn another_keys_crl_never_outranks_the_issuers_own() {
    for flip in [false, true] {
        let judged = |other: LoadedCrl| {
            let own = naming(None, AT - 100, false);
            let expected = own.bytes.clone();
            let mut signed = vec![(own, Ok(())), (other, certified())];
            if flip {
                signed.reverse();
            }
            let (evidence, asked, crls) = evidence_by(signed);
            let by_own = matches!(evidence.outcome, Outcome::Good(i) if crls[i].bytes == expected);
            (evidence.outcome, by_own, asked.len())
        };
        let newer = judged(naming(Some(OTHER_KEY), AT - 10, false));
        assert!(newer.1 && newer.2 == 0);
        let older_listing = judged(naming(Some(OTHER_KEY), AT - 200, true));
        assert!(older_listing.1 && older_listing.2 == 0);
        for this_update in [AT - 100, AT - 10] {
            let listing = judged(naming(Some(OTHER_KEY), this_update, true));
            assert!(matches!(listing.0, Outcome::Revoked(_)) && listing.2 == 1);
        }
    }
}

/// CRL-007 and TIME-015: another key's newer CRL whose listing is dated after
/// the signing time is discounted beside a usable CRL of the issuer's own key,
/// which still decides, in either order.
#[test]
fn a_discounted_listing_of_another_key_leaves_the_issuers_own_crl_deciding() {
    let after = || {
        let listing = naming(Some(OTHER_KEY), AT - 50, true);
        listed_for(listing, AT - 60, 4)
    };
    for flip in [false, true] {
        let own = naming(None, AT - 100, false);
        let expected = own.bytes.clone();
        let mut signed = vec![(own, Ok(())), (after(), certified())];
        if flip {
            signed.reverse();
        }
        let (evidence, asked, crls) = evidence_by_at(signed, Some(signer_at(AT - 61)), &[]);
        assert_eq!(asked.len(), 1);
        assert!(evidence.revoked_after_signing.is_some());
        assert!(matches!(evidence.outcome, Outcome::Good(i) if crls[i].bytes == expected));
    }
}

/// CRL-007: where another key's CRL decides, a current listing under the
/// issuer's own key counts however old it is; one under a third key counts as
/// any other does, when it is at least as new.
#[test]
fn a_listing_under_the_issuers_own_key_counts_whatever_its_age() {
    // The issuer's own CRL is unusable: its cRLNumber is critical.
    let unusable = |this_update| {
        edited(&naming(None, this_update, true).bytes, |crl| {
            let number = crl_extension("2.5.29.20", true, &[2, 1, 1]);
            let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
            extensions.retain(|held| held.extn_id != number.extn_id);
            extensions.push(number);
        })
    };
    for flip in [false, true] {
        let judged = |listing: LoadedCrl, by| {
            let decides = naming(Some(OTHER_KEY), AT - 10, false);
            let mut signed = vec![(decides, certified()), (listing, by)];
            if flip {
                signed.reverse();
            }
            evidence_by(signed).0.outcome
        };
        assert!(matches!(
            judged(unusable(AT - 500), Ok(())),
            Outcome::Revoked(_)
        ));
        let third = |this_update| naming(Some(&[3]), this_update, true);
        assert!(matches!(
            judged(third(AT - 500), certified()),
            Outcome::Good(_)
        ));
        assert!(matches!(
            judged(third(AT - 10), certified()),
            Outcome::Revoked(_)
        ));
    }
}

/// CRL-007: the other keys are asked only about a CRL that names a certificate
/// other than the path's issuer. One that names none, or the issuer itself,
/// is forged when the issuer's key did not sign it.
#[test]
fn only_a_crl_that_names_another_certificate_is_offered_to_another_key() {
    for (key, asked) in [(None, 0), (Some(&[1][..]), 0), (Some(OTHER_KEY), 1)] {
        let (evidence, by_others, _) =
            evidence_by(vec![(naming(key, AT - 10, false), certified())]);
        assert_eq!(by_others.len(), asked, "{key:?}");
        match evidence.outcome {
            Outcome::Good(_) => assert_eq!(asked, 1),
            outcome => {
                assert_eq!(asked, 0);
                assert_eq!(unusable(&outcome), (FORGED, "invalid_crl_signature".into()));
            }
        }
    }
}

/// CRL-068: a CRL whose signer is revoked is reported as such, a failure a
/// source's CRL can replace, and changes nothing beside a usable CRL. One
/// whose signer is unknown stays set aside.
#[test]
fn a_revoked_signer_is_reported_beside_what_the_crl_gets_without_one() {
    let named = || naming(Some(OTHER_KEY), AT - 10, false);
    let revoked = || {
        Err(AnotherKey::Refused {
            revoked: true,
            no_status: false,
        })
    };
    let (evidence, ..) = evidence_by(vec![(named(), revoked())]);
    assert_eq!(
        unusable(&evidence.outcome),
        (REPLACEABLE, "crl_signer_revoked".into())
    );
    let (evidence, ..) = evidence_by(vec![(named(), Err(AnotherKey::Unknown))]);
    assert!(matches!(evidence.outcome, Outcome::Missing(None)));
    let (evidence, ..) = evidence_by(vec![
        (naming(Some(&[3]), AT - 20, false), certified()),
        (named(), revoked()),
    ]);
    assert!(matches!(evidence.outcome, Outcome::Good(_)));
    // Where the issuer cannot disprove that the CRL is its own (CRL-042) it
    // is forged, which ranks above.
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    let bare = IssuerKey {
        key_id: None,
        ..key_named(&[1])
    };
    let refused = loading::RefusedCrls {
        bodies: &[],
        names: &Default::default(),
    };
    let mut keys = Signed {
        by: vec![revoked()],
        asked: vec![],
    };
    let position = Position::Signer { signed_at: None };
    let forged = evaluate_crls(&cert, position, &bare, &[named()], refused, AT, &mut keys);
    assert_eq!(
        unusable(&forged.unwrap().outcome),
        (FORGED, "invalid_crl_signature".into())
    );
}

/// `crl` with its one entry dated `date`, for reason `code`.
fn listed_for(crl: LoadedCrl, date: u64, code: u8) -> LoadedCrl {
    edited(&crl.bytes, |crl| {
        let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
        entry.revocation_date = at(date);
        entry.crl_entry_extensions = Some(vec![reason(code)]);
    })
}

/// TIME-015 and CRL-007: a listing of a timestamped signer in another
/// certified key's current CRL is read whatever its age beside a usable CRL of
/// the issuer's own key: one for keyCompromise keeps every listing counting,
/// also where the CRL spells the issuer's name otherwise, and one that states
/// no compromise is discounted with the others. In an expired one, which is
/// not read, it cannot be told, and keeps them counting, unless the CRL spells
/// the issuer's name otherwise and so is another CA's.
#[test]
fn an_older_listing_of_another_key_counts_for_a_timestamped_signer() {
    for respelled in [false, true] {
        for (code, revoked) in [(1, true), (4, false)] {
            let own = listed_for(naming(None, AT - 50, true), AT - 90, 4);
            let another = listed_for(naming(Some(OTHER_KEY), AT - 80, true), AT - 90, code);
            let another = edited(&another.bytes, |crl| {
                if respelled {
                    let issuer = &mut crl.tbs_cert_list.issuer;
                    *issuer = issuer.to_string().to_uppercase().parse().unwrap();
                }
            });
            let signed = vec![(own, Ok(())), (another, certified())];
            let (evidence, asked, _) = evidence_by_at(signed, Some(signer_at(AT - 95)), &[]);
            assert_eq!(asked.len(), 1);
            match evidence.outcome {
                Outcome::Revoked(_) => assert!(revoked, "{respelled} {code}"),
                Outcome::Good(0) => assert!(!revoked, "{respelled} {code}"),
                _ => panic!("{respelled} {code}"),
            }
        }
    }
    for (respelled, code) in [(false, 1), (false, 4), (true, 1), (true, 4)] {
        let own = listed_for(naming(None, AT - 50, true), AT - 90, 4);
        let expired = listed_for(naming(Some(OTHER_KEY), AT - 80, true), AT - 90, code);
        let expired = edited(&expired.bytes, |crl| {
            crl.tbs_cert_list.next_update = Some(at(AT - 1));
            if respelled {
                let issuer = &mut crl.tbs_cert_list.issuer;
                *issuer = issuer.to_string().to_uppercase().parse().unwrap();
            }
        });
        let signed = vec![(own, Ok(())), (expired, certified())];
        let (evidence, asked, _) = evidence_by_at(signed, Some(signer_at(AT - 95)), &[]);
        assert!(asked.is_empty());
        match evidence.outcome {
            Outcome::Revoked(_) => assert!(!respelled, "{code}"),
            Outcome::Good(0) => assert!(respelled, "{code}"),
            _ => panic!("{respelled} {code}"),
        }
    }
}

/// CRL-086 and CRL-007: the issuer's own CRL that lists the certificate only
/// with removeFromCRL releases it when no other usable CRL stands beside it,
/// another certified key's included, whatever that one's age and whether it
/// lists the certificate.
#[test]
fn a_crl_of_another_key_keeps_the_issuers_own_from_releasing() {
    let judged = |another: Option<LoadedCrl>| {
        let mut signed = vec![(listed_for(naming(None, AT - 50, true), AT - 90, 8), Ok(()))];
        signed.extend(another.map(|crl| (crl, certified())));
        let (evidence, asked, _) = evidence_by(signed);
        (evidence, asked.len())
    };
    let (alone, _) = judged(None);
    assert!(alone.released && matches!(alone.outcome, Outcome::Good(0)));
    for this_update in [AT - 80, AT - 10] {
        for lists in [false, true] {
            let (beside, _) = judged(Some(naming(Some(OTHER_KEY), this_update, lists)));
            assert!(!beside.released && matches!(beside.outcome, Outcome::Revoked(_)));
        }
    }
    // An expired one is not usable, and is not asked about.
    let expired = edited(&naming(Some(OTHER_KEY), AT - 80, false).bytes, |crl| {
        crl.tbs_cert_list.next_update = Some(at(AT - 1));
    });
    let (beside, asked) = judged(Some(expired));
    assert!(beside.released && asked == 0);
}

/// CRL-061 and CRL-007: a body that did not load may be the issuer's own CRL,
/// so a deciding CRL of another key supersedes none, however old, expired or
/// not yet valid; one of the issuer's own key supersedes an older one.
#[test]
fn a_crl_of_another_key_supersedes_no_refused_body() {
    let body = |crl: &LoadedCrl| RefusedCrl {
        issuer: crl.tbs.issuer.to_der().unwrap(),
        this_update: Some(AT - 500),
        next_update: Some(AT + 1000),
        blocks: None,
        joined: false,
    };
    for (key, by, good) in [(None, Ok(()), true), (Some(OTHER_KEY), certified(), false)] {
        let decides = naming(key, AT - 10, false);
        let bodies = [body(&decides)];
        let (evidence, ..) = evidence_by_at(vec![(decides, by)], None, &bodies);
        assert_eq!(matches!(evidence.outcome, Outcome::Good(0)), good);
        assert_eq!(matches!(evidence.outcome, Outcome::Missing(None)), !good);
    }
    for (this_update, next_update) in [(AT - 500, AT - 1), (AT + 5, AT + 1000)] {
        for (key, by, good) in [(None, Ok(()), true), (Some(OTHER_KEY), certified(), false)] {
            let decides = naming(key, AT - 600, false);
            let body = RefusedCrl {
                this_update: Some(this_update),
                next_update: Some(next_update),
                ..body(&decides)
            };
            let (evidence, ..) = evidence_by_at(vec![(decides, by)], None, &[body]);
            assert_eq!(matches!(evidence.outcome, Outcome::Good(0)), good);
        }
    }
    // Where it supersedes another key's CRL, a forged CRL beside is reported as
    // with no other CRL (CRL-018); where it supersedes the issuer's own, the
    // body is what is missing (CRL-061).
    for (key, by, forged) in [(None, Ok(()), false), (Some(OTHER_KEY), certified(), true)] {
        let decides = naming(key, AT - 600, false);
        let bodies = [body(&decides)];
        let beside = (naming(None, AT - 5, false), Err(AnotherKey::Unknown));
        let (evidence, ..) = evidence_by_at(vec![(decides, by), beside], None, &bodies);
        let Outcome::Missing(failure) = evidence.outcome else {
            panic!("the body supersedes the deciding CRL");
        };
        let code = failure.map(|(_, error)| error.code);
        assert_eq!(code, forged.then_some(ErrorCode::InvalidCrlSignature));
        assert_eq!(evidence.named.map(|named| named.index), forged.then_some(1));
    }
}

/// CRL-058 and CRL-007: of two equally new CRLs of another key, the one that
/// names it by issuer and serial number, and so by no key identifier, decides,
/// in either order and though its encoding is the larger.
#[test]
fn of_another_keys_equally_new_crls_one_without_a_key_identifier_decides() {
    let by_key = naming(Some(OTHER_KEY), AT - 10, false);
    let issuer = by_key.tbs.issuer.to_der().unwrap();
    let field = |tag: u8, value: &[u8]| [&[tag, value.len() as u8], value].concat();
    let named = [field(0xa1, &field(0xa4, &issuer)), field(0x82, &[0x7f; 20])].concat();
    let by_serial = edited(&by_key.bytes, |crl| {
        let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
        extensions.retain(|held| held.extn_id.to_string() != "2.5.29.35");
        extensions.push(crl_extension("2.5.29.35", false, &field(0x30, &named)));
    });
    assert!(by_key.order(&by_serial).is_lt());
    let expected = by_serial.bytes.clone();
    for flip in [false, true] {
        let mut signed = vec![
            (edited(&by_key.bytes, |_| {}), certified()),
            (edited(&by_serial.bytes, |_| {}), certified()),
        ];
        if flip {
            signed.reverse();
        }
        let (evidence, _, crls) = evidence_by(signed);
        assert!(matches!(evidence.outcome, Outcome::Good(i) if crls[i].bytes == expected));
    }
}

/// CRL-087: a delta CRL's removeFromCRL stops counting only beside a deciding
/// CRL of the issuer's own key, and only where it would count. Beside another
/// key's (CRL-007) it revokes, whatever its age, and one that is expired or
/// cannot be verified leaves the status unknown. One that is forged or cannot
/// be verified keeps TIME-015 from discounting another listing. The same CRL
/// without the entry does none of it.
#[test]
fn a_removal_by_a_delta_crl_still_blocks_where_no_crl_of_the_issuers_own_key_decides() {
    /// What the path issuer's key and the issuer's other keys say of each CRL.
    struct Checks(Vec<(Option<bool>, AnotherKey)>);
    impl CrlKeys for Checks {
        fn path_issuer(&mut self, index: usize, _: &LoadedCrl) -> SignatureCheck {
            Ok(self.0[index].0)
        }
        fn another(&mut self, index: usize, _: &LoadedCrl) -> AnotherKey {
            self.0[index].1.clone()
        }
        fn awaits_own(&self, _: &DecodedCertificate) -> bool {
            false
        }
    }
    let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
        "../../../../tests/fixtures/good-pe64.exe"
    )));
    let delta = |key: Option<&[u8]>, this_update: u64, listed: bool| {
        let crl = edited(&naming(key, this_update, listed).bytes, |crl| {
            let tbs = &mut crl.tbs_cert_list;
            let indicator = crl_extension("2.5.29.27", true, &[2, 1, 1]);
            tbs.crl_extensions.as_mut().unwrap().push(indicator);
            for entry in tbs.revoked_certificates.iter_mut().flatten() {
                entry.crl_entry_extensions = Some(vec![reason(8)]);
            }
        });
        assert_eq!(
            crate::trust::loaded_crl::lists_apart(&crl, &[2]),
            listed,
            "the entry is one that does not count"
        );
        crl
    };
    // The CRL is first, what its own key's check says of it, and the one
    // beside it: another key's that lists no one, or a listing of the issuer's
    // own after the signing time.
    let judged = |crl: LoadedCrl, check: Option<bool>, discounted: bool| {
        let refused = loading::RefusedCrls {
            bodies: &[],
            names: &Default::default(),
        };
        let (beside, by, signed_at) = if discounted {
            let listing = listed_for(naming(Some(&[1]), AT - 10, true), AT - 50, 4);
            let by = (Some(true), AnotherKey::Unknown);
            (listing, by, Some(signer_at(AT - 100)))
        } else {
            let by = (Some(false), certified().unwrap_err());
            (naming(Some(OTHER_KEY), AT - 10, false), by, None)
        };
        let keys = &mut Checks(vec![(check, AnotherKey::Unknown), by]);
        let position = Position::Signer { signed_at };
        let crls = [crl, beside];
        evaluate_crls(&cert, position, &key_named(&[1]), &crls, refused, AT, keys)
            .unwrap()
            .outcome
    };
    for age in [5, 500] {
        let of = |listed| judged(delta(None, AT - age, listed), Some(true), false);
        assert!(matches!(of(true), Outcome::Revoked(_)), "{age} seconds old");
        assert!(matches!(of(false), Outcome::Good(1)), "{age} seconds old");
    }
    let expired = |listed| {
        edited(&delta(None, AT - 5, listed).bytes, |crl| {
            crl.tbs_cert_list.next_update = Some(at(AT - 1));
        })
    };
    let third: Option<&[u8]> = Some(&[9]);
    let unknown = |crl: &dyn Fn(bool) -> LoadedCrl, check| {
        assert!(matches!(
            judged(crl(true), check, false),
            Outcome::Missing(_)
        ));
        assert!(matches!(judged(crl(false), check, false), Outcome::Good(1)));
    };
    unknown(&expired, Some(true));
    unknown(&|listed| delta(None, AT - 5, listed), None);
    unknown(&|listed| delta(third, AT - 5, listed), None);
    for (key, check) in [
        (None, Some(false)),
        (third, Some(false)),
        (None, None),
        (third, None),
    ] {
        let of = |listed| judged(delta(key, AT - 5, listed), check, true);
        assert!(matches!(of(true), Outcome::Revoked(_)), "{key:?} {check:?}");
        assert!(matches!(of(false), Outcome::Good(1)), "{key:?} {check:?}");
    }
}
