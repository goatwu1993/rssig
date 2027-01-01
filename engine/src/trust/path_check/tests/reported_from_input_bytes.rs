//! PATH-031, PATH-032: an accepted path's intermediate is reported from the
//! bytes of the embedded certificate the builder read it from, which it is
//! found by: the builder reads each embedded certificate as the file holds it.
use crate::trust::path_check::*;
use crate::trust::revocation::reports;
use crate::trust::*;
use ::der::Encode;

/// The two embedded certificates of `good-intermediate-explicit-false.exe`,
/// each written with `critical FALSE` on an extension, so each differs
/// from its re-encoding.
fn embedded() -> Vec<DecodedCertificate> {
    let pe = crate::parse::Pe::parse(include_bytes!(
        "../../../../../tests/fixtures/good-intermediate-explicit-false.exe"
    ))
    .unwrap();
    let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
    let certificates: Vec<_> = sd
        .certificate_choices()
        .iter()
        .map(|choice| DecodedCertificate::decode(choice.as_der()).unwrap())
        .collect();
    for certificate in &certificates {
        // The premise: the file's bytes are not the re-encoding.
        assert_ne!(certificate.der(), certificate.to_der().unwrap());
    }
    certificates
}

/// CRL-T109: the evidence of `evaluate_crls` hashes and holds the bytes
/// the certificate was decoded from, so the `certificate_sha256` of a
/// revocation result and the certificates of its lists are the path's, not
/// the re-encodings.
#[test]
fn revocation_evidence_holds_the_bytes_the_certificate_was_decoded_from() {
    let certificates = embedded();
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
    for certificate in &certificates {
        let reencoded = certificate.to_der().unwrap();
        let evidence = evaluate_crls(
            certificate,
            Position::Signer { signed_at: None },
            &issuer,
            &[],
            loading::RefusedCrls {
                bodies: &[],
                names: &Default::default(),
            },
            1_800_000_000,
            &mut |_: usize, _: &LoadedCrl| Ok(Some(true)),
        )
        .unwrap();
        let sha256 = |bytes: &[u8]| crate::domain::hex(&crate::crypto::Hash::Sha256.digest(bytes));
        assert_eq!(evidence.certificate.der(), certificate.der());
        assert_eq!(evidence.sha256, sha256(certificate.der()));
        assert_ne!(evidence.sha256, sha256(&reencoded));
        // A list's certificate is the one the file holds, with its bytes.
        let evidence = [&evidence];
        let listed = reports(&evidence, |outcome| {
            matches!(outcome, Outcome::Missing(None))
        });
        assert_eq!(listed.len(), 1);
        let object = listed[0].object();
        assert_eq!(object.sha256(), sha256(certificate.der()));
        assert_eq!(object.der(), certificate.der());
        assert_eq!(
            object.report().der_hex,
            Some(crate::domain::hex(certificate.der()))
        );
    }
}

fn path(intermediates: Vec<CertificateDer<'static>>) -> AcceptedPath {
    AcceptedPath {
        intermediates,
        anchor_roots: vec![0],
    }
}

fn held(certificate: &DecodedCertificate) -> CertificateDer<'static> {
    CertificateDer::from(certificate.der().to_vec())
}

fn store() -> TrustStore {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../../../../tests/fixtures/root.der"))
        .unwrap();
    store
}

#[test]
fn an_intermediate_is_found_by_the_bytes_the_builder_read_and_reported_from_them() {
    let certificates = embedded();
    let found = embedded_certificate(&certificates, certificates[1].der()).unwrap();
    assert_eq!(found.der(), certificates[1].der());
    let listed = TrustStore::path_certificates(
        &certificates[0],
        &path(vec![held(&certificates[1])]),
        &certificates,
        &TrustCache::default().roots(&store().roots),
    )
    .unwrap();
    let chain: Vec<_> = listed
        .iter()
        .map(crate::x509::Certificate::report)
        .collect();
    let named: Vec<_> = listed.iter().map(crate::x509::Certificate::named).collect();
    // The names are the reports' own, in the chain's order (CLI-T021).
    let reported: Vec<_> = chain
        .iter()
        .map(|report| {
            (
                Some(report.subject.display.as_str()),
                report.sha256.as_str(),
            )
        })
        .collect();
    let names: Vec<_> = named
        .iter()
        .map(|name| (name.subject.as_deref(), name.sha256.as_str()))
        .collect();
    assert_eq!(names, reported);
    assert_eq!(chain.len(), 3);
    assert_eq!(listed[0].der(), certificates[0].der());
    assert_eq!(listed[1].der(), certificates[1].der());
    assert_eq!(
        chain[0].der_hex,
        Some(crate::domain::hex(certificates[0].der()))
    );
    assert_eq!(
        chain[1].der_hex,
        Some(crate::domain::hex(certificates[1].der()))
    );
    assert_eq!(
        chain[1].sha256,
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(certificates[1].der()))
    );
    // The configured root, as configured.
    assert_eq!(
        chain[2].der_hex,
        Some(crate::domain::hex(include_bytes!(
            "../../../../../tests/fixtures/root.der"
        )))
    );
}

/// PATH-T054: a candidate whose anchor stands for no configured root
/// fails PATH-007's rule for a signer without an extKeyUsage, as
/// `anchor_key` fails it, so no such path is accepted with no root read.
#[test]
fn an_anchor_without_roots_fails_the_eku_free_rule() {
    let certificates = embedded();
    let budget = Budget::default();
    let evaluator = PathEvaluator {
        signer: &certificates[0],
        embedded: &certificates,
        eku_free: true,
        roots_with_eku: &[],
        anchor_certificates: &[],
        anchor_crl_sign: &[],
        crls: &[],
        crl_signers: CrlSigners::new(&[], Builder::candidates(&[], &budget.trust), &[]),
        refused: loading::RefusedCrls {
            bodies: &[],
            names: &Default::default(),
        },
        now: 1_800_000_000,
        revocation: false,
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
    let path = CandidatePath {
        intermediates: Vec::new(),
        anchor_roots: Vec::new(),
    };
    assert_eq!(
        evaluator.check_eku_free(&path, core::slice::from_ref(&certificates[0])),
        Err(PathRejection::AnchorWithoutRoot)
    );
}

/// The certificates of a candidate path, which the rejections that name
/// one report (a CA issued after the signing time, a CA expired at a
/// fractional signing time), are the embedded ones with their bytes.
#[test]
fn a_candidate_paths_certificates_keep_the_bytes_they_were_decoded_from() {
    let certificates = embedded();
    let budget = Budget::default();
    let evaluator = PathEvaluator {
        signer: &certificates[0],
        embedded: &certificates,
        eku_free: false,
        roots_with_eku: &[],
        anchor_certificates: &[],
        anchor_crl_sign: &[],
        crls: &[],
        crl_signers: CrlSigners::new(&[], Builder::candidates(&[], &budget.trust), &[]),
        refused: loading::RefusedCrls {
            bodies: &[],
            names: &Default::default(),
        },
        now: 1_800_000_000,
        revocation: false,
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
    let path = evaluator
        .path_certificates(
            &certificates[0],
            &CandidatePath {
                intermediates: vec![held(&certificates[1])],
                anchor_roots: vec![0],
            },
        )
        .unwrap();
    assert_eq!(path.len(), 2);
    assert_eq!(path[0].der(), certificates[0].der());
    assert_eq!(path[1].der(), certificates[1].der());
    // An intermediate no embedded certificate stands for is unreadable.
    assert!(matches!(
        evaluator.path_certificates(
            &certificates[0],
            &CandidatePath {
                intermediates: vec![CertificateDer::from(vec![0x30, 0x00])],
                anchor_roots: vec![0],
            }
        ),
        Err(PathRejection::Unreadable)
    ));
}

/// A path whose intermediate is no embedded certificate fails closed
/// rather than reporting a certificate no input holds.
#[test]
fn an_intermediate_that_is_not_embedded_fails_the_chain_report() {
    let certificates = embedded();
    let foreign = CertificateDer::from(
        include_bytes!("../../../../../tests/fixtures/path-issuer.der").to_vec(),
    );
    assert!(embedded_certificate(&certificates, foreign.as_ref()).is_none());
    let error = TrustStore::path_certificates(
        &certificates[0],
        &path(vec![foreign]),
        &certificates,
        &TrustCache::default().roots(&store().roots),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("is not an embedded certificate"),
        "{error:#}"
    );
}

/// The re-encoding of an embedded certificate is not the certificate the
/// builder read: it was given the bytes the file holds (PATH-032), so a
/// path never names an intermediate by its re-encoding, and one that does
/// is no embedded certificate.
#[test]
fn the_re_encoding_of_an_embedded_certificate_is_not_the_one_the_builder_read() {
    let certificates = embedded();
    let reencoded = certificates[1].to_der().unwrap();
    assert!(embedded_certificate(&certificates, &reencoded).is_none());
}

/// Copies that re-encode alike (the same certificate and signature, written
/// two ways) are one candidate, the first in file order; a copy with
/// another signature is another certificate and a candidate of its own
/// (PATH-032, PATH-009).
#[test]
fn of_copies_that_re_encode_alike_only_the_first_is_a_candidate() {
    let certificates = embedded();
    let canonical = DecodedCertificate::decode(&certificates[1].to_der().unwrap()).unwrap();
    for copies in [
        [certificates[1].clone(), canonical.clone()],
        [canonical.clone(), certificates[1].clone()],
    ] {
        let candidates = builder_candidates(&copies).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].der(), copies[0].der());
    }
    // The same intermediate with the signature its issuer made over the
    // canonical bytes is another certificate.
    let pe = crate::parse::Pe::parse(include_bytes!(
        "../../../../../tests/fixtures/bad-explicit-false-intermediate.exe"
    ))
    .unwrap();
    let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
    let other = DecodedCertificate::decode(sd.certificate_choices()[1].as_der()).unwrap();
    assert_ne!(other.der(), certificates[1].der());
    let two = [certificates[1].clone(), other.clone()];
    let candidates = builder_candidates(&two).unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[1].der(), other.der());
    // Byte-identical copies are one.
    assert_eq!(
        builder_candidates(&[other.clone(), other]).unwrap().len(),
        1
    );
}
