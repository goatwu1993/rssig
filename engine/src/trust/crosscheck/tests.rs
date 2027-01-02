//! The revocation cross-check on paths built here (CRL-T100): each test
//! hands `confirm` a path, the CRLs rssig chose for it and rssig's verdict,
//! some of them wrong on purpose, and checks whether the cross-check
//! panics.
use super::*;
use crate::trust::issuer_key::issuer_identity;
use crate::trust::loading::RefusedCrl;
use crate::x509_model::tests::{CertificateBuilder, Profile};
use crate::x509_model::{
    Certificate, CertificateList, Extension, Name, RevokedCert, SubjectPublicKeyInfo, TbsCertList,
};
use ::der::asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString};
use ::der::{Decode, Encode};
use alloc::{string::String, vec, vec::Vec};
use core::str::FromStr;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use x509_cert::{Version, serial_number::SerialNumber, time::Time, time::Validity};

std::thread_local! {
    /// For each discount [`confirm_discount`] proved on this thread, the time
    /// it judged the CRLs at and how many refused bodies it was handed.
    static DISCOUNTS: core::cell::Cell<Vec<(u64, usize)>> =
        const { core::cell::Cell::new(Vec::new()) };
}

pub(super) fn note_discount(now: u64, refused: usize) {
    let mut discounts = DISCOUNTS.take();
    discounts.push((now, refused));
    DISCOUNTS.set(discounts);
}

const NOW: u64 = 1_800_000_000;
/// webpki's code-signing usage, which the signers here carry.
const CODE_SIGNING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 3];

fn at(seconds: u64) -> Time {
    Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap())
}

/// The public test-only P-256 key `[byte; 32]`.
fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
}

fn name(value: &str) -> Name {
    Name::from_str(&alloc::format!("CN=CRL-T100 {value}")).unwrap()
}

/// A certificate for `subject`'s key `subject_key`, issued by `issuer`'s key
/// `issuer_key`: a root when the two keys are one and `ca`, else a CA or a
/// code-signing signer.
fn certificate(
    subject: &str,
    serial: u32,
    subject_key: &SigningKey,
    issuer: &str,
    issuer_key: &SigningKey,
    ca: bool,
) -> CertificateDer<'static> {
    let profile = match (ca, subject_key == issuer_key && subject == issuer) {
        (true, true) => Profile::Root,
        (true, false) => Profile::SubCA {
            issuer: name(issuer),
            path_len_constraint: None,
        },
        (false, _) => Profile::Leaf {
            issuer: name(issuer),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
    };
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity {
            not_before: at(NOW - 10_000),
            not_after: at(NOW + 10_000),
        },
        name(subject),
        SubjectPublicKeyInfo::from_key(*subject_key.verifying_key()).unwrap(),
        issuer_key,
    )
    .unwrap();
    if !ca {
        builder
            .add_extension(&x509_cert::ext::pkix::ExtendedKeyUsage(vec![
                ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
            ]))
            .unwrap();
    }
    let certificate: Certificate = builder.build::<DerSignature>().unwrap();
    CertificateDer::from(certificate.to_der().unwrap())
}

/// What a CRL built here holds besides its issuer.
#[derive(Default)]
struct Crl {
    next_update: bool,
    revoked: Vec<u32>,
    /// Serials listed only with reasonCode removeFromCRL.
    released: Vec<u32>,
    /// Serials listed only with reasonCode superseded, at `NOW - 200`
    /// (TIME-015).
    superseded: Vec<u32>,
    /// Serials listed only with reasonCode unspecified, at `NOW - 200`
    /// (TIME-017).
    unspecified: Vec<u32>,
    /// The thisUpdate in place of `NOW - 100`.
    issued: Option<u64>,
    /// The nextUpdate in place of `NOW + 1_000`.
    expires: Option<u64>,
    /// Whether the cRLNumber is critical, which makes the CRL unusable
    /// (CRL-052).
    critical_number: bool,
    /// Whether it is a delta CRL.
    delta: bool,
    /// An authorityKeyIdentifier value in place of none.
    authority_key: Option<Vec<u8>>,
    /// Whether the signature algorithm is one rssig cannot verify
    /// (ecdsa-with-SHA224).
    unverifiable: bool,
    /// Whether the signature algorithm has NULL parameters, which rssig does
    /// not accept though the signature is good.
    null_parameters: bool,
    user_only: bool,
    /// An issuingDistributionPoint value in place of none (CRL-010).
    scope: Option<Vec<u8>>,
}

/// A CRL of `issuer`, signed with `key`, current at [`NOW`] when it has a
/// nextUpdate.
fn crl(issuer: &str, key: &SigningKey, content: Crl) -> LoadedCrl {
    let tlv = |tag: u8, body: &[u8]| {
        let mut out = vec![tag, u8::try_from(body.len()).unwrap()];
        out.extend_from_slice(body);
        out
    };
    // webpki requires crlExtensions: a cRLNumber.
    let mut extensions = vec![Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.20").into(),
        critical: content.critical_number,
        extn_value: OctetString::new([2, 1, 1]).unwrap(),
    }];
    if content.delta {
        extensions.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.27").into(),
            critical: true,
            extn_value: OctetString::new([2, 1, 1]).unwrap(),
        });
    }
    if let Some(value) = content.authority_key {
        extensions.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.35").into(),
            critical: false,
            extn_value: OctetString::new(value).unwrap(),
        });
    }
    if content.user_only {
        // An issuingDistributionPoint with a fullName URI and
        // onlyContainsUserCerts, which webpki reads, and whose scope leaves
        // out a CA.
        let uri = tlv(0x86, b"http://crl.invalid/user.crl");
        let point = tlv(0xa0, &tlv(0xa0, &uri));
        let value = tlv(0x30, &[point, vec![0x81, 1, 0xff]].concat());
        extensions.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.28").into(),
            critical: true,
            extn_value: OctetString::new(value).unwrap(),
        });
    }
    if let Some(value) = content.scope {
        extensions.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.28").into(),
            critical: true,
            extn_value: OctetString::new(value).unwrap(),
        });
    }
    let listed = [
        (content.revoked, None),
        (content.released, Some(8)),
        (content.superseded, Some(4)),
        (content.unspecified, Some(0)),
    ];
    let revoked: Vec<RevokedCert> = listed
        .into_iter()
        .flat_map(|(serials, reason)| serials.into_iter().map(move |serial| (serial, reason)))
        .map(|(serial, reason)| RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
            revocation_date: at(NOW - 200),
            crl_entry_extensions: reason.map(|reason| {
                vec![Extension {
                    extn_id: ObjectIdentifier::new_unwrap("2.5.29.21").into(),
                    critical: false,
                    extn_value: OctetString::new([0x0a, 1, reason]).unwrap(),
                }]
            }),
        })
        .collect();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: crate::x509_model::AlgorithmIdentifier {
            oid: ObjectIdentifier::new_unwrap(if content.unverifiable {
                "1.2.840.10045.4.3.1"
            } else {
                "1.2.840.10045.4.3.2"
            })
            .into(),
            parameters: content.null_parameters.then(::der::Any::null),
        },
        issuer: name(issuer),
        this_update: at(content.issued.unwrap_or(NOW - 100)),
        next_update: content
            .next_update
            .then(|| at(content.expires.unwrap_or(NOW + 1_000))),
        revoked_certificates: (!revoked.is_empty()).then_some(revoked),
        crl_extensions: Some(extensions),
    };
    let signature: Signature = key.sign(&tbs.to_der().unwrap());
    let der = CertificateList {
        signature_algorithm: tbs.signature.clone(),
        tbs_cert_list: tbs,
        signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap();
    LoadedCrl::load(&der).unwrap()
}

/// A path, its CRLs, and the CRL rssig chose for each certificate.
struct Case {
    signer: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    root: CertificateDer<'static>,
    crls: Vec<LoadedCrl>,
    /// The index of each certificate's chosen CRL, the signer's first.
    chosen: Vec<usize>,
    /// Whether each chosen CRL names its issuer's key.
    names_issuer: bool,
    /// The CRLs recorded as signed by another certified key, with it
    /// (CRL-007).
    by_another_key: Vec<(usize, Vec<u8>)>,
    /// The key recorded as the issuer's for the last certificate, in place of
    /// its issuer's own, to give rssig's data a pair webpki cannot confirm.
    last_issuer_spki: Option<Vec<u8>>,
    /// The signing time of a timestamped signer (TIME-015).
    signed_at: Option<u64>,
    /// Whether the signer is a TSA and `signed_at` its token's time
    /// (TIME-017).
    tsa: bool,
    /// Bodies a source returned that did not load (CRL-061).
    refused: Vec<RefusedCrl>,
    /// Configured roots the anchor stands for beside `root`.
    other_roots: Vec<CertificateDer<'static>>,
}

impl Case {
    /// The cross-check's panic message, if it panics, with rssig's verdict
    /// on the path `rejects`.
    fn confirm(&self, rejects: bool) -> Option<String> {
        let path = AcceptedPath {
            intermediates: self.intermediates.clone(),
            anchor_roots: (0..=self.other_roots.len()).collect(),
        };
        let certificates: Vec<&CertificateDer<'_>> = core::iter::once(&self.signer)
            .chain(&self.intermediates)
            .collect();
        let chosen: Vec<ChosenCrl> = self
            .chosen
            .iter()
            .enumerate()
            .map(|(position, &index)| {
                let issuer = certificates
                    .get(position + 1)
                    .copied()
                    .unwrap_or(&self.root);
                let issuer = Certificate::from_der(issuer).unwrap();
                let certificate = Certificate::from_der(certificates[position]).unwrap();
                ChosenCrl {
                    index,
                    by_another: self.by_another_key.iter().any(|(by, _)| *by == index),
                    names_issuer: self.names_issuer,
                    by_another_key: self
                        .by_another_key
                        .iter()
                        .map(|(by, key)| (*by, key.clone().into()))
                        .collect(),
                    issuer_spki: match (&self.last_issuer_spki, position + 1 == self.chosen.len()) {
                        (Some(spki), true) => spki.clone().into(),
                        _ => issuer
                            .tbs_certificate
                            .subject_public_key_info
                            .to_der()
                            .unwrap()
                            .into(),
                    },
                    issuer_name: super::super::CanonicalName::new(
                        certificate.tbs_certificate.issuer.to_der().unwrap(),
                    ),
                }
            })
            .collect();
        let roots = [&[self.root.clone()][..], &self.other_roots].concat();
        let claimed = Default::default();
        std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            confirm(
                &self.signer,
                &path,
                &roots,
                NOW,
                self.signed_at.map(|at| SignedAt { at, tsa: self.tsa }),
                CODE_SIGNING,
                &chosen,
                &self.crls,
                RefusedCrls {
                    bodies: &self.refused,
                    names: &claimed,
                },
                NOW,
                rejects,
            )
        }))
        .err()
        .map(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_else(|| String::from("a panic without a message"))
        })
    }
}

/// root (key 1) → CA (key 2) → signer (key 3), with a CRL for the signer
/// (by the CA) and one for the CA (by the root).
fn chain(signer_crl: Crl, ca_crl: Crl) -> Case {
    Case {
        signer: certificate("signer", 30, &key(3), "CA", &key(2), false),
        intermediates: vec![certificate("CA", 20, &key(2), "root", &key(1), true)],
        root: certificate("root", 10, &key(1), "root", &key(1), true),
        crls: vec![crl("CA", &key(2), signer_crl), crl("root", &key(1), ca_crl)],
        chosen: vec![0, 1],
        names_issuer: false,
        by_another_key: Vec::new(),
        last_issuer_spki: None,
        signed_at: None,
        tsa: false,
        refused: Vec::new(),
        other_roots: Vec::new(),
    }
}

/// A self-issued key rollover: the old root X (key 1) certifies the new key
/// X (key 2), which issues the signer (key 3). The signer's CRL is the new
/// key's, the new key's certificate's the old key's, each naming its key.
fn rollover(signer_crl: Crl, new_key_crl: Crl) -> Case {
    Case {
        signer: certificate("signer", 30, &key(3), "X", &key(2), false),
        intermediates: vec![certificate("X", 20, &key(2), "X", &key(1), true)],
        root: certificate("X", 10, &key(1), "X", &key(1), true),
        crls: vec![
            crl("X", &key(2), signer_crl),
            crl("X", &key(1), new_key_crl),
        ],
        chosen: vec![0, 1],
        names_issuer: true,
        by_another_key: Vec::new(),
        last_issuer_spki: None,
        signed_at: None,
        tsa: false,
        refused: Vec::new(),
        other_roots: Vec::new(),
    }
}

/// `certificate` with a cRLDistributionPoints extension of value `points`
/// added, signed again by `issuer_key`.
fn with_points(
    certificate: &CertificateDer<'_>,
    points: Vec<u8>,
    issuer_key: &SigningKey,
) -> CertificateDer<'static> {
    with_extension(certificate, "2.5.29.31", points, issuer_key)
}

/// `certificate` with the extension `oid` of value `value` added, signed
/// again by `issuer_key`.
fn with_extension(
    certificate: &CertificateDer<'_>,
    oid: &str,
    value: Vec<u8>,
    issuer_key: &SigningKey,
) -> CertificateDer<'static> {
    let mut certificate = Certificate::from_der(certificate).unwrap();
    let tbs = &mut certificate.tbs_certificate;
    tbs.extensions.get_or_insert_with(Vec::new).push(Extension {
        extn_id: ObjectIdentifier::new_unwrap(oid).into(),
        critical: false,
        extn_value: OctetString::new(value).unwrap(),
    });
    let signature: Signature = issuer_key.sign(&tbs.to_der().unwrap());
    certificate.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    CertificateDer::from(certificate.to_der().unwrap())
}

/// A DER TLV.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = ::der::Length::try_from(body.len())
        .unwrap()
        .to_der()
        .unwrap();
    [&[tag][..], &length, body].concat()
}

/// The chain with a signer that lists one point named by the directoryName
/// `CN=CRL-T100 point`, and a signer CRL scoped to that name: a partition
/// rssig matches as RFC 5280 does and webpki, which compares URIs only, does
/// not (CRL-010).
fn directory_scoped(revoked: Vec<u32>) -> Case {
    let directory = tlv(0xa4, &name("point").to_der().unwrap());
    let point = tlv(0xa0, &tlv(0xa0, &directory));
    let mut case = chain(current(), current());
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x30, &point)), &key(2));
    case.crls[0] = crl(
        "CA",
        &key(2),
        Crl {
            revoked,
            scope: Some(tlv(0x30, &point)),
            ..current()
        },
    );
    case
}

fn current() -> Crl {
    Crl {
        next_update: true,
        ..Crl::default()
    }
}

/// Reproduction (a): the signer's CRL lacks nextUpdate, and rssig clears the
/// CA with a CRL whose scope leaves CAs out (onlyContainsUserCerts). webpki
/// finds no CRL for the CA, so it must deny the CA an unknown status; before
/// CRL-T100 the CRL without nextUpdate made the whole path lenient, and
/// webpki let the CA through.
#[test]
fn a_ca_rssig_clears_with_a_crl_out_of_scope_is_caught_beside_a_crl_without_next_update() {
    let case = chain(
        Crl::default(),
        Crl {
            user_only: true,
            ..current()
        },
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("UnknownRevocationStatus"), "{message}");
    // The same with a current CRL for the signer, which was caught before.
    let case = chain(
        current(),
        Crl {
            user_only: true,
            ..current()
        },
    );
    assert!(case.confirm(false).is_some());
}

/// Reproduction (b): on a key rollover whose signer's CRL lacks nextUpdate,
/// the new key's certificate is revoked by the old key's CRL and rssig,
/// wrongly, clears it. Before CRL-T100 webpki was given the signer's CRL
/// alone on a rollover, so the path was skipped.
#[test]
fn a_revoked_new_key_on_a_rollover_whose_signer_crl_lacks_next_update_is_caught() {
    let case = rollover(
        Crl::default(),
        Crl {
            revoked: vec![20],
            ..current()
        },
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("CertRevoked"), "{message}");
}

/// Reproduction (c): an issuer X (key 1) re-certified under its own name
/// and key, which issued the signer. rssig clears the signer with X's CRL
/// without nextUpdate, and the re-certified X with an older CRL of X that
/// lists the signer. Before CRL-T100 webpki, matching by issuer name, judged
/// the signer with that older CRL, and the cross-check reported a
/// disagreement that is not one. Now webpki is handed a CRL only for the
/// certificates it judges.
#[test]
fn a_certificate_whose_crl_lacks_next_update_is_not_judged_with_another_crl_of_its_issuer() {
    let case = Case {
        signer: certificate("signer", 30, &key(3), "X", &key(1), false),
        intermediates: vec![certificate("X", 20, &key(1), "X", &key(1), true)],
        root: certificate("X", 10, &key(1), "X", &key(1), true),
        crls: vec![
            crl("X", &key(1), Crl::default()),
            crl(
                "X",
                &key(1),
                Crl {
                    revoked: vec![30],
                    ..current()
                },
            ),
        ],
        chosen: vec![0, 1],
        names_issuer: false,
        by_another_key: Vec::new(),
        last_issuer_spki: None,
        signed_at: None,
        tsa: false,
        refused: Vec::new(),
        other_roots: Vec::new(),
    };
    assert_eq!(case.confirm(false), None);
}

/// The counts of what `case.confirm(rejects)` compared, which must not
/// panic.
#[cfg(feature = "std")]
fn counted(case: &Case, rejects: bool) -> crate::RevocationCrosscheckCounts {
    let before = thread_counts().to_array();
    assert_eq!(case.confirm(rejects), None);
    let after = thread_counts().to_array();
    let mut delta = [0; crate::RevocationCrosscheckCounts::FIELDS];
    for ((delta, after), before) in delta.iter_mut().zip(after).zip(before) {
        *delta = after - before;
    }
    crate::RevocationCrosscheckCounts::from_array(delta)
}

#[cfg(feature = "std")]
#[test]
fn every_certificate_with_a_current_crl_is_confirmed() {
    let counts = counted(&chain(current(), current()), false);
    assert_eq!(
        counts,
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 2,
            ..Default::default()
        }
    );
}

/// PATH-027: webpki cannot read a certificate with a critical policy
/// extension, so its path is counted apart and not as compared.
#[cfg(feature = "std")]
#[test]
fn a_path_webpki_cannot_read_is_counted_apart() {
    let mut case = chain(current(), current());
    let policies = tlv(0x30, &tlv(0x30, &tlv(0x06, &[0x2a, 0x03])));
    let signer = with_extension(&case.signer, "2.5.29.32", policies, &key(2));
    let mut signer = Certificate::from_der(&signer).unwrap();
    let extensions = signer.tbs_certificate.extensions.as_mut().unwrap();
    extensions.last_mut().unwrap().critical = true;
    case.signer = CertificateDer::from(signer.to_der().unwrap());
    assert_eq!(
        counted(&case, false),
        crate::RevocationCrosscheckCounts {
            unreadable_paths: 1,
            ..Default::default()
        }
    );
}

#[cfg(feature = "std")]
#[test]
fn a_crl_without_next_update_is_a_predicted_difference_and_the_rest_is_confirmed() {
    for (signer, ca) in [(Crl::default(), current()), (current(), Crl::default())] {
        let counts = counted(&chain(signer, ca), false);
        assert_eq!(
            counts,
            crate::RevocationCrosscheckCounts {
                paths: 1,
                confirmed: 1,
                without_next_update: 1,
                ..Default::default()
            }
        );
    }
}

/// A revoked signer that rssig clears is caught above a CA whose CRL lacks
/// nextUpdate: the run below a predicted difference is checked too.
#[test]
fn a_revoked_signer_below_a_crl_without_next_update_is_caught() {
    let case = chain(
        Crl {
            revoked: vec![30],
            ..current()
        },
        Crl::default(),
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("CertRevoked"), "{message}");
}

/// Each certificate of a rollover is judged by its own key's CRL, the new
/// key's certificate included, which webpki was not asked about before.
#[cfg(feature = "std")]
#[test]
fn each_certificate_of_a_key_rollover_is_confirmed_with_its_own_crl() {
    let counts = counted(&rollover(current(), current()), false);
    assert_eq!((counts.confirmed, counts.paths), (2, 1));
    let case = rollover(
        current(),
        Crl {
            revoked: vec![20],
            ..current()
        },
    );
    assert!(case.confirm(false).unwrap().contains("CertRevoked"));
}

/// rssig rejects a rollover whose CRLs do not name their keys
/// (`ambiguous_issuer_keys`); webpki, matching by name alone, confirms it.
/// A rejection webpki does not confirm panics.
#[test]
fn a_rejection_for_ambiguous_issuer_keys_is_confirmed_and_a_wrong_one_is_caught() {
    let mut case = rollover(current(), current());
    case.names_issuer = false;
    assert_eq!(case.confirm(true), None);
    let message = chain(current(), current())
        .confirm(true)
        .expect("the path is not ambiguous");
    assert!(message.contains("do not leave"), "{message}");
}

/// A CRL whose signature does not verify under its issuer's key is caught,
/// though webpki is stopped below the run by a failed signature check too.
#[test]
fn a_chosen_crl_signed_by_another_key_is_caught() {
    let mut case = chain(current(), current());
    case.crls[1] = crl("root", &key(9), current());
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(
        message.contains("InvalidCrlSignatureForPublicKey"),
        "{message}"
    );
}

/// A certificate of a run whose own signature webpki refuses is caught,
/// though webpki is meant to stop at a signature below the run.
#[test]
fn a_certificate_signed_by_another_key_is_caught_above_the_stop() {
    let mut case = chain(Crl::default(), current());
    assert_eq!(case.confirm(false), None);
    case.intermediates[0] = certificate("CA", 20, &key(2), "root", &key(9), true);
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(
        message.contains("Failed(InvalidSignatureForPublicKey)"),
        "{message}"
    );
}

/// PATH-022: webpki's failure of a name is predicted only where rssig's own
/// rules pass the names, so a path rssig wrongly accepted is caught, an
/// rfc822Name within its constraint beside the name or not.
#[test]
fn a_name_outside_its_constraint_is_not_predicted() {
    let dns = tlv(0x82, b"evil.org");
    let uri = tlv(0x86, b"https://a.example.com/");
    let email = tlv(0x81, b"a@example.com");
    let of_email = tlv(0x81, b"example.com");
    let of_dns = tlv(0x82, b"example.com");
    for (names, bases) in [
        (vec![&dns], vec![of_dns.clone()]),
        (vec![&dns, &email], vec![of_dns, of_email.clone()]),
        (
            vec![&uri, &email],
            vec![tlv(0x86, b"example.com"), of_email],
        ),
        (vec![&email], vec![tlv(0x81, b"example.org")]),
    ] {
        let mut case = chain(current(), current());
        let names = tlv(
            0x30,
            &names.into_iter().flatten().copied().collect::<Vec<_>>(),
        );
        case.signer = with_extension(&case.signer, "2.5.29.17", names, &key(2));
        let subtrees: Vec<_> = bases.iter().flat_map(|base| tlv(0x30, base)).collect();
        let value = tlv(0x30, &tlv(0xa0, &subtrees));
        case.root = with_extension(&case.root, "2.5.29.30", value, &key(1));
        let message = case.confirm(false).expect("the cross-check catches it");
        assert!(
            message.contains("webpki Failed(NameConstraintViolation)"),
            "{message}"
        );
    }
}

/// The runs split where two certificates of one issuer name have different
/// chosen CRLs, and around a predicted difference.
#[test]
fn runs_split_at_a_predicted_difference_and_at_two_crls_of_one_issuer_name() {
    let case = rollover(current(), current());
    let ders: Vec<&CertificateDer<'_>> = core::iter::once(&case.signer)
        .chain(&case.intermediates)
        .collect();
    let certificates: Vec<PathCertificate<'_>> =
        ders.into_iter().map(PathCertificate::read).collect();
    let chosen = |indices: [usize; 2]| -> Vec<ChosenCrl> {
        indices
            .iter()
            .map(|&index| ChosenCrl {
                index,
                by_another: false,
                names_issuer: true,
                by_another_key: Vec::new(),
                issuer_spki: Vec::new().into(),
                issuer_name: super::super::CanonicalName::new(Vec::new()),
            })
            .collect()
    };
    let run = |low, high, difference| Run {
        low,
        high,
        difference,
    };
    assert_eq!(
        runs(&certificates, &chosen([0, 1]), &[None, None]),
        [run(0, 0, None), run(1, 1, None)]
    );
    assert_eq!(
        runs(&certificates, &chosen([0, 0]), &[None, None]),
        [run(0, 1, None)]
    );
    let without = Some(PredictedDifference::WithoutNextUpdate);
    assert_eq!(
        runs(&certificates, &chosen([0, 0]), &[without, None]),
        [run(0, 0, without), run(1, 1, None)]
    );
}

/// An ambiguous rollover (CRLs that do not name their keys) that rssig
/// accepts wrongly is caught from the CRL data: `rejects` is not trusted.
#[test]
fn an_ambiguous_rollover_rssig_accepts_is_caught_from_the_crl_data() {
    let mut case = rollover(current(), current());
    case.names_issuer = false;
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("leave issuers of one name"), "{message}");
    // And one that rssig rejects without the data saying so.
    let message = rollover(current(), current())
        .confirm(true)
        .expect("the cross-check catches it");
    assert!(message.contains("rssig rejects"), "{message}");
}

/// The rest of a path whose signer a removeFromCRL listing releases is
/// checked strictly (TEST-T033): a revoked CA beside the released signer is
/// caught.
#[test]
fn the_rest_of_a_path_with_a_released_signer_is_still_checked() {
    let released = Crl {
        released: vec![30],
        ..current()
    };
    let revoked_ca = Crl {
        revoked: vec![20],
        ..current()
    };
    let case = chain(released, revoked_ca);
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("CertRevoked"), "{message}");
    // The same path with a clear CA is confirmed, the signer as predicted.
    let released = Crl {
        released: vec![30],
        ..current()
    };
    assert_eq!(chain(released, current()).confirm(false), None);
}

/// A CRL of the issuer's encoding that lists the certificate is not a
/// clearing, whatever webpki reports for the missing CRL.
#[test]
fn a_certificate_a_crl_of_its_issuers_encoding_lists_as_revoked_is_caught() {
    let mut case = chain(current(), current());
    case.crls[0] = crl(
        "CA",
        &key(2),
        Crl {
            revoked: vec![30],
            ..current()
        },
    );
    // Re-encode the CRL's issuer as a PrintableString: the same name under
    // CRL-041's comparison, other bytes for webpki.
    case.crls[0] = reissued_printable(&case.crls[0], &key(2));
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("lists as revoked"), "{message}");
}

/// `crl` with its issuer's commonName re-encoded as a PrintableString and
/// signed again.
fn reissued_printable(crl: &LoadedCrl, key: &SigningKey) -> LoadedCrl {
    let mut list = CertificateList::from_der(&crl.bytes).unwrap();
    let mut der = list.tbs_cert_list.issuer.to_der().unwrap();
    let at = der
        .windows(1)
        .position(|window| window[0] == 0x0c)
        .expect("a UTF8String commonName");
    der[at] = 0x13;
    list.tbs_cert_list.issuer = Name::from_der(&der).unwrap();
    let signature: Signature = key.sign(&list.tbs_cert_list.to_der().unwrap());
    list.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    LoadedCrl::load(&list.to_der().unwrap()).unwrap()
}

/// A CRL without nextUpdate that lists the certificate rssig clears is
/// caught from the CRL itself, though webpki is handed none.
#[test]
fn a_certificate_a_crl_without_next_update_lists_as_revoked_is_caught() {
    let case = chain(
        Crl {
            revoked: vec![30],
            ..Crl::default()
        },
        current(),
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("lists as revoked"), "{message}");
}

/// rssig rejects an ambiguous rollover by rule; where webpki cannot pair the
/// CRLs it shows no failure, and the path is counted as unconfirmed, not
/// panicked on: a scoped CRL, a releasing listing, a CRL without nextUpdate.
#[cfg(feature = "std")]
#[test]
fn an_ambiguous_rollover_webpki_cannot_pair_is_counted_unconfirmed() {
    let ambiguous = |signer: Crl, new_key: Crl| {
        let mut case = rollover(signer, new_key);
        case.names_issuer = false;
        counted(&case, true)
    };
    for counts in [
        // A scoped CRL, whose point the signer lists (CRL-T136).
        {
            let mut case = rollover(partition(&uri("mine.crl"), &[]), current());
            case.names_issuer = false;
            case.signer = with_points(&case.signer, point_named(&uri("mine.crl")), &key(2));
            counted(&case, true)
        },
        ambiguous(
            Crl {
                released: vec![30],
                ..current()
            },
            current(),
        ),
        ambiguous(Crl::default(), current()),
    ] {
        assert_eq!((counts.paths, counts.unconfirmed_rejections), (1, 1));
    }
    // Paired, webpki shows the failure: nothing is unconfirmed.
    let paired = ambiguous(current(), current());
    assert_eq!((paired.paths, paired.unconfirmed_rejections), (1, 0));
}

/// A releasing CRL out of the released certificate's scope: webpki finds no
/// CRL for it, so the prediction `CertRevoked` fails (the `RemoveFromCrl`
/// prediction is checked, not assumed).
#[test]
fn a_release_by_a_crl_out_of_scope_is_caught() {
    let case = chain(
        current(),
        Crl {
            user_only: true,
            released: vec![20],
            ..current()
        },
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("RemoveFromCrl"), "{message}");
    assert!(message.contains("UnknownRevocationStatus"), "{message}");
}

/// A CRL of another issuer name, without nextUpdate, does not clear a
/// certificate.
#[test]
fn a_crl_without_next_update_of_another_issuer_is_caught() {
    let mut case = chain(current(), current());
    case.crls[1] = crl("other", &key(1), Crl::default());
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("of another issuer"), "{message}");
}

/// Where the whole-path check is made, webpki must fail: a pair rssig's data
/// calls ambiguous but webpki can pair (one key under two spellings) does
/// not, so the check fires.
#[test]
fn the_whole_path_check_fires_when_webpki_does_not_fail() {
    let mut case = Case {
        signer: certificate("signer", 30, &key(3), "X", &key(1), false),
        intermediates: vec![certificate("X", 20, &key(1), "X", &key(1), true)],
        root: certificate("X", 10, &key(1), "X", &key(1), true),
        crls: vec![crl("X", &key(1), current()), crl("X", &key(1), current())],
        chosen: vec![0, 1],
        names_issuer: false,
        by_another_key: Vec::new(),
        last_issuer_spki: Some(vec![0]),
        signed_at: None,
        tsa: false,
        refused: Vec::new(),
        other_roots: Vec::new(),
    };
    let message = case.confirm(true).expect("the cross-check catches it");
    assert!(
        message.contains("rssig rejects the path for issuers"),
        "{message}"
    );
    // The same path with one key throughout is not ambiguous.
    case.last_issuer_spki = None;
    assert_eq!(case.confirm(false), None);
}

/// CRL-010.
#[cfg(feature = "std")]
#[test]
fn a_partition_matched_by_a_name_webpki_does_not_compare_is_a_predicted_difference() {
    let case = directory_scoped(Vec::new());
    assert_eq!(
        counted(&case, false),
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 1,
            scope_name: 1,
            ..Default::default()
        }
    );
}

/// rssig clears a signer with a partition it matches by a directoryName, but
/// the partition lists it: webpki finds no authoritative CRL either way, so
/// the listing is read from the CRL itself (CRL-010).
#[test]
fn a_certificate_a_partition_matched_by_name_lists_as_revoked_is_caught() {
    let message = directory_scoped(vec![30])
        .confirm(false)
        .expect("the cross-check catches it");
    assert!(message.contains("lists as revoked"), "{message}");
    assert!(message.contains("ScopeName"), "{message}");
}

/// CRL-T134: a partition that CRL-010 lets decide on a directoryName equal
/// to the certificate's only as CRL-041 compares names (here in another
/// ASCII case) is proved: a point's name, the certificate's issuer, an
/// issuerAltName entry, and the expansion of an issuer-relative point.
#[cfg(feature = "std")]
#[test]
fn a_partition_matched_only_by_crl_041_is_a_predicted_difference() {
    let directory = |value: &str| tlv(0xa4, &name(value).to_der().unwrap());
    let uri = tlv(0x86, b"http://crl.invalid/mine.crl");
    let full = |names: &[u8]| tlv(0x30, &tlv(0xa0, &tlv(0xa0, names)));
    let rdn = |value: &[u8]| {
        tlv(
            0x31,
            &tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x0c, value)].concat()),
        )
    };
    // The point's relative name expands to the CA's name and `CN=sec10`; the
    // partition writes both in another case.
    let relative = tlv(0x30, &tlv(0xa0, &tlv(0xa1, &rdn(b"sec10")[2..])));
    let expanded = {
        let ca = name("ca").to_der().unwrap();
        let body = [crate::der::one(&ca, 0x30).unwrap().body, &rdn(b"SEC10")].concat();
        tlv(0xa4, &tlv(0x30, &body))
    };
    // What matches, the signer's point, its issuerAltName, and the name the
    // partition holds.
    let matches = [
        (
            "a point's name",
            full(&directory("point")),
            None,
            directory("POINT"),
        ),
        ("the issuer's name", full(&uri), None, directory("ca")),
        (
            "an issuerAltName entry",
            full(&uri),
            Some(tlv(0x30, &directory("other"))),
            directory("OTHER"),
        ),
        ("an issuer-relative name", relative, None, expanded),
    ];
    let mut unproved = Vec::new();
    for (what, points, alternative, named) in matches {
        let mut case = chain(current(), current());
        if let Some(alternative) = alternative {
            case.signer = with_extension(&case.signer, "2.5.29.18", alternative, &key(2));
        }
        case.signer = with_points(&case.signer, tlv(0x30, &points), &key(2));
        // A list of points that does not decode would prove nothing here.
        Certificate::from_der(&case.signer)
            .unwrap()
            .tbs_certificate
            .get::<x509_cert::ext::pkix::CrlDistributionPoints>()
            .unwrap()
            .expect(what);
        case.crls[0] = crl(
            "CA",
            &key(2),
            Crl {
                scope: Some(full(&named)),
                ..current()
            },
        );
        match case.confirm(false) {
            Some(message) => unproved.push((what, message)),
            None => assert_eq!(counted(&case, false).scope_name, 1, "{what}"),
        }
    }
    assert!(unproved.is_empty(), "{unproved:#?}");
}

/// rssig clears a signer with a partition for another point (a regression
/// of its scope rule): webpki finds no authoritative CRL, and the
/// `ScopeName` prediction must not cover it, as no name of the partition is
/// the signer's (CRL-T126 review, round 5) (CRL-010).
#[test]
fn a_partition_for_another_point_is_no_predicted_difference() {
    let point = |uri: &[u8]| tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri)));
    let mut case = chain(current(), current());
    case.signer = with_points(
        &case.signer,
        tlv(0x30, &tlv(0x30, &point(b"http://crl.invalid/mine.crl"))),
        &key(2),
    );
    case.crls[0] = crl(
        "CA",
        &key(2),
        Crl {
            scope: Some(tlv(0x30, &point(b"http://crl.invalid/other.crl"))),
            ..current()
        },
    );
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains(DISAGREES), "{message}");
    assert!(message.contains("UnknownRevocationStatus"), "{message}");
    assert!(!message.contains("ScopeName"), "{message}");
}

/// The signer's one point names `http://crl.invalid/x.crl` under a cRLIssuer
/// of `crl_issuer`; the partition names that URI and the CA's own name.
fn issuer_named_beside_point(crl_issuer: &str, with_name: bool) -> Case {
    let uri = tlv(0x86, b"http://crl.invalid/x.crl");
    let issuer_name = |value: &str| tlv(0xa4, &name(value).to_der().unwrap());
    let point = [
        if with_name {
            tlv(0xa0, &tlv(0xa0, &uri))
        } else {
            Vec::new()
        },
        tlv(0xa2, &issuer_name(crl_issuer)),
    ]
    .concat();
    let mut case = chain(current(), current());
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x30, &point)), &key(2));
    let scope = tlv(0xa0, &tlv(0xa0, &[uri, issuer_name("CA")].concat()));
    case.crls[0] = crl(
        "CA",
        &key(2),
        Crl {
            scope: Some(tlv(0x30, &scope)),
            ..current()
        },
    );
    case
}

/// A point whose cRLIssuer names another issuer is not this CRL's, so the
/// partition named after the CA decides as rssig's `authority_for` decides
/// (CRL-009, CRL-010), and the prediction holds (CRL-T126 review, round 6).
#[cfg(feature = "std")]
#[test]
fn a_point_of_another_crl_issuer_leaves_the_issuer_name_predicted() {
    let case = issuer_named_beside_point("Other", true);
    assert_eq!(
        counted(&case, false),
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 1,
            scope_name: 1,
            ..Default::default()
        }
    );
}

/// A point without a name whose cRLIssuer is the CRL's issuer matches the
/// partition, so the issuer's name does not decide: a partition rssig chose
/// on it is no predicted difference (CRL-010).
#[test]
fn a_point_without_a_name_keeps_the_issuer_name_unpredicted() {
    let message = issuer_named_beside_point("CA", false)
        .confirm(false)
        .expect("the cross-check catches it");
    assert!(message.contains(DISAGREES), "{message}");
    assert!(!message.contains("ScopeName"), "{message}");
}

/// CRL-T134: a point whose cRLIssuer names the CRL's issuer only as CRL-041
/// compares names is this CRL's, with a name or without one, so the issuer's
/// name does not decide: a partition rssig chose on it (a regression of its
/// scope rule) is no predicted difference (CRL-010).
#[test]
fn a_crl_issuer_named_only_by_crl_041_leaves_the_issuer_name_unpredicted() {
    for with_name in [true, false] {
        let message = issuer_named_beside_point("ca", with_name)
            .confirm(false)
            .unwrap_or_else(|| panic!("with_name {with_name}: the cross-check catches it"));
        assert!(message.contains("UnknownRevocationStatus"), "{message}");
        assert!(!message.contains("ScopeName"), "{message}");
    }
}

/// `CN=CRL-T100 CA` with its value in UCS-4 under the tag that stands for a
/// UniversalString once rssig has read a name (0xdc, PATH-034): the CA's
/// name as the reader holds a UniversalString spelling of it.
fn placeholder_ca() -> Name {
    let ucs4: Vec<u8> = "CRL-T100 CA"
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();
    let cn = tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0xdc, &ucs4)].concat());
    Name::from_der(&tlv(0x30, &tlv(0x31, &cn))).unwrap()
}

/// The signer, decoded, with `extensions` (OID, value) added; its signature
/// is not checked by `scope_name_holds`.
fn signer_with(extensions: &[(&str, Vec<u8>)]) -> Certificate {
    let mut signer =
        Certificate::from_der(&certificate("signer", 30, &key(3), "CA", &key(2), false)).unwrap();
    for (oid, value) in extensions {
        signer
            .tbs_certificate
            .extensions
            .get_or_insert_with(Vec::new)
            .push(Extension {
                extn_id: ObjectIdentifier::new_unwrap(oid).into(),
                critical: false,
                extn_value: OctetString::new(value.clone()).unwrap(),
            });
    }
    signer
}

/// The CA's partition scoped to the fullName `names`, its issuer `issuer`.
fn scoped(names: &[Vec<u8>], issuer: Name) -> TbsCertList {
    let mut tbs = crl(
        "CA",
        &key(2),
        Crl {
            scope: Some(tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names.concat())))),
            ..current()
        },
    )
    .tbs
    .clone();
    tbs.issuer = issuer;
    tbs
}

/// The CRL-T126 review, round 7: the certificate's and the CRL's issuer are
/// compared with their UniversalString values restored, as rssig's
/// `read_name` compares them, and names from extensions as written (CRL-010).
#[test]
fn the_scope_proof_compares_issuers_restored_and_extension_names_as_written() {
    let placeholder = placeholder_ca();
    let as_written = tlv(0xa4, &placeholder.to_der().unwrap());
    // Over-prediction: a partition naming the issuer under the placeholder
    // tag, as written in the extension, is not the issuer's name.
    let mut signer = signer_with(&[]);
    signer.tbs_certificate.issuer = placeholder.clone();
    let partition = scoped(std::slice::from_ref(&as_written), placeholder.clone());
    assert!(!scope_name_holds(&partition, &signer));
    // Under-prediction: a point without a name whose cRLIssuer holds the
    // CRL's issuer under the placeholder tag, as written, is another
    // issuer's point, so the issuerAltName partition is proved.
    let uri = tlv(0x86, b"http://crl.invalid/alt.crl");
    let point = tlv(0x30, &tlv(0x30, &tlv(0xa2, &as_written)));
    let mut signer = signer_with(&[("2.5.29.18", tlv(0x30, &uri)), ("2.5.29.31", point)]);
    signer.tbs_certificate.issuer = placeholder.clone();
    let partition = scoped(&[uri], placeholder);
    assert!(scope_name_holds(&partition, &signer));
}

/// The CRL-T126 review, round 7: an issuer-relative point with a cRLIssuer
/// expands under the cRLIssuer's first directoryName, so a partition naming
/// that expansion matches the point (which, with a cRLIssuer, keeps the
/// issuer's name from deciding), not the expansion under the issuer (CRL-010).
#[test]
fn a_relative_point_with_a_crl_issuer_expands_under_its_first_directory_name() {
    let other = name("Other").to_der().unwrap();
    let ca = name("CA").to_der().unwrap();
    let rdn = tlv(
        0x31,
        &tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x0c, b"sec10")].concat()),
    );
    let point = tlv(
        0x30,
        &tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0xa1, &rdn[2..])),
                tlv(0xa2, &[tlv(0xa4, &other), tlv(0xa4, &ca)].concat()),
            ]
            .concat(),
        ),
    );
    let signer = signer_with(&[("2.5.29.31", point)]);
    let other_expanded = {
        let body = [crate::der::one(&other, 0x30).unwrap().body, &rdn].concat();
        tlv(0xa4, &tlv(0x30, &body))
    };
    let partition = scoped(&[other_expanded, tlv(0xa4, &ca)], name("CA"));
    assert!(!scope_name_holds(&partition, &signer));
}

/// The CRL-T126 review, round 8: rssig clears the CA with a partition that
/// names the root but whose onlyContainsUserCerts leaves a CA out (a
/// regression of `authority_for`'s role check). webpki rejects it on its role
/// with the error `ScopeName` predicts, so the proof must check the role
/// itself and make no prediction (CRL-010).
#[test]
fn a_partition_whose_role_excludes_the_certificate_is_no_predicted_difference() {
    let root = tlv(0xa4, &name("root").to_der().unwrap());
    let uri = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://crl.invalid/ca.crl")));
    let mut case = chain(current(), current());
    case.intermediates[0] =
        with_points(&case.intermediates[0], tlv(0x30, &tlv(0x30, &uri)), &key(1));
    case.crls[1] = crl(
        "root",
        &key(1),
        Crl {
            scope: Some(tlv(
                0x30,
                &[tlv(0xa0, &tlv(0xa0, &root)), vec![0x81, 1, 0xff]].concat(),
            )),
            ..current()
        },
    );
    let ca = Certificate::from_der(&case.intermediates[0]).unwrap();
    assert!(!scope_name_holds(&case.crls[1].tbs, &ca));
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains(DISAGREES), "{message}");
    assert!(!message.contains("ScopeName"), "{message}");
}

/// The CRL-T126 review, round 8: a plain issuer-relative point expands under
/// the certificate's issuer restored, as rssig's matcher expands it
/// (`read_name`), so a partition naming the placeholder-tagged issuer with
/// that RDN, as written, is not the point's (CRL-010).
#[test]
fn a_relative_point_expands_under_the_restored_issuer() {
    let placeholder = placeholder_ca();
    let rdn = tlv(
        0x31,
        &tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x0c, b"sec10")].concat()),
    );
    let point = tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa1, &rdn[2..]))));
    let mut signer = signer_with(&[("2.5.29.31", point)]);
    signer.tbs_certificate.issuer = placeholder.clone();
    let written = placeholder.to_der().unwrap();
    let body = [crate::der::one(&written, 0x30).unwrap().body, &rdn].concat();
    let partition = scoped(&[tlv(0xa4, &tlv(0x30, &body))], placeholder);
    assert!(!scope_name_holds(&partition, &signer));
}

/// The mirror of `a_partition_whose_role_excludes_the_certificate_is_no_predicted_difference`
/// (CRL-T126 review, round 9): rssig clears the
/// end-entity signer with a partition named after its issuer whose
/// onlyContainsCACerts leaves it out (CRL-010).
#[test]
fn a_ca_only_partition_is_no_predicted_difference_for_a_signer() {
    let ca = tlv(0xa4, &name("CA").to_der().unwrap());
    let uri = tlv(
        0xa0,
        &tlv(0xa0, &tlv(0x86, b"http://crl.invalid/signer.crl")),
    );
    let mut case = chain(current(), current());
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x30, &uri)), &key(2));
    case.crls[0] = crl(
        "CA",
        &key(2),
        Crl {
            scope: Some(tlv(
                0x30,
                &[tlv(0xa0, &tlv(0xa0, &ca)), vec![0x82, 1, 0xff]].concat(),
            )),
            ..current()
        },
    );
    let signer = Certificate::from_der(&case.signer).unwrap();
    assert!(!scope_name_holds(&case.crls[0].tbs, &signer));
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains(DISAGREES), "{message}");
    assert!(!message.contains("ScopeName"), "{message}");
}

/// TIME-015: a timestamped signer whose CRL lists it only after its signing
/// time, for a reason that states no compromise, is a predicted difference
/// (webpki revokes it) and the rest of the path is confirmed; the same CRL
/// is caught when the signer has no signing time, when the signing time
/// follows the revocation, and for a CA, which the rule does not cover.
#[test]
fn a_signer_revoked_after_its_signing_time_is_a_predicted_difference() {
    let superseded = |serial| Crl {
        superseded: vec![serial],
        ..current()
    };
    let mut case = chain(superseded(30), current());
    case.signed_at = Some(NOW - 300);
    assert_eq!(case.confirm(false), None);
    case.signed_at = None;
    let message = case
        .confirm(false)
        .expect("an untimestamped signer is caught");
    assert!(message.contains("CertRevoked"), "{message}");
    case.signed_at = Some(NOW - 200);
    let message = case
        .confirm(false)
        .expect("a revocation at the signing time is caught");
    assert!(message.contains("CertRevoked"), "{message}");
    let mut case = chain(current(), superseded(20));
    case.signed_at = Some(NOW - 300);
    let message = case.confirm(false).expect("a CA is caught");
    assert!(message.contains("CertRevoked"), "{message}");
}

/// The chain with a signer signed at `NOW - 300`, its chosen CRL one that
/// lists it as superseded after that, and `other`, a CRL rssig did not
/// choose.
fn beside(other: LoadedCrl) -> Case {
    let mut case = chain(superseded(), current());
    case.signed_at = Some(NOW - 300);
    case.crls.push(other);
    case
}

/// A CRL that lists the signer as superseded, after its signing time.
fn superseded() -> Crl {
    Crl {
        superseded: vec![30],
        ..current()
    }
}

/// A CRL older than the chosen one that lists the signer without a reason,
/// which TIME-015 never discounts.
fn older_revoking() -> Crl {
    Crl {
        revoked: vec![30],
        issued: Some(NOW - 150),
        ..current()
    }
}

/// The cross-check panics on `case` for a discount TIME-015 does not allow,
/// for the reason `why`.
#[track_caller]
fn not_discounted(case: &Case, why: &str) {
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("against TIME-015"), "{message}");
    assert!(message.contains(why), "{message}");
}

/// The keyIdentifier of the chain's CA.
fn ca_key() -> Vec<u8> {
    let ca = certificate("CA", 20, &key(2), "root", &key(1), true);
    let ca = Certificate::from_der(&ca).unwrap();
    issuer_identity(&ca)
        .unwrap()
        .key_id
        .expect("the CA has one")
}

/// TIME-015, across CRLs: a covering CRL that lists the signer otherwise than
/// after its signing time keeps every listing counting, whatever its age and
/// whether or not the chosen CRL lists the signer. One without nextUpdate is
/// current (CRL-002), as is one issued this second, and one for end entities
/// alone covers the signer.
#[test]
fn a_discount_beside_a_listing_that_does_not_qualify_is_caught() {
    let why = "a CRL that covers it lists it otherwise";
    let without_next_update = Crl {
        next_update: false,
        ..older_revoking()
    };
    for other in [older_revoking(), without_next_update] {
        not_discounted(&beside(crl("CA", &key(2), other)), why);
    }
    let mut case = chain(current(), current());
    case.signed_at = Some(NOW - 300);
    let revoking = Crl {
        issued: Some(NOW),
        ..older_revoking()
    };
    case.crls.push(crl("CA", &key(2), revoking));
    not_discounted(&case, why);
    let for_users = Crl {
        revoked: vec![30],
        ..partition(&uri("mine.crl"), USERS_ONLY)
    };
    case.crls[2] = crl("CA", &key(2), for_users);
    let point = tlv(0xa0, &tlv(0xa0, &uri("mine.crl")));
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x30, &point)), &key(2));
    not_discounted(&case, why);
}

/// CRL-016: a delta CRL's removeFromCRL entry needs no discount beside a chosen
/// CRL of the issuer's own key that does not list the signer, and is caught
/// beside one that lists it, or that another key signed.
#[test]
fn a_removal_by_a_delta_crl_is_caught_but_beside_a_crl_that_omits_the_signer() {
    let why = "a CRL that covers it lists it otherwise";
    let removal = || Crl {
        delta: true,
        released: vec![30],
        issued: Some(NOW - 50),
        ..current()
    };
    not_discounted(&beside(crl("CA", &key(2), removal())), why);
    let mut case = chain(current(), current());
    case.signed_at = Some(NOW - 300);
    case.crls.push(crl("CA", &key(2), removal()));
    assert_eq!(case.confirm(false), None);
    let listing = Crl {
        revoked: vec![30],
        released: Vec::new(),
        ..removal()
    };
    case.crls[2] = crl("CA", &key(2), listing);
    not_discounted(&case, why);
    let mut case = by_another_key(current(), &key(4));
    case.signed_at = Some(NOW - 1_000);
    case.crls.push(crl("CA", &key(2), removal()));
    not_discounted(&case, why);
}

/// TIME-015, across CRLs: so does an authenticated CRL whose scope does not
/// cover the signer, or cannot be read.
#[test]
fn a_discount_beside_a_listing_out_of_scope_that_does_not_qualify_is_caught() {
    for scope in [
        partition(&uri("other.crl"), &[]).scope,
        Some(vec![0x30, 0x02, 0xff, 0x00]),
    ] {
        let other = Crl {
            scope,
            ..older_revoking()
        };
        not_discounted(
            &beside(crl("CA", &key(2), other)),
            "a CRL not known to cover it lists it otherwise",
        );
    }
}

/// TIME-015, across CRLs: every counting listing's CRL is usable. A CRL whose
/// listing qualifies is not when its cRLNumber is critical (CRL-052), when its
/// authorityKeyIdentifier does not decode, or when it covers the signer by a
/// point with reasons, so that it does not decide alone (CRL-010).
#[test]
fn a_discount_of_a_listing_in_an_unusable_crl_is_caught() {
    let why = "a CRL that covers it and is not usable lists it";
    let critical_number = Crl {
        critical_number: true,
        ..superseded()
    };
    let malformed_authority_key = Crl {
        authority_key: Some(vec![0x05, 0x00]),
        ..superseded()
    };
    for unusable in [critical_number, malformed_authority_key] {
        not_discounted(&beside(crl("CA", &key(2), unusable)), why);
    }
    let partition = Crl {
        superseded: vec![30],
        ..partition(&uri("mine.crl"), &[])
    };
    let mut case = beside(crl("CA", &key(2), partition));
    let point = tlv(0xa0, &tlv(0xa0, &uri("mine.crl")));
    // keyCompromise and cACompromise.
    let reasons = tlv(0x81, &[5, 0x60]);
    let points = tlv(0x30, &tlv(0x30, &[point, reasons].concat()));
    case.signer = with_points(&case.signer, points, &key(2));
    not_discounted(&case, why);
}

/// TIME-015, across CRLs: no CRL of the issuer's name that cannot be
/// authenticated lists the signer, whatever its dates and though its listing
/// would qualify: a forged one, one that names another key, one of an
/// algorithm rssig cannot verify or, its parameters NULL, does not accept, and
/// one named only as CRL-041 compares names that claims the issuer.
#[test]
fn a_discount_beside_a_listing_that_cannot_be_authenticated_is_caught() {
    let naming = |key: Vec<u8>| Crl {
        authority_key: Some(tlv(0x30, &tlv(0x80, &key))),
        ..superseded()
    };
    let expired = Crl {
        expires: Some(NOW - 1),
        ..superseded()
    };
    let unverifiable = || Crl {
        unverifiable: true,
        ..superseded()
    };
    let null_parameters = Crl {
        null_parameters: true,
        ..superseded()
    };
    for other in [
        crl("CA", &key(2), null_parameters),
        crl("CA", &key(9), superseded()),
        crl("CA", &key(9), expired),
        crl("CA", &key(9), naming(vec![9])),
        crl("CA", &key(2), unverifiable()),
        crl("ca", &key(9), naming(ca_key())),
    ] {
        not_discounted(
            &beside(other),
            "a CRL of its issuer that cannot be authenticated lists it",
        );
    }
    // One named only so that does not claim the issuer is another CA's
    // (CRL-018), forged or not.
    for other in [
        crl("ca", &key(9), superseded()),
        crl("ca", &key(9), naming(vec![9])),
        crl("ca", &key(2), unverifiable()),
    ] {
        assert_eq!(beside(other).confirm(false), None);
    }
}

/// The issuer is every configured root the anchor stands for: a CRL named
/// only as CRL-041 compares names claims it by the keyIdentifier of any.
#[test]
fn a_discount_beside_a_listing_that_claims_another_root_of_the_anchor_is_caught() {
    let root = certificate("root", 10, &key(1), "root", &key(1), true);
    // The same key and name with another subjectKeyIdentifier.
    let mut other_root = Certificate::from_der(&root).unwrap();
    let extensions = other_root.tbs_certificate.extensions.as_mut().unwrap();
    let identifier = extensions
        .iter_mut()
        .find(|extension| extension.extn_id == ObjectIdentifier::new_unwrap("2.5.29.14"))
        .unwrap();
    identifier.extn_value = OctetString::new(tlv(0x04, &[7])).unwrap();
    let signature: Signature = key(1).sign(&other_root.tbs_certificate.to_der().unwrap());
    other_root.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let naming = |identifier| Crl {
        authority_key: Some(tlv(0x30, &tlv(0x80, &[identifier]))),
        ..superseded()
    };
    let case = |identifier| Case {
        signer: certificate("signer", 30, &key(3), "root", &key(1), false),
        intermediates: Vec::new(),
        root: root.clone(),
        crls: vec![
            crl("root", &key(1), superseded()),
            crl("ROOT", &key(9), naming(identifier)),
        ],
        chosen: vec![0],
        names_issuer: false,
        by_another_key: Vec::new(),
        last_issuer_spki: None,
        signed_at: Some(NOW - 300),
        tsa: false,
        refused: Vec::new(),
        other_roots: vec![CertificateDer::from(other_root.to_der().unwrap())],
    };
    not_discounted(
        &case(7),
        "a CRL of its issuer that cannot be authenticated lists it",
    );
    assert_eq!(case(9).confirm(false), None);
}

/// TIME-015, across CRLs: no current body that did not load claims the issuer
/// (CRL-061), whatever its age. One that is not current, or claims another
/// issuer, says nothing.
#[test]
fn a_discount_beside_a_refused_body_of_the_issuer_is_caught() {
    let with_body = |issuer: &str, this_update, next_update| {
        let mut case = beside(crl("CA", &key(2), current()));
        case.refused.push(RefusedCrl {
            issuer: name(issuer).to_der().unwrap(),
            this_update,
            next_update,
            blocks: None,
            joined: false,
        });
        case
    };
    for this_update in [Some(NOW - 5_000), None] {
        not_discounted(
            &with_body("CA", this_update, Some(NOW + 1)),
            "a current body that did not load claims its issuer",
        );
    }
    for case in [
        with_body("CA", Some(NOW - 5_000), Some(NOW - 1)),
        with_body("CA", Some(NOW + 1), None),
        with_body("another", Some(NOW - 5_000), None),
    ] {
        assert_eq!(case.confirm(false), None);
    }
}

/// Nothing is reported where rssig may clear the signer: every listing
/// qualifies, whatever the scope of its CRL; what revokes is in a CRL that is
/// not current, or in another issuer's; or a newer CRL decides, so there is
/// nothing to discount.
#[test]
fn a_signer_rssig_may_clear_beside_other_listings_is_no_disagreement() {
    let out_of_scope = Crl {
        superseded: vec![30],
        ..partition(&uri("other.crl"), &[])
    };
    let stale = Crl {
        expires: Some(NOW),
        ..older_revoking()
    };
    let not_yet_valid = Crl {
        issued: Some(NOW + 1),
        ..older_revoking()
    };
    for other in [superseded(), out_of_scope, stale, not_yet_valid] {
        assert_eq!(beside(crl("CA", &key(2), other)).confirm(false), None);
    }
    let of_another = crl("another", &key(2), older_revoking());
    assert_eq!(beside(of_another).confirm(false), None);
    let mut newer = beside(crl("CA", &key(2), older_revoking()));
    newer.crls[0] = crl("CA", &key(2), current());
    assert_eq!(newer.confirm(false), None);
}

/// Nothing is discounted, so TIME-015's conditions are not asked for, when the
/// chosen CRL does not list the signer and no other CRL's listing counts: one
/// in a CRL that is forged, stale or of another scope does not, alone or
/// beside a forged one.
#[test]
fn a_signer_no_counting_crl_lists_is_no_disagreement() {
    let clear_beside = |others: Vec<LoadedCrl>| {
        let mut case = chain(current(), current());
        case.signed_at = Some(NOW - 300);
        case.crls.extend(others);
        assert_eq!(case.confirm(false), None);
    };
    let forged = || crl("CA", &key(9), superseded());
    let stale = Crl {
        expires: Some(NOW - 1),
        ..superseded()
    };
    let out_of_scope = Crl {
        revoked: vec![30],
        ..partition(&uri("other.crl"), &[])
    };
    clear_beside(vec![forged()]);
    clear_beside(vec![crl("CA", &key(2), stale), forged()]);
    clear_beside(vec![crl("CA", &key(2), out_of_scope)]);
}

/// CRL-016: a signer the chosen CRL releases needs no discount, a copy of
/// that CRL included; another CRL's listing as new as it does.
#[test]
fn a_released_signer_with_a_signing_time_is_no_disagreement() {
    let released = || Crl {
        released: vec![30],
        ..current()
    };
    let released_beside = |other| {
        let mut case = beside(other);
        case.crls[0] = crl("CA", &key(2), released());
        case
    };
    let copy = released_beside(crl("CA", &key(2), released()));
    assert!(copy.crls[0].same_bytes(&copy.crls[2]));
    assert_eq!(copy.confirm(false), None);
    not_discounted(
        &released_beside(crl("CA", &key(2), superseded())),
        "a CRL that covers it lists it otherwise",
    );
}

/// TIME-017: at a TSA's token's time an unspecified listing qualifies too, as
/// it does not for a timestamped signer (TIME-015).
#[test]
fn an_unspecified_listing_beside_the_chosen_one_is_discounted_for_a_tsa_only() {
    let unspecified = Crl {
        unspecified: vec![30],
        ..current()
    };
    let mut case = beside(crl("CA", &key(2), unspecified));
    not_discounted(&case, "a CRL that covers it lists it otherwise");
    case.tsa = true;
    assert_eq!(case.confirm(false), None);
}

/// A verification hands `confirm_discount` the time it judges revocation at,
/// not the signing time it validates the path at, when the CRL here was not
/// yet issued, and the bodies its store refused.
#[test]
fn a_verification_that_discounts_a_listing_has_it_proved() {
    let mut store = crate::trust::TrustStore::default();
    store
        .add_roots(include_bytes!("../../../../tests/fixtures/root.der"))
        .unwrap();
    let crl =
        include_bytes!("../../../../tests/fixtures/time-root-revoked-leaf-superseded-after.crl");
    store.add_crl(crl).unwrap();
    // A body of the root's name that expired, which keeps nothing counting.
    store.refused.push(RefusedCrl {
        issuer: LoadedCrl::load(crl).unwrap().issuer.der().to_vec(),
        this_update: Some(NOW - 5_000),
        next_update: Some(NOW - 1),
        blocks: None,
        joined: false,
    });
    DISCOUNTS.take();
    let bundle = crate::verify::verify_inner_budget(
        include_bytes!("../../../../tests/fixtures/time-expired-timestamped.exe"),
        &crate::VerifyOptions::trusted(&store, NOW),
        crate::format::Format::Pe,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let path = bundle.signatures[0].result().unwrap().path().unwrap();
    assert!(path.validation_time() < NOW - 100);
    assert_eq!(path.revoked_after_signing.len(), 1);
    assert_eq!(DISCOUNTS.take(), [(NOW, 1)]);
}

/// The chain with its signer's issuer written `ca`, not the CA's `CA`:
/// rssig's builder matches the two (PATH-037) and webpki cannot build the
/// chain, so every certificate is judged `IssuerNameSpelling`.
fn respelled(signer_crl: Crl, ca_crl: Crl) -> Case {
    let mut case = chain(signer_crl, ca_crl);
    case.signer = certificate("signer", 30, &key(3), "ca", &key(2), false);
    case
}

/// cRLDistributionPoints of one point, named by the GeneralName `name`.
fn point_named(name: &[u8]) -> Vec<u8> {
    tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, name))))
}

/// A CRL scoped to the fullName `name`, with `flags` (further DER fields of
/// the issuingDistributionPoint) after it.
fn partition(name: &[u8], flags: &[u8]) -> Crl {
    Crl {
        scope: Some(tlv(0x30, &[&tlv(0xa0, &tlv(0xa0, name)), flags].concat())),
        ..current()
    }
}

/// The GeneralName of the URI `http://crl.invalid/{file}`.
fn uri(file: &str) -> Vec<u8> {
    tlv(0x86, alloc::format!("http://crl.invalid/{file}").as_bytes())
}

/// onlyContainsUserCerts and onlyContainsCACerts, TRUE.
const USERS_ONLY: &[u8] = &[0x81, 1, 0xff];
const CAS_ONLY: &[u8] = &[0x82, 1, 0xff];

/// The scope prediction's panic of a case, which rssig accepts, and the
/// position of the certificate it names.
fn unproved_scope(case: &Case, position: usize) {
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(
        message.contains(&alloc::format!(
            "certificate {position} (Some(IssuerNameSpelling)) with a CRL whose scope"
        )),
        "{message}"
    );
}

/// `certificate`, a CA's, with the pathLenConstraint `limit`, signed again by
/// `issuer_key`.
fn limited(
    certificate: &CertificateDer<'_>,
    issuer_key: &SigningKey,
    limit: u8,
) -> CertificateDer<'static> {
    let mut limited = Certificate::from_der(certificate).unwrap();
    for extension in limited.tbs_certificate.extensions.iter_mut().flatten() {
        if extension.extn_id == ObjectIdentifier::new_unwrap("2.5.29.19") {
            extension.extn_value = OctetString::new([0x30, 6, 1, 1, 0xff, 2, 1, limit]).unwrap();
        }
    }
    let signature: Signature = issuer_key.sign(&limited.tbs_certificate.to_der().unwrap());
    limited.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    CertificateDer::from(limited.to_der().unwrap())
}

/// The CA `CA`'s new key, which its old one certified, over the signer, with
/// the pathLenConstraint 0 on the old: rssig exempts the new key's certificate
/// (PATH-004), and webpki builds no chain that holds the old one's.
fn renewed_under_path_length(old_key_crl: Crl) -> Case {
    let mut case = chain(current(), current());
    let old = certificate("CA", 21, &key(4), "root", &key(1), true);
    case.intermediates = vec![
        certificate("CA", 20, &key(2), "CA", &key(4), true),
        limited(&old, &key(1), 0),
    ];
    case.crls = vec![
        crl("CA", &key(2), current()),
        crl("CA", &key(4), current()),
        crl("root", &key(1), old_key_crl),
    ];
    case.chosen = vec![0, 1, 2];
    case.names_issuer = true;
    case
}

/// PATH-004: an issuer's path length is exceeded for webpki alone when only the
/// self-issued issuers below it take it past the limit, and not at the limit.
#[test]
fn a_path_length_is_exceeded_for_webpki_alone_by_self_issued_issuers() {
    let signer = certificate("signer", 10, &key(3), "CA", &key(2), false);
    let renewed = certificate("CA", 20, &key(2), "CA", &key(4), true);
    let old = certificate("CA", 21, &key(4), "root", &key(1), true);
    for (limit, from) in [(0, Some(2)), (1, None)] {
        let path = [
            signer.clone(),
            renewed.clone(),
            limited(&old, &key(1), limit),
        ];
        let read: Vec<_> = path.iter().map(PathCertificate::read).collect();
        assert_eq!(too_long_from(&read), from, "limit {limit}");
    }
}

/// PATH-004: the certificates below the limiting issuer are confirmed, and it
/// is counted as predicted.
#[cfg(feature = "std")]
#[test]
fn an_issuer_whose_path_length_only_webpki_finds_exceeded_is_predicted() {
    assert_eq!(
        counted(&renewed_under_path_length(current()), false),
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 2,
            path_length: 1,
            ..Default::default()
        }
    );
}

/// PATH-004: webpki also tries the path that leaves a self-issued issuer out,
/// whose length holds, and judges the certificate there: one above the limiting
/// issuer, and that issuer itself where two renewals stand below it.
#[cfg(feature = "std")]
#[test]
fn an_issuer_past_webpkis_path_length_judged_on_a_shorter_path_is_predicted() {
    let mut above = renewed_under_path_length(current());
    let old = certificate("CA", 21, &key(4), "B", &key(5), true);
    above.intermediates[1] = limited(&old, &key(5), 0);
    above
        .intermediates
        .push(certificate("B", 22, &key(5), "root", &key(1), true));
    above.crls.insert(2, crl("B", &key(5), current()));
    let mut twice = renewed_under_path_length(current());
    let first = certificate("CA", 22, &key(5), "root", &key(1), true);
    twice.intermediates[1] = certificate("CA", 21, &key(4), "CA", &key(5), true);
    twice.intermediates.push(limited(&first, &key(1), 1));
    twice.crls.insert(2, crl("CA", &key(5), current()));
    for (mut case, confirmed, path_length) in [(twice, 3, 1), (above, 2, 2)] {
        case.chosen = vec![0, 1, 2, 3];
        let counts = counted(&case, false);
        assert_eq!(
            (counts.confirmed, counts.path_length),
            (confirmed, path_length)
        );
    }
}

/// PATH-004: a path length exceeded with the self-issued issuers left out is
/// caught, alone and above one only webpki finds exceeded, whose failure would
/// hide it.
#[test]
fn a_path_length_exceeded_either_way_is_caught_above_a_predicted_one() {
    for (lower, limit, caught) in [(Some(0), 1, false), (Some(0), 0, true), (None, 0, true)] {
        let mut case = renewed_under_path_length(current());
        let old = certificate("CA", 21, &key(4), "B", &key(5), true);
        case.intermediates[1] = match lower {
            Some(limit) => limited(&old, &key(5), limit),
            None => old,
        };
        let top = certificate("B", 22, &key(5), "root", &key(1), true);
        case.intermediates.push(limited(&top, &key(1), limit));
        case.crls.insert(2, crl("B", &key(5), current()));
        case.chosen = vec![0, 1, 2, 3];
        let message = case.confirm(false);
        assert_eq!(message.is_some(), caught, "{lower:?} {limit}: {message:?}");
    }
}

/// PATH-004, PATH-037: where a respelled issuer stops webpki and its shorter
/// path is too long as well, the path length is what it ends in: three spellings
/// of one name leave it no path short enough.
#[test]
fn a_shorter_path_webpki_finds_too_long_is_predicted() {
    let mut case = renewed_under_path_length(current());
    case.signer = certificate("signer", 10, &key(3), "ca", &key(2), false);
    let last = certificate("Ca", 22, &key(5), "root", &key(1), true);
    case.intermediates = vec![
        certificate("CA", 20, &key(2), "ca", &key(4), true),
        certificate("ca", 21, &key(4), "Ca", &key(5), true),
        limited(&last, &key(1), 0),
    ];
    case.crls = vec![
        crl("ca", &key(2), current()),
        crl("ca", &key(4), current()),
        crl("Ca", &key(5), current()),
        crl("root", &key(1), current()),
    ];
    case.chosen = vec![0, 1, 2, 3];
    assert_eq!(case.confirm(false), None);
}

/// `certificate`'s issuer or its subject given a P-384 key: `subject` puts that
/// key in it, and `issuer` signs it with that key.
#[cfg(feature = "std")]
fn with_p384(certificate: &CertificateDer<'_>, subject: bool) -> CertificateDer<'static> {
    use p384::ecdsa::{Signature as Signature384, SigningKey as SigningKey384};
    let other = SigningKey384::from_slice(&[7; 48]).unwrap();
    let mut made = Certificate::from_der(certificate).unwrap();
    let signature = if subject {
        made.tbs_certificate.subject_public_key_info =
            SubjectPublicKeyInfo::from_key(*other.verifying_key()).unwrap();
        let signature: Signature = key(1).sign(&made.tbs_certificate.to_der().unwrap());
        signature.to_der().as_bytes().to_vec()
    } else {
        made.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").into();
        made.tbs_certificate.signature = made.signature_algorithm.clone();
        let signature: Signature384 = other.sign(&made.tbs_certificate.to_der().unwrap());
        signature.to_der().as_bytes().to_vec()
    };
    made.signature = BitString::from_bytes(&signature).unwrap();
    CertificateDer::from(made.to_der().unwrap())
}

/// The key `CA` renewed once under an old key of another algorithm, which
/// cannot have signed what the new one did: where the renewed key's certificate
/// names its issuer otherwise, and where the new key signed the CRL that clears
/// it (CRL-007), which the old one cannot have signed either.
#[cfg(feature = "std")]
#[test]
fn an_old_key_of_another_algorithm_is_predicted() {
    let old = with_p384(&certificate("CA", 21, &key(4), "root", &key(1), true), true);
    let respelled = with_p384(&certificate("CA", 20, &key(2), "ca", &key(4), true), false);
    let renewed = with_p384(&certificate("CA", 20, &key(2), "CA", &key(4), true), false);
    let new_key = SubjectPublicKeyInfo::from_key(*key(2).verifying_key()).unwrap();
    for new in [respelled, renewed] {
        let mut case = renewed_under_path_length(current());
        case.intermediates = vec![new, old.clone()];
        let by_new_key = Crl {
            issued: Some(NOW - 90),
            ..current()
        };
        case.crls[1] = crl("CA", &key(2), by_new_key);
        case.by_another_key = vec![(1, new_key.to_der().unwrap())];
        assert_eq!(case.confirm(false), None);
    }
}

/// CRL-T156: `certificate`, whose subject's key is `subject_key`, with that
/// key as a compressed point, signed again by `issuer_key`.
fn compressed(
    certificate: &CertificateDer<'_>,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
) -> CertificateDer<'static> {
    let point = subject_key.verifying_key().to_encoded_point(true);
    with_point(certificate, point.as_bytes(), issuer_key)
}

/// `certificate` with the public key `point`, signed again by `issuer_key`.
fn with_point(
    certificate: &CertificateDer<'_>,
    point: &[u8],
    issuer_key: &SigningKey,
) -> CertificateDer<'static> {
    let mut made = Certificate::from_der(certificate).unwrap();
    made.tbs_certificate
        .subject_public_key_info
        .subject_public_key = BitString::from_bytes(point).unwrap();
    let signature: Signature = issuer_key.sign(&made.tbs_certificate.to_der().unwrap());
    made.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    CertificateDer::from(made.to_der().unwrap())
}

/// The root's name and key stand again lower on the path, as when a CA signs
/// its old key with its new one: webpki has a path from the signer to the root
/// past the certificates between them, and does not judge the signer by it with
/// the CRL of the root's certificate, which lists it.
#[test]
fn a_root_key_that_stands_again_on_the_path_gives_webpki_no_way_past_the_run() {
    for limit in [None, Some(0)] {
        let mut case = rollover(current(), current());
        let mut new = certificate("X", 20, &key(2), "X", &key(1), true);
        if let Some(limit) = limit {
            new = limited(&new, &key(1), limit);
        }
        case.signer = certificate("signer", 30, &key(3), "X", &key(1), false);
        case.intermediates = vec![certificate("X", 21, &key(1), "X", &key(2), true), new];
        case.crls = vec![
            crl("X", &key(1), superseded()),
            crl("X", &key(2), current()),
        ];
        case.chosen = vec![0, 1, 0];
        case.signed_at = Some(NOW - 300);
        assert_eq!(case.confirm(false), None, "{limit:?}");
    }
}

/// CRL-T156: `CA` certified twice for one key, written as each point form.
/// webpki may take either certificate for the signer's issuer, so the stop
/// holds under both: past a path length, a respelled issuer, and a signer
/// released by a removeFromCRL listing.
#[test]
fn a_key_written_two_ways_gives_webpki_no_way_past_the_stop() {
    for (issuer, limit, released) in [
        ("CA", None, vec![]),
        ("CA", Some(0), vec![]),
        ("ca", None, vec![]),
        ("CA", None, vec![10]),
    ] {
        for new_compressed in [true, false] {
            let signers = Crl {
                released: released.clone(),
                ..current()
            };
            let mut case = chain(current(), current());
            let mut new = certificate("CA", 20, &key(2), issuer, &key(2), true);
            let mut old = certificate("CA", 21, &key(2), "root", &key(1), true);
            if let Some(limit) = limit {
                old = limited(&old, &key(1), limit);
            }
            if new_compressed {
                new = compressed(&new, &key(2), &key(2));
            } else {
                old = compressed(&old, &key(2), &key(1));
            }
            case.intermediates = vec![new, old];
            case.crls = vec![
                crl("CA", &key(2), signers),
                crl(issuer, &key(2), current()),
                crl("root", &key(1), current()),
            ];
            case.chosen = vec![0, usize::from(issuer != "CA"), 2];
            case.names_issuer = true;
            let what = (issuer, limit, new_compressed);
            assert_eq!(case.confirm(false), None, "{what:?}");
        }
    }
}

/// CRL-T156: the same where the other certificate is not the next: `X` signs
/// the signer, `Y` signs that `X`, and a second certificate of `X`'s key, in the
/// other point form, stands above `Y`; and with a point of the compact form
/// (tag 5), which the verifier reads too.
#[test]
fn a_key_written_two_ways_further_up_gives_webpki_no_way_past_the_stop() {
    let releasing = |released: Vec<u32>| Crl {
        released,
        ..current()
    };
    for lower_compressed in [true, false] {
        for (by_x, by_y) in [(vec![], vec![]), (vec![], vec![20]), (vec![21], vec![])] {
            let what = (lower_compressed, by_x.clone(), by_y.clone());
            let mut lower = certificate("X", 20, &key(2), "Y", &key(4), true);
            let middle = certificate("Y", 21, &key(4), "X", &key(2), true);
            let mut upper = certificate("X", 22, &key(2), "root", &key(1), true);
            if lower_compressed {
                lower = compressed(&lower, &key(2), &key(4));
            } else {
                upper = compressed(&upper, &key(2), &key(1));
            }
            let mut case = chain(current(), current());
            case.signer = certificate("signer", 30, &key(3), "X", &key(2), false);
            case.intermediates = vec![lower, middle, upper];
            case.crls = vec![
                crl("X", &key(2), releasing(by_x)),
                crl("Y", &key(4), releasing(by_y)),
                crl("root", &key(1), current()),
            ];
            case.chosen = vec![0, 1, 0, 2];
            case.names_issuer = true;
            assert_eq!(case.confirm(false), None, "{what:?}");
        }
    }
    let mut compact = key(2)
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    compact[0] = 5;
    let old = certificate("CA", 21, &key(2), "root", &key(1), true);
    let mut case = chain(current(), current());
    case.intermediates = vec![
        certificate("CA", 20, &key(2), "CA", &key(2), true),
        with_point(&old, &compact, &key(1)),
    ];
    case.crls[0] = crl("CA", &key(2), releasing(vec![10]));
    case.chosen = vec![0, 0, 1];
    case.names_issuer = true;
    assert_eq!(case.confirm(false), None);
}

/// PATH-005, PATH-022: an exempt issuer's malformed name, under a constraint
/// that permits the signer's subject: past that issuer webpki would fail for the
/// signer's subject, and is refused the signature, which outranks both.
#[test]
fn what_webpki_says_of_names_on_a_path_past_an_exempt_issuer_is_predicted() {
    let permitted = tlv(0x30, &tlv(0xa4, &name("signer").to_der().unwrap()));
    let excluded = tlv(0x30, &tlv(0x82, b"excluded.test"));
    let constraints = tlv(
        0x30,
        &[tlv(0xa0, &permitted), tlv(0xa1, &excluded)].concat(),
    );
    let names = tlv(0x30, &tlv(0x82, b"bad name.example"));
    let new = certificate("CA", 20, &key(2), "CA", &key(2), true);
    let old = certificate("CA", 21, &key(2), "root", &key(1), true);
    let old = with_extension(&old, "2.5.29.30", constraints.clone(), &key(1));
    let mut case = chain(current(), current());
    case.intermediates = vec![
        with_extension(&new, "2.5.29.17", names.clone(), &key(2)),
        compressed(&old, &key(2), &key(1)),
    ];
    case.chosen = vec![0, 0, 1];
    case.names_issuer = true;
    assert_eq!(case.confirm(false), None);

    // The same past an issuer of the root's own key, which webpki could take as
    // the root's: it verifies nothing there, so finds no other name error.
    let root = certificate("X", 10, &key(1), "X", &key(1), true);
    let new = certificate("x", 20, &key(2), "X", &key(1), true);
    let mut case = chain(current(), current());
    case.root = with_extension(&root, "2.5.29.30", constraints, &key(1));
    case.signer = certificate("signer", 30, &key(3), "X", &key(1), false);
    case.intermediates = vec![
        certificate("X", 21, &key(1), "x", &key(2), true),
        with_extension(&new, "2.5.29.17", names, &key(1)),
    ];
    case.crls = vec![crl("X", &key(1), current()), crl("x", &key(2), current())];
    case.chosen = vec![0, 1, 0];
    case.names_issuer = true;
    assert_eq!(case.confirm(false), None);
}

/// CRL-T156: rssig rejects a renewed `CA` whose CRLs do not name their keys
/// (CRL-008), and webpki must confirm it on the same path: the signer's key,
/// written the other way above the renewal, is no way around it.
#[cfg(feature = "std")]
#[test]
fn an_ambiguous_rollover_below_a_key_written_two_ways_is_confirmed() {
    let top = certificate("CA", 22, &key(2), "root", &key(1), true);
    let mut case = chain(current(), current());
    case.intermediates = vec![
        certificate("CA", 20, &key(2), "CA", &key(4), true),
        certificate("CA", 21, &key(4), "CA", &key(2), true),
        compressed(&top, &key(2), &key(1)),
    ];
    case.crls = vec![
        crl("CA", &key(2), current()),
        crl("CA", &key(4), current()),
        crl("root", &key(1), current()),
    ];
    case.chosen = vec![0, 1, 0, 2];
    let counts = counted(&case, true);
    assert_eq!((counts.paths, counts.unconfirmed_rejections), (1, 0));
}

/// `X` renewed across P-384 and P-256 keys, with CRLs that do not name them,
/// which rssig rejects (CRL-008): webpki fails for the chain on another path, or
/// at its limit, which outranks the CRL's signature, so nothing confirms it.
#[cfg(feature = "std")]
#[test]
fn an_ambiguous_rollover_of_two_algorithms_is_counted_unconfirmed() {
    use p384::ecdsa::{Signature as Signature384, SigningKey as SigningKey384};
    let other = |seed: u8| SigningKey384::from_slice(&[seed; 48]).unwrap();
    let by_384 = |certificate: &CertificateDer<'_>, subject: Option<u8>, issuer: u8| {
        let mut made = Certificate::from_der(certificate).unwrap();
        if let Some(seed) = subject {
            made.tbs_certificate.subject_public_key_info =
                SubjectPublicKeyInfo::from_key(*other(seed).verifying_key()).unwrap();
        }
        made.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").into();
        made.tbs_certificate.signature = made.signature_algorithm.clone();
        let signature: Signature384 = other(issuer).sign(&made.tbs_certificate.to_der().unwrap());
        made.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        CertificateDer::from(made.to_der().unwrap())
    };
    let crl_by_384 = |seed: u8| {
        let mut made = CertificateList::from_der(&crl("X", &key(1), current()).bytes).unwrap();
        made.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").into();
        made.tbs_cert_list.signature = made.signature_algorithm.clone();
        let signature: Signature384 = other(seed).sign(&made.tbs_cert_list.to_der().unwrap());
        made.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        LoadedCrl::load(&made.to_der().unwrap()).unwrap()
    };
    let mut case = chain(current(), current());
    case.root = by_384(
        &certificate("X", 1, &key(1), "X", &key(1), true),
        Some(1),
        1,
    );
    case.intermediates = vec![
        by_384(&certificate("X", 20, &key(2), "X", &key(4), true), None, 5),
        by_384(
            &certificate("X", 21, &key(4), "X", &key(5), true),
            Some(5),
            1,
        ),
    ];
    case.signer = certificate("signer", 10, &key(3), "X", &key(2), false);
    case.crls = vec![crl("X", &key(2), current()), crl_by_384(5), crl_by_384(1)];
    case.chosen = vec![0, 1, 2];
    let counts = counted(&case, true);
    assert_eq!((counts.paths, counts.unconfirmed_rejections), (1, 1));
    // P-256 keys under a P-384 root: two of them, the lower with a path length
    // webpki finds exceeded in the other order, and five, past its limit of
    // signature checks.
    for (renewals, limit) in [(2, Some(0)), (5, None)] {
        let keys: Vec<SigningKey> = (20..20 + renewals).map(key).collect();
        let mut case = chain(current(), current());
        case.root = by_384(
            &certificate("X", 1, &key(1), "X", &key(1), true),
            Some(1),
            1,
        );
        case.signer = certificate("signer", 10, &key(3), "X", &keys[0], false);
        case.intermediates = (30..)
            .zip(keys.iter().zip(&keys[1..]))
            .map(|(serial, (own, issuer))| certificate("X", serial, own, "X", issuer, true))
            .collect();
        if let Some(limit) = limit {
            case.intermediates[0] = limited(&case.intermediates[0], &keys[1], limit);
        }
        let last = keys.last().unwrap();
        case.intermediates.push(by_384(
            &certificate("X", 29, last, "X", &key(1), true),
            None,
            1,
        ));
        case.crls = keys.iter().map(|own| crl("X", own, current())).collect();
        case.crls.push(crl_by_384(1));
        case.chosen = (0..case.crls.len()).collect();
        let counts = counted(&case, true);
        let unconfirmed = (counts.paths, counts.unconfirmed_rejections);
        assert_eq!(unconfirmed, (1, 1), "{renewals} renewals");
    }
}

/// CRL-T149: a root `X` that certifies another `X`, which names its issuer
/// `x`: webpki tries the signer under the root, whose key did not sign it.
#[test]
fn a_respelled_issuer_under_a_root_of_the_signers_issuers_name_is_predicted() {
    let mut case = chain(current(), current());
    case.root = certificate("X", 1, &key(1), "X", &key(1), true);
    case.intermediates = vec![certificate("X", 20, &key(2), "x", &key(1), true)];
    case.signer = certificate("signer", 10, &key(3), "X", &key(2), false);
    case.crls = vec![crl("X", &key(2), current()), crl("X", &key(1), current())];
    case.names_issuer = true;
    assert_eq!(case.confirm(false), None);
}

/// PATH-005: webpki reads the names of a self-issued intermediate that rssig
/// exempts, and fails for one it finds malformed, for a malformed constraint, or
/// at its limit of comparisons. The two spellings of `CA`, which only PATH-037
/// takes for one, keep the path in one run.
#[test]
fn what_webpki_says_of_an_exempt_issuers_names_is_predicted() {
    let dns = |name: &str| tlv(0x82, name.as_bytes());
    let many = |label: &str| -> Vec<Vec<u8>> {
        (0..500)
            .map(|at| dns(&alloc::format!("{label}{at}.example")))
            .collect()
    };
    let one = |name| vec![name];
    for (names, excluded) in [
        (one(dns("good.example")), one(dns("excluded.test"))),
        (one(dns("a.excluded.test")), one(dns("excluded.test"))),
        (one(dns("bad name.example")), one(dns("excluded.test"))),
        (one(dns("good.example")), one(dns("bad name.test"))),
        (
            one(tlv(0x87, &[1, 2, 3])),
            one(tlv(0x87, &[10, 0, 0, 0, 255, 0, 0, 0])),
        ),
        (
            one(tlv(0x87, &[1, 2, 3, 4])),
            one(tlv(0x87, &[10, 0, 0, 0, 255, 0, 255, 0])),
        ),
        (many("name"), many("excluded")),
    ] {
        let subtrees: Vec<u8> = excluded.iter().flat_map(|base| tlv(0x30, base)).collect();
        let constraints = tlv(0x30, &tlv(0xa1, &subtrees));
        let new = certificate("CA", 20, &key(2), "ca", &key(4), true);
        let old = certificate("ca", 21, &key(4), "root", &key(1), true);
        let mut case = renewed_under_path_length(current());
        case.intermediates = vec![
            with_extension(&new, "2.5.29.17", tlv(0x30, &names.concat()), &key(4)),
            with_extension(&old, "2.5.29.30", constraints, &key(1)),
        ];
        case.crls[1] = crl("ca", &key(4), current());
        assert_eq!(case.confirm(false), None, "{:?}", names[0]);
    }
}

/// Five renewals of one key: webpki tries the certificates in each order, up to
/// its limit of 100 signature checks, whether or not a path length, a respelled
/// issuer or a listing that releases a certificate (CRL-016) stops it on the path
/// itself.
#[test]
fn webpkis_limit_of_signature_checks_is_no_status() {
    for (limit, top, released) in [
        (None, "root", false),
        (None, "root", true),
        (Some(1), "root", false),
        (Some(1), "ROOT", false),
    ] {
        let mut case = chain(current(), current());
        let keys = [2, 20, 21, 22, 23, 1].map(key);
        case.intermediates = (0..5)
            .map(|at| {
                let issuer = if at == 4 { top } else { "CA" };
                let made =
                    certificate("CA", 20 + at as u32, &keys[at], issuer, &keys[at + 1], true);
                match limit {
                    Some(limit) if at == 3 => limited(&made, &keys[at + 1], limit),
                    _ => made,
                }
            })
            .collect();
        case.crls = (0..6)
            .map(|at| {
                crl(
                    if at == 5 { "root" } else { "CA" },
                    &if at == 5 { key(1) } else { keys[at].clone() },
                    current(),
                )
            })
            .collect();
        if released {
            let released = Crl {
                released: vec![24],
                ..current()
            };
            case.crls[5] = crl("root", &key(1), released);
        }
        case.chosen = (0..6).collect();
        case.names_issuer = true;
        assert_eq!(case.confirm(false), None, "{limit:?} {top} {released}");
        // CRLs that do not name their keys, which rssig rejects: a signature
        // that fails before the limit confirms it.
        case.names_issuer = false;
        assert_eq!(case.confirm(true), None, "{limit:?} {top} {released}");
    }
}

/// webpki's other path fails with an error that outranks the one an issuer earns
/// that is no CA, is for another usage or has expired, so each is caught here,
/// under a CRL another key signed and one webpki is not handed.
#[test]
fn another_path_hides_no_issuer_that_may_not_issue() {
    let another = |byte: u8| {
        let key = SubjectPublicKeyInfo::from_key(*key(byte).verifying_key()).unwrap();
        key.to_der().unwrap()
    };
    let new = certificate("CA", 20, &key(2), "CA", &key(4), true);
    let signed_again = |change: &dyn Fn(&mut Certificate)| {
        let mut made = Certificate::from_der(&new).unwrap();
        change(&mut made);
        let signature: Signature = key(4).sign(&made.tbs_certificate.to_der().unwrap());
        made.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
        CertificateDer::from(made.to_der().unwrap())
    };
    let no_ca = signed_again(&|made| {
        for extension in made.tbs_certificate.extensions.iter_mut().flatten() {
            if extension.extn_id == ObjectIdentifier::new_unwrap("2.5.29.19") {
                extension.extn_value = OctetString::new([0x30, 0]).unwrap();
            }
        }
    });
    let expired = signed_again(&|made| {
        made.tbs_certificate.validity.not_after = made.tbs_certificate.validity.not_before;
    });
    // extKeyUsage of the purpose id-kp `last`: serverAuth or codeSigning.
    let usage = |last: u8| {
        let purpose = tlv(0x06, &[0x2b, 6, 1, 5, 5, 7, 3, last]);
        with_extension(&new, "2.5.29.37", tlv(0x30, &purpose), &key(4))
    };
    for (what, issuer, caught) in [
        ("as made", new.clone(), false),
        ("code signing", usage(3), false),
        ("no CA", no_ca, true),
        ("server authentication", usage(1), true),
        ("expired", expired, true),
    ] {
        for handed in [true, false] {
            let old = certificate("CA", 21, &key(4), "root", &key(1), true);
            let mut case = chain(current(), current());
            case.intermediates = vec![issuer.clone(), old];
            case.crls = if handed {
                case.by_another_key = vec![(1, another(9)), (2, another(8))];
                vec![
                    crl("CA", &key(2), current()),
                    crl("CA", &key(9), current()),
                    crl("root", &key(8), current()),
                ]
            } else {
                vec![
                    crl("CA", &key(2), Crl::default()),
                    crl("CA", &key(4), Crl::default()),
                    crl("root", &key(1), Crl::default()),
                ]
            };
            case.chosen = vec![0, 1, 2];
            case.names_issuer = true;
            let message = case.confirm(false);
            assert_eq!(message.is_some(), caught, "{what}, {handed}: {message:?}");
        }
    }
}

/// What webpki says before it judges a CRL, or in place of what it found, hides
/// neither that the CRL expired, that the issuer did not sign it, that it is of
/// another issuer's name, nor that it is for users alone: under its limit of signature checks (above) and for each
/// predicted difference of the certificate or its CRL.
#[test]
fn a_predicted_failure_hides_no_crl_that_does_not_count() {
    // Renewals of `CA`, the highest issued by the root as `issuer` spells it.
    let renewed = |count: usize, issuer: &str, limit: Option<u8>, top: LoadedCrl| {
        let mut case = chain(current(), current());
        let keys: Vec<_> = (0..count)
            .map(|at| if at == 0 { key(2) } else { key(19 + at as u8) })
            .chain([key(1)])
            .collect();
        case.intermediates = (0..count)
            .map(|at| {
                let issuer = if at + 1 == count { issuer } else { "CA" };
                let above = &keys[at + 1];
                let made = certificate("CA", 20 + at as u32, &keys[at], issuer, above, true);
                match limit {
                    Some(limit) if at + 1 == count => limited(&made, above, limit),
                    _ => made,
                }
            })
            .collect();
        case.crls = (0..count)
            .map(|at| crl("CA", &keys[at], current()))
            .chain([top])
            .collect();
        case.chosen = (0..=count).collect();
        case.names_issuer = true;
        case
    };
    for (what, named, signer, expired, user_only) in [
        (None, None, 1, false, false),
        (Some("an expired CRL"), None, 1, true, false),
        (Some("its issuer did not sign"), None, 9, false, false),
        (Some("scope is not proved"), None, 1, false, true),
        (Some("another issuer"), Some("elsewhere"), 1, false, false),
    ] {
        let top = |issuer: &str, released: Vec<u32>, next_update: bool| {
            let content = Crl {
                next_update,
                released,
                user_only,
                expires: expired.then_some(NOW - 5),
                ..Crl::default()
            };
            crl(named.unwrap_or(issuer), &key(signer), content)
        };
        for (path, case) in [
            (
                "released",
                renewed(6, "root", None, top("root", vec![25], true)),
            ),
            (
                "too long",
                renewed(2, "root", Some(0), top("root", vec![], true)),
            ),
            (
                "respelled",
                renewed(2, "ROOT", None, top("ROOT", vec![], true)),
            ),
            (
                "encoding",
                renewed(2, "root", None, top("ROOT", vec![], true)),
            ),
            (
                "no nextUpdate",
                renewed(2, "root", None, top("root", vec![], false)),
            ),
        ] {
            // A CRL without nextUpdate does not expire.
            let what = what.filter(|_| !(expired && path == "no nextUpdate"));
            let message = case.confirm(false);
            assert_eq!(
                message.is_some(),
                what.is_some(),
                "{path}, {what:?}: {message:?}"
            );
        }
    }
}

/// The same where the two highest renewals hold one key in two point forms: past
/// the path itself, the certificate below them verifies under either.
#[test]
fn webpkis_limit_of_signature_checks_is_no_stop() {
    let keys = [2, 20, 21, 22, 23, 23, 1].map(key);
    let reissued = reissued_printable(&crl("CA", &keys[4], current()), &keys[4]);
    let releasing = Crl {
        released: vec![24],
        ..current()
    };
    for own in [reissued, crl("CA", &keys[4], releasing)] {
        let mut case = chain(current(), current());
        case.intermediates = (0..6)
            .map(|at| {
                let issuer = if at == 5 { "root" } else { "CA" };
                let made =
                    certificate("CA", 20 + at as u32, &keys[at], issuer, &keys[at + 1], true);
                match at {
                    4 => compressed(&made, &keys[4], &keys[5]),
                    _ => made,
                }
            })
            .collect();
        case.crls = (0..5)
            .map(|at| crl("CA", &keys[at], current()))
            .chain([own, crl("root", &key(1), current())])
            .collect();
        case.chosen = (0..7).collect();
        case.names_issuer = true;
        assert_eq!(case.confirm(false), None);
    }
}

/// An issuer inside a run whose keyUsage has no cRLSign is found on the path
/// itself, though webpki then tries the certificate below the run under a root
/// of the name and key of its issuer.
#[test]
fn an_issuer_without_crl_sign_is_found_where_the_roots_key_stands_again() {
    for signs in [true, false] {
        let mut case = chain(current(), current());
        case.root = certificate("X", 10, &key(1), "X", &key(1), true);
        case.signer = certificate("signer", 30, &key(3), "Z", &key(4), false);
        let highest = certificate("Y", 24, &key(6), "X", &key(1), true);
        case.intermediates = vec![
            certificate("Z", 21, &key(4), "Z", &key(5), true),
            certificate("Z", 22, &key(5), "X", &key(1), true),
            certificate("X", 23, &key(1), "Y", &key(6), true),
            if signs {
                highest
            } else {
                without_crl_sign(&highest, &key(1))
            },
        ];
        let releasing = Crl {
            released: vec![22],
            ..current()
        };
        case.crls = vec![
            crl("Z", &key(4), current()),
            crl("Z", &key(5), current()),
            crl("X", &key(1), releasing),
            crl("Y", &key(6), current()),
        ];
        case.chosen = vec![0, 1, 2, 3, 2];
        case.names_issuer = true;
        assert_eq!(case.confirm(false).is_none(), signs);
    }
}

/// A certificate its issuer did not sign is caught whatever webpki's other path
/// ends in: with a CRL another key signed (CRL-007), a respelled issuer
/// (PATH-037), a path length (PATH-004), or keys their CRLs do not tell apart
/// (CRL-008).
#[test]
fn another_path_hides_no_certificate_its_issuer_did_not_sign() {
    let another = SubjectPublicKeyInfo::from_key(*key(9).verifying_key()).unwrap();
    for signer in [1, 7] {
        let made = |issuer: &str, limit: Option<u8>| {
            let lower = certificate("CA", 20, &key(2), "CA", &key(4), true);
            let upper = certificate("CA", 21, &key(4), issuer, &key(signer), true);
            let mut case = chain(current(), current());
            case.intermediates = vec![
                lower,
                match limit {
                    Some(limit) => limited(&upper, &key(signer), limit),
                    None => upper,
                },
            ];
            case.crls = vec![
                crl("CA", &key(2), current()),
                crl("CA", &key(4), current()),
                crl(issuer, &key(1), current()),
            ];
            case.chosen = vec![0, 1, 2];
            case.names_issuer = true;
            case
        };
        let mut by_another = made("root", None);
        by_another.crls[2] = crl("root", &key(9), current());
        by_another.by_another_key = vec![(2, another.to_der().unwrap())];
        let mut ambiguous = made("root", None);
        ambiguous.names_issuer = false;
        for (what, case, rejects) in [
            ("another key", by_another, false),
            ("respelled", made("ROOT", None), false),
            ("path length", made("root", Some(0)), false),
            ("ambiguous", ambiguous, true),
        ] {
            assert_eq!(case.confirm(rejects).is_none(), signer == 1, "{what}");
        }
    }
}

/// `certificate` with a keyUsage of keyCertSign alone, signed again.
fn without_crl_sign(
    certificate: &CertificateDer<'_>,
    issuer_key: &SigningKey,
) -> CertificateDer<'static> {
    let mut made = Certificate::from_der(certificate).unwrap();
    for extension in made.tbs_certificate.extensions.iter_mut().flatten() {
        if extension.extn_id == ObjectIdentifier::new_unwrap("2.5.29.15") {
            extension.extn_value = OctetString::new([3, 2, 2, 4]).unwrap();
        }
    }
    let signature: Signature = issuer_key.sign(&made.tbs_certificate.to_der().unwrap());
    made.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    CertificateDer::from(made.to_der().unwrap())
}

/// PATH-022: under a root whose email constraint webpki does not apply, `X` and
/// `Y` issue each other, each key in three point forms, so webpki would try more
/// orders than its limit of 100 signature checks allows.
#[test]
fn names_webpki_refuses_on_a_path_of_many_orders_are_predicted() {
    let mut compact = key(2)
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    let mut compact_y = key(5)
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    (compact[0], compact_y[0]) = (5, 5);
    let host = |bytes: &[u8]| tlv(0x30, &tlv(0x81, bytes));
    let constraints = tlv(0x30, &tlv(0xa0, &host(b"example.com")));
    let names = tlv(0x30, &tlv(0x81, b"a@example.com"));
    let root = certificate("Y", 10, &key(5), "Y", &key(5), true);
    let signer = certificate("signer", 30, &key(3), "Y", &key(5), false);
    let mut case = chain(current(), current());
    case.root = with_extension(&root, "2.5.29.30", constraints, &key(5));
    case.signer = with_extension(&signer, "2.5.29.17", names, &key(5));
    case.intermediates = (0..3)
        .flat_map(|form| {
            let y = certificate("Y", 20 + 2 * form, &key(5), "X", &key(2), true);
            let x = certificate("X", 21 + 2 * form, &key(2), "Y", &key(5), true);
            match form {
                0 => [y, x],
                1 => [
                    compressed(&y, &key(5), &key(2)),
                    compressed(&x, &key(2), &key(5)),
                ],
                _ => [
                    with_point(&y, &compact_y, &key(2)),
                    with_point(&x, &compact, &key(5)),
                ],
            }
        })
        .collect();
    case.crls = vec![crl("Y", &key(5), current()), crl("X", &key(2), current())];
    case.chosen = vec![0, 1, 0, 1, 0, 1, 0];
    case.names_issuer = true;
    assert_eq!(case.confirm(false), None);
}

/// PATH-005: an exempt issuer's names take webpki to its limit of comparisons,
/// which is fatal, where its issuer has the same name too.
#[test]
fn webpkis_limit_of_comparisons_is_predicted_where_an_issuers_name_stands_twice() {
    let each = |label: &str, tag: u8| -> Vec<Vec<u8>> {
        (0..500)
            .map(|at| tlv(tag, alloc::format!("{label}{at}.example").as_bytes()))
            .collect()
    };
    let subtrees: Vec<u8> = each("excluded", 0x82)
        .iter()
        .flat_map(|base| tlv(0x30, base))
        .collect();
    let mut case = email_constrained_renewal([&key(2), &key(2)], None);
    let upper = certificate("X", 21, &key(2), "root", &key(1), true);
    let constraints = tlv(0x30, &tlv(0xa1, &subtrees));
    let upper = with_extension(&upper, "2.5.29.30", constraints, &key(1));
    case.root = certificate("root", 10, &key(1), "root", &key(1), true);
    case.intermediates = vec![
        with_extension(
            &certificate("X", 20, &key(2), "X", &key(2), true),
            "2.5.29.17",
            tlv(0x30, &each("name", 0x82).concat()),
            &key(2),
        ),
        compressed(&upper, &key(2), &key(1)),
    ];
    assert_eq!(case.confirm(false), None);
}

/// Under a root whose email constraint webpki does not apply, a renewal of `X`
/// by itself in another point form; `signed` gives the keys that signed the
/// signer and the lower `X`, `without` the `X` whose keyUsage has no cRLSign.
fn email_constrained_renewal(signed: [&SigningKey; 2], without: Option<usize>) -> Case {
    let mailbox = |mailbox: &[u8]| tlv(0x30, &tlv(0x81, mailbox));
    let constraints = tlv(0x30, &tlv(0xa0, &mailbox(b"example.com")));
    let root = certificate("root", 10, &key(1), "root", &key(1), true);
    let signer = certificate("signer", 30, &key(3), "X", signed[0], false);
    let lower = certificate("X", 20, &key(2), "X", signed[1], true);
    let upper = certificate("X", 21, &key(2), "root", &key(1), true);
    let mut case = chain(current(), current());
    case.root = with_extension(&root, "2.5.29.30", constraints, &key(1));
    case.signer = with_extension(&signer, "2.5.29.17", mailbox(b"a@example.com"), signed[0]);
    case.intermediates = vec![lower, compressed(&upper, &key(2), &key(1))];
    if let Some(at) = without {
        let issuer = if at == 0 { signed[1].clone() } else { key(1) };
        case.intermediates[at] = without_crl_sign(&case.intermediates[at], &issuer);
    }
    case.crls = vec![
        crl("X", &key(2), current()),
        crl("root", &key(1), current()),
    ];
    case.chosen = vec![0, 0, 1];
    case.names_issuer = true;
    case
}

/// Another path of webpki's, past the names it refuses, hides no wrong choice on
/// the path itself: an issuer that may not sign CRLs, or a certificate its
/// issuer did not sign.
#[test]
fn a_way_around_names_webpki_refuses_hides_no_wrong_choice() {
    let (own, other) = (key(2), key(9));
    let confirm = |signed: [&SigningKey; 2], without| {
        email_constrained_renewal(signed, without).confirm(false)
    };
    assert_eq!(confirm([&own, &own], None), None);
    for (signed, without) in [
        ([&own, &own], Some(0)),
        ([&own, &own], Some(1)),
        ([&own, &other], None),
        ([&other, &own], None),
        ([&other, &other], None),
    ] {
        assert!(confirm(signed, without).is_some(), "{without:?}");
    }
    // A name rssig refuses too is no reason to judge each alone, which would
    // leave the root's constraint out.
    let mut case = email_constrained_renewal([&own, &own], None);
    let excluded = tlv(0x82, b"excluded.test");
    let root = certificate("root", 10, &key(1), "root", &key(1), true);
    let constraints = tlv(0x30, &tlv(0xa1, &tlv(0x30, &excluded)));
    case.root = with_extension(&root, "2.5.29.30", constraints, &key(1));
    let signer = certificate("signer", 30, &key(3), "X", &own, false);
    case.signer = with_extension(&signer, "2.5.29.17", tlv(0x30, &excluded), &own);
    assert!(case.confirm(false).is_some());
}

/// webpki may also take the certificates in another order, and find a path
/// length exceeded that holds on the path itself: that of the lowest of three.
#[test]
fn a_path_length_exceeded_only_in_another_order_is_predicted() {
    let mut case = renewed_under_path_length(current());
    let new = certificate("CA", 20, &key(2), "CA", &key(4), true);
    case.intermediates = vec![
        limited(&new, &key(4), 0),
        certificate("CA", 21, &key(4), "CA", &key(5), true),
        certificate("CA", 22, &key(5), "ROOT", &key(1), true),
    ];
    case.crls.insert(2, crl("CA", &key(5), current()));
    case.chosen = vec![0, 1, 2, 3];
    assert_eq!(case.confirm(false), None);
}

/// A CRL that does not clear the certificate is caught past the path length,
/// where webpki judges it on another path.
#[test]
fn an_expired_crl_past_webpkis_path_length_is_caught() {
    let mut case = renewed_under_path_length(current());
    let old = certificate("CA", 21, &key(4), "B", &key(5), true);
    case.intermediates[1] = limited(&old, &key(5), 0);
    case.intermediates
        .push(certificate("B", 22, &key(5), "root", &key(1), true));
    case.crls[2] = crl("B", &key(5), current());
    case.crls.push(crl(
        "root",
        &key(1),
        Crl {
            expires: Some(NOW - 5),
            ..current()
        },
    ));
    case.chosen = vec![0, 1, 2, 3];
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("CrlExpired"), "{message}");
}

/// The prediction is widened only where a certificate's issuer is, in the same
/// bytes, a subject higher up than the next: from the old key's certificate up
/// where a renewed key stands below it, and nowhere on another path.
#[test]
fn webpki_has_another_path_only_past_a_certificate_that_repeats_a_name() {
    let signer = certificate("signer", 10, &key(3), "CA", &key(2), false);
    let renewed = certificate("CA", 20, &key(2), "CA", &key(4), true);
    let old = certificate("CA", 21, &key(4), "root", &key(1), true);
    let other = certificate("CA", 20, &key(2), "B", &key(4), true);
    let above = certificate("B", 21, &key(4), "root", &key(1), true);
    let respelled = certificate("ca", 21, &key(4), "root", &key(1), true);
    let found = |path: &[&CertificateDer<'static>], top: &str| {
        let read: Vec<_> = path.iter().map(|der| PathCertificate::read(der)).collect();
        let top = PathCertificate::read(&certificate(top, 1, &key(1), top, &key(1), true)).subject;
        (0..path.len())
            .map(|at| another_path(&read, &top, at))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(&[&signer, &renewed, &old], "root"),
        [false, true, true]
    );
    assert_eq!(found(&[&signer, &other, &above], "root"), [false; 3]);
    assert_eq!(found(&[&signer, &renewed, &respelled], "root"), [false; 3]);
    assert_eq!(found(&[&signer, &renewed], "CA"), [false, true]);
}

/// PATH-004, PATH-037: a CA renewed once or twice, with or without another CA
/// above it, a pathLenConstraint only webpki finds exceeded, or none, a
/// respelled issuer at each place, or none, and a CRL with each difference of its
/// own at each place: rssig accepts each path, and webpki ends as predicted.
#[test]
fn webpki_ends_as_predicted_where_a_renewed_key_meets_each_other_difference() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Own {
        Released,
        Encoding,
        AnotherKey,
        Scope,
    }
    let point = directory("point");
    let another = SubjectPublicKeyInfo::from_key(*key(9).verifying_key()).unwrap();
    let another = another.to_der().unwrap();
    // The subjects from the signer's issuer up.
    for (cas, limited_at, limit) in [
        (&["CA", "CA"][..], 2, 0),
        (&["CA", "CA", "B"], 2, 0),
        (&["CA", "CA", "CA"], 3, 1),
    ] {
        let top = cas.len();
        let issuer = |at: usize| cas.get(at).copied().unwrap_or("root");
        let issuer_key = |at: usize| {
            if at == top {
                key(1)
            } else {
                key(20 + at as u8)
            }
        };
        // One CRL each, made once.
        let plain: Vec<_> = (0..=top)
            .map(|at| crl(issuer(at), &issuer_key(at), current()))
            .collect();
        for limits in [false, true] {
            for respelled in core::iter::once(None).chain((0..=top).map(Some)) {
                let mut path: Vec<_> = (0..=top)
                    .map(|at| {
                        let name = match respelled == Some(at) {
                            true => issuer(at).to_ascii_lowercase().replace("root", "ROOT"),
                            false => String::from(issuer(at)),
                        };
                        let made = match at {
                            0 => certificate("signer", 10, &key(3), &name, &issuer_key(0), false),
                            _ => certificate(
                                cas[at - 1],
                                10 + at as u32,
                                &issuer_key(at - 1),
                                &name,
                                &issuer_key(at),
                                true,
                            ),
                        };
                        match limits && at == limited_at {
                            true => limited(&made, &issuer_key(at), limit),
                            false => made,
                        }
                    })
                    .collect();
                let kinds = [Own::Released, Own::Encoding, Own::AnotherKey, Own::Scope];
                let owns = (0..=top).flat_map(|at| kinds.map(|own| Some((at, own))));
                for own in core::iter::once(None).chain(owns) {
                    let mut case = chain(current(), current());
                    case.crls = plain.clone();
                    case.chosen = (0..=top).collect();
                    case.names_issuer = true;
                    let made = path.clone();
                    if let Some((at, own)) = own {
                        let of = |content| crl(issuer(at), &issuer_key(at), content);
                        case.crls[at] = match own {
                            Own::Released => of(Crl {
                                released: vec![10 + at as u32],
                                ..current()
                            }),
                            Own::Encoding => reissued_printable(&plain[at], &issuer_key(at)),
                            Own::AnotherKey => {
                                case.by_another_key = vec![(at, another.clone())];
                                crl(issuer(at), &key(9), current())
                            }
                            Own::Scope => {
                                path[at] =
                                    with_points(&made[at], point_named(&point), &issuer_key(at));
                                of(partition(&point, &[]))
                            }
                        };
                    }
                    case.signer = path[0].clone();
                    case.intermediates = path[1..].to_vec();
                    path = made;
                    assert_eq!(
                        case.confirm(false),
                        None,
                        "{cas:?}, limits {limits}, respelled {respelled:?}, {own:?}"
                    );
                }
            }
        }
    }
}

/// PATH-004, PATH-037: of an issuer past webpki's path length and a respelled
/// one, webpki stops at the lower on the path, and at the path length when the
/// two are one.
#[cfg(feature = "std")]
#[test]
fn an_issuer_past_webpkis_path_length_and_a_respelled_one_are_predicted_by_the_lower() {
    let mut one = renewed_under_path_length(current());
    let old = certificate("CA", 21, &key(4), "ROOT", &key(1), true);
    one.intermediates[1] = limited(&old, &key(1), 0);
    let mut below = renewed_under_path_length(current());
    below.signer = certificate("signer", 30, &key(3), "ca", &key(2), false);
    for (case, confirmed, path_length) in [(one, 2, 1), (below, 0, 0)] {
        let counts = counted(&case, false);
        assert_eq!(
            (counts.confirmed, counts.path_length),
            (confirmed, path_length)
        );
    }
}

/// PATH-004: webpki stops before it judges that issuer, so the scope of its
/// CRL is proved here: a partition for another point is caught.
#[test]
fn an_issuer_past_webpkis_path_length_with_a_partition_for_another_point_is_caught() {
    let case = renewed_under_path_length(partition(&uri("other.crl"), &[]));
    unproved(&case, 2, Some(PredictedDifference::PathLength));
}

/// CRL-T135: webpki stops before it judges a certificate under a respelled
/// issuer, so the scope of its CRL is proved here: a partition for another
/// point is caught (CRL-010).
#[test]
fn a_respelled_signer_with_a_partition_for_another_point_is_caught() {
    let mut case = respelled(partition(&uri("other.crl"), &[]), current());
    case.signer = with_points(&case.signer, point_named(&uri("mine.crl")), &key(2));
    unproved_scope(&case, 0);
}

/// CRL-T135: the partition's URI is the signer's, so only its
/// onlyContainsCACerts leaves the signer out, which `webpki_authoritative`
/// does not read (CRL-010).
#[test]
fn a_respelled_signer_with_a_partition_its_role_leaves_it_out_of_is_caught() {
    let mut case = respelled(partition(&uri("mine.crl"), CAS_ONLY), current());
    case.signer = with_points(&case.signer, point_named(&uri("mine.crl")), &key(2));
    unproved_scope(&case, 0);
}

/// CRL-T135: every certificate above a respelled issuer is predicted too,
/// so the CA's partition is proved as the signer's is (CRL-010).
#[test]
fn a_partition_for_another_point_above_a_respelled_signer_is_caught() {
    let mut case = respelled(current(), partition(&uri("other.crl"), &[]));
    case.intermediates[0] = with_points(
        &case.intermediates[0],
        point_named(&uri("mine.crl")),
        &key(1),
    );
    unproved_scope(&case, 1);
}

/// CRL-T135: the mirror of the role test, on a CA: onlyContainsUserCerts
/// leaves it out of a partition that names its point (CRL-010).
#[test]
fn a_user_only_partition_above_a_respelled_signer_is_caught() {
    let mut case = respelled(current(), partition(&uri("mine.crl"), USERS_ONLY));
    case.intermediates[0] = with_points(
        &case.intermediates[0],
        point_named(&uri("mine.crl")),
        &key(1),
    );
    unproved_scope(&case, 1);
}

/// CRL-T135: `webpki_authoritative` takes points that do not decode for
/// authoritative, which webpki's own run does not back up here (CRL-010).
#[test]
fn a_respelled_signer_whose_points_do_not_decode_is_caught_under_a_partition() {
    let mut case = respelled(partition(&uri("mine.crl"), &[]), current());
    // A SEQUENCE whose one member is no DistributionPoint.
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x04, &[])), &key(2));
    unproved_scope(&case, 0);
}

/// CRL-T135: points that do not decode are not "no points" to
/// `scope_name_holds` either, whose issuer-name match would else prove a
/// partition named after the issuer (review of PR #359, round 1) (CRL-010).
#[test]
fn a_respelled_signer_whose_points_do_not_decode_is_caught_under_the_issuers_name() {
    let directory = tlv(0xa4, &name("ca").to_der().unwrap());
    let mut case = respelled(partition(&directory, &[]), current());
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x04, &[])), &key(2));
    unproved_scope(&case, 0);
}

/// CRL-T135, CRL-T130: a partition whose name x509-cert does not decode (an
/// x400Address the signer does not hold), and one whose point is malformed,
/// prove nothing, even of a signer that lists no points, which
/// `webpki_authoritative` answers before it reads the partition (CRL-010).
#[test]
fn a_respelled_signer_with_a_partition_of_an_x400_address_or_a_malformed_name_is_caught() {
    for name in [x400(), [uri("mine.crl"), tlv(0x89, &[])].concat()] {
        let case = respelled(partition(&name, &[]), current());
        unproved_scope(&case, 0);
    }
}

fn x400() -> Vec<u8> {
    tlv(0xa3, &tlv(0x30, &[]))
}

/// The GeneralName of the directoryName `CN=CRL-T100 {value}`, its value a
/// UniversalString, which x509-cert does not decode.
fn universal(value: &str) -> Vec<u8> {
    let text = alloc::format!("CRL-T100 {value}");
    let ucs4: Vec<u8> = text
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();
    let cn = tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x1c, &ucs4)].concat());
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &cn)))
}

/// The chain with a signer that lists the point `mine.crl` and has an
/// issuerAltName of `alternatives`, below a CRL of this partition.
fn undecoded(alternatives: &[u8], partition: Crl) -> Case {
    let mut case = chain(partition, current());
    case.signer = with_points(&case.signer, point_named(&uri("mine.crl")), &key(2));
    if !alternatives.is_empty() {
        let names = tlv(0x30, alternatives);
        case.signer = with_extension(&case.signer, "2.5.29.18", names, &key(2));
    }
    case
}

/// CRL-T130: a partition with a name x509-cert does not decode is confirmed
/// where webpki matches a URI beside it, and a predicted difference where only
/// such a name, of the partition or of the issuerAltName, covers the signer (CRL-010).
#[cfg(feature = "std")]
#[test]
fn a_partition_with_a_name_x509_cert_does_not_decode_is_judged_by_its_names() {
    let mine = [x400(), uri("mine.crl")].concat();
    let alternative = [x400(), uri("alternative.crl")].concat();
    for (at, (case, scope_name)) in [
        (undecoded(&[], partition(&mine, &[])), 0),
        (undecoded(&[], partition(&mine, USERS_ONLY)), 0),
        (undecoded(&[], partition(&universal("ca"), &[])), 1),
        (undecoded(&x400(), partition(&x400(), &[])), 1),
        (
            undecoded(&alternative, partition(&uri("alternative.crl"), &[])),
            1,
        ),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            counted(case, false),
            crate::RevocationCrosscheckCounts {
                paths: 1,
                confirmed: 2 - scope_name,
                scope_name: *scope_name,
                ..Default::default()
            },
            "case {at}"
        );
    }
}

/// CRL-T130: such a partition that covers the signer by no name, or whose role
/// leaves it out, is no predicted difference: rssig choosing it is caught (CRL-010).
#[test]
fn a_partition_with_a_name_x509_cert_does_not_decode_for_another_point_is_caught() {
    let other = [x400(), uri("other.crl")].concat();
    let mine = [x400(), uri("mine.crl")].concat();
    let malformed = [uri("mine.crl"), tlv(0x89, &[])].concat();
    let short = [&uri("alternative.crl")[..], &[0x89, 0]].concat();
    for case in [
        undecoded(&[], partition(&x400(), &[])),
        undecoded(&[], partition(&other, &[])),
        undecoded(&[], partition(&universal("other"), &[])),
        undecoded(&[], partition(&universal("CA"), CAS_ONLY)),
        undecoded(&[], partition(&mine, CAS_ONLY)),
        undecoded(&x400(), partition(&universal("other"), &[])),
        undecoded(&short, partition(&uri("alternative.crl"), &[])),
    ] {
        let message = case.confirm(false).expect("the cross-check catches it");
        assert!(message.contains(DISAGREES), "{message}");
        assert!(!message.contains("ScopeName"), "{message}");
    }
    // A malformed point is not read, whatever webpki finds in it.
    let signer = Certificate::from_der(&undecoded(&[], current()).signer).unwrap();
    for (name, holds) in [(&malformed, false), (&mine, true)] {
        let crl = crl("CA", &key(2), partition(name, &[]));
        assert_eq!(scope_name_holds(&crl.tbs, &signer), holds);
        assert_eq!(webpki_authoritative(&crl.tbs, &signer), holds);
    }
}

/// `tbs` with this issuingDistributionPoint.
fn with_scope(mut tbs: TbsCertList, value: Vec<u8>) -> TbsCertList {
    let mut extensions = tbs.crl_extensions.iter_mut().flatten();
    let scope = extensions.find(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.28"));
    scope.unwrap().extn_value = OctetString::new(value).unwrap();
    tbs
}

/// CRL-006 and CRL-010: where a point for some reasons comes first, one of the
/// issuer-relative points proves a partition by role alone of sixteen, not of
/// more.
#[test]
fn a_partition_by_role_is_not_proved_by_one_of_too_many_relative_points() {
    let partition = with_scope(scoped(&[], self::name("CA")), tlv(0x30, USERS_ONLY));
    let some_reasons = [tlv(0xa0, &tlv(0xa0, &uri("a.crl"))), vec![0x81, 2, 6, 0x40]].concat();
    for (count, holds) in [(16, true), (17, false)] {
        let mut points = tlv(0x30, &some_reasons);
        points.extend(tlv(0x30, &relative_name("a")).repeat(count));
        let signer = signer_with(&[("2.5.29.31", tlv(0x30, &points))]);
        assert_eq!(scope_name_holds(&partition, &signer), holds, "{count}");
    }
}

/// CRL-056: of a CRL's points, webpki reads a fullName alone.
#[test]
fn a_point_is_named_in_full_by_a_full_name_alone() {
    let relative = tlv(0x30, &relative_name("sec10"));
    let read =
        extension_value::<crate::x509_model::extensions::IssuingDistributionPoint>(&relative);
    assert!(read.unwrap().distribution_point.is_some());
    for (value, in_full) in [
        (tlv(0x30, &tlv(0xa0, &tlv(0xa0, &uri("mine.crl")))), true),
        (relative, false),
        (tlv(0x30, USERS_ONLY), false),
        (tlv(0x30, &[]), false),
        (vec![5, 0], false),
    ] {
        let partition = with_scope(scoped(&[], self::name("CA")), value);
        assert_eq!(names_point_in_full(&partition), in_full);
    }
}

/// CRL-006: a partition by role alone is proved by its role, and one without a
/// role or a name by nothing (CRL-010).
#[test]
fn a_partition_without_a_name_is_proved_by_its_role() {
    for (flags, holds) in [
        (USERS_ONLY, true),
        (CAS_ONLY, false),
        (&[0x81, 1, 0][..], false),
        (&[], false),
    ] {
        let partition = with_scope(scoped(&[], self::name("CA")), tlv(0x30, flags));
        assert_eq!(
            scope_name_holds(&partition, &signer_with(&[])),
            holds,
            "{flags:02x?}"
        );
    }
}

/// CRL-006: a certificate decided by a CRL scoped by its role alone is
/// predicted, whether or not it lists a point, one of a cRLIssuer included; the
/// CRL of a CA alike.
#[cfg(feature = "std")]
#[test]
fn a_role_without_a_point_is_a_predicted_difference() {
    let of = |flags: &[u8]| Crl {
        scope: Some(tlv(0x30, flags)),
        ..current()
    };
    let point = tlv(0xa0, &tlv(0xa0, &uri("mine.crl")));
    let issuer = [
        &point[..],
        &tlv(0xa2, &tlv(0xa4, &name("CA").to_der().unwrap())),
    ]
    .concat();
    for (at, case) in [
        chain(of(USERS_ONLY), current()),
        chain(current(), of(CAS_ONLY)),
        listing_point(&point, of(USERS_ONLY)),
        listing_point(&issuer, of(USERS_ONLY)),
    ]
    .iter()
    .enumerate()
    {
        let predicted = crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 1,
            role_without_point: 1,
            ..Default::default()
        };
        assert_eq!(counted(case, false), predicted, "case {at}");
    }
    // Its role leaves the certificate out, its only point carries reasons, or
    // the CRL lists the certificate.
    let reasons = [&point[..], &[0x81, 2, 6, 0x40]].concat();
    let difference = Some(PredictedDifference::RoleWithoutPoint);
    unproved(&chain(of(CAS_ONLY), current()), 0, difference);
    unproved(&chain(current(), of(USERS_ONLY)), 1, difference);
    unproved(&listing_point(&reasons, of(USERS_ONLY)), 0, difference);
    let revoking = Crl {
        revoked: vec![30],
        ..of(USERS_ONLY)
    };
    let message = chain(revoking, current())
        .confirm(false)
        .expect("it is caught");
    assert!(message.contains("lists as revoked"), "{message}");
}

/// CRL-T130: a relative name x509-cert does not decode expands under the CRL's
/// issuer with its UniversalString restored, and webpki takes no dNSName for a
/// URI of the same octets (CRL-010).
#[test]
fn a_written_scope_expands_under_the_restored_issuer_and_compares_uris_alone() {
    let ucs4: Vec<u8> = "sec10".bytes().flat_map(|c| [0, 0, 0, c]).collect();
    let relative = tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x1c, &ucs4)].concat());
    let value = tlv(0x30, &tlv(0xa0, &tlv(0xa1, &relative)));
    let partition = with_scope(scoped(&[], placeholder_ca()), value);
    let point = tlv(0x30, &tlv(0x30, &relative_name("sec10")));
    let mut signer = signer_with(&[("2.5.29.31", point)]);
    signer.tbs_certificate.issuer = placeholder_ca();
    assert!(scope_name_holds(&partition, &signer));

    let listing = signer_with(&[("2.5.29.31", point_named(&uri("mine.crl")))]);
    let of = |name: Vec<u8>| scoped(&[x400(), name], self::name("CA"));
    assert!(webpki_authoritative(&of(uri("mine.crl")), &listing));
    assert!(!webpki_authoritative(&of(tlv(0x82, b"mine.crl")), &listing));
}

/// CRL-T135: a respelled path whose partition does cover the certificate is
/// predicted: by a URI webpki matches, by a directoryName only
/// `scope_name_holds` matches, its point's or the issuer's as the CA spells
/// it (CRL-009, CRL-041), by a full CRL, and by the issuer's name of a signer
/// that lists no points (CRL-T136, CRL-010).
#[cfg(feature = "std")]
#[test]
fn a_respelled_signer_with_a_partition_of_its_scope_is_predicted() {
    let listing = |point: &[u8], crl: Crl| {
        let mut case = respelled(crl, current());
        case.signer = with_points(&case.signer, point_named(point), &key(2));
        case
    };
    let directory = tlv(0xa4, &name("point").to_der().unwrap());
    let issuer = tlv(0xa4, &name("CA").to_der().unwrap());
    let cases = [
        listing(&uri("mine.crl"), partition(&uri("mine.crl"), &[])),
        listing(&uri("mine.crl"), partition(&issuer, &[])),
        listing(&uri("mine.crl"), partition(&uri("mine.crl"), USERS_ONLY)),
        listing(&directory, partition(&directory, &[])),
        listing(&uri("mine.crl"), current()),
        respelled(partition(&issuer, &[]), current()),
    ];
    for (at, case) in cases.iter().enumerate() {
        assert_eq!(
            counted(case, false),
            crate::RevocationCrosscheckCounts {
                paths: 1,
                issuer_name_spelling: 2,
                ..Default::default()
            },
            "case {at}"
        );
    }
}

/// The scope proof's panic of a case, which rssig accepts, for the
/// certificate at `position` judged with `difference`.
fn unproved(case: &Case, position: usize, difference: Option<PredictedDifference>) {
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(
        message.contains(&alloc::format!(
            "certificate {position} ({difference:?}) with a CRL whose scope"
        )),
        "{message}"
    );
}

/// The GeneralName of the directoryName `CN=CRL-T100 {value}`.
fn directory(value: &str) -> Vec<u8> {
    tlv(0xa4, &name(value).to_der().unwrap())
}

/// `partition`, of a CRL without nextUpdate, which webpki is not handed.
fn without_next_update(name: &[u8], flags: &[u8]) -> Crl {
    Crl {
        next_update: false,
        ..partition(name, flags)
    }
}

/// CRL-T136: webpki takes any partition for a signer that lists no points, so
/// one that names neither its issuer nor an issuerAltName entry is caught by
/// the proof alone (CRL-009, CRL-010).
#[test]
fn a_signer_without_points_under_a_partition_for_another_name_is_caught() {
    for name in [uri("other.crl"), directory("Other")] {
        let case = chain(partition(&name, &[]), current());
        unproved(&case, 0, None);
    }
}

/// CRL-T136: the same of a CA above the signer (CRL-010).
#[test]
fn a_partition_for_another_name_above_a_signer_without_points_is_caught() {
    let case = chain(current(), partition(&directory("Other"), &[]));
    unproved(&case, 1, None);
}

/// CRL-T136: and under a respelled issuer, where CRL-T135 proved the role
/// alone (CRL-010).
#[test]
fn a_respelled_signer_without_points_under_a_partition_for_another_name_is_caught() {
    let case = respelled(partition(&uri("other.crl"), &[]), current());
    unproved(&case, 0, Some(PredictedDifference::IssuerNameSpelling));
}

/// CRL-T136: webpki is handed no CRL without nextUpdate, so it judges neither
/// the name nor the role: a partition for another name, and one named after
/// the issuer that leaves the signer out (CRL-010).
#[test]
fn a_signer_without_points_is_caught_under_a_crl_without_next_update() {
    for crl in [
        without_next_update(&directory("Other"), &[]),
        without_next_update(&directory("CA"), CAS_ONLY),
    ] {
        let case = chain(crl, current());
        unproved(&case, 0, Some(PredictedDifference::WithoutNextUpdate));
    }
}

/// CRL-T136: of a CRL whose issuer is spelled otherwise webpki says only that
/// it finds none, which is what is predicted (CRL-010).
#[test]
fn a_signer_without_points_is_caught_under_a_crl_of_another_spelling() {
    let mut case = chain(partition(&directory("Other"), &[]), current());
    case.crls[0] = reissued_printable(&case.crls[0], &key(2));
    unproved(&case, 0, Some(PredictedDifference::IssuerEncoding));
}

/// CRL-T136: points that do not decode are not the signer's own points, so the
/// partition needs the proof, which `scope_name_holds` refuses them (CRL-010).
#[test]
fn a_signer_whose_points_do_not_decode_is_caught_under_a_crl_without_next_update() {
    let mut case = chain(without_next_update(&directory("CA"), &[]), current());
    // A SEQUENCE whose one member is no DistributionPoint.
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x04, &[])), &key(2));
    unproved(&case, 0, Some(PredictedDifference::WithoutNextUpdate));
}

/// CRL-T136: an empty list of points lists no point either, though the
/// signer has the extension (CRL-010).
#[test]
fn a_signer_with_an_empty_list_of_points_is_caught_under_a_crl_without_next_update() {
    let mut case = chain(without_next_update(&directory("Other"), &[]), current());
    case.signer = with_points(&case.signer, tlv(0x30, &[]), &key(2));
    unproved(&case, 0, Some(PredictedDifference::WithoutNextUpdate));
}

/// CRL-T136: a partition that names a signer without points covers it and is
/// confirmed: by its issuer's name as written and as CRL-041 matches it, and
/// by an entry of its issuerAltName (CRL-009, CRL-010).
#[cfg(feature = "std")]
#[test]
fn a_signer_without_points_under_a_partition_that_names_it_is_confirmed() {
    let alternative = uri("alternative");
    let mut by_alternative = chain(partition(&alternative, &[]), current());
    by_alternative.signer = with_extension(
        &by_alternative.signer,
        "2.5.29.18",
        tlv(0x30, &alternative),
        &key(2),
    );
    let cases = [
        chain(partition(&directory("CA"), &[]), current()),
        chain(partition(&directory("ca"), &[]), current()),
        by_alternative,
    ];
    for (at, case) in cases.iter().enumerate() {
        assert_eq!(
            counted(case, false),
            crate::RevocationCrosscheckCounts {
                paths: 1,
                confirmed: 2,
                ..Default::default()
            },
            "case {at}"
        );
    }
}

/// The RDN `CN={value}` as a nameRelativeToCRLIssuer holds it: without the
/// SET's header.
fn relative_rdn(value: &str) -> Vec<u8> {
    let attribute = [tlv(6, &[0x55, 4, 3]), tlv(0x0c, value.as_bytes())].concat();
    tlv(0x30, &attribute)
}

/// A distributionPoint field named `CN={value}` relative to the CRL's issuer.
fn relative_name(value: &str) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa1, &relative_rdn(value)))
}

/// A CRL that names its point `CN={value}` relative to its issuer, with
/// `flags` after it (CRL-T132).
fn relative_partition(value: &str, flags: &[u8]) -> Crl {
    Crl {
        scope: Some(tlv(0x30, &[&relative_name(value), flags].concat())),
        ..current()
    }
}

/// The GeneralName of the directoryName that `CN={value}` relative to the
/// chain's CA is.
#[cfg(feature = "std")]
fn relative_in_full(value: &str) -> Vec<u8> {
    let ca = name("CA").to_der().unwrap();
    let rdn = tlv(0x31, &relative_rdn(value));
    let body = [crate::der::one(&ca, 0x30).unwrap().body, &rdn].concat();
    tlv(0xa4, &tlv(0x30, &body))
}

/// The chain whose signer lists one point, of the fields `point`, under `crl`.
fn listing_point(point: &[u8], crl: Crl) -> Case {
    let mut case = chain(crl, current());
    case.signer = with_points(&case.signer, tlv(0x30, &tlv(0x30, point)), &key(2));
    case
}

/// CRL-T132: a certificate decided by a CRL that names its point relative to
/// its issuer is predicted: matched by the same relative name, by the
/// directoryName it is (as CRL-041 compares names) and by an entry of the
/// issuerAltName; and under a respelled issuer, where webpki could not build
/// the chain either (CRL-010).
#[cfg(feature = "std")]
#[test]
fn a_partition_named_relative_to_its_issuer_is_a_predicted_difference() {
    let partition = || relative_partition("sec10", &[]);
    let in_full = |value| tlv(0xa0, &tlv(0xa0, &relative_in_full(value)));
    let mut alternative = chain(partition(), current());
    alternative.signer = with_extension(
        &alternative.signer,
        "2.5.29.18",
        tlv(0x30, &relative_in_full("sec10")),
        &key(2),
    );
    let mut spelled = respelled(partition(), current());
    let points = tlv(0x30, &tlv(0x30, &relative_name("sec10")));
    spelled.signer = with_points(&spelled.signer, points, &key(2));
    let predicted = crate::RevocationCrosscheckCounts {
        paths: 1,
        confirmed: 1,
        issuer_relative_point: 1,
        ..Default::default()
    };
    let cases = [
        listing_point(&relative_name("sec10"), partition()),
        listing_point(&relative_name("SEC10"), partition()),
        listing_point(&in_full("sec10"), partition()),
        listing_point(&in_full("SEC10"), partition()),
        listing_point(
            &relative_name("sec10"),
            relative_partition("sec10", USERS_ONLY),
        ),
        alternative,
    ];
    for (at, case) in cases.iter().enumerate() {
        assert_eq!(counted(case, false), predicted, "case {at}");
    }
    assert_eq!(
        counted(&spelled, false),
        crate::RevocationCrosscheckCounts {
            confirmed: 0,
            issuer_name_spelling: 1,
            ..predicted
        }
    );
    // Without nextUpdate it is the CRL webpki cannot parse for that.
    let without = Crl {
        next_update: false,
        ..partition()
    };
    assert_eq!(
        counted(&listing_point(&relative_name("sec10"), without), false),
        crate::RevocationCrosscheckCounts {
            issuer_relative_point: 0,
            without_next_update: 1,
            ..predicted
        }
    );
}

/// CRL-T132: webpki is handed no such CRL, so its scope is proved here, of a
/// certificate that lists points too: a partition for another point, one whose
/// role leaves the signer out, one a point with reasons matches, and one that
/// names neither the issuer nor an issuerAltName entry of a signer without
/// points are caught, with and without nextUpdate (CRL-010).
#[test]
fn a_relative_partition_that_does_not_cover_the_signer_is_caught() {
    let reasons = [relative_name("sec10"), alloc::vec![0x81, 2, 6, 0x40]].concat();
    let cases: [&dyn Fn(bool) -> Case; 5] = [
        &|next_update| {
            let crl = relative_partition("other", &[]);
            listing_point(&relative_name("sec10"), Crl { next_update, ..crl })
        },
        &|next_update| {
            let crl = relative_partition("sec10", &[]);
            let point = tlv(0xa0, &tlv(0xa0, &uri("mine.crl")));
            listing_point(&point, Crl { next_update, ..crl })
        },
        &|next_update| {
            let crl = relative_partition("sec10", CAS_ONLY);
            listing_point(&relative_name("sec10"), Crl { next_update, ..crl })
        },
        &|next_update| {
            let crl = relative_partition("sec10", &[]);
            listing_point(&reasons, Crl { next_update, ..crl })
        },
        &|next_update| {
            let crl = relative_partition("sec10", &[]);
            chain(Crl { next_update, ..crl }, current())
        },
    ];
    for case in cases {
        for (next_update, difference) in [
            (true, PredictedDifference::IssuerRelativePoint),
            (false, PredictedDifference::WithoutNextUpdate),
        ] {
            unproved(&case(next_update), 0, Some(difference));
        }
    }
}

/// webpki reading a chosen CRL that rssig predicts it cannot, or refusing it
/// for another defect, is caught: one without nextUpdate and one that names its
/// point relative to its issuer (CRL-010).
#[test]
fn a_chosen_crl_webpki_reads_otherwise_than_predicted_is_caught() {
    use super::super::crl_reading::{CrlDefect, CrlReading};
    for case in [
        chain(Crl::default(), current()),
        listing_point(&relative_name("sec10"), relative_partition("sec10", &[])),
    ] {
        assert_eq!(case.confirm(false), None);
        for reading in [
            CrlReading::Admitted,
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ] {
            let message = webpki_crl::tests::with_planted(&case.crls[0].bytes, reading, || {
                case.confirm(false).expect("the cross-check catches it")
            });
            assert!(message.contains("webpki read as"), "{message}");
        }
    }
}

/// CRL-T132: a certificate such a CRL lists is caught from the CRL itself, and
/// so is a CRL of another issuer (CRL-010).
#[test]
fn a_relative_partition_that_lists_the_signer_or_is_another_issuers_is_caught() {
    let revoking = Crl {
        revoked: vec![30],
        ..relative_partition("sec10", &[])
    };
    let mut case = listing_point(&relative_name("sec10"), revoking);
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("lists as revoked"), "{message}");
    case.crls[0] = crl("Other", &key(2), relative_partition("sec10", &[]));
    let message = case.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("of another issuer"), "{message}");
}

/// The chain whose signer's CRL another key (4) of its issuer signed
/// (CRL-007), and is recorded as signed by `recorded`.
fn by_another_key(signer_crl: Crl, recorded: &SigningKey) -> Case {
    let mut case = chain(current(), current());
    case.crls[0] = crl("CA", &key(4), signer_crl);
    let spki = SubjectPublicKeyInfo::from_key(*recorded.verifying_key()).unwrap();
    case.by_another_key = vec![(0, spki.to_der().unwrap())];
    case
}

/// CRL-007: webpki verifies a CRL under the issuer's key on the path alone, so
/// it rejects the signature of one another key signed, and the rest of the
/// path is confirmed.
#[cfg(feature = "std")]
#[test]
fn a_crl_of_another_key_is_a_predicted_difference() {
    assert_eq!(
        counted(&by_another_key(current(), &key(4)), false),
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 1,
            another_key: 1,
            ..Default::default()
        }
    );
}

/// The key rssig records for such a CRL must have signed it, and must not be
/// the issuer's own (CRL-007).
#[test]
fn a_crl_recorded_under_a_key_that_did_not_sign_it_is_caught() {
    let message = by_another_key(current(), &key(5)).confirm(false);
    let message = message.expect("the cross-check catches it");
    assert!(message.contains("that the other key"), "{message}");
    let mut own = by_another_key(current(), &key(2));
    own.crls[0] = crl("CA", &key(2), current());
    let message = own.confirm(false).expect("the cross-check catches it");
    assert!(message.contains("own key did"), "{message}");
}

/// webpki stops at such a CRL's signature, before its entries, so a listing
/// rssig missed is read from the CRL (CRL-007).
#[test]
fn a_certificate_a_crl_of_another_key_lists_as_revoked_is_caught() {
    let listed = Crl {
        revoked: vec![30],
        ..current()
    };
    let case = by_another_key(listed, &key(4));
    assert!(case.confirm(false).is_some());
}

/// TIME-015 beside a CRL of another key: a listing in an older CRL of the
/// issuer's own key counts there, so one that states a compromise makes the
/// discount wrong, also when the chosen CRL lists nothing; one in an older CRL
/// of the other key does so only beside a listing that counts, as any
/// authenticated one (CRL-007).
#[test]
fn a_discount_in_a_crl_of_another_key_is_proved_alike() {
    let mut case = by_another_key(superseded(), &key(4));
    case.signed_at = Some(NOW - 1_000);
    assert_eq!(case.confirm(false), None);
    for (chosen, signing, caught) in [
        (superseded(), 2, true),
        (superseded(), 4, true),
        (current(), 2, true),
        (current(), 4, false),
    ] {
        let mut beside = by_another_key(chosen, &key(4));
        beside.signed_at = Some(NOW - 1_000);
        beside.crls.push(crl("CA", &key(signing), older_revoking()));
        let recorded = beside.by_another_key[0].1.clone();
        if signing == 4 {
            beside.by_another_key.push((2, recorded));
        }
        if caught {
            not_discounted(&beside, "otherwise than after the signing time");
        } else {
            assert_eq!(beside.confirm(false), None);
        }
    }
    // One of that key that was not recorded is not authenticated.
    case.crls.push(crl("CA", &key(4), older_revoking()));
    let refused = case.confirm(false).unwrap();
    assert!(refused.contains("cannot be authenticated"), "{refused}");
}

/// PATH-022: webpki fails an rfc822Name or a URI under a constraint that
/// rssig finds it within, only once it has judged every status: at the root or
/// at the signer's CA that failure is predicted, and a signer or CA its chosen
/// CRL revokes is still caught.
#[test]
fn a_signer_within_an_email_or_uri_constraint_is_still_judged() {
    // The last is outside an excluded subtree that webpki takes it to be in
    // (PATH-023).
    let forms: [(u8, &[u8], u8, &[u8]); 3] = [
        (0x81, b"a@example.com", 0xa0, b"example.com"),
        (0x86, b"https://a.example.com/", 0xa0, b".example.com"),
        (0x82, b"*.example.com", 0xa1, b".www.example.com"),
    ];
    let constrained = |form: usize, signer_crl: Crl, ca_crl: Crl, at_root: bool| {
        let (tag, name, list, base) = forms[form];
        let mut case = chain(signer_crl, ca_crl);
        let names = tlv(0x30, &tlv(tag, name));
        case.signer = with_extension(&case.signer, "2.5.29.17", names, &key(2));
        let subtree = tlv(0x30, &tlv(tag, base));
        let value = tlv(0x30, &tlv(list, &subtree));
        let certificate = if at_root {
            &mut case.root
        } else {
            &mut case.intermediates[0]
        };
        *certificate = with_extension(certificate, "2.5.29.30", value, &key(1));
        case
    };
    let revoking = |serial| Crl {
        revoked: vec![serial],
        ..current()
    };
    for (form, at_root) in (0..forms.len()).flat_map(|form| [(form, true), (form, false)]) {
        assert_eq!(
            constrained(form, current(), current(), at_root).confirm(false),
            None
        );
        for (signer_crl, ca_crl) in [(revoking(30), current()), (current(), revoking(20))] {
            let message = constrained(form, signer_crl, ca_crl, at_root)
                .confirm(false)
                .expect("the cross-check catches it");
            assert!(message.contains("webpki Failed(CertRevoked)"), "{message}");
        }
    }
}

/// [`chain`] with a signer that is a CA for code signing (PATH-003), which
/// webpki refuses before it judges any certificate.
fn ca_signed(signer_crl: Crl, ca_crl: Crl) -> Case {
    let mut case = chain(signer_crl, ca_crl);
    case.signer = code_signing_ca(&certificate("signer", 30, &key(3), "CA", &key(2), true));
    case
}

/// The CA `ca`, issued by key 2, with the code-signing usage.
fn code_signing_ca(ca: &CertificateDer<'_>) -> CertificateDer<'static> {
    let usage = tlv(0x30, &tlv(6, CODE_SIGNING));
    with_extension(ca, "2.5.29.37", usage, &key(2))
}

/// PATH-003: every certificate of a path whose signer is a CA is predicted, one
/// whose CRL is for CAs only among them.
#[cfg(feature = "std")]
#[test]
fn a_signer_that_is_a_ca_is_a_predicted_difference() {
    let scoped = |flags| ca_signed(partition(&uri("mine.crl"), flags), current());
    let mut cas_only = scoped(CAS_ONLY);
    cas_only.signer = with_points(&cas_only.signer, point_named(&uri("mine.crl")), &key(2));
    for case in [ca_signed(current(), current()), cas_only] {
        assert_eq!(
            counted(&case, false),
            crate::RevocationCrosscheckCounts {
                paths: 1,
                ca_signer: 2,
                ..Default::default()
            }
        );
    }
}

/// PATH-003: what webpki does not judge on such a path is proved here: a wrong
/// acceptance is caught.
#[test]
fn a_wrong_acceptance_of_a_signer_that_is_a_ca_is_caught() {
    let caught = |case: &Case, why: &str| {
        let message = case.confirm(false).expect(why);
        assert!(message.contains(DISAGREES), "{why}: {message}");
        message
    };
    let revoking = |serial| Crl {
        revoked: vec![serial],
        ..current()
    };
    caught(&ca_signed(revoking(30), current()), "the signer revoked");
    caught(&ca_signed(current(), revoking(20)), "its issuer revoked");
    let expired = Crl {
        expires: Some(NOW - 1),
        ..current()
    };
    caught(&ca_signed(expired, current()), "an expired CRL");
    // By its place on the path the signer is an end entity; by its cA it is not.
    let mut users = ca_signed(partition(&uri("mine.crl"), USERS_ONLY), current());
    users.signer = with_points(&users.signer, point_named(&uri("mine.crl")), &key(2));
    let message = caught(&users, "a CRL for users only");
    assert!(
        message.contains("(Some(CaSigner)) with a CRL whose scope"),
        "{message}"
    );
    // Not for the usage.
    let mut usage = ca_signed(current(), current());
    let ca = certificate("signer", 30, &key(3), "CA", &key(2), true);
    let server = tlv(0x30, &tlv(6, &[43, 6, 1, 5, 5, 7, 3, 1]));
    usage.signer = with_extension(&ca, "2.5.29.37", server, &key(2));
    caught(&usage, "a signer for another usage");
    // Its issuer may not sign CRLs.
    let mut issuer = ca_signed(current(), current());
    issuer.intermediates[0] = without_crl_sign(&issuer.intermediates[0], &key(1));
    let message = caught(&issuer, "a CRL of an issuer without cRLSign");
    assert!(message.contains("has no cRLSign"), "{message}");
    // Signed by another key than its issuer's.
    let mut forged = ca_signed(current(), current());
    let ca = certificate("signer", 30, &key(3), "CA", &key(9), true);
    let code = tlv(0x30, &tlv(6, CODE_SIGNING));
    forged.signer = with_extension(&ca, "2.5.29.37", code, &key(9));
    caught(&forged, "a signer its issuer did not sign");
}

/// TIME-015's proof reads a partition by the signer's role, its cA
/// (PATH-003): a listing in one for its role counts, and one in a partition for
/// the other role does not, whichever role that is.
#[test]
fn a_discounted_listing_is_judged_by_the_signers_role() {
    let point = || tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &uri("mine.crl")))));
    let signed = |is_ca: bool, own: Crl| {
        let mut case = if is_ca {
            ca_signed(own, current())
        } else {
            chain(own, current())
        };
        case.signer = with_points(&case.signer, point(), &key(2));
        case.signed_at = Some(NOW - 300);
        case
    };
    for (is_ca, its, other) in [(false, USERS_ONLY, CAS_ONLY), (true, CAS_ONLY, USERS_ONLY)] {
        let listed = |flags| Crl {
            superseded: vec![30],
            ..partition(&uri("mine.crl"), flags)
        };
        let mut case = signed(is_ca, listed(its));
        assert_eq!(case.confirm(false), None, "cA {is_ca}");
        case.refused.push(RefusedCrl {
            issuer: name("CA").to_der().unwrap(),
            this_update: Some(NOW - 5_000),
            next_update: Some(NOW + 1),
            blocks: None,
            joined: false,
        });
        not_discounted(&case, "a current body that did not load claims its issuer");
        let mut case = signed(is_ca, superseded());
        let unusable = Crl {
            critical_number: true,
            ..listed(other)
        };
        case.crls.push(crl("CA", &key(2), unusable));
        assert_eq!(case.confirm(false), None, "cA {is_ca}");
    }
}

/// `crl`, signed again by `key`, with its thisUpdate the first second of 1950
/// (CRL-071).
#[cfg(feature = "std")]
fn issued_in_1950(crl: &LoadedCrl, key: &SigningKey) -> LoadedCrl {
    let list = CertificateList::from_der(&crl.bytes).unwrap();
    let written = list.tbs_cert_list.this_update.to_der().unwrap();
    let mut tbs = list.tbs_cert_list.to_der().unwrap();
    let date = tbs
        .windows(written.len())
        .position(|at| at == written)
        .unwrap();
    let early: &[u8] = match written[0] {
        0x17 => b"\x17\x0d500101000000Z",
        _ => b"\x18\x0f19500101000000Z",
    };
    tbs[date..date + early.len()].copy_from_slice(early);
    let signature: Signature = key.sign(&tbs);
    let signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    let algorithm = list.signature_algorithm.to_der().unwrap();
    let parts = [tbs, algorithm, signature.to_der().unwrap()].concat();
    LoadedCrl::load(
        &::der::asn1::AnyRef::new(::der::Tag::Sequence, &parts)
            .unwrap()
            .to_der()
            .unwrap(),
    )
    .unwrap()
}

/// CRL-071: a certificate decided by a CRL with a date before 1970 is predicted,
/// the rest of the path confirmed; without nextUpdate it is the CRL webpki
/// cannot parse for that; and one that lists the certificate is caught.
#[cfg(feature = "std")]
#[test]
fn a_crl_dated_before_1970_is_a_predicted_difference() {
    let early = |signer: Crl| {
        let mut case = chain(signer, current());
        case.crls[0] = issued_in_1950(&case.crls[0], &key(2));
        case
    };
    let predicted = crate::RevocationCrosscheckCounts {
        paths: 1,
        confirmed: 1,
        early_crl_date: 1,
        ..Default::default()
    };
    assert_eq!(counted(&early(current()), false), predicted);
    assert_eq!(
        counted(&early(Crl::default()), false),
        crate::RevocationCrosscheckCounts {
            early_crl_date: 0,
            without_next_update: 1,
            ..predicted
        }
    );
    let revoked = Crl {
        revoked: vec![30],
        ..current()
    };
    let message = early(revoked).confirm(false).expect("it is caught");
    assert!(message.contains("lists as revoked"), "{message}");
}

/// CRL-076: a certificate decided by a CRL with a value longer than webpki takes
/// is predicted, the rest of the path confirmed; one that lists the certificate
/// is caught, and so is webpki reading the CRL otherwise.
#[cfg(feature = "std")]
#[test]
fn a_crl_with_a_long_value_is_a_predicted_difference() {
    use super::super::crl_reading::{CrlDefect, CrlReading};
    let long = |signer: Crl| {
        let mut case = chain(signer, current());
        case.crls[0] = with_long_extension(&case.crls[0], &key(2));
        case
    };
    let case = long(current());
    assert_eq!(
        counted(&case, false),
        crate::RevocationCrosscheckCounts {
            paths: 1,
            confirmed: 1,
            long_crl_value: 1,
            ..Default::default()
        }
    );
    for reading in [
        CrlReading::Admitted,
        CrlReading::Rejected(CrlDefect::DeltaCrl),
    ] {
        let message = webpki_crl::tests::with_planted(&case.crls[0].bytes, reading, || {
            case.confirm(false).expect("the cross-check catches it")
        });
        assert!(message.contains("webpki read as"), "{message}");
    }
    let revoked = Crl {
        revoked: vec![30],
        ..current()
    };
    let message = long(revoked).confirm(false).expect("it is caught");
    assert!(message.contains("lists as revoked"), "{message}");
}

/// `crl` with a noncritical extension of 65,535 octets, signed by `key`.
#[cfg(feature = "std")]
fn with_long_extension(crl: &LoadedCrl, key: &SigningKey) -> LoadedCrl {
    let mut list = <x509_cert::crl::CertificateList as Decode>::from_der(&crl.bytes).unwrap();
    list.tbs_cert_list
        .crl_extensions
        .get_or_insert_with(Vec::new)
        .push(x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.2.3.4.5"),
            critical: false,
            extn_value: OctetString::new([0; 65_535]).unwrap(),
        });
    let signature: Signature = key.sign(&list.tbs_cert_list.to_der().unwrap());
    list.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    LoadedCrl::load(&list.to_der().unwrap()).unwrap()
}

/// CRL-077: a certificate decided by a v1 CRL, or by one without extensions, is
/// predicted, the rest of the path confirmed; one that lists the certificate is
/// caught, and so is webpki reading the CRL otherwise.
#[cfg(feature = "std")]
#[test]
fn a_crl_without_extensions_is_a_predicted_difference() {
    use super::super::crl_reading::{CrlDefect, CrlReading};
    use x509_cert::Version;
    let plain = |signer: Crl, version: Version| {
        let mut case = chain(signer, current());
        case.crls[0] = without_extensions(&case.crls[0], version, &key(2));
        case
    };
    for version in [Version::V1, Version::V2] {
        let case = plain(current(), version);
        assert_eq!(
            counted(&case, false),
            crate::RevocationCrosscheckCounts {
                paths: 1,
                confirmed: 1,
                without_crl_extensions: 1,
                ..Default::default()
            }
        );
        for reading in [
            CrlReading::Admitted,
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ] {
            let message = webpki_crl::tests::with_planted(&case.crls[0].bytes, reading, || {
                case.confirm(false).expect("the cross-check catches it")
            });
            assert!(message.contains("webpki read as"), "{message}");
        }
        let revoked = Crl {
            revoked: vec![30],
            ..current()
        };
        let message = plain(revoked, version)
            .confirm(false)
            .expect("it is caught");
        assert!(message.contains("lists as revoked"), "{message}");
    }
}

/// `crl` of `version` and without extensions, signed by `key`.
#[cfg(feature = "std")]
fn without_extensions(crl: &LoadedCrl, version: x509_cert::Version, key: &SigningKey) -> LoadedCrl {
    let mut list = <x509_cert::crl::CertificateList as Decode>::from_der(&crl.bytes).unwrap();
    list.tbs_cert_list.version = version;
    list.tbs_cert_list.crl_extensions = None;
    let signature: Signature = key.sign(&list.tbs_cert_list.to_der().unwrap());
    list.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    LoadedCrl::load(&list.to_der().unwrap()).unwrap()
}
