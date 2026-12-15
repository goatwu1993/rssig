//! The revocation cross-check on paths built here (CRL-T100): each test
//! hands `confirm` a path, the CRLs rssig chose for it and rssig's verdict,
//! some of them wrong on purpose, and checks whether the cross-check
//! panics.
use super::*;
use ::der::asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString};
use ::der::{Decode, Encode};
use alloc::{string::String, vec, vec::Vec};
use core::str::FromStr;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use x509_cert::{
    Certificate, Version,
    builder::{Builder, CertificateBuilder, Profile},
    crl::{CertificateList, RevokedCert, TbsCertList},
    ext::Extension,
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::{Time, Validity},
};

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
        SubjectPublicKeyInfoOwned::from_key(*subject_key.verifying_key()).unwrap(),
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
    user_only: bool,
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
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.20"),
        critical: false,
        extn_value: OctetString::new([2, 1, 1]).unwrap(),
    }];
    if content.user_only {
        // An issuingDistributionPoint with a fullName URI and
        // onlyContainsUserCerts, which webpki reads, and whose scope leaves
        // out a CA.
        let uri = tlv(0x86, b"http://crl.invalid/user.crl");
        let point = tlv(0xa0, &tlv(0xa0, &uri));
        let value = tlv(0x30, &[point, vec![0x81, 1, 0xff]].concat());
        extensions.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.28"),
            critical: true,
            extn_value: OctetString::new(value).unwrap(),
        });
    }
    let revoked: Vec<RevokedCert> = content
        .revoked
        .iter()
        .map(|&serial| RevokedCert {
            serial_number: SerialNumber::from(serial),
            revocation_date: at(NOW - 200),
            crl_entry_extensions: None,
        })
        .chain(content.released.iter().map(|&serial| RevokedCert {
            serial_number: SerialNumber::from(serial),
            revocation_date: at(NOW - 200),
            crl_entry_extensions: Some(vec![Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.21"),
                critical: false,
                extn_value: OctetString::new([0x0a, 1, 8]).unwrap(),
            }]),
        }))
        .collect();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        },
        issuer: name(issuer),
        this_update: at(NOW - 100),
        next_update: content.next_update.then(|| at(NOW + 1_000)),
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
    /// The key recorded as the issuer's for the last certificate, in place of
    /// its issuer's own, to give rssig's data a pair webpki cannot confirm.
    last_issuer_spki: Option<Vec<u8>>,
}

impl Case {
    /// The cross-check's panic message, if it panics, with rssig's verdict
    /// on the path `rejects`.
    fn confirm(&self, rejects: bool) -> Option<String> {
        let path = AcceptedPath {
            intermediates: self.intermediates.clone(),
            anchor_roots: vec![0],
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
                    names_issuer: self.names_issuer,
                    issuer_spki: match (&self.last_issuer_spki, position + 1 == self.chosen.len()) {
                        (Some(spki), true) => spki.clone(),
                        _ => issuer
                            .tbs_certificate
                            .subject_public_key_info
                            .to_der()
                            .unwrap(),
                    },
                    issuer_name: super::super::ComparableName::new(
                        certificate.tbs_certificate.issuer.to_der().unwrap(),
                    ),
                }
            })
            .collect();
        let roots = [self.root.clone()];
        std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            confirm(
                &self.signer,
                &path,
                &roots,
                NOW,
                CODE_SIGNING,
                &chosen,
                &self.crls,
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
        last_issuer_spki: None,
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
        last_issuer_spki: None,
    }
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
        last_issuer_spki: None,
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
                names_issuer: true,
                issuer_spki: Vec::new(),
                issuer_name: super::super::ComparableName::new(Vec::new()),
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
    // RFC 5280 comparison, other bytes for webpki.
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
        ambiguous(
            Crl {
                user_only: true,
                ..current()
            },
            current(),
        ),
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
        last_issuer_spki: Some(vec![0]),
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
