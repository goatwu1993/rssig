//! Unit tests of rssig's path builder alone (PATH-T028): one good and one
//! bad input per rule `docs/path-builder.md` lists, each asserting what
//! rssig's builder reports. Every input also runs through the path
//! differential (`differential.rs`), so each also shows webpki 0.103.16
//! agreeing; a rule reached only by the differential would agree
//! vacuously, which is why each is pinned here.
//!
//! The certificates are built here with public, deterministic test-only
//! P-256 keys (`forge`), field by field, so that a test can change one
//! field, or one octet of one, and nothing else.
use super::*;
use crate::trust::differential;
use crate::verify::budget::Budget;
use alloc::{string::String, vec, vec::Vec};
use core::cell::Cell;

/// Building certificates for the tests, one DER field at a time.
pub(crate) mod forge {
    use ::der::Encode;
    use alloc::{vec, vec::Vec};
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    /// The validation time every test uses unless it says otherwise.
    pub(crate) const NOW: u64 = 1_800_000_000;

    /// One tag-length-value, in the shortest length form.
    pub(crate) fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend([0x81, len as u8]);
        } else if len <= 0xffff {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        } else if len <= 0xff_ffff {
            out.extend([0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
        } else {
            out.push(0x84);
            out.extend(u32::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    pub(crate) fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    /// The public test-only P-256 key `[byte; 32]`.
    pub(crate) fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    /// A key's whole SubjectPublicKeyInfo.
    pub(crate) fn spki(byte: u8) -> Vec<u8> {
        x509_cert::spki::SubjectPublicKeyInfoOwned::from_key(*key(byte).verifying_key())
            .unwrap()
            .to_der()
            .unwrap()
    }

    /// `CN=<cn>`, a UTF8String.
    pub(crate) fn name(cn: &str) -> Vec<u8> {
        seq(&[tlv(
            0x31,
            &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]),
        )])
    }

    pub(crate) fn generalized(seconds: u64) -> Vec<u8> {
        ::der::asn1::GeneralizedTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .unwrap()
            .to_der()
            .unwrap()
    }

    pub(crate) fn utc(seconds: u64) -> Vec<u8> {
        ::der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(seconds))
            .unwrap()
            .to_der()
            .unwrap()
    }

    pub(crate) fn validity(not_before: u64, not_after: u64) -> Vec<u8> {
        seq(&[generalized(not_before), generalized(not_after)])
    }

    /// ecdsa-with-SHA256, the AlgorithmIdentifier every test key signs with.
    pub(crate) fn ecdsa_sha256() -> Vec<u8> {
        seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])])
    }

    /// An Extension: id-ce `last` (2.5.29.last), or `oid`'s content octets.
    pub(crate) fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut fields = vec![tlv(0x06, oid)];
        if critical {
            fields.push(vec![0x01, 0x01, 0xff]);
        }
        fields.push(tlv(0x04, value));
        seq(&fields)
    }

    pub(crate) fn id_ce(last: u8) -> [u8; 3] {
        [0x55, 0x1d, last]
    }

    pub(crate) fn basic_constraints(ca: bool, path_len: Option<u8>) -> Vec<u8> {
        let mut fields = Vec::new();
        if ca {
            fields.push(vec![0x01, 0x01, 0xff]);
        }
        if let Some(len) = path_len {
            fields.push(tlv(0x02, &[len]));
        }
        extension(&id_ce(19), true, &seq(&fields))
    }

    /// A subjectKeyIdentifier naming test key `key` (PATH-039).
    pub(crate) fn subject_key_identifier(key: u8) -> Vec<u8> {
        extension(&id_ce(14), false, &tlv(0x04, &[key; 4]))
    }

    /// An authorityKeyIdentifier whose keyIdentifier names test key `key`,
    /// as [`subject_key_identifier`] does (PATH-039).
    pub(crate) fn authority_key_identifier(key: u8) -> Vec<u8> {
        extension(&id_ce(35), false, &seq(&[tlv(0x80, &[key; 4])]))
    }

    pub(crate) const CODE_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 3];
    pub(crate) const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];

    pub(crate) fn eku(purposes: &[&[u8]]) -> Vec<u8> {
        let purposes: Vec<_> = purposes.iter().map(|p| tlv(0x06, p)).collect();
        extension(&id_ce(37), false, &seq(&purposes))
    }

    /// A subjectAltName of these GeneralNames (each whole).
    pub(crate) fn san(names: &[Vec<u8>]) -> Vec<u8> {
        extension(&id_ce(17), false, &seq(names))
    }

    pub(crate) fn dns(name: &str) -> Vec<u8> {
        tlv(0x82, name.as_bytes())
    }

    /// nameConstraints with these permitted and excluded bases (each a whole
    /// GeneralName), each in its own GeneralSubtree; `None` leaves a list out.
    pub(crate) fn name_constraints(
        permitted: Option<&[Vec<u8>]>,
        excluded: Option<&[Vec<u8>]>,
    ) -> Vec<u8> {
        let list = |tag, bases: &[Vec<u8>]| {
            let subtrees: Vec<_> = bases
                .iter()
                .map(|base| seq(core::slice::from_ref(base)))
                .collect();
            tlv(tag, &subtrees.concat())
        };
        let mut fields = Vec::new();
        if let Some(bases) = permitted {
            fields.push(list(0xa0, bases));
        }
        if let Some(bases) = excluded {
            fields.push(list(0xa1, bases));
        }
        extension(&id_ce(30), true, &seq(&fields))
    }

    /// An RDN of one emailAddress attribute (1.2.840.113549.1.9.1).
    pub(crate) fn email_rdn(address: &str) -> Vec<u8> {
        tlv(0x31, &email_attribute(address))
    }

    pub(crate) fn email_attribute(address: &str) -> Vec<u8> {
        seq(&[
            tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1]),
            tlv(0x16, address.as_bytes()),
        ])
    }

    /// `CN=<cn>, emailAddress=<address>`.
    pub(crate) fn name_with_email(cn: &str, address: &str) -> Vec<u8> {
        let mut rdns = name(cn)[2..].to_vec();
        rdns.extend(email_rdn(address));
        tlv(0x30, &rdns)
    }

    /// An otherName of the type `id` (an OID's content octets) whose value is
    /// `value` as a UTF8String.
    pub(crate) fn other_name(id: &[u8], value: &str) -> Vec<u8> {
        let value = tlv(0xa0, &tlv(0x0c, value.as_bytes()));
        tlv(0xa0, &[tlv(0x06, id), value].concat())
    }

    /// id-on-SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9, RFC 9598).
    pub(crate) const SMTP_UTF8_MAILBOX: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 8, 9];

    /// An rfc822Name, or a constraint on one.
    pub(crate) fn email(value: &str) -> Vec<u8> {
        tlv(0x81, value.as_bytes())
    }

    /// A certificate, field by field. Each field is its whole encoding, so a
    /// test can replace any one of them.
    #[derive(Clone)]
    pub(crate) struct Cert {
        pub(crate) version: Vec<u8>,
        pub(crate) serial: Vec<u8>,
        pub(crate) inner_algorithm: Vec<u8>,
        pub(crate) issuer: Vec<u8>,
        pub(crate) validity: Vec<u8>,
        pub(crate) subject: Vec<u8>,
        pub(crate) spki: Vec<u8>,
        /// Octets between subjectPublicKeyInfo and the extensions.
        pub(crate) after_spki: Vec<u8>,
        /// The Extensions, each whole; `None` leaves out `[3]`.
        pub(crate) extensions: Option<Vec<Vec<u8>>>,
        /// Octets after the extensions, inside the TBSCertificate.
        pub(crate) after_extensions: Vec<u8>,
        pub(crate) outer_algorithm: Vec<u8>,
        /// The key that signs it.
        pub(crate) signed_by: u8,
        /// Octets after the certificate.
        pub(crate) trailing: Vec<u8>,
    }

    impl Cert {
        /// A CA `subject` with key `key`, issued by `issuer` with key
        /// `issuer_key`: v3, critical basicConstraints cA.
        pub(crate) fn ca(subject: &str, key: u8, issuer: &str, issuer_key: u8) -> Self {
            Self {
                version: tlv(0xa0, &tlv(0x02, &[2])),
                serial: tlv(0x02, &[key]),
                inner_algorithm: ecdsa_sha256(),
                issuer: name(issuer),
                validity: validity(NOW - 1000, NOW + 1000),
                subject: name(subject),
                spki: spki(key),
                after_spki: Vec::new(),
                // The key identifiers a conforming CA writes (PATH-039).
                extensions: Some(vec![
                    basic_constraints(true, None),
                    subject_key_identifier(key),
                    authority_key_identifier(issuer_key),
                ]),
                after_extensions: Vec::new(),
                outer_algorithm: ecdsa_sha256(),
                signed_by: issuer_key,
                trailing: Vec::new(),
            }
        }

        /// A code signer `subject` issued by `issuer`: no basicConstraints,
        /// an extKeyUsage of codeSigning, and an authorityKeyIdentifier.
        pub(crate) fn leaf(subject: &str, key: u8, issuer: &str, issuer_key: u8) -> Self {
            Self {
                extensions: Some(vec![
                    eku(&[CODE_SIGNING]),
                    authority_key_identifier(issuer_key),
                ]),
                ..Self::ca(subject, key, issuer, issuer_key)
            }
        }

        pub(crate) fn with(mut self, extension: Vec<u8>) -> Self {
            self.extensions.get_or_insert_with(Vec::new).push(extension);
            self
        }

        pub(crate) fn tbs(&self) -> Vec<u8> {
            let mut fields = vec![
                self.version.clone(),
                self.serial.clone(),
                self.inner_algorithm.clone(),
                self.issuer.clone(),
                self.validity.clone(),
                self.subject.clone(),
                self.spki.clone(),
                self.after_spki.clone(),
            ];
            if let Some(extensions) = &self.extensions {
                fields.push(tlv(0xa3, &seq(extensions)));
            }
            fields.push(self.after_extensions.clone());
            seq(&fields)
        }

        pub(crate) fn der(&self) -> Vec<u8> {
            let tbs = self.tbs();
            let signature: Signature = key(self.signed_by).sign(&tbs);
            let mut bits = vec![0];
            bits.extend_from_slice(signature.to_der().as_bytes());
            let mut der = seq(&[tbs, self.outer_algorithm.clone(), tlv(0x03, &bits)]);
            der.extend_from_slice(&self.trailing);
            der
        }
    }
}

use forge::{Cert as Forged, NOW, tlv};

/// PATH-008's rejection, of a CA the search does not read.
fn lacks_cert_sign() -> PathRejection {
    let ca = Forged::ca("ca", 1, "ca", 1).der();
    PathRejection::LacksCertSign(Box::new(
        crate::trust::DecodedCertificate::decode(&ca).unwrap(),
    ))
}

/// A search to run: a signer, candidates and roots, all DER.
#[derive(Clone)]
struct Chain {
    signer: Vec<u8>,
    candidates: Vec<Vec<u8>>,
    roots: Vec<Vec<u8>>,
    time: u64,
    usage: &'static [u8],
}

/// What rssig's builder made of a chain.
#[derive(Debug)]
enum Outcome {
    /// The signer did not read: the error text.
    Signer(String),
    /// A root did not read as an anchor: the error text.
    Anchors(String),
    /// The path accepted: its intermediates' indexes among the candidates,
    /// and the roots its anchor stands for.
    Accepted(Vec<usize>, Vec<usize>),
    /// The search failed: its decisive failure and report message.
    Failed(Decisive, String),
}

/// The message a failure of rssig's builder reports.
fn message(error: &PathError) -> String {
    alloc::format!("certificate chain validation failed: {}", error.text())
}

impl Chain {
    /// The signer `leaf` under `root` through `intermediates`, which are also
    /// the candidates, in order.
    fn new(leaf: &Forged, intermediates: &[&Forged], root: &Forged) -> Self {
        Self {
            signer: leaf.der(),
            candidates: intermediates.iter().map(|c| c.der()).collect(),
            roots: vec![root.der()],
            time: NOW,
            usage: forge::CODE_SIGNING,
        }
    }

    /// Run rssig's builder, with rssig's check giving `verdict(i)` for the
    /// i-th candidate offered; and run webpki beside it and compare the two
    /// (the differential panics on a difference).
    fn run_with(&self, verdict: &dyn Fn(usize) -> Result<(), PathRejection>) -> Outcome {
        self.run_in(&Budget::default(), verdict)
    }

    /// [`Chain::run_with`] in the verification of `budget`, whose tally then
    /// has the work of the search.
    fn run_in(
        &self,
        budget: &Budget<'_>,
        verdict: &dyn Fn(usize) -> Result<(), PathRejection>,
    ) -> Outcome {
        let signer = CertificateDer::from(self.signer.as_slice());
        let roots: Vec<CertificateDer<'static>> = self
            .roots
            .iter()
            .map(|r| CertificateDer::from(r.clone()))
            .collect();
        let candidates: Vec<CertificateDer<'static>> = self
            .candidates
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        // rssig's builder, as production runs it, with webpki compared
        // beside it as the differential does (`TrustStore::verify`).
        use crate::trust::webpki_path::Webpki;
        let ours = Rssig::signer(&signer);
        differential::compare_signer::<Webpki, _>(&signer, &ours);
        let ours = match ours {
            Ok(ours) => ours,
            Err(error) => return Outcome::Signer(alloc::format!("{error:#}")),
        };
        let anchors = Rssig::anchors(&roots);
        differential::compare_anchors::<Webpki, _>(&roots, &anchors);
        let anchors = match anchors {
            Ok(anchors) => anchors,
            Err(error) => return Outcome::Anchors(alloc::format!("{error:#}")),
        };
        let request = PathRequest {
            time: self.time,
            usage: self.usage,
            algorithms: crate::crypto::ALGORITHMS,
            tally: &budget.tally,
            did: None,
        };
        let recording = differential::Recording::default();
        let offered = Cell::new(0);
        let (result, checked) = differential::counted(&request, |request| {
            let candidates = Rssig::candidates(&candidates, &budget.trust);
            Rssig::search(&ours, &anchors, &candidates, request, &|candidate| {
                let at = offered.get();
                offered.set(at + 1);
                recording.record(candidate, verdict(at))
            })
        });
        differential::compare_search::<Webpki>(
            &signer,
            &roots,
            &candidates,
            &request,
            recording,
            &result,
            checked,
        );
        match result {
            Ok(path) => Outcome::Accepted(
                path.intermediates
                    .iter()
                    .map(|der| {
                        self.candidates
                            .iter()
                            .position(|c| c.as_slice() == der.as_ref())
                            .unwrap()
                    })
                    .collect(),
                path.anchor_roots,
            ),
            Err(failure) => Outcome::Failed(failure.decisive, failure.report.message),
        }
    }

    /// [`Chain::run_with`], rssig's check passing every candidate.
    fn run(&self) -> Outcome {
        self.run_with(&|_| Ok(()))
    }

    /// The search must fail with `error`, decided by the builder.
    #[track_caller]
    fn fails(&self, error: PathError) {
        self.fails_in(&Budget::default(), error);
    }

    /// [`Chain::fails`] in the verification of `budget`.
    #[track_caller]
    fn fails_in(&self, budget: &Budget<'_>, error: PathError) {
        let decisive = if error.is_search_limit() {
            Decisive::SearchLimit
        } else if error == PathError::UnknownIssuer {
            Decisive::UnknownIssuer
        } else {
            Decisive::Builder
        };
        match self.run_in(budget, &|_| Ok(())) {
            Outcome::Failed(d, m) => {
                assert_eq!(m, message(&error));
                assert_eq!(d, decisive, "{m}");
            }
            other => panic!("expected {error:?}, got {other:?}"),
        }
    }

    /// The search must accept the path through these candidates.
    #[track_caller]
    fn accepts(&self, intermediates: &[usize]) {
        match self.run() {
            Outcome::Accepted(path, roots) => {
                assert_eq!(path, intermediates);
                assert_eq!(roots, [0]);
            }
            other => panic!("expected acceptance, got {other:?}"),
        }
    }

    #[track_caller]
    fn signer_fails(&self, error: PathError) {
        match self.run() {
            Outcome::Signer(text) => {
                assert_eq!(
                    text,
                    alloc::format!("invalid signer certificate: {}", error.text())
                )
            }
            other => panic!("expected the signer to fail with {error:?}, got {other:?}"),
        }
    }

    #[track_caller]
    fn anchor_fails(&self, error: PathError) {
        match self.run() {
            Outcome::Anchors(text) => assert_eq!(
                text,
                alloc::format!("unsupported configured trust anchor: {}", error.text())
            ),
            other => panic!("expected the anchor to fail with {error:?}, got {other:?}"),
        }
    }
}

/// root (key 1) -> CA "issuer" (key 2) -> leaf "publisher" (key 3).
fn basic() -> (Forged, Forged, Forged) {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    (root, ca, leaf)
}

/// The basic chain with `change` applied to the signer.
fn signer_changed(change: impl FnOnce(&mut Forged)) -> Chain {
    let (root, ca, mut leaf) = basic();
    change(&mut leaf);
    Chain::new(&leaf, &[&ca], &root)
}

/// The basic chain with `change` applied to the CA.
fn ca_changed(change: impl FnOnce(&mut Forged)) -> Chain {
    let (root, mut ca, leaf) = basic();
    change(&mut ca);
    Chain::new(&leaf, &[&ca], &root)
}

#[test]
fn a_well_formed_chain_is_accepted() {
    let (root, ca, leaf) = basic();
    Chain::new(&leaf, &[&ca], &root).accepts(&[0]);
}

// Reading: the DER rules (`reader.rs`).

#[test]
fn a_length_that_is_not_shortest_or_too_long_is_refused() {
    let (root, ca, leaf) = basic();
    let good = leaf.der();
    // The outer length in the long form when the short would do: the
    // signer is not a SEQUENCE webpki reads.
    let mut long_form = good.clone();
    // A length of two octets written in three.
    assert_eq!(
        long_form[1], 0x82,
        "the signer is between 256 and 65535 octets"
    );
    let value = [long_form[2], long_form[3]];
    long_form.splice(1..4, [0x83, 0x00, value[0], value[1]]);
    let chain = |signer: Vec<u8>| Chain {
        signer,
        ..Chain::new(&leaf, &[&ca], &root)
    };
    chain(good).accepts(&[0]);
    chain(long_form).signer_fails(PathError::TrailingData(Structure::SignedData));
    // The indefinite form, a high tag number and a truncated value.
    chain(vec![0x30, 0x80, 0x00, 0x00])
        .signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x1f, 0x01, 0x00]).signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x30, 0x05, 0x00]).signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x30]).signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x30, 0x85, 0, 0, 0, 0, 1, 0])
        .signer_fails(PathError::TrailingData(Structure::SignedData));
    // Four length octets: never shortest below 2^24, and never under the
    // size limit at or above it.
    chain(vec![0x30, 0x84, 0, 0, 0, 2, 5, 0])
        .signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x30, 0x84, 1, 0, 0, 0, 5, 0])
        .signer_fails(PathError::TrailingData(Structure::SignedData));
    chain(vec![0x30, 0x81, 0x05, 0, 0, 0, 0, 0])
        .signer_fails(PathError::TrailingData(Structure::SignedData));
}

/// The basic chain whose signer's content (the outer SEQUENCE's value) is
/// exactly `content` octets, padded with an unread extension. A signature's
/// length varies with what it signs, so serial numbers are tried until one
/// lands on it.
fn signer_of_size(content: usize) -> Chain {
    let (root, ca, leaf) = basic();
    let base = leaf.der().len();
    for serial in 1..=255u8 {
        for slack in 0..64usize {
            let pad = (content + 8).saturating_sub(base + slack);
            let mut trial =
                leaf.clone()
                    .with(forge::extension(&[0x2a, 0x03], false, &vec![0; pad]));
            trial.serial = tlv(0x02, &[serial & 0x7f, serial]);
            let der = trial.der();
            let header = if der[1] == 0x83 { 5 } else { 4 };
            if der.len() - header == content {
                return Chain {
                    signer: der,
                    ..Chain::new(&leaf, &[&ca], &root)
                };
            }
        }
    }
    panic!("no signer of {content} octets");
}

#[test]
fn a_value_of_the_size_limit_or_more_is_refused() {
    signer_of_size(SIZE_LIMIT - 1).accepts(&[0]);
    signer_of_size(SIZE_LIMIT).signer_fails(PathError::TrailingData(Structure::SignedData));
}

use reader::SIZE_LIMIT;

/// A Name's header is DER's at each form of its length: the builder reads the
/// names it classes (PATH-037) under it, and a point's name that does not
/// prepare is compared under it (CRL-010), so one written wrong at a boundary
/// would part names that match.
#[test]
fn a_names_header_is_ders_at_each_form_of_its_length() {
    use ::der::Encode;
    for length in [0usize, 1, 127, 128, 129, 255, 256, 65_535, 65_536] {
        let header = ::der::Header::new(::der::Tag::Sequence, length).unwrap();
        assert_eq!(name_header(length), header.to_der().unwrap(), "{length}");
    }
}

#[test]
fn octets_after_the_certificate_are_refused() {
    signer_changed(|leaf| leaf.trailing = vec![0x05, 0x00])
        .signer_fails(PathError::TrailingData(Structure::Certificate));
}

#[test]
fn the_signed_data_is_three_fields() {
    // A signature BIT STRING with unused bits, and one that is not a BIT
    // STRING; a missing signatureAlgorithm.
    let (root, ca, leaf) = basic();
    let der = leaf.der();
    let mut unused = der.clone();
    // The BIT STRING's unused-bits octet sits right after its header; find
    // it from the end: the signature is the last element.
    let sig_at = der.len() - {
        let mut r = reader::Reader::new(&der);
        let outer = r.expect(SEQUENCE).unwrap();
        let mut inner = reader::Reader::new(outer);
        inner.expect(SEQUENCE).unwrap();
        inner.expect(SEQUENCE).unwrap();
        inner.expect(0x03).unwrap().len()
    };
    unused[sig_at] = 1;
    let chain = |signer: Vec<u8>| Chain {
        signer,
        ..Chain::new(&leaf, &[&ca], &root)
    };
    chain(unused).signer_fails(PathError::BadDer);
    let mut not_bits = der.clone();
    not_bits[sig_at - 2] = 0x04;
    chain(not_bits).signer_fails(PathError::TrailingData(Structure::BitString));
    let mut forged = leaf.clone();
    forged.outer_algorithm = Vec::new();
    // Without the outer algorithm the BIT STRING is read as it: not a
    // SEQUENCE.
    let tbs = forged.tbs();
    let no_algorithm = forge::seq(&[tbs, tlv(0x03, &[0, 1])]);
    chain(no_algorithm).signer_fails(PathError::BadDer);
}

#[test]
fn only_version_3_is_read() {
    signer_changed(|leaf| leaf.version = Vec::new())
        .signer_fails(PathError::UnsupportedCertVersion);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[1])))
        .signer_fails(PathError::UnsupportedCertVersion);
    // An INTEGER that is not DER is BadDer; one with trailing octets in the
    // `[0]` is not version 3.
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[0, 2])))
        .signer_fails(PathError::BadDer);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &[2, 1, 2, 5, 0]))
        .signer_fails(PathError::UnsupportedCertVersion);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[0x80])))
        .signer_fails(PathError::BadDer);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[0, 0x82])))
        .signer_fails(PathError::UnsupportedCertVersion);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[])))
        .signer_fails(PathError::BadDer);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[0])))
        .signer_fails(PathError::UnsupportedCertVersion);
    // An INTEGER that does not fit one octet.
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[1, 0])))
        .signer_fails(PathError::BadDer);
    signer_changed(|leaf| leaf.version = tlv(0xa0, &tlv(0x02, &[0, 0x80, 0])))
        .signer_fails(PathError::BadDer);
}

#[test]
fn the_serial_is_any_integer() {
    signer_changed(|leaf| leaf.serial = tlv(0x02, &[0xff, 0x00, 0x00])).accepts(&[0]);
    signer_changed(|leaf| leaf.serial = tlv(0x02, &[0])).accepts(&[0]);
    signer_changed(|leaf| leaf.serial = tlv(0x04, &[1])).signer_fails(PathError::BadDer);
}

#[test]
fn the_two_signature_algorithms_must_be_equal() {
    signer_changed(|leaf| {
        leaf.inner_algorithm = forge::seq(&[
            tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
            vec![0x05, 0x00],
        ])
    })
    .signer_fails(PathError::SignatureAlgorithmMismatch);
}

#[test]
fn each_tbs_field_must_be_a_sequence() {
    for field in 0..5 {
        signer_changed(|leaf| {
            let target = match field {
                0 => &mut leaf.inner_algorithm,
                1 => &mut leaf.issuer,
                2 => &mut leaf.validity,
                3 => &mut leaf.subject,
                _ => &mut leaf.spki,
            };
            target[0] = 0x31;
        })
        .signer_fails(PathError::BadDer);
    }
}

#[test]
fn nothing_but_extensions_may_follow_the_key() {
    // `[4]`: neither a unique identifier (PATH-045) nor `[3]`.
    signer_changed(|leaf| leaf.after_spki = tlv(0x84, &[0, 1]))
        .signer_fails(PathError::TrailingData(Structure::CertificateExtensions));
    // Anything after the extensions.
    signer_changed(|leaf| leaf.after_extensions = vec![0x05, 0x00]).signer_fails(
        PathError::TrailingData(Structure::CertificateTbsCertificate),
    );
    // No extensions at all, and an empty list, are read: the signer then
    // has no extKeyUsage and no authorityKeyIdentifier, which the path permits.
    signer_changed(|leaf| leaf.extensions = None).accepts(&[0]);
    signer_changed(|leaf| leaf.extensions = Some(Vec::new())).accepts(&[0]);
    // And so with the root at the top of its own path.
    for extensions in [None, Some(Vec::new())] {
        let mut own = Forged::leaf("publisher", 3, "publisher", 3);
        own.extensions = extensions;
        Chain::new(&own, &[], &own).accepts(&[]);
    }
    // A `[3]` holding something other than one SEQUENCE.
    signer_changed(|leaf| {
        leaf.extensions = None;
        leaf.after_spki = tlv(0xa3, &tlv(0x31, &[]));
    })
    .signer_fails(PathError::TrailingData(Structure::Extension));
}

/// PATH-045: what may stand between the key and the extensions, for a signer
/// and for a configured root. webpki refuses each, as the differential
/// predicts wherever these are read (`Chain::run_in`, `compare_anchors`).
#[test]
fn unique_identifiers_are_optional_bit_strings_in_order() {
    let issuer = |value: &[u8]| tlv(0x81, value);
    let subject = |value: &[u8]| tlv(0x82, value);
    let one: &[u8] = &[0, 1];
    let no_extensions = PathError::TrailingData(Structure::CertificateExtensions);
    let cases: Vec<(Vec<u8>, Option<PathError>)> = vec![
        (issuer(one), None),
        (subject(one), None),
        ([issuer(one), subject(one)].concat(), None),
        // An empty BIT STRING, and seven unused bits, all zero.
        (issuer(&[0]), None),
        (subject(&[7, 0x80]), None),
        // Out of order, and repeated.
        (
            [subject(one), issuer(one)].concat(),
            Some(no_extensions.clone()),
        ),
        (
            [issuer(one), issuer(one)].concat(),
            Some(no_extensions.clone()),
        ),
        (
            [subject(one), subject(one)].concat(),
            Some(no_extensions.clone()),
        ),
        // Constructed, as a BER BIT STRING may be and a DER one is not.
        (tlv(0xa1, &tlv(0x03, one)), Some(no_extensions.clone())),
        (tlv(0xa2, &tlv(0x03, one)), Some(no_extensions)),
        // No BIT STRING: no octet, unused bits of no octet, eight of them,
        // and one that is set.
        (issuer(&[]), Some(PathError::BadDer)),
        (issuer(&[1]), Some(PathError::BadDer)),
        (issuer(&[8, 0]), Some(PathError::BadDer)),
        (issuer(&[7, 0xc0]), Some(PathError::BadDer)),
        (
            [issuer(one), subject(&[1, 1])].concat(),
            Some(PathError::BadDer),
        ),
        // A length that is not the shortest.
        (vec![0x81, 0x81, 0x02, 0, 1], Some(PathError::BadDer)),
    ];
    for (fields, error) in cases {
        let signer = signer_changed(|leaf| leaf.after_spki = fields.clone());
        let mut root = Forged::ca("root", 1, "root", 1);
        root.after_spki = fields.clone();
        let mut under = signer_changed(|_| {});
        under.roots = vec![root.der()];
        // No version field: read as version 1, which has no such field.
        root.version = Vec::new();
        root.extensions = None;
        assert_eq!(
            Anchor::read(&root.der()).err(),
            Some(PathError::BadDer),
            "{fields:02x?}"
        );
        match error {
            None => {
                signer.accepts(&[0]);
                under.accepts(&[0]);
            }
            Some(error) => {
                signer.signer_fails(error.clone());
                assert!(
                    matches!(under.run(), Outcome::Anchors(text) if text.ends_with(error.text().as_str())),
                    "{fields:02x?}"
                );
            }
        }
    }
}

/// PATH-045: a candidate issuer that carries the fields is read, and its
/// signature covers them: signed without them, it fails.
#[test]
fn a_signature_covers_the_unique_identifiers() {
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let root = Forged::ca("root", 1, "root", 1);
    let plain = Forged::ca("issuer", 2, "root", 1);
    let mut unique = plain.clone();
    unique.after_spki = tlv(0x81, &[0, 1]);
    let mut chain = Chain::new(&leaf, &[&unique], &root);
    chain.accepts(&[0]);
    // The fields added after the issuer signed.
    let signature = |der: &[u8]| {
        let parts = crate::der::one(der, 0x30).unwrap().children().unwrap();
        parts[2].full.to_vec()
    };
    chain.candidates = vec![forge::seq(&[
        unique.tbs(),
        unique.outer_algorithm.clone(),
        signature(&plain.der()),
    ])];
    assert!(matches!(chain.run(), Outcome::Failed(..)));
}

#[test]
fn each_extension_is_an_oid_a_boolean_and_an_octet_string() {
    let bad = |extension: Vec<u8>, error: PathError| {
        signer_changed(|leaf| leaf.extensions = Some(vec![extension])).signer_fails(error)
    };
    let id = tlv(0x06, &[0x2a, 0x03]);
    let value = tlv(0x04, &[0x05, 0x00]);
    // An element that is not a SEQUENCE.
    bad(
        tlv(0x31, &[id.clone(), value.clone()].concat()),
        PathError::TrailingData(Structure::Extension),
    );
    // No OID, or a value that is not an OCTET STRING.
    bad(forge::seq(std::slice::from_ref(&value)), PathError::BadDer);
    bad(
        forge::seq(&[id.clone(), tlv(0x03, &[0])]),
        PathError::BadDer,
    );
    // A BOOLEAN that is not 0x00 or 0xff, of no octet, or of two.
    bad(
        forge::seq(&[id.clone(), vec![0x01, 0x01, 0x01], value.clone()]),
        PathError::BadDer,
    );
    bad(
        forge::seq(&[id.clone(), vec![0x01, 0x00], value.clone()]),
        PathError::BadDer,
    );
    bad(
        forge::seq(&[id.clone(), vec![0x01, 0x02, 0xff, 0xff], value.clone()]),
        PathError::TrailingData(Structure::Bool),
    );
    // A field after the value.
    bad(
        forge::seq(&[id.clone(), value.clone(), vec![0x05, 0x00]]),
        PathError::TrailingData(Structure::Extension),
    );
    // A FALSE written out is read as absent.
    signer_changed(|leaf| {
        leaf.extensions = Some(vec![
            forge::seq(&[id, vec![0x01, 0x01, 0x00], value]),
            forge::authority_key_identifier(2),
        ])
    })
    .accepts(&[0]);
}

#[test]
fn an_unread_critical_extension_fails_a_certificate_but_not_an_anchor() {
    let critical = forge::extension(&[0x2a, 0x03, 0x04], true, &[0x05, 0x00]);
    let noncritical = forge::extension(&[0x2a, 0x03, 0x04], false, &[0x05, 0x00]);
    signer_changed(|leaf| *leaf = leaf.clone().with(noncritical.clone())).accepts(&[0]);
    signer_changed(|leaf| *leaf = leaf.clone().with(critical.clone()))
        .signer_fails(PathError::UnsupportedCriticalExtension);
    // An id-ce extension it does not read (subjectKeyIdentifier, 2.5.29.14):
    // refused (PATH-006, as webpki 0.103.16 does).
    signer_changed(|leaf| {
        *leaf = leaf
            .clone()
            .with(forge::extension(&forge::id_ce(14), true, &[0x04, 0x00]))
    })
    .signer_fails(PathError::UnsupportedCriticalExtension);
    // The policy extensions are let through unread, as rssig's check
    // processes them (PATH-027); read as webpki 0.103.16 reads them (the path
    // differential's prediction), each is refused.
    for last in [32, 33, 36, 54] {
        let policy = forge::extension(&forge::id_ce(last), true, &[0x30, 0x00]);
        signer_changed(|leaf| *leaf = leaf.clone().with(policy.clone())).accepts(&[0]);
        ca_changed(|ca| *ca = ca.clone().with(policy.clone())).accepts(&[0]);
        let der = Forged::leaf("publisher", 3, "issuer", 2).with(policy).der();
        assert!(super::Cert::read(&der).is_ok(), "{last}");
        assert_eq!(
            super::Cert::read_as(&der, super::Reading::Webpki).err(),
            Some(PathError::UnsupportedCriticalExtension),
            "{last}"
        );
    }
    // An id-ce OID of more than three octets is not one it reads.
    signer_changed(|leaf| {
        *leaf = leaf
            .clone()
            .with(forge::extension(&[0x55, 0x1d, 0x81, 0x01], true, &[]))
    })
    .signer_fails(PathError::UnsupportedCriticalExtension);
    // On a candidate issuer it is the candidate's failure.
    ca_changed(|ca| *ca = ca.clone().with(critical.clone()))
        .fails(PathError::UnsupportedCriticalExtension);
    // A root is a key: its critical extension is ignored.
    let (mut root, ca, leaf) = basic();
    root = root.with(critical);
    Chain::new(&leaf, &[&ca], &root).accepts(&[0]);
}

#[test]
fn a_read_extension_occurs_once_and_holds_one_element() {
    let repeated = |last: u8| {
        signer_changed(|leaf| {
            let value = if last == 15 {
                vec![0x03, 0x02, 0x07, 0x80]
            } else {
                vec![0x30, 0x00]
            };
            let one = forge::extension(&forge::id_ce(last), false, &value);
            leaf.extensions = Some(vec![eku_of(leaf), one.clone(), one]);
        })
    };
    for last in [15, 17, 19, 30, 31] {
        repeated(last).signer_fails(PathError::ExtensionValueInvalid);
    }
    // An extension it does not read may repeat.
    signer_changed(|leaf| {
        let one = forge::extension(&[0x2a, 0x03], false, &[0x05, 0x00]);
        *leaf = leaf.clone().with(one.clone()).with(one);
    })
    .accepts(&[0]);
    // A value of other than one SEQUENCE; KeyUsage holds anything.
    signer_changed(|leaf| {
        *leaf = leaf
            .clone()
            .with(forge::extension(&forge::id_ce(17), false, &[0x31, 0x00]))
    })
    .signer_fails(PathError::BadDer);
    signer_changed(|leaf| {
        *leaf = leaf.clone().with(forge::extension(
            &forge::id_ce(17),
            false,
            &[0x30, 0x00, 0x05, 0x00],
        ))
    })
    .signer_fails(PathError::BadDer);
    signer_changed(|leaf| {
        *leaf = leaf
            .clone()
            .with(forge::extension(&forge::id_ce(15), true, &[0xff]))
    })
    .accepts(&[0]);
}

/// The signer's own extKeyUsage extension.
fn eku_of(_: &Forged) -> Vec<u8> {
    forge::eku(&[forge::CODE_SIGNING])
}

// Reading a root as an anchor.

#[test]
fn a_version_1_root_is_read_for_its_name_and_key() {
    let (mut root, ca, leaf) = basic();
    root.version = Vec::new();
    root.extensions = None;
    Chain::new(&leaf, &[&ca], &root).accepts(&[0]);
    // Its fields are read only by tag; any failure is BadDer.
    let mut odd = root.clone();
    odd.issuer = tlv(0x30, &[0xff]);
    Chain::new(&leaf, &[&ca], &odd).accepts(&[0]);
    let mut short = root.clone();
    short.spki = Vec::new();
    Chain::new(&leaf, &[&ca], &short).anchor_fails(PathError::BadDer);
    let mut extra = root.clone();
    extra.after_spki = vec![0x05, 0x00];
    Chain::new(&leaf, &[&ca], &extra).anchor_fails(PathError::BadDer);
    // A version 2 root is read the same way, and fails: its `[0]` is not
    // the INTEGER a version 1 serial number is.
    let mut v2 = root.clone();
    v2.version = tlv(0xa0, &tlv(0x02, &[1]));
    Chain::new(&leaf, &[&ca], &v2).anchor_fails(PathError::BadDer);
    // Other failures are the certificate's own.
    let mut bad = root.clone();
    bad.trailing = vec![0];
    Chain::new(&leaf, &[&ca], &bad).anchor_fails(PathError::TrailingData(Structure::Certificate));
}

#[test]
fn a_version_1_root_must_end_with_its_signature() {
    let (root, ca, leaf) = basic();
    let mut v1 = root.clone();
    v1.version = Vec::new();
    v1.extensions = None;
    let tbs = v1.tbs();
    // Without the signature BIT STRING.
    let chain = |anchor: Vec<u8>| Chain {
        roots: vec![anchor],
        ..Chain::new(&leaf, &[&ca], &root)
    };
    chain(forge::seq(&[tbs.clone(), forge::ecdsa_sha256()]))
        .anchor_fails(PathError::TrailingData(Structure::BitString));
    chain(forge::seq(&[tbs, forge::ecdsa_sha256(), tlv(0x03, &[0])])).accepts(&[0]);
}

// The checks of each certificate that need no issuer.

#[test]
fn validity_includes_both_ends() {
    let at = |not_before: u64, not_after: u64| {
        ca_changed(|ca| ca.validity = forge::validity(not_before, not_after))
    };
    at(NOW, NOW).accepts(&[0]);
    at(NOW + 1, NOW + 2).fails(PathError::CertNotValidYet {
        time: UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
        not_before: (NOW + 1) as i64,
    });
    at(NOW - 2, NOW - 1).fails(PathError::CertExpired {
        time: UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
        not_after: (NOW - 1) as i64,
    });
    at(NOW + 1, NOW - 1).fails(PathError::InvalidCertValidity);
    // The signer is judged the same way.
    signer_changed(|leaf| leaf.validity = forge::validity(NOW - 2, NOW - 1)).fails(
        PathError::CertExpired {
            time: UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
            not_after: (NOW - 1) as i64,
        },
    );
}

#[test]
fn times_read_as_utc_or_generalized_time() {
    let with = |not_before: Vec<u8>| {
        ca_changed(|ca| ca.validity = forge::seq(&[not_before, forge::generalized(NOW + 1000)]))
    };
    with(forge::utc(NOW - 1000)).accepts(&[0]);
    // A UTCTime year of 50 or more is in the 1900s, and any year is read.
    with(tlv(0x17, b"691231235959Z")).accepts(&[0]);
    with(tlv(0x17, b"500101000000Z")).accepts(&[0]);
    with(tlv(0x17, b"700101000000Z")).accepts(&[0]);
    with(tlv(0x18, b"19700101000000Z")).accepts(&[0]);
    with(tlv(0x18, b"19691231235959Z")).accepts(&[0]);
    with(tlv(0x18, b"00000101000000Z")).accepts(&[0]);
    with(tlv(0x18, b"19690229000000Z")).fails(PathError::BadDerTime);
    // 2024-02-29 is a day; 2023-02-29 and 2100-02-29 are not.
    with(tlv(0x18, b"20240229000000Z")).accepts(&[0]);
    with(tlv(0x18, b"20230229000000Z")).fails(PathError::BadDerTime);
    with(tlv(0x18, b"21000229000000Z")).fails(PathError::BadDerTime);
    with(tlv(0x18, b"20000229000000Z")).accepts(&[0]);
    // A month of 30 days and one of 31.
    with(tlv(0x18, b"20240430000000Z")).accepts(&[0]);
    with(tlv(0x18, b"20240431000000Z")).fails(PathError::BadDerTime);
    with(tlv(0x18, b"20240531000000Z")).accepts(&[0]);
    for bad in [
        &b"20241301000000Z"[..],
        b"20240100000000Z",
        b"20240101240000Z",
        b"20240101006000Z",
        b"20240101000060Z",
        b"2024010100000aZ",
        b"20240101000000",
        b"20240101000000+0000",
        b"20240101000000.5Z",
    ] {
        with(tlv(0x18, bad)).fails(PathError::BadDerTime);
    }
    // Octets after the Z, a tag that is neither, and a validity with more.
    with(tlv(0x18, b"20240101000000Z0")).fails(PathError::TrailingData(Structure::Time));
    with(tlv(0x04, b"20240101000000Z")).fails(PathError::TrailingData(Structure::Time));
    ca_changed(|ca| {
        ca.validity = forge::seq(&[
            forge::generalized(NOW - 1),
            forge::generalized(NOW + 1),
            vec![0x05, 0x00],
        ])
    })
    .fails(PathError::BadDer);
}

/// PATH-020: a validity that ends before 1970 ended then, whatever the time,
/// and one that ends before it begins is none.
#[test]
fn a_validity_that_ends_before_1970_has_expired() {
    let ends = |not_before: &[u8], not_after: &[u8]| {
        let validity = forge::seq(&[tlv(0x18, not_before), tlv(0x18, not_after)]);
        let mut chain = signer_changed(|leaf| leaf.validity = validity);
        chain.time = 0;
        chain
    };
    ends(b"19500101000000Z", b"19691231235959Z").fails(PathError::CertExpired {
        time: UnixTime::since_unix_epoch(Duration::ZERO),
        not_after: -1,
    });
    ends(b"19691231235959Z", b"19500101000000Z").fails(PathError::InvalidCertValidity);
}

/// PATH-020: `read_time` of the first of each month of the years 0 to 2100,
/// counted on from 0000-01-01, and of none before the first year asked for.
#[test]
fn a_time_of_any_year_is_read_to_its_second() {
    let mut day = -719_528;
    for year in 0..=2100_i64 {
        let leap = year % 4 == 0 && year % 100 != 0 || year % 400 == 0;
        let february = if leap { 29 } else { 28 };
        for (month, days) in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            .into_iter()
            .enumerate()
        {
            let der = tlv(
                0x18,
                alloc::format!("{year:04}{:02}01000001Z", month + 1).as_bytes(),
            );
            let read = |first| read_time(&mut Reader::new(&der), first);
            assert_eq!(read(0), Ok(day * 86_400 + 1), "{year}");
            assert_eq!(read(year), read(0));
            assert_eq!(read(year + 1), Err(PathError::BadDerTime));
            day += days;
        }
    }
}

/// PATH-003: a signer may be a CA, whose own pathLenConstraint limits nothing;
/// an issuer must be one.
#[test]
fn a_signer_may_be_a_ca_and_an_issuer_is_one() {
    for path_len in [None, Some(0)] {
        signer_changed(|leaf| *leaf = leaf.clone().with(forge::basic_constraints(true, path_len)))
            .accepts(&[0]);
    }
    // Self-issued, and as the configured root itself, too.
    let (root, ca, _) = basic();
    let rekeyed = Forged::ca("issuer", 5, "issuer", 2);
    Chain::new(&rekeyed, &[&ca], &root).accepts(&[0]);
    Chain::new(&root, &[], &root).accepts(&[]);
    // A CA signer is no issuer: it does not count towards the pathLenConstraint
    // above it.
    let mut last = ca.clone();
    last.extensions.as_mut().unwrap()[0] = forge::basic_constraints(true, Some(0));
    Chain::new(&Forged::ca("publisher", 3, "issuer", 2), &[&last], &root).accepts(&[0]);
    // One that does not decode is refused in a signer as in an issuer.
    signer_changed(|leaf| {
        *leaf = leaf.clone().with(forge::extension(
            &forge::id_ce(19),
            true,
            &forge::seq(&[vec![0x01, 0x01, 0xff], tlv(0x02, &[1]), vec![0x05, 0x00]]),
        ))
    })
    .fails(PathError::BadDer);
    signer_changed(|leaf| *leaf = leaf.clone().with(forge::basic_constraints(false, None)))
        .accepts(&[0]);
    ca_changed(|ca| ca.extensions = None).fails(PathError::EndEntityUsedAsCa);
    ca_changed(|ca| ca.extensions = Some(vec![forge::basic_constraints(false, None)]))
        .fails(PathError::EndEntityUsedAsCa);
    // A FALSE written out, and a basicConstraints with more after it.
    ca_changed(|ca| {
        ca.extensions = Some(vec![forge::extension(
            &forge::id_ce(19),
            true,
            &forge::seq(&[vec![0x01, 0x01, 0x00]]),
        )])
    })
    .fails(PathError::EndEntityUsedAsCa);
    ca_changed(|ca| {
        ca.extensions = Some(vec![forge::extension(
            &forge::id_ce(19),
            true,
            &forge::seq(&[vec![0x01, 0x01, 0xff], tlv(0x02, &[1]), vec![0x05, 0x00]]),
        )])
    })
    .fails(PathError::BadDer);
    ca_changed(|ca| {
        ca.extensions = Some(vec![forge::extension(
            &forge::id_ce(19),
            true,
            &forge::seq(&[vec![0x01, 0x01, 0xff], tlv(0x02, &[0xff])]),
        )])
    })
    .fails(PathError::BadDer);
}

#[test]
fn the_path_length_counts_the_issuers_below() {
    // root -> upper (pathLen n) -> issuer -> leaf: one issuer below upper,
    // so pathLen 0 is violated and 1 is not.
    let root = Forged::ca("root", 1, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "upper", 4);
    for (len, ok) in [(0, false), (1, true)] {
        let mut upper = Forged::ca("upper", 4, "root", 1);
        upper.extensions = Some(vec![
            forge::basic_constraints(true, Some(len)),
            forge::subject_key_identifier(4),
            forge::authority_key_identifier(1),
        ]);
        let chain = Chain::new(&leaf, &[&ca, &upper], &root);
        if ok {
            chain.accepts(&[0, 1]);
        } else {
            chain.fails(PathError::PathLenConstraintViolated);
        }
    }
    // pathLen 0 on the signer's own issuer allows it.
    ca_changed(|ca| {
        ca.extensions = Some(vec![
            forge::basic_constraints(true, Some(0)),
            forge::subject_key_identifier(2),
            forge::authority_key_identifier(1),
        ])
    })
    .accepts(&[0]);
}

/// A CA `subject` with key `key` and the pathLenConstraint `path_len`, issued
/// by `issuer` with key `issuer_key`.
fn limited(subject: &str, key: u8, issuer: &str, issuer_key: u8, path_len: u8) -> Forged {
    let mut ca = Forged::ca(subject, key, issuer, issuer_key);
    ca.extensions.as_mut().unwrap()[0] = forge::basic_constraints(true, Some(path_len));
    ca
}

/// PATH-004: a self-issued issuer, a CA's new key certified by its old one,
/// takes no place under a pathLenConstraint above it, however its two names
/// are spelled (PATH-037). Its own pathLenConstraint applies, any other issuer
/// counts, and it takes one of the six places PATH-024 gives.
#[test]
fn a_self_issued_issuer_does_not_count_against_the_path_length() {
    let root = Forged::ca("root", 1, "root", 1);
    let new_key = Forged::ca("ca", 5, "ca", 4);
    let leaf = Forged::leaf("publisher", 3, "ca", 5);
    for new_key in [&new_key, &Forged::ca("ca", 5, " CA", 4)] {
        Chain::new(&leaf, &[new_key, &limited("ca", 4, "root", 1, 0)], &root).accepts(&[0, 1]);
    }
    // The same with an issuer of another name.
    Chain::new(
        &Forged::leaf("publisher", 3, "sub", 5),
        &[
            &Forged::ca("sub", 5, "ca", 4),
            &limited("ca", 4, "root", 1, 0),
        ],
        &root,
    )
    .fails(PathError::PathLenConstraintViolated);
    // Below both of the CA's certificates.
    let sub = Forged::ca("sub", 6, "ca", 5);
    let below = Forged::leaf("publisher", 3, "sub", 6);
    Chain::new(
        &below,
        &[&sub, &new_key, &limited("ca", 4, "root", 1, 1)],
        &root,
    )
    .accepts(&[0, 1, 2]);
    for (new_key, old_key) in [
        (new_key.clone(), limited("ca", 4, "root", 1, 0)),
        (limited("ca", 5, "ca", 4, 0), Forged::ca("ca", 4, "root", 1)),
    ] {
        assert!(matches!(
            Chain::new(&below, &[&sub, &new_key, &old_key], &root).run(),
            Outcome::Failed(..)
        ));
    }
    // The old key first, then each new key under the one before it.
    let keys = |count: u8| {
        let mut held = vec![limited("ca", 20, "root", 1, 0)];
        held.extend((1..count).map(|k| Forged::ca("ca", 20 + k, "ca", 19 + k)));
        let refs: Vec<&Forged> = held.iter().rev().collect();
        Chain::new(
            &Forged::leaf("publisher", 3, "ca", 19 + count),
            &refs,
            &root,
        )
    };
    let most = MAX_INTERMEDIATES as u8;
    keys(most).accepts(&(0..MAX_INTERMEDIATES).collect::<Vec<_>>());
    assert!(matches!(keys(most + 1).run(), Outcome::Failed(..)));
}

#[test]
fn an_extended_key_usage_must_list_the_usage() {
    let with = |purposes: &[&[u8]]| ca_changed(|ca| *ca = ca.clone().with(forge::eku(purposes)));
    with(&[forge::CODE_SIGNING]).accepts(&[0]);
    with(&[forge::SERVER_AUTH, forge::CODE_SIGNING]).accepts(&[0]);
    with(&[]).fails(PathError::EmptyEkuExtension);
    // The report lists what is present, each arc as its value (webpki's
    // error holds an arc of two octets shifted, `webpki_arcs`).
    let microsoft: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 3, 13];
    with(&[forge::SERVER_AUTH, microsoft]).fails(PathError::RequiredEkuNotFoundContext(
        RequiredEkuNotFoundContext {
            required: forge::CODE_SIGNING.to_vec(),
            present: vec![forge::SERVER_AUTH.to_vec(), microsoft.to_vec()].into(),
        },
    ));
    assert_eq!(
        message(&PathError::RequiredEkuNotFoundContext(
            RequiredEkuNotFoundContext {
                required: forge::CODE_SIGNING.to_vec(),
                present: vec![microsoft.to_vec()].into(),
            }
        )),
        "certificate chain validation failed: a certificate's extKeyUsage does not list the \
         required purpose 1.3.6.1.5.5.7.3.3 (it lists 1.3.6.1.4.1.311.10.3.13)"
    );
    // Purposes are read up to the one that matches: what follows is not.
    ca_changed(|ca| {
        *ca = ca.clone().with(forge::extension(
            &forge::id_ce(37),
            false,
            &forge::seq(&[tlv(0x06, forge::CODE_SIGNING), vec![0x05, 0x00]]),
        ))
    })
    .accepts(&[0]);
    ca_changed(|ca| {
        *ca = ca.clone().with(forge::extension(
            &forge::id_ce(37),
            false,
            &forge::seq(&[vec![0x05, 0x00], tlv(0x06, forge::CODE_SIGNING)]),
        ))
    })
    .fails(PathError::BadDer);
}

// The search.

#[test]
fn roots_are_tried_in_order_and_equal_ones_stand_together() {
    let (root, ca, leaf) = basic();
    let other = Forged::ca("other", 9, "other", 9);
    let mut chain = Chain::new(&leaf, &[&ca], &root);
    chain.roots = vec![other.der(), root.der(), root.der()];
    match chain.run() {
        Outcome::Accepted(path, roots) => {
            assert_eq!(path, [0]);
            assert_eq!(roots, [1, 2]);
        }
        other => panic!("{other:?}"),
    }
    // A root with the same name and key and other name constraints is
    // another anchor.
    let constrained = root.clone().with(forge::name_constraints(
        Some(&[forge::dns("example.com")]),
        None,
    ));
    chain.roots = vec![root.der(), constrained.der()];
    match chain.run_with(&|_| Err(PathRejection::RevocationUnknown)) {
        Outcome::Failed(decisive, _) => assert_eq!(decisive, Decisive::Rejection(0)),
        other => panic!("{other:?}"),
    }
}

/// LIMIT-T029: the anchors had again from where their fields stand in the
/// roots are those the roots read as: a v3 root with and without name
/// constraints, and a v1 root, which is read another way.
#[test]
fn anchors_had_again_from_their_fields_are_the_anchors_read() {
    let (root, ..) = basic();
    let constrained = root.clone().with(forge::name_constraints(
        Some(&[forge::dns("example.com")]),
        None,
    ));
    // The v3 root without its version and extensions.
    let v3 = root.der();
    let outer = crate::der::one(&v3, 0x30).unwrap().children().unwrap();
    let fields = outer[0].children().unwrap();
    let tbs: Vec<u8> = fields[1..7].iter().flat_map(|f| f.full.to_vec()).collect();
    let v1 = tlv(
        0x30,
        &[
            tlv(0x30, &tbs),
            outer[1].full.to_vec(),
            outer[2].full.to_vec(),
        ]
        .concat(),
    );
    let roots = [root.der(), constrained.der(), v1].map(CertificateDer::from);
    let anchors = Rssig::anchors(&roots).unwrap();
    assert!(anchors[0].name_constraints.is_none());
    assert!(anchors[1].name_constraints.is_some());
    assert!(!anchors[2].spki.is_empty());
    let again = super::anchors_from(&roots, &super::anchor_fields(&roots, &anchors).unwrap());
    assert!(again == anchors);
    // A field that is not part of its root, or anchors that are not one for
    // each root, are refused, so no anchor is ever sliced from other bytes.
    assert!(super::anchor_fields(&roots[..1], &anchors[1..2]).is_err());
    assert!(super::anchor_fields(&roots[..2], &anchors).is_err());
    let copy = [CertificateDer::from(roots[0].as_ref().to_vec())];
    assert!(super::anchor_fields(&copy, &anchors[..1]).is_err());
}

#[test]
fn a_root_naming_the_signer_ends_the_path_there() {
    // A root that issued the signer directly is tried before any candidate.
    let root = Forged::ca("issuer", 2, "issuer", 2);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let ca = Forged::ca("issuer", 2, "root", 1);
    Chain::new(&leaf, &[&ca], &root).accepts(&[]);
}

#[test]
fn every_candidate_is_offered_in_order_until_one_passes() {
    let root = Forged::ca("root", 1, "root", 1);
    let first = Forged::ca("issuer", 2, "root", 1);
    let mut second = Forged::ca("issuer", 2, "root", 1);
    second.serial = tlv(0x02, &[77]);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let chain = Chain::new(&leaf, &[&first, &second], &root);
    match chain.run_with(&|at| {
        if at == 0 {
            Err(PathRejection::Revoked)
        } else {
            Ok(())
        }
    }) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1]),
        other => panic!("{other:?}"),
    }
    // Every candidate rejected: the first of the highest rank decides.
    match chain.run_with(&|at| {
        Err(if at == 0 {
            PathRejection::Unreadable
        } else {
            PathRejection::Revoked
        })
    }) {
        Outcome::Failed(decisive, message) => {
            assert_eq!(decisive, Decisive::Rejection(1));
            assert_eq!(
                message,
                "certificate chain validation failed: a certificate in the path is revoked"
            );
        }
        other => panic!("{other:?}"),
    }
    match chain.run_with(&|_| Err(lacks_cert_sign())) {
        Outcome::Failed(decisive, _) => assert_eq!(decisive, Decisive::UnknownIssuer),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_candidate_that_does_not_read_ranks_above_an_unknown_issuer() {
    let (root, ca, leaf) = basic();
    let mut unread = ca.clone();
    unread.trailing = vec![0x05, 0x00];
    let mut chain = Chain::new(&leaf, &[&unread, &ca], &root);
    chain.roots = vec![Forged::ca("other", 9, "other", 9).der()];
    chain.fails(PathError::TrailingData(Structure::Certificate));
    chain.candidates.remove(0);
    chain.fails(PathError::UnknownIssuer);
}

/// PATH-044: a candidate that does not read, for each kind of reason, is
/// blamed where it holds the name of the head's issuer, spelled as the head
/// spells it or otherwise (PATH-037), and nowhere else: neither beside a head
/// that names no candidate, nor for a certificate off the path that names it.
#[test]
fn a_candidate_that_does_not_read_is_blamed_only_where_it_is_named() {
    let san = || forge::san(&[forge::dns("a.example.invalid")]);
    let constraints = || forge::name_constraints(Some(&[forge::dns("example.invalid")]), None);
    let points = || forge::extension(&forge::id_ce(31), false, &[0x30, 0x00]);
    let ca = |subject: &str| Forged::ca(subject, 4, "root", 1);
    type Change = Box<dyn Fn(Forged) -> Forged>;
    type Unread = (fn(Forged) -> Forged, PathError);
    let repeated = PathError::ExtensionValueInvalid;
    let mut kinds: Vec<(Change, PathError)> = Vec::new();
    for extension in [san(), constraints(), points()] {
        kinds.push((
            Box::new(move |ca| ca.with(extension.clone()).with(extension.clone())),
            repeated.clone(),
        ));
    }
    let plain: [Unread; 5] = [
        (
            |ca| ca.with(forge::extension(&[0x2a, 3], true, &[0x05, 0x00])),
            PathError::UnsupportedCriticalExtension,
        ),
        (
            |ca| ca.with(forge::extension(&forge::id_ce(17), false, &[0x04, 0x00])),
            PathError::BadDer,
        ),
        (
            |mut ca| {
                ca.trailing = vec![0x05, 0x00];
                ca
            },
            PathError::TrailingData(Structure::Certificate),
        ),
        (
            |mut ca| {
                ca.version = Vec::new();
                ca
            },
            PathError::UnsupportedCertVersion,
        ),
        (
            |mut ca| {
                ca.outer_algorithm = forge::seq(&[tlv(0x06, &[0x2a, 3])]);
                ca
            },
            PathError::SignatureAlgorithmMismatch,
        ),
    ];
    for (change, error) in plain {
        kinds.push((Box::new(change), error));
    }
    // Longer than the builder reads (PATH-016), as a whole and in a field
    // before the subject.
    let long = || vec![0x05; reader::SIZE_LIMIT];
    kinds.push((
        Box::new(move |ca| ca.with(forge::extension(&[0x2a, 3], false, &long()))),
        PathError::TrailingData(Structure::SignedData),
    ));
    kinds.push((
        Box::new(move |mut ca| {
            ca.issuer = tlv(0x30, &long());
            ca
        }),
        PathError::TrailingData(Structure::SignedData),
    ));
    let root = Forged::ca("root", 1, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    // Its CA is on no path of the signer.
    let stranger = Forged::leaf("stranger", 5, "dangling", 4);
    // An issuer that leads to no root, and names a candidate above it.
    let nowhere = Forged::ca("issuer", 2, "upper", 4);
    for (change, error) in &kinds {
        Chain::new(&leaf, &[&change(ca("issuer"))], &root).fails(error.clone());
        Chain::new(&leaf, &[&change(ca("ISSUER"))], &root).fails(error.clone());
        Chain::new(&leaf, &[&nowhere, &change(ca("upper"))], &root).fails(error.clone());
        for off in [
            vec![&stranger, &change(ca("dangling"))],
            vec![&change(ca("dangling")), &stranger, &nowhere],
        ] {
            Chain::new(&leaf, &off, &root).fails(PathError::UnknownIssuer);
        }
        // A path rejected for a missing keyCertSign is an unknown issuer
        // too, which such a certificate must not hide (PATH-035).
        let issuer = Forged::ca("issuer", 2, "root", 1);
        let beside = Chain::new(&leaf, &[&change(ca("dangling")), &issuer], &root);
        match beside.run_with(&|_| Err(lacks_cert_sign())) {
            Outcome::Failed(decisive, _) => assert_eq!(decisive, Decisive::UnknownIssuer),
            other => panic!("{other:?}"),
        }
        beside.accepts(&[1]);
    }
    // Nor may the subject be too long to be blamed: a short issuer field can
    // name it, as white space compares as one space (PATH-037).
    let spaced = ca(&alloc::format!(
        "two{}words",
        " ".repeat(reader::SIZE_LIMIT)
    ));
    Chain::new(
        &Forged::leaf("publisher", 3, "two words", 2),
        &[&spaced],
        &root,
    )
    .fails(PathError::TrailingData(Structure::SignedData));
    // One whose subject does not read is no named issuer.
    for junk in [
        &[][..],
        &[0x05, 0x00],
        &[0x30, 0x00],
        &[0x30, 0x02, 0x30, 0x00],
    ] {
        let mut chain = Chain::new(&leaf, &[&nowhere], &root);
        chain.candidates.insert(0, junk.to_vec());
        chain.fails(PathError::UnknownIssuer);
    }
}

/// LIMIT-T036: a search reads its candidates once and keeps those of one
/// name that do not read as one failure, the first of their most specific
/// (PATH-044). It counts where that candidate stands: of two failures as
/// specific as each other the search ends with the earlier
/// (`PathError::most_specific`), as it did reading every candidate at every
/// path-build call.
#[test]
fn a_candidate_that_does_not_read_counts_where_it_stands() {
    // Two failures to read as specific as each other: octets after the
    // certificate, and after the signature inside it.
    let trailed = |mut cert: Forged| {
        cert.trailing = vec![0x05, 0x00];
        cert.der()
    };
    let trailed_error = PathError::TrailingData(Structure::Certificate);
    let longer = |cert: Forged| {
        let der = cert.der();
        let (_, contents) = Reader::new(&der).tlv().unwrap();
        tlv(0x30, &[contents, &[0x05, 0x00]].concat())
    };
    let longer_error = PathError::TrailingData(Structure::SignedData);
    assert_eq!(trailed_error.rank(), longer_error.rank());
    // An issuer that reads, with a validity that does not: a failure of the
    // path through it, as specific as the unread candidate's.
    let (root, mut ca, leaf) = basic();
    let unread = trailed(ca.clone());
    ca.validity = forge::seq(&[
        tlv(0x18, b"20240101000000Z0"),
        forge::generalized(NOW + 1000),
    ]);
    let path_error = PathError::TrailingData(Structure::Time);
    assert_eq!(trailed_error.rank(), path_error.rank());
    let mut chain = Chain::new(&leaf, &[&ca], &root);
    chain.candidates.push(unread);
    chain.fails(path_error);
    chain.candidates.swap(0, 1);
    chain.fails(trailed_error.clone());

    // Two that do not read, as specific as each other, after one less
    // specific: the first of the most specific, in either order.
    let (_, ca, leaf) = basic();
    let san = forge::san(&[forge::dns("a.example.invalid")]);
    let repeated = ca.clone().with(san.clone()).with(san).der();
    assert!(PathError::ExtensionValueInvalid.rank() < trailed_error.rank());
    let mut chain = Chain::new(&leaf, &[&ca], &Forged::ca("unknown", 8, "unknown", 8));
    chain.candidates = vec![repeated.clone(), longer(ca.clone()), trailed(ca.clone())];
    chain.fails(longer_error);
    chain.candidates = vec![repeated, trailed(ca.clone()), longer(ca)];
    chain.fails(trailed_error.clone());

    // At every path-build call, not only the signer's: the call under the
    // first issuer, which leads nowhere, meets the unread candidate it names;
    // the second issuer's validity is met after it.
    let root = Forged::ca("root", 1, "root", 1);
    let nowhere = Forged::ca("a", 4, "nobody", 9);
    let mut late = Forged::ca("a", 5, "root", 1);
    late.validity = forge::seq(&[
        tlv(0x18, b"20240101000000Z0"),
        forge::generalized(NOW + 1000),
    ]);
    let leaf = Forged::leaf("publisher", 3, "a", 4);
    let mut chain = Chain::new(&leaf, &[&nowhere, &late], &root);
    chain
        .candidates
        .push(trailed(Forged::ca("nobody", 9, "root", 1)));
    chain.fails(trailed_error);
}

#[test]
fn a_loop_of_names_and_keys_is_not_followed() {
    // a and b issue each other; neither reaches the root.
    let root = Forged::ca("root", 1, "root", 1);
    let a = Forged::ca("a", 4, "b", 5);
    let b = Forged::ca("b", 5, "a", 4);
    let leaf = Forged::leaf("publisher", 3, "a", 4);
    Chain::new(&leaf, &[&a, &b], &root).fails(PathError::UnknownIssuer);
    // The same name with another key is not a loop.
    let a2 = Forged::ca("a", 6, "root", 1);
    let b2 = Forged::ca("b", 5, "a", 6);
    let a_by_b = Forged::ca("a", 4, "b", 5);
    Chain::new(&leaf, &[&a_by_b, &b2, &a2], &root).accepts(&[0, 1, 2]);
}

/// PATH-037: the loop check compares names as an issuer is found, as
/// OpenSSL compares them. `a` ("CA", key 4) names itself in another case as
/// its issuer, and `b` ("ca", key 4, under the root) has its key and its name
/// so compared: above `a`, `b` is a loop and is not followed, so the path is
/// the signer's issuer found directly as `b`. Compared by bytes, `b` would
/// be followed above `a` and the path would be both.
#[test]
fn a_loop_is_the_same_key_and_the_same_name_as_names_are_compared() {
    let root = Forged::ca("root", 1, "root", 1);
    let a = Forged::ca("CA", 4, "ca", 4);
    let b = Forged::ca("ca", 4, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "CA", 4);
    Chain::new(&leaf, &[&a, &b], &root).accepts(&[1]);
}

/// root -> i6 -> ... -> i1 -> leaf, `depth` issuers.
fn deep(depth: u8) -> Chain {
    let root = Forged::ca("root", 1, "root", 1);
    let mut issuers = Vec::new();
    for level in 1..=depth {
        let above = if level == depth {
            ("root".into(), 1)
        } else {
            (alloc::format!("i{}", level + 1), 10 + level + 1)
        };
        issuers.push(Forged::ca(
            &alloc::format!("i{level}"),
            10 + level,
            &above.0,
            above.1,
        ));
    }
    let leaf = Forged::leaf("publisher", 3, "i1", 11);
    let refs: Vec<&Forged> = issuers.iter().collect();
    Chain::new(&leaf, &refs, &root)
}

#[test]
fn at_most_six_issuers_stand_between_the_signer_and_the_root() {
    deep(MAX_INTERMEDIATES as u8).accepts(&[0, 1, 2, 3, 4, 5]);
    deep(MAX_INTERMEDIATES as u8 + 1).fails(PathError::MaximumPathDepthExceeded);
    // The depth limit decides only when nothing ranks higher.
    let mut chain = deep(MAX_INTERMEDIATES as u8 + 1);
    let mut late = Forged::ca("i1", 11, "root", 1);
    late.validity = forge::validity(NOW - 2, NOW - 1);
    chain.candidates.push(late.der());
    match chain.run() {
        Outcome::Failed(decisive, message) => {
            assert_eq!(decisive, Decisive::Builder);
            assert!(message.contains("has expired"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_search_stops_after_its_path_build_calls() {
    // Twelve self-issued CAs of one name, each a different key, none
    // reaching the root: 12 * 11 * 10 * 9 * 8 * 7 paths would be tried.
    let root = Forged::ca("root", 1, "root", 1);
    let issuers: Vec<Forged> = (0..12)
        .map(|k| Forged::ca("x", 20 + k, "x", 20 + k))
        .collect();
    let leaf = Forged::leaf("publisher", 3, "x", 20);
    let refs: Vec<&Forged> = issuers.iter().collect();
    Chain::new(&leaf, &refs, &root).fails(PathError::MaximumPathBuildCallsExceeded);
}

/// Twelve self-issued CAs of one name, each a different key, none reaching
/// the root: 12 * 11 * 10 * 9 * 8 * 7 paths, more than one search may try.
fn hostile() -> Chain {
    let root = Forged::ca("root", 1, "root", 1);
    let issuers: Vec<Forged> = (0..12)
        .map(|k| Forged::ca("x", 20 + k, "x", 20 + k))
        .collect();
    let leaf = Forged::leaf("publisher", 3, "x", 20);
    let refs: Vec<&Forged> = issuers.iter().collect();
    Chain::new(&leaf, &refs, &root)
}

/// What `work` added to `count`, one of the builder's test-only counts of
/// the work no limit of a search counts (LIMIT-T036).
#[cfg(feature = "std")]
fn counted(
    count: &'static std::thread::LocalKey<core::cell::Cell<usize>>,
    work: impl FnOnce(),
) -> usize {
    let before = count.with(core::cell::Cell::get);
    work();
    count.with(core::cell::Cell::get) - before
}

/// LIMIT-T036: a search reads (parses) each candidate once, however many
/// path-build calls try it as an issuer. `hostile()` runs the search to its
/// path-build limit over twelve candidates; reading every candidate at every
/// call, as the search did, read them 389,648 times when the limit was 200,000
/// calls. The search reads twelve. Every parse of a certificate while it runs, the
/// signer's, the root's and the differential's own included, is a few for
/// each certificate of the chain, wherever in the search it is made: nine
/// each at most, two more each to tell what is predicted of them (PATH-004,
/// PATH-022), one more each to tell which of them webpki refuses
/// (`Candidates::refused`), and one more each with two of the signer for the prediction,
/// which this search, past webpki's limit, is compared with (LIMIT-001).
#[test]
#[cfg(feature = "std")]
fn a_search_reads_each_candidate_once() {
    let chain = hostile();
    let mut read = 0;
    let parsed = counted(&super::PARSED, || {
        read = counted(&super::READ, || {
            chain.fails(PathError::MaximumPathBuildCallsExceeded)
        });
    });
    assert_eq!(read, 12);
    assert!(parsed <= 12 * 15 + 2, "{parsed} certificates parsed");
}

/// LIMIT-T036: a search whose signer is issued by a root reads no candidate.
#[test]
#[cfg(feature = "std")]
fn a_search_that_ends_at_the_signer_reads_no_candidate() {
    let root = Forged::ca("root", 1, "root", 1);
    let other = Forged::ca("x", 20, "x", 20);
    let leaf = Forged::leaf("publisher", 3, "root", 1);
    let chain = Chain::new(&leaf, &[&other], &root);
    assert_eq!(counted(&super::READ, || chain.accepts(&[])), 0);
}

/// LIMIT-T036: a search gives each root the class of its name once, however
/// many path-build calls look for a root of their head's issuer's name.
#[test]
#[cfg(feature = "std")]
fn a_search_names_each_root_once() {
    let mut chain = hostile();
    chain.roots.push(Forged::ca("other", 2, "other", 2).der());
    let named = counted(&super::ROOTS_NAMED, || {
        chain.fails(PathError::MaximumPathBuildCallsExceeded)
    });
    assert_eq!(named, 2);
}

/// LIMIT-T036: a path-build call takes up only candidates it tries, each
/// charged to the search's path-build calls. A candidate of the head's
/// issuer's name whose key is on the path is a loop (PATH-001, PATH-037), not
/// tried: 36 more of `hostile()`'s name with the key of its first, each
/// another certificate by its serial, were looked at in every call whose
/// path held that key, uncharged. (Few, since webpki, which the differential
/// runs beside the search, reads every candidate at every call.)
#[test]
#[cfg(feature = "std")]
fn a_call_takes_up_only_the_candidates_it_tries() {
    let mut chain = hostile();
    for serial in 0..36u8 {
        let mut again = Forged::ca("x", 20, "x", 20);
        again.serial = tlv(0x02, &[0x40, serial]);
        chain.candidates.push(again.der());
    }
    let met = counted(&super::MET, || {
        chain.fails(PathError::MaximumPathBuildCallsExceeded)
    });
    assert!(met <= MAX_PATH_BUILD_CALLS + 1, "{met} candidates taken up");
}

/// LIMIT-T036: the candidates of the head's issuer's name are tried in
/// candidate order, whatever their keys: the search keeps them by key, to
/// leave out a key on the path at once, and takes the earliest of each
/// key's next. The first and third here have one key and the second
/// another; the second, expired, and the third, not yet valid, fail as
/// specifically as each other, so the search ends with the earlier's
/// failure. Tried key by key it would end with the third's.
#[test]
fn candidates_of_one_name_are_tried_in_candidate_order_whatever_their_keys() {
    let root = Forged::ca("root", 1, "root", 1);
    let nowhere = Forged::ca("a", 4, "nobody", 9);
    let mut expired = Forged::ca("a", 5, "root", 1);
    expired.validity = forge::validity(NOW - 2, NOW - 1);
    let mut early = Forged::ca("a", 4, "root", 1);
    early.validity = forge::validity(NOW + 1, NOW + 2);
    let leaf = Forged::leaf("publisher", 3, "a", 4);
    let chain = Chain::new(&leaf, &[&nowhere, &expired, &early], &root);
    match chain.run() {
        Outcome::Failed(decisive, message) => {
            assert_eq!(decisive, Decisive::Builder);
            assert!(message.contains("has expired"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

/// LIMIT-T036: a candidate's extKeyUsage is read once in a search, not at
/// every path-build call that meets it nor for each place it may take on a
/// path.
#[test]
#[cfg(feature = "std")]
fn a_candidates_usage_is_read_once() {
    let root = Forged::ca("root", 1, "root", 1);
    // Twelve issuers of two names that issue each other: six may stand
    // anywhere, six list another usage only and fail wherever a call meets
    // them.
    let issuers: Vec<Forged> = (0..12)
        .map(|k| {
            let (subject, issuer) = if k < 6 { ("x", "y") } else { ("y", "x") };
            let ca = Forged::ca(subject, 20 + k, issuer, 20 + k);
            if k % 2 == 0 {
                ca
            } else {
                ca.with(forge::eku(&[forge::SERVER_AUTH]))
            }
        })
        .collect();
    let leaf = Forged::leaf("publisher", 3, "x", 20);
    let refs: Vec<&Forged> = issuers.iter().collect();
    let chain = Chain::new(&leaf, &refs, &root);
    let mut checked = 0;
    let read = counted(&super::USAGES_READ, || {
        checked = counted(&super::CHECKED, || {
            assert!(matches!(chain.run(), Outcome::Failed(..)));
        });
    });
    // The signer's, and each candidate's once; the candidates were judged
    // at several places each.
    assert_eq!(read, 1 + 12);
    assert!(checked > 12, "{checked} checks");
}

/// LIMIT-T036: what a search keeps of a candidate whose extKeyUsage lacks
/// its usage is the purposes as the certificate encodes them, and a copy of
/// the failure, which the search hands out at every path-build call that
/// meets the candidate, shares them.
#[test]
fn a_failed_usages_purposes_are_kept_as_encoded_and_shared() {
    // Purposes of each length about where a length takes one octet more:
    // none, up to 127 in one, 128 to 255 in two, 256 and more in three.
    let listed: Vec<Vec<u8>> = [3, 0, 127, 128, 255, 256, 300, 65_534, 1]
        .iter()
        .enumerate()
        .map(|(at, length)| vec![at as u8 + 1; *length])
        .collect();
    let present = error::Purposes::from(listed.clone());
    assert_eq!(present.iter().collect::<Vec<_>>(), listed);
    // A tag before each, and its length: one octet for four of them, two
    // for two, three for three.
    let encoded = listed.iter().map(Vec::len).sum::<usize>() + 9 + 4 + 2 * 2 + 3 * 3;
    assert_eq!(present.shared_with(&present.clone()), Some(encoded));
    assert_eq!(error::Purposes::from(Vec::new()).iter().count(), 0);
}

/// LIMIT-T036: a candidate's checks that need no issuer keep their order
/// when a search remembers them: validity, then basicConstraints, then
/// extKeyUsage, the first failure being the candidate's, also where a later
/// one would be more or less specific. Two issuers lead to the candidate, so
/// the second path meets what the first made of it.
#[test]
fn a_candidates_remembered_checks_keep_their_order() {
    let fails = |change: &dyn Fn(Forged) -> Forged, message: &str| {
        let root = Forged::ca("root", 1, "root", 1);
        let above = change(Forged::ca("b", 6, "root", 1).with(forge::eku(&[forge::SERVER_AUTH])));
        let first = Forged::ca("a", 4, "b", 6);
        let second = Forged::ca("a", 5, "b", 6);
        let leaf = Forged::leaf("publisher", 3, "a", 4);
        match Chain::new(&leaf, &[&first, &second, &above], &root).run() {
            Outcome::Failed(decisive, found) => {
                assert_eq!(decisive, Decisive::Builder);
                assert!(found.contains(message), "{found}");
            }
            other => panic!("{other:?}"),
        }
    };
    // Expired, which is more specific than its usage; then not a CA, which
    // is less; then only its usage.
    fails(
        &|mut above| {
            above.validity = forge::validity(NOW - 2, NOW - 1);
            above
        },
        "has expired",
    );
    fails(
        &|mut above| {
            above.extensions = Some(vec![
                forge::basic_constraints(false, None),
                forge::eku(&[forge::SERVER_AUTH]),
            ]);
            above
        },
        &PathError::EndEntityUsedAsCa.text(),
    );
    fails(&|above| above, "does not list the required purpose");
}

/// LIMIT-T036: the checks of a candidate that need no issuer (validity,
/// basicConstraints and the path length, extKeyUsage) are made once for each
/// place it may take on a path, not at every path-build call: here sixteen
/// candidates, none self-issued, whose place is how many issuers stand below
/// (PATH-004).
#[test]
#[cfg(feature = "std")]
fn a_candidate_is_checked_once_for_each_place_on_a_path() {
    let (leaf, issuers) = crossing_decoys(6, 9);
    let refs: Vec<&Forged> = issuers.iter().collect();
    let chain = Chain::new(&leaf, &refs, &Forged::ca("root", 1, "root", 1));
    let checked = counted(&super::CHECKED, || {
        chain.fails(PathError::MaximumPathBuildCallsExceeded)
    });
    assert!(checked > issuers.len(), "{checked} checks");
    assert!(
        checked <= issuers.len() * MAX_INTERMEDIATES,
        "{checked} checks"
    );
}

/// PATH-037: a search prepares (decodes) each distinct name once, however
/// many path-build calls compare it. `hostile()` with the root's name and
/// every issuer named in another case than it is written in the
/// certificates it issued runs the search to its path-build limit, so every
/// comparison is of names of other bytes; the names prepared stay within the
/// distinct names of the chain (the signer's and each candidate's issuer and
/// subject, the root's subject), and the differential's own reading of them.
#[test]
#[cfg(feature = "std")]
fn a_search_prepares_each_distinct_name_once() {
    let root = Forged::ca("root", 1, "root", 1);
    let issuers: Vec<Forged> = (0..12)
        .map(|k| Forged::ca("x", 20 + k, "X", 20 + k))
        .collect();
    let leaf = Forged::leaf("publisher", 3, "X", 20);
    let refs: Vec<&Forged> = issuers.iter().collect();
    let chain = Chain::new(&leaf, &refs, &root);
    crate::trust::names::PREPARED.with(|count| count.set(0));
    chain.fails(PathError::MaximumPathBuildCallsExceeded);
    let prepared = crate::trust::names::PREPARED.with(core::cell::Cell::get);
    // Distinct names: "publisher", "X", "x" and "root"; twice for the
    // differential's own check of the search (`spells_a_name_otherwise`).
    assert!(prepared <= 8, "{prepared} names prepared");
    assert!(prepared >= 3, "{prepared} names prepared");
    // Another search of the verification prepares none but the differential's
    // four.
    let budget = Budget::default();
    let candidate = Chain::new(&leaf, &refs[..1], &root);
    candidate.fails_in(&budget, PathError::UnknownIssuer);
    crate::trust::names::PREPARED.with(|count| count.set(0));
    candidate.fails_in(&budget, PathError::UnknownIssuer);
    let prepared = crate::trust::names::PREPARED.with(core::cell::Cell::get);
    assert_eq!(prepared, 4);
}

/// The searches of one verification share which names are one (`Names`,
/// LIMIT-T048): each finds what it finds alone, whatever was searched before
/// it, for names spelled alike, otherwise and apart, and for ones that do not
/// decode, which only their own bytes match.
#[test]
fn searches_that_share_their_names_find_what_each_finds_alone() {
    let unread = |last: u8| {
        let value = [&[6, 3, 0x55, 4, 3][..], &tlv(0x0c, &[0xff, last])].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &value)))
    };
    let names = [
        forge::name("X"),
        forge::name(" x"),
        forge::name("Y"),
        unread(0xfe),
        unread(0xfd),
    ];
    let root = Forged::ca("root", 1, "root", 1);
    let mut chains = Vec::new();
    for issuer in &names {
        for subject in &names {
            let mut leaf = Forged::leaf("publisher", 3, "X", 20);
            leaf.issuer = issuer.clone();
            let mut ca = Forged::ca("X", 20, "ROOT", 1);
            ca.subject = subject.clone();
            chains.push((
                Chain::new(&leaf, &[&ca], &root),
                issuer == subject
                    || [issuer, subject]
                        .iter()
                        .all(|name| names[..2].contains(name)),
            ));
        }
    }
    let shared = Budget::default();
    for (chain, linked) in chains.iter().chain(chains.iter().rev()) {
        let alone = chain.run_in(&Budget::default(), &|_| Ok(()));
        assert_eq!(matches!(alone, Outcome::Accepted(..)), *linked);
        let found = chain.run_in(&shared, &|_| Ok(()));
        assert_eq!(alloc::format!("{found:?}"), alloc::format!("{alone:?}"));
    }
}

/// PATH-032, PATH-T049: the search behind the fixture
/// `good-intermediate-behind-repeated-decoys.exe` (twelve decoy issuers, each
/// twice, the real issuer last). With every copy a
/// candidate it stops at the path-build limit before the real issuer; with
/// the copies one candidate (`builder_candidates`) it reaches it. This is the
/// premise the file's CLI test relies on: that test passes only with the
/// dedupe, and this one fails if the limit or the search stops making that so.
#[test]
fn repeated_decoy_issuers_spend_the_limit_only_when_each_copy_is_a_candidate() {
    let root = Forged::ca("root", 1, "root", 1);
    let (leaf, mut decoys) = crossing_decoys(6, 6);
    let real = decoys.pop().unwrap();
    let once: Vec<&Forged> = decoys.iter().chain([&real]).collect();
    let twice: Vec<&Forged> = decoys.iter().chain(decoys.iter()).chain([&real]).collect();
    let budget = Budget::default();
    Chain::new(&leaf, &twice, &root).fails_in(&budget, PathError::MaximumPathBuildCallsExceeded);
    assert_eq!(budget.tally.issuers.get(), MAX_PATH_BUILD_CALLS);
    let budget = Budget::default();
    match Chain::new(&leaf, &once, &root).run_in(&budget, &|_| Ok(())) {
        Outcome::Accepted(path, _) => assert_eq!(path, [12]),
        other => panic!("{other:?}"),
    }
    assert!(budget.tally.issuers.get() < MAX_PATH_BUILD_CALLS);
}

/// The certificates of the PE fixture `file` under the root of the core
/// fixtures: its signer, the first, and every other as a candidate.
fn held(file: &[u8]) -> Chain {
    let pe = crate::parse::Pe::parse(file).unwrap();
    let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
    let mut held = sd
        .certificate_choices()
        .iter()
        .map(|choice| choice.as_der().to_vec());
    Chain {
        signer: held.next().unwrap(),
        candidates: held.collect(),
        roots: vec![include_bytes!("../../../../tests/fixtures/root.der").to_vec()],
        time: 1_800_000_000,
        usage: forge::CODE_SIGNING,
    }
}

/// PATH-032, PATH-T049: the same premise on the fixture's own certificates
/// (which carry key identifiers the forged ones do not): offered every
/// embedded certificate after the signer as a candidate, as `builder_candidates`
/// would not, the search stops at the path-build limit before the real
/// intermediate, the last of them.
#[test]
fn the_repeated_decoy_fixture_spends_the_limit_when_each_copy_is_a_candidate() {
    let chain = held(include_bytes!(
        "../../../../tests/fixtures/good-intermediate-behind-repeated-decoys.exe"
    ));
    assert_eq!(chain.candidates.len(), 25);
    let budget = Budget::default();
    chain.fails_in(&budget, PathError::MaximumPathBuildCallsExceeded);
    assert_eq!(budget.tally.issuers.get(), MAX_PATH_BUILD_CALLS);
}

/// LIMIT-001: a search makes a path-build call for each issuer it tries.
#[test]
fn a_search_makes_a_path_build_call_for_each_issuer_it_tries() {
    let (root, ca, leaf) = basic();
    let budget = Budget::default();
    // One issuer between the signer and the root: one call.
    match Chain::new(&leaf, &[&ca], &root).run_in(&budget, &|_| Ok(())) {
        Outcome::Accepted(path, _) => assert_eq!(path, [0]),
        other => panic!("{other:?}"),
    }
    assert_eq!(budget.tally.issuers.get(), 1);
    // A signer the root issued directly tries none.
    let direct = Forged::leaf("publisher", 3, "root", 1);
    let budget = Budget::default();
    Chain::new(&direct, &[], &root).run_in(&budget, &|_| Ok(()));
    assert_eq!(budget.tally.issuers.get(), 0);
}

/// LIMIT-001: a hostile chain stops at the search's own limit.
#[test]
fn a_hostile_chain_stops_at_its_path_build_calls() {
    let budget = Budget::default();
    hostile().fails_in(&budget, PathError::MaximumPathBuildCallsExceeded);
    assert_eq!(budget.tally.issuers.get(), MAX_PATH_BUILD_CALLS);
}

/// A signer whose real issuer, last of the candidates, stands behind decoy
/// issuers, each with a key of its own: `named` of the real issuer's name,
/// which a CA `y` issued, and `crossing` of the name `y`, which the real
/// issuer's name issued. A path climbs from one kind to the other, and none is
/// self-issued, so the real issuer's pathLenConstraint 0 refuses it above any
/// (PATH-004) before a signature is checked. The forged form of the fixtures
/// `good-intermediate-behind-crossing-decoys.exe` (6 and 8) and
/// `bad-intermediate-behind-more-crossing-decoys.exe` (6 and 9).
pub(in crate::trust) fn crossing_decoys(named: u8, crossing: u8) -> (Forged, Vec<Forged>) {
    let ca = |subject, key, issuer, issuer_key, path_len| {
        let mut ca = Forged::ca(subject, key, issuer, issuer_key);
        ca.extensions = Some(vec![
            forge::basic_constraints(true, path_len),
            forge::subject_key_identifier(key),
            forge::authority_key_identifier(issuer_key),
        ]);
        ca
    };
    let mut issuers: Vec<Forged> = (0..named)
        .map(|k| ca("x", 50 + k, "y", 50 + k, None))
        .chain((0..crossing).map(|k| ca("y", 80 + k, "x", 80 + k, None)))
        .collect();
    issuers.push(ca("x", 40, "root", 1, Some(0)));
    (Forged::leaf("publisher", 3, "x", 40), issuers)
}

/// LIMIT-001: a search that tries more issuers than webpki's 200,000 and
/// fewer than the limit reaches the issuer it tries last, and one that would
/// try more than 262,144 stops there, before it.
#[test]
fn a_search_past_webpkis_path_build_calls_goes_on_to_its_own() {
    assert_eq!(MAX_PATH_BUILD_CALLS, 262_144);
    let forged = |crossing| {
        let (leaf, issuers) = crossing_decoys(6, crossing);
        let refs: Vec<&Forged> = issuers.iter().collect();
        Chain::new(&leaf, &refs, &Forged::ca("root", 1, "root", 1))
    };
    for within in [
        forged(8),
        held(include_bytes!(
            "../../../../tests/fixtures/good-intermediate-behind-crossing-decoys.exe"
        )),
    ] {
        let budget = Budget::default();
        match within.run_in(&budget, &|_| Ok(())) {
            Outcome::Accepted(path, _) => assert_eq!(path, [14]),
            other => panic!("{other:?}"),
        }
        assert_eq!(budget.tally.issuers.get(), 212_023);
    }
    for over in [
        forged(9),
        held(include_bytes!(
            "../../../../tests/fixtures/bad-intermediate-behind-more-crossing-decoys.exe"
        )),
    ] {
        let budget = Budget::default();
        over.fails_in(&budget, PathError::MaximumPathBuildCallsExceeded);
        assert_eq!(budget.tally.issuers.get(), 262_144);
    }
}

/// LIMIT-001: the 262,144th issuer is tried and the next is not; a search
/// that reads as webpki does stops after webpki's 200,000.
#[test]
fn a_searchs_path_build_calls_end_after_the_last_allowed() {
    for (reading, allowed) in [(Reading::Rssig, 262_144), (Reading::Webpki, 200_000)] {
        let mut limits = Limits::of(reading);
        for _ in 0..allowed {
            assert_eq!(limits.build(), Ok(()));
        }
        assert_eq!(
            limits.build(),
            Err(PathError::MaximumPathBuildCallsExceeded)
        );
        assert_eq!(limits.build_calls_made(reading), allowed);
    }
}

#[test]
fn a_search_stops_after_its_signature_checks() {
    // 51 issuers the root signed, each rejected by rssig's check: two
    // signatures each.
    let root = Forged::ca("root", 1, "root", 1);
    let issuers: Vec<Forged> = (0..51u8)
        .map(|serial| {
            let mut ca = Forged::ca("issuer", 2, "root", 1);
            ca.serial = tlv(0x02, &[serial]);
            ca
        })
        .collect();
    let leaf = Forged::leaf("publisher", 3, "issuer", 2);
    let refs: Vec<&Forged> = issuers.iter().collect();
    let chain = Chain::new(&leaf, &refs[..50], &root);
    match chain.run_with(&|_| Err(PathRejection::Revoked)) {
        Outcome::Failed(decisive, _) => assert_eq!(decisive, Decisive::Rejection(0)),
        other => panic!("{other:?}"),
    }
    let chain = Chain::new(&leaf, &refs, &root);
    match chain.run_with(&|_| Err(PathRejection::Revoked)) {
        Outcome::Failed(decisive, message) => {
            assert_eq!(decisive, Decisive::SearchLimit);
            assert_eq!(
                message,
                self::message(&PathError::MaximumSignatureChecksExceeded)
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_search_stops_after_its_name_constraint_comparisons() {
    // A root with 500 DNS subtrees and a signer with 500 names: 500 * 501
    // comparisons, past the limit; 400 names stay under it.
    let bases: Vec<Vec<u8>> = (0..500)
        .map(|i| forge::dns(&alloc::format!("d{i}.example")))
        .collect();
    let root = Forged::ca("root", 1, "root", 1).with(forge::name_constraints(None, Some(&bases)));
    let ca = Forged::ca("issuer", 2, "root", 1);
    for (count, over) in [(400, false), (500, true)] {
        let names: Vec<Vec<u8>> = (0..count)
            .map(|i| forge::dns(&alloc::format!("n{i}.test")))
            .collect();
        let leaf = Forged::leaf("publisher", 3, "issuer", 2).with(forge::san(&names));
        let chain = Chain::new(&leaf, &[&ca], &root);
        if over {
            // The search reads exactly the limit (LIMIT-001).
            let budget = Budget::default();
            chain.fails_in(&budget, PathError::MaximumNameConstraintComparisonsExceeded);
            assert_eq!(budget.tally.subtrees.get(), MAX_NAME_CONSTRAINT_COMPARISONS);
        } else {
            chain.accepts(&[0]);
        }
    }
}

/// PATH-023: a path that fails for constraints RFC 5280 forbids does not
/// stop the search: the next candidate is tried, as after any rejected
/// candidate (PATH-009). An empty subtree list fails before any subtree is
/// compared, so it spends none of the search's comparison limit; a leading
/// period fails at the first dNSName compared with it, having spent the
/// comparisons up to it. Where the same subtrees are well formed, the
/// comparisons they cost stop the search as before. Before
/// PATH-T033 an empty permitted list beside 500 excluded subtrees was read as
/// no permitted constraint, compared, and stopped this search, so a path
/// through `plain` that it now accepts was rejected; the owner chose to
/// accept it (2026-12-15, PR #275, "1 A").
#[test]
fn a_path_failed_for_forbidden_constraints_does_not_stop_the_search() {
    let dns = forge::dns;
    let bases: Vec<Vec<u8>> = (0..500)
        .map(|i| dns(&alloc::format!("d{i}.example")))
        .collect();
    let names: Vec<Vec<u8>> = (0..500)
        .map(|i| dns(&alloc::format!("n{i}.test")))
        .collect();
    let root = Forged::ca("root", 1, "root", 1);
    let leaf = Forged::leaf("publisher", 3, "issuer", 2).with(forge::san(&names));
    let ca = Forged::ca("issuer", 2, "root", 1);
    let mut plain = ca.clone();
    plain.serial = tlv(0x02, &[77]);
    let forbidden = ca
        .clone()
        .with(forge::name_constraints(Some(&[]), Some(&bases)));
    let budget = Budget::default();
    match Chain::new(&leaf, &[&forbidden, &plain], &root).run_in(&budget, &|_| Ok(())) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1]),
        other => panic!("expected the path through `plain`, got {other:?}"),
    }
    assert_eq!(budget.tally.subtrees.get(), 0);
    // A malformed constraint early in the excluded list: one comparison, then
    // the path fails.
    let mut leading = vec![dns(".")];
    leading.extend(bases.iter().cloned());
    let forbidden = ca
        .clone()
        .with(forge::name_constraints(None, Some(&leading)));
    let budget = Budget::default();
    match Chain::new(&leaf, &[&forbidden, &plain], &root).run_in(&budget, &|_| Ok(())) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1]),
        other => panic!("expected the path through `plain`, got {other:?}"),
    }
    assert_eq!(budget.tally.subtrees.get(), 1);
    // Well formed, the same subtrees stop the search at the limit.
    let costly = ca.with(forge::name_constraints(None, Some(&bases)));
    Chain::new(&leaf, &[&costly, &plain], &root)
        .fails(PathError::MaximumNameConstraintComparisonsExceeded);
}

/// PATH-022: a path that fails for an email name does not stop the search:
/// the next candidate is tried, as after any rejected candidate (PATH-009),
/// and the comparisons the rest of its names would have cost are not spent,
/// and rssig's check is never offered it.
/// Before PATH-T073 a SmtpUTF8Mailbox was compared with no rfc822Name
/// constraint, so this search went on to the other names and stopped at the
/// limit, as it still does for an otherName of another type.
#[test]
fn a_path_failed_for_an_email_name_does_not_stop_the_search() {
    let mut bases = vec![forge::email("example.com")];
    bases.extend((0..500).map(|i| forge::dns(&alloc::format!("d{i}.example"))));
    let (root, plain, leaf) = basic();
    let mut costly = plain
        .clone()
        .with(forge::name_constraints(None, Some(&bases)));
    costly.serial = tlv(0x02, &[77]);
    let signer = |id: &[u8]| {
        let mut names = vec![forge::other_name(id, "\u{51fa}@example.com")];
        names.extend((0..500).map(|i| forge::dns(&alloc::format!("n{i}.test"))));
        leaf.clone().with(forge::san(&names))
    };
    let budget = Budget::default();
    let mailbox = signer(forge::SMTP_UTF8_MAILBOX);
    let offered = Cell::new(0);
    let counting = |_| {
        offered.set(offered.get() + 1);
        Ok(())
    };
    match Chain::new(&mailbox, &[&costly, &plain], &root).run_in(&budget, &counting) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1]),
        other => panic!("expected the path through `plain`, got {other:?}"),
    }
    assert_eq!(budget.tally.subtrees.get(), 1);
    assert_eq!(offered.get(), 1, "only the path through `plain`");
    let other = signer(&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x14, 2, 3]);
    Chain::new(&other, &[&costly, &plain], &root)
        .fails(PathError::MaximumNameConstraintComparisonsExceeded);
}

/// A root with 500 DNS subtrees, an issuer, and a signer with `names` names.
fn named(names: usize) -> (Forged, Forged, Forged) {
    let bases: Vec<Vec<u8>> = (0..500)
        .map(|i| forge::dns(&alloc::format!("d{i}.example")))
        .collect();
    let root = Forged::ca("root", 1, "root", 1).with(forge::name_constraints(None, Some(&bases)));
    let ca = Forged::ca("issuer", 2, "root", 1);
    let names: Vec<Vec<u8>> = (0..names)
        .map(|i| forge::dns(&alloc::format!("n{i}.test")))
        .collect();
    let leaf = Forged::leaf("publisher", 3, "issuer", 2).with(forge::san(&names));
    (root, ca, leaf)
}

/// LIMIT-001: a search counts each name-constraint subtree it reads.
#[test]
fn a_search_counts_the_name_constraint_subtrees_it_reads() {
    let (root, ca, leaf) = named(10);
    let budget = Budget::default();
    match Chain::new(&leaf, &[&ca], &root).run_in(&budget, &|_| Ok(())) {
        Outcome::Accepted(path, _) => assert_eq!(path, [0]),
        other => panic!("{other:?}"),
    }
    // At least each of the signer's ten names against the root's 500
    // subtrees: the count the limit counts down, the same as webpki's.
    let used = budget.tally.subtrees.get();
    assert!(used >= 10 * 500, "{used}");
    assert!(used < MAX_NAME_CONSTRAINT_COMPARISONS, "{used}");
    // Nothing is read where no name constraint applies.
    let (root, ca, leaf) = basic();
    let budget = Budget::default();
    Chain::new(&leaf, &[&ca], &root).run_in(&budget, &|_| Ok(()));
    assert_eq!(budget.tally.subtrees.get(), 0);
}

// Signatures.

#[test]
fn a_signature_must_verify_under_the_issuer_key() {
    ca_changed(|ca| ca.signed_by = 9).fails(PathError::InvalidSignatureForPublicKey);
    signer_changed(|leaf| leaf.signed_by = 9).fails(PathError::InvalidSignatureForPublicKey);
}

#[test]
fn an_algorithm_is_supported_or_not_and_for_the_key_or_not() {
    let rsa_sha256 = forge::seq(&[
        tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]),
        vec![0x05, 0x00],
    ]);
    let unknown = forge::seq(&[tlv(0x06, &[0x2a, 0x03])]);
    let both = |algorithm: Vec<u8>| {
        ca_changed(|ca| {
            ca.inner_algorithm = algorithm.clone();
            ca.outer_algorithm = algorithm;
        })
    };
    both(rsa_sha256).fails(PathError::UnsupportedSignatureAlgorithmForPublicKeyContext(
        error::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0],
            public_key_algorithm_id: vec![
                6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
            ],
        },
    ));
    both(unknown).fails(PathError::UnsupportedSignatureAlgorithmContext(
        error::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: vec![6, 2, 0x2a, 3],
            supported_algorithms: crate::crypto::ALGORITHMS
                .iter()
                .map(|a| a.signature_alg_id())
                .collect(),
        },
    ));
}

#[test]
fn an_issuer_key_that_does_not_read_fails_its_signature() {
    // The root's key with an octet after it: read only when a signature is
    // checked with it.
    let (mut root, ca, leaf) = basic();
    let spki = root.spki.clone();
    let mut content = spki[2..].to_vec();
    content.extend([0x05, 0x00]);
    root.spki = tlv(0x30, &content);
    Chain::new(&leaf, &[&ca], &root)
        .fails(PathError::TrailingData(Structure::SubjectPublicKeyInfo));
}

// Distrusted keys.

#[test]
fn a_distrusted_key_fails_wherever_it_is() {
    let distrusted = tlv(0x30, distrusted::DISTRUSTED[6]);
    // The signer's own key: judged before anything else.
    signer_changed(|leaf| leaf.spki = distrusted.clone()).fails(PathError::CertDistrusted);
    // A root's.
    let (mut root, ca, leaf) = basic();
    root.spki = distrusted.clone();
    Chain::new(&leaf, &[&ca], &root).fails(PathError::CertDistrusted);
    // An issuer's.
    ca_changed(|ca| ca.spki = distrusted).fails(PathError::CertDistrusted);
    // Every listed key.
    for key in distrusted::DISTRUSTED {
        signer_changed(|leaf| leaf.spki = tlv(0x30, key)).fails(PathError::CertDistrusted);
    }
}

// Name constraints.

/// The basic chain with these constraints on the root and these names in
/// the signer's subjectAltName.
fn constrained(
    permitted: Option<&[Vec<u8>]>,
    excluded: Option<&[Vec<u8>]>,
    names: &[Vec<u8>],
) -> Chain {
    let (root, ca, leaf) = basic();
    let root = root.with(forge::name_constraints(permitted, excluded));
    let leaf = if names.is_empty() {
        leaf
    } else {
        leaf.with(forge::san(names))
    };
    Chain::new(&leaf, &[&ca], &root)
}

/// PATH-013 (PATH-T071): the builder reads nameConstraints itself, and fails
/// a list that stands twice or out of order, in an intermediate as in a root,
/// whose extensions `malformed_extension` does not judge.
#[test]
fn a_name_constraints_list_stands_once_and_in_order() {
    let list = |tag| tlv(tag, &forge::seq(&[forge::dns("example.com")]));
    let (permitted, excluded) = (list(0xa0), list(0xa1));
    let chain = |lists: &[&Vec<u8>], in_root: bool| {
        let (mut root, mut ca, leaf) = basic();
        let lists: Vec<_> = lists.iter().map(|list| list.to_vec()).collect();
        let constraints = forge::extension(&forge::id_ce(30), true, &forge::seq(&lists));
        if in_root {
            root = root.with(constraints);
        } else {
            ca = ca.with(constraints);
        }
        Chain::new(&leaf, &[&ca], &root)
    };
    for in_root in [false, true] {
        chain(&[&permitted, &excluded], in_root).accepts(&[0]);
        for lists in [
            &[&permitted, &permitted][..],
            &[&permitted, &permitted, &excluded],
            &[&excluded, &permitted],
            &[&excluded, &excluded],
        ] {
            chain(lists, in_root).fails(PathError::BadDer);
        }
    }
}

#[test]
fn a_dns_name_must_be_within_the_permitted_and_outside_the_excluded() {
    let dns = forge::dns;
    let permitted = [dns("example.com")];
    constrained(Some(&permitted), None, &[dns("example.com")]).accepts(&[0]);
    constrained(Some(&permitted), None, &[dns("www.EXAMPLE.com")]).accepts(&[0]);
    constrained(Some(&permitted), None, &[dns("wwwexample.com")])
        .fails(PathError::NameConstraintViolation);
    constrained(Some(&permitted), None, &[dns("example.org")])
        .fails(PathError::NameConstraintViolation);
    // With a leading period, the names below the domain and not the domain
    // itself (PATH-023), permitted or excluded.
    let below = [dns(".example.com")];
    for name in ["a.example.com", "a.b.EXAMPLE.com", "*.example.com"] {
        constrained(Some(&below), None, &[dns(name)]).accepts(&[0]);
        constrained(None, Some(&below), &[dns(name)]).fails(PathError::NameConstraintViolation);
    }
    // Nor a name that only ends in the same letters.
    for name in ["example.com", "aexample.com", "example.org"] {
        constrained(Some(&below), None, &[dns(name)]).fails(PathError::NameConstraintViolation);
        constrained(None, Some(&below), &[dns(name)]).accepts(&[0]);
    }
    // Nor a wildcard above the domain, which covers no name below it; webpki
    // excludes it.
    let deeper = [dns(".www.example.com")];
    let wildcard = [dns("*.example.com")];
    constrained(Some(&deeper), None, &wildcard).fails(PathError::NameConstraintViolation);
    constrained(None, Some(&deeper), &wildcard).accepts(&[0]);
    // A period alone is no domain.
    for (permitted, excluded) in [(Some(&[dns(".")][..]), None), (None, Some(&[dns(".")][..]))] {
        constrained(permitted, excluded, &[dns("a.example.com")])
            .fails(PathError::MalformedNameConstraint);
    }
    // With no dNSName to compare, it is not read, and constrains nothing.
    constrained(Some(&below), None, &[]).accepts(&[0]);
    constrained(Some(&below), None, &[tlv(0x87, &[10, 1, 2, 3])]).accepts(&[0]);
    // An empty constraint matches every name.
    constrained(None, Some(&[dns("")]), &[dns("a.example")])
        .fails(PathError::NameConstraintViolation);
    // Excluded.
    constrained(None, Some(&permitted), &[dns("a.example.com")])
        .fails(PathError::NameConstraintViolation);
    constrained(None, Some(&permitted), &[dns("a.example.org")]).accepts(&[0]);
    // A wildcard name against an excluded subtree matches its first label.
    constrained(None, Some(&[dns("a.example.com")]), &[dns("*.example.com")])
        .fails(PathError::NameConstraintViolation);
    constrained(Some(&[dns("a.example.com")]), None, &[dns("*.example.com")])
        .fails(PathError::NameConstraintViolation);
    // A wildcard's first label is matched against the excluded constraint's
    // whole first label, however long; a constraint with no period never
    // matches a wildcard name of its length.
    constrained(
        None,
        Some(&[dns("abc.example.com")]),
        &[dns("*.example.com")],
    )
    .fails(PathError::NameConstraintViolation);
    constrained(None, Some(&[dns("abcdefg")]), &[dns("*.ab.cd")]).accepts(&[0]);
    // One matching permitted subtree of several is enough.
    constrained(
        Some(&[dns("example.org"), dns("example.com")]),
        None,
        &[dns("example.com")],
    )
    .accepts(&[0]);
}

/// PATH-047: the text of a dNSName counts only under a dNSName constraint,
/// where an underscore is a letter and an IPv4 address is no name.
#[test]
fn a_dns_name_with_an_underscore_or_an_address_is_read_under_a_constraint() {
    use forge::dns;
    let ok = [dns("example.com")];
    for name in ["a_1.example.com", "192.0.2.1", "2001:db8::1"] {
        let (root, ca, leaf) = basic();
        let san = forge::san(&[dns(name)]);
        Chain::new(&leaf.clone().with(san.clone()), &[&ca], &root).accepts(&[0]);
        Chain::new(&leaf, &[&ca.with(san)], &root).accepts(&[0]);
    }
    constrained(Some(&ok), None, &[dns("a_1.example.com")]).accepts(&[0]);
    constrained(Some(&ok), None, &[dns("a_1.example.org")])
        .fails(PathError::NameConstraintViolation);
    for name in ["192.0.2.1", "2001:db8::1"] {
        constrained(Some(&ok), None, &[dns(name)]).fails(PathError::MalformedDnsIdentifier);
    }
}

#[test]
fn a_malformed_dns_name_or_constraint_fails() {
    let dns = forge::dns;
    let ok = [dns("example.com")];
    for name in [
        "-a.example.com",
        "a-.example.com",
        "a..example.com",
        "example.123",
        "a b.com",
        "",
        "*.com",
        "*a.example.com",
        "a.example.com.",
    ] {
        constrained(Some(&ok), None, &[dns(name)]).fails(PathError::MalformedDnsIdentifier);
    }
    let long_label = "a".repeat(64);
    constrained(Some(&ok), None, &[dns(&alloc::format!("{long_label}.com"))])
        .fails(PathError::MalformedDnsIdentifier);
    let long_name = ["a"; 128].join(".");
    constrained(Some(&ok), None, &[dns(&long_name)]).fails(PathError::MalformedDnsIdentifier);
    constrained(Some(&ok), None, &[dns(&["a"; 126].join("."))])
        .fails(PathError::NameConstraintViolation);
    constrained(Some(&ok), None, &[dns("a_b.example.com")]).accepts(&[0]);
    constrained(Some(&ok), None, &[dns("1a.example.com")]).accepts(&[0]);
    for constraint in [
        "*.example.com",
        "example..com",
        "example.com.",
        "-example.com",
    ] {
        constrained(Some(&[dns(constraint)]), None, &[dns("example.com")])
            .fails(PathError::MalformedNameConstraint);
    }
}

#[test]
fn an_ip_address_must_be_within_the_subtree() {
    let ip = |octets: &[u8]| tlv(0x87, octets);
    let net = ip(&[10, 0, 0, 0, 255, 0, 0, 0]);
    constrained(
        Some(std::slice::from_ref(&net)),
        None,
        &[ip(&[10, 1, 2, 3])],
    )
    .accepts(&[0]);
    constrained(
        Some(std::slice::from_ref(&net)),
        None,
        &[ip(&[11, 1, 2, 3])],
    )
    .fails(PathError::NameConstraintViolation);
    constrained(
        None,
        Some(std::slice::from_ref(&net)),
        &[ip(&[10, 1, 2, 3])],
    )
    .fails(PathError::NameConstraintViolation);
    // The other family never matches.
    let mut v6 = vec![0x20, 1, 0x0d, 0xb8];
    v6.extend([0; 12]);
    constrained(Some(std::slice::from_ref(&net)), None, &[ip(&v6)])
        .fails(PathError::NameConstraintViolation);
    constrained(None, Some(std::slice::from_ref(&net)), &[ip(&v6)]).accepts(&[0]);
    let mut v6_net = v6.clone();
    v6_net.extend([0xff, 0xff, 0xff, 0xff]);
    v6_net.extend([0; 12]);
    constrained(Some(&[ip(&v6_net)]), None, &[ip(&v6)]).accepts(&[0]);
    // A mask that is not a prefix, and lengths that are neither.
    constrained(
        Some(&[ip(&[10, 0, 0, 0, 0, 255, 0, 0])]),
        None,
        &[ip(&[10, 1, 2, 3])],
    )
    .fails(PathError::InvalidNetworkMaskConstraint);
    constrained(
        Some(&[ip(&[10, 0, 0, 0, 0xf1, 0, 0, 0])]),
        None,
        &[ip(&[10, 1, 2, 3])],
    )
    .fails(PathError::InvalidNetworkMaskConstraint);
    constrained(
        Some(&[ip(&[10, 0, 0, 0, 255])]),
        None,
        &[ip(&[10, 1, 2, 3])],
    )
    .fails(PathError::InvalidNetworkMaskConstraint);
    constrained(Some(&[net]), None, &[ip(&[10, 1, 2])]).fails(PathError::BadDer);
}

/// An RDN of one attribute, of the type 2.5.4.`kind` and the string type
/// `tag`.
fn rdn(kind: u8, tag: u8, value: &str) -> Vec<u8> {
    let kind = tlv(0x06, &[0x55, 4, kind]);
    tlv(0x31, &forge::seq(&[kind, tlv(tag, value.as_bytes())]))
}

/// PATH-022: a directoryName, the subject among them, is within a subtree
/// whose RDNs are its leading ones, compared as PATH-037 compares names. A
/// subtree of no RDN permits none and excludes all.
#[test]
fn a_directory_name_must_begin_with_the_subtrees() {
    const ORG: u8 = 10;
    const CN: u8 = 3;
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    let (root, ca, leaf) = basic();
    let acme = rdn(ORG, UTF8, "Acme Corp");
    let publisher = rdn(CN, UTF8, "publisher");
    let name = [acme.clone(), publisher.clone()];
    let both = tlv(0x31, &[&acme[2..], &publisher[2..]].concat());
    // What the subtree permits, and whether it excludes.
    let within = (true, true);
    let outside = (false, false);
    let neither = (false, true);
    let unread = forge::seq(&[tlv(
        0x31,
        &forge::seq(&[tlv(0x06, &[0x55, 4, CN]), tlv(UTF8, &[0xff])]),
    )]);
    for (at, (base, name, (permits, excludes))) in [
        (forge::seq(&name), forge::seq(&name), within),
        (forge::seq(&name[..1]), forge::seq(&name), within),
        (
            forge::seq(&[rdn(ORG, PRINTABLE, " ACME  corp ")]),
            forge::seq(&name),
            within,
        ),
        // Longer than the name; another name; a later RDN alone; one of an
        // RDN's two attributes.
        (forge::seq(&name), forge::seq(&name[..1]), outside),
        (
            forge::seq(&[rdn(ORG, UTF8, "Acme")]),
            forge::seq(&name),
            outside,
        ),
        (forge::seq(&name[1..]), forge::seq(&name), outside),
        (forge::seq(&name[..1]), forge::seq(&[both]), outside),
        // No name.
        (forge::seq(&name[..1]), forge::seq(&[]), outside),
        (forge::seq(&[]), forge::seq(&name), neither),
        (forge::seq(&[]), forge::seq(&[]), neither),
        // Only OpenSSL takes the two for one: a PrintableString has no
        // underscore.
        (
            forge::seq(&[rdn(ORG, PRINTABLE, "Acme_Corp")]),
            forge::seq(&[rdn(ORG, UTF8, "Acme_Corp")]),
            neither,
        ),
        // One that does not decode.
        (unread.clone(), forge::seq(&name), neither),
        (forge::seq(&name), unread.clone(), neither),
        (unread.clone(), unread, neither),
    ]
    .into_iter()
    .enumerate()
    {
        let base = [tlv(0xa4, &base)];
        let mut subject = leaf.clone();
        subject.subject = name.clone();
        // The same in the subjectAltName of a signer whose subject passes.
        let mut other = leaf.clone();
        other.subject = forge::seq(&[rdn(ORG, UTF8, "Other")]);
        let other = other.with(forge::san(&[tlv(0xa4, &name)]));
        for (permitted, passes) in [(true, permits), (false, !excludes)] {
            let constraint = match permitted {
                true => forge::name_constraints(
                    Some(&[base[0].clone(), tlv(0xa4, &other.subject)]),
                    None,
                ),
                false => forge::name_constraints(None, Some(&base)),
            };
            let chain = |signer: &Forged| {
                Chain::new(signer, &[&ca.clone().with(constraint.clone())], &root)
            };
            let accepted = |chain: Chain| match chain.run() {
                Outcome::Accepted(..) => true,
                _ => {
                    chain.fails(PathError::NameConstraintViolation);
                    false
                }
            };
            for signer in [&subject, &other] {
                assert_eq!(accepted(chain(signer)), passes, "{at}, {permitted}");
            }
        }
    }
}

/// PATH-022: a root's directoryName constraint applies to an intermediate as
/// to the signer.
#[test]
fn a_roots_directory_constraint_applies_to_every_subject_below_it() {
    let (root, ca, leaf) = basic();
    let base = |cn: &str| tlv(0xa4, &forge::name(cn));
    let under = |permitted: &[Vec<u8>]| {
        let constraint = forge::name_constraints(Some(permitted), None);
        Chain::new(&leaf, &[&ca], &root.clone().with(constraint))
    };
    under(&[base("issuer"), base("publisher")]).accepts(&[0]);
    under(&[base("publisher")]).fails(PathError::NameConstraintViolation);
    under(&[base("issuer")]).fails(PathError::NameConstraintViolation);
}

/// LIMIT-001: a search prepares each directoryName it compares once, whatever
/// subtrees, names and paths it meets it under: fifty subtrees more prepare
/// fifty names more.
#[test]
#[cfg(feature = "std")]
fn each_directory_name_is_prepared_once_for_a_search() {
    let (root, ca, leaf) = basic();
    let leaf = leaf.with(forge::san(&[tlv(0xa4, &forge::name("another"))]));
    let mut again = ca.clone();
    again.serial = tlv(0x02, &[99]);
    let prepared = |subtrees: usize| {
        let excluded: Vec<_> = (0..subtrees)
            .map(|at| tlv(0xa4, &forge::name(&alloc::format!("n{at}"))))
            .collect();
        let root = root
            .clone()
            .with(forge::name_constraints(None, Some(&excluded)));
        let chain = Chain::new(&leaf, &[&ca, &again], &root);
        counted(&crate::trust::names::PREPARED, || {
            let outcome = chain.run_in(&Budget::default(), &|_| Err(PathRejection::Revoked));
            assert!(matches!(outcome, Outcome::Failed(..)), "{outcome:?}");
        })
    };
    assert_eq!(prepared(51) - prepared(1), 50);
}

/// PATH-005: a self-issued intermediate, a CA's new key certified by its old
/// one, is exempt from the name constraints above it, and its own apply below
/// it. A self-issued signer is not exempt, nor an intermediate of another name.
#[test]
fn a_self_issued_intermediate_is_exempt_from_the_name_constraints_above_it() {
    let root = Forged::ca("root", 1, "root", 1);
    let excluded = |cn: &str| forge::name_constraints(None, Some(&[tlv(0xa4, &forge::name(cn))]));
    let old_key = Forged::ca("ca", 4, "root", 1);
    let new_key = Forged::ca("ca", 5, "ca", 4);
    let leaf = Forged::leaf("publisher", 3, "ca", 5);
    let run = |leaf: &Forged, new_key: &Forged, old_key: &Forged| {
        Chain::new(leaf, &[new_key, old_key], &root)
    };
    let excludes_itself = old_key.clone().with(excluded("ca"));
    for new_key in [&new_key, &Forged::ca("Ca", 5, "ca ", 4)] {
        run(&leaf, new_key, &excludes_itself).accepts(&[0, 1]);
    }
    for chain in [
        run(
            &leaf,
            &new_key,
            &old_key.clone().with(excluded("publisher")),
        ),
        run(
            &leaf,
            &new_key.clone().with(excluded("publisher")),
            &old_key,
        ),
    ] {
        assert!(matches!(chain.run(), Outcome::Failed(..)));
    }
    Chain::new(&Forged::leaf("ca", 3, "ca", 4), &[&excludes_itself], &root)
        .fails(PathError::NameConstraintViolation);
    let mut sub = Forged::ca("ca", 5, "ca", 4);
    sub.subject = forge::seq(&[rdn(3, 0x0c, "ca"), rdn(3, 0x0c, "sub")]);
    let mut below = leaf;
    below.issuer = sub.subject.clone();
    run(&below, &sub, &excludes_itself).fails(PathError::NameConstraintViolation);
}

/// PATH-005: what the revocation cross-check predicts of webpki is only the
/// names rssig passes: those of a path whose self-issued intermediate alone is
/// under the constraint, or none is, not another intermediate's under it nor a
/// self-issued signer's.
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
#[test]
fn webpki_is_predicted_to_refuse_only_the_names_rssig_passes() {
    let excluded = |cn: &str| forge::name_constraints(None, Some(&[tlv(0xa4, &forge::name(cn))]));
    let constrained = |cn: &str| Forged::ca("ca", 4, "root", 1).with(excluded(cn)).der();
    let leaf = Forged::leaf("publisher", 3, "ca", 5).der();
    let renewed = Forged::ca("ca", 5, "ca", 4).der();
    let violation = Some(PathError::NameConstraintViolation);
    let refused = webpki_refuses_names(&constrained("ca"), &[&renewed, &leaf]);
    assert_eq!(refused, violation);
    let refused = webpki_refuses_names(&constrained("other"), &[&renewed, &leaf]);
    assert_eq!(refused, violation);
    let sub = Forged::ca("sub", 5, "ca", 4).der();
    let below = Forged::leaf("publisher", 3, "sub", 5).der();
    assert_eq!(
        webpki_refuses_names(&constrained("sub"), &[&sub, &below]),
        None
    );
    let itself = Forged::leaf("ca", 3, "ca", 4).der();
    assert_eq!(webpki_refuses_names(&constrained("ca"), &[&itself]), None);
}

/// PATH-022: how a URI compares with a URI constraint, by its host, as
/// `an_email_name_must_be_within_the_subtree` reads its rows. What does not
/// read passes neither: a URI on which OpenSSL and Bouncy Castle take
/// different hosts, or one of them none, is such a one.
#[test]
fn a_uri_must_be_within_the_subtree() {
    let (root, ca, leaf) = basic();
    let check = |uri: &[u8], base: &[u8], permits: bool, excludes: bool| {
        let signer = leaf.clone().with(forge::san(&[tlv(0x86, uri)]));
        let bases = [tlv(0x86, base)];
        let row = || {
            let text = String::from_utf8_lossy;
            alloc::format!("{:?} {:?}", text(uri), text(base))
        };
        for (constraint, passes) in [
            (forge::name_constraints(Some(&bases), None), permits),
            (forge::name_constraints(None, Some(&bases)), excludes),
        ] {
            // At the root and at an intermediate.
            for (ca, root) in [
                (ca.clone(), root.clone().with(constraint.clone())),
                (ca.clone().with(constraint.clone()), root.clone()),
            ] {
                match Chain::new(&signer, &[&ca], &root).run() {
                    Outcome::Accepted(..) => assert!(passes, "{}", row()),
                    Outcome::Failed(_, text) => {
                        assert!(!passes, "{}", row());
                        assert_eq!(text, message(&PathError::NameConstraintViolation));
                    }
                    other => panic!("{}: {other:?}", row()),
                }
            }
        }
    };
    // The URI, the constraint, passes permitted, passes excluded.
    let rows: &[(&str, &str, bool, bool)] = &[
        // A host, in any case, and nothing below or above it.
        ("https://example.com", "example.com", true, false),
        ("https://EXAMPLE.com/", "example.COM", true, false),
        ("https://sub.example.com/", "example.com", false, true),
        ("https://example.com/", "sub.example.com", false, true),
        ("https://badexample.com/", "example.com", false, true),
        // A domain: one label more, or several, never the domain itself.
        ("https://sub.example.com/", ".example.com", true, false),
        ("https://x.y.Example.com/", ".example.com", true, false),
        ("https://example.com/", ".example.com", false, true),
        ("https://badexample.com/", ".example.com", false, true),
        ("https://example.com/", ".com", true, false),
        // Where the host ends, and what else the URI holds.
        (
            "https://example.com?a@example.org",
            "example.com",
            true,
            false,
        ),
        (
            "https://example.com#a@example.org",
            "example.com",
            true,
            false,
        ),
        (
            "https://example.com/@example.org",
            "example.com",
            true,
            false,
        ),
        (
            "https://example.com/\0\u{e9} :[",
            "example.com",
            true,
            false,
        ),
        ("https://user@example.com/", "example.com", true, false),
        (
            "https://user:pass@example.com:8/",
            "example.com",
            true,
            false,
        ),
        ("https://a%2F;=@example.com/", "example.com", true, false),
        ("https://@example.com/", "example.com", true, false),
        (
            "https://example.org@example.com/",
            "example.org",
            false,
            true,
        ),
        ("https://example.com:0", "example.com", true, false),
        ("https://example.com:65535?a", "example.com", true, false),
        ("https://example.com:00080/", "example.com", true, false),
        ("a+b-c.1://example.com", "example.com", true, false),
        // No scheme, or no authority.
        ("", "example.com", false, false),
        ("example.com", "example.com", false, false),
        ("//example.com/", "example.com", false, false),
        ("://example.com/", "example.com", false, false),
        ("1a://example.com/", "example.com", false, false),
        ("a_b://example.com/", "example.com", false, false),
        ("\u{e9}://example.com/", "example.com", false, false),
        ("https:example.com", "example.com", false, false),
        ("https:/example.com", "example.com", false, false),
        ("https:", "example.com", false, false),
        ("https://", "example.com", false, false),
        ("https:///example.com", "example.com", false, false),
        ("urn:example.com", "example.com", false, false),
        ("mailto:a@example.com", "example.com", false, false),
        // A second "@", whose host only one of the two takes, and a userinfo
        // of other characters.
        (
            "https://a@example.org@example.com/",
            "example.net",
            false,
            false,
        ),
        (
            "https://example.com\\@example.org/",
            "example.net",
            false,
            false,
        ),
        ("https://[a]@example.org/", "example.net", false, false),
        ("https://a\0@example.org/", "example.net", false, false),
        // A port that is empty, no number, or too large.
        ("https://example.com:", "example.org", false, false),
        ("https://example.com:/", "example.org", false, false),
        ("https://example.com:a/", "example.org", false, false),
        ("https://example.com:+80/", "example.org", false, false),
        ("https://example.com: 80/", "example.org", false, false),
        ("https://example.com:80:80/", "example.org", false, false),
        ("https://example.com:65536/", "example.org", false, false),
        (
            "https://example.com:4294967376/",
            "example.org",
            false,
            false,
        ),
        (
            "https://example.com:18446744073709551696/",
            "example.org",
            false,
            false,
        ),
        // A host that is no fully qualified domain name.
        ("https://192.0.2.1/", "example.org", false, false),
        ("https://[2001:db8::1]/", "example.org", false, false),
        ("https://[example.com]/", "example.org", false, false),
        ("https://localhost/", "example.org", false, false),
        ("https://localhost/", "localhost", false, false),
        ("https://example.com./", "example.org", false, false),
        ("https://.example.com/", "example.org", false, false),
        ("https://example..com/", "example.org", false, false),
        ("https://*.example.com/", "example.org", false, false),
        ("https://example%2ecom/", "example.org", false, false),
        ("https://ex\0ample.com/", "example.org", false, false),
        ("https://example.com\\/", "example.org", false, false),
        ("https://\u{e9}.example.com/", "example.org", false, false),
        (" https://example.com/", "example.org", false, false),
        // A constraint that does not read.
        ("https://example.com/", "", false, false),
        ("https://example.com/", ".", false, false),
        ("https://example.com/", "..example.org", false, false),
        ("https://example.com/", "example.org.", false, false),
        ("https://example.com/", "*.example.org", false, false),
        ("https://example.com/", "org", false, false),
        ("https://example.com/", "192.0.2.1", false, false),
        ("https://example.com/", "https://example.org", false, false),
        ("https://example.com/", "example.org:80", false, false),
        ("https://example.com/", "a@example.org", false, false),
    ];
    for (uri, base, permits, excludes) in rows {
        check(uri.as_bytes(), base.as_bytes(), *permits, *excludes);
    }
    // Each ASCII octet as a userinfo: RFC 3986's characters read, no other
    // but those that end the authority, after which there is no host.
    for octet in 0..=0x7f_u8 {
        let reads = octet.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:".contains(&octet);
        let uri = [b"https://a", &[octet][..], b"@example.com"].concat();
        check(&uri, b"example.com", reads, false);
    }
    // The longest scheme and authority read, and one octet more; what
    // follows them is of any length.
    let long = |length: usize| {
        let user = "a".repeat(length - "https://@example.com".len());
        alloc::format!("https://{user}@example.com")
    };
    for path in ["", "/", &("/".repeat(2000))] {
        let uri = |length| long(length) + path;
        check(uri(512).as_bytes(), b"example.com", true, false);
        check(uri(513).as_bytes(), b"example.com", false, false);
    }
}

/// PATH-022: each URI of a certificate must pass, an intermediate's too,
/// whatever permitted subtree each matches; an excluded subtree wins over a
/// permitted one; and a constraint of one form is not compared with a name of
/// another.
#[test]
fn every_uri_must_be_within_a_uri_subtree() {
    let uri = |text: &str| tlv(0x86, text.as_bytes());
    let (a, b) = (uri("https://a.example.com/"), uri("https://b.example.org/"));
    let two = [uri("a.example.com"), uri(".example.org")];
    let violation = PathError::NameConstraintViolation;
    constrained(Some(&two), None, &[a.clone(), b.clone()]).accepts(&[0]);
    constrained(Some(&two[..1]), None, &[a.clone(), b.clone()]).fails(violation.clone());
    constrained(None, Some(&two[1..]), &[a.clone(), b]).fails(violation.clone());
    let (domain, host) = ([uri(".example.com")], [uri("a.example.com")]);
    constrained(Some(&domain), Some(&host), core::slice::from_ref(&a)).fails(violation.clone());
    // Another form, each way; a URI that does not read passes with no URI
    // constraint.
    constrained(Some(&two), None, &[forge::dns("example.net")]).accepts(&[0]);
    let elsewhere = [forge::dns("example.net"), forge::email("example.net")];
    constrained(Some(&elsewhere), None, &[a.clone(), uri("urn:a")]).accepts(&[0]);
    // An intermediate's.
    let (root, ca, leaf) = basic();
    let ca = ca.with(forge::san(&[a]));
    let under = |bases: &[Vec<u8>]| {
        root.clone()
            .with(forge::name_constraints(Some(bases), None))
    };
    Chain::new(&leaf, &[&ca], &under(&host)).accepts(&[0]);
    Chain::new(&leaf, &[&ca], &under(&two[1..])).fails(violation);
}

#[test]
fn other_forms_are_not_processed() {
    let registered = tlv(0x88, &[0x2a, 3, 4]);
    // A name of an unsupported form fails a constraint of the same form only.
    constrained(
        Some(std::slice::from_ref(&registered)),
        None,
        std::slice::from_ref(&registered),
    )
    .fails(PathError::NameConstraintViolation);
    constrained(
        None,
        Some(std::slice::from_ref(&registered)),
        std::slice::from_ref(&registered),
    )
    .fails(PathError::NameConstraintViolation);
    constrained(Some(&[registered]), None, &[forge::dns("example.com")]).accepts(&[0]);
    // An ediPartyName under an x400Address constraint.
    constrained(Some(&[tlv(0xa3, &[])]), None, &[tlv(0xa5, &[])]).accepts(&[0]);
    // A name of no GeneralName form.
    constrained(Some(&[forge::dns("example.com")]), None, &[tlv(0x89, b"x")])
        .fails(PathError::BadDer);
    // A subtree with a minimum, and a constraint of no form.
    let (root, ca, leaf) = basic();
    let with_minimum = forge::extension(
        &forge::id_ce(30),
        true,
        &forge::seq(&[tlv(
            0xa0,
            &forge::seq(&[forge::dns("example.com"), tlv(0x80, &[0])]),
        )]),
    );
    Chain::new(&leaf, &[&ca], &root.clone().with(with_minimum))
        .fails(PathError::TrailingData(Structure::GeneralName));
    // A subtree with a maximum alone fails alike (PATH-023).
    let with_maximum = forge::extension(
        &forge::id_ce(30),
        true,
        &forge::seq(&[tlv(
            0xa0,
            &forge::seq(&[forge::dns("example.com"), tlv(0x81, &[1])]),
        )]),
    );
    Chain::new(&leaf, &[&ca], &root.clone().with(with_maximum))
        .fails(PathError::TrailingData(Structure::GeneralName));
    // An empty permitted or excluded list fails before any name is
    // compared (PATH-023): `an_empty_subtree_list_or_none_fails_the_path`.
    constrained(Some(&[]), None, &[forge::dns("example.org")])
        .fails(PathError::EmptyNameConstraints);
    constrained(None, Some(&[]), &[forge::dns("example.org")])
        .fails(PathError::EmptyNameConstraints);
    constrained(Some(&[tlv(0x89, b"x")]), None, &[]).fails(PathError::BadDer);
    // Octets after the subtrees fail only once the names pass.
    let trailing = forge::extension(
        &forge::id_ce(30),
        true,
        &forge::seq(&[
            tlv(0xa0, &forge::seq(&[forge::dns("example.com")])),
            vec![0x05, 0x00],
        ]),
    );
    Chain::new(&leaf, &[&ca], &root.with(trailing)).fails(PathError::BadDer);
}

/// PATH-022 (PATH-T074): how an email name compares with an rfc822Name
/// constraint, in each place a certificate holds one: `permits` and
/// `excludes` say whether the name passes under a permitted and an excluded
/// subtree of the constraint. What does not read passes neither.
#[test]
fn an_email_name_must_be_within_the_subtree() {
    // The name, the constraint, passes permitted, passes excluded.
    let ascii: &[(&str, &str, bool, bool)] = &[
        // A host, in any case, and nothing below or above it.
        ("a@example.com", "example.com", true, false),
        ("a@EXAMPLE.com", "example.COM", true, false),
        ("a@sub.example.com", "example.com", false, true),
        ("a@example.com", "sub.example.com", false, true),
        ("a@badexample.com", "example.com", false, true),
        ("a@localhost", "localhost", true, false),
        // A domain: one label more, or several, never the domain itself.
        ("a@sub.example.com", ".example.com", true, false),
        ("a@x.y.Example.com", ".example.com", true, false),
        ("a@example.com", ".example.com", false, true),
        ("a@badexample.com", ".example.com", false, true),
        // A mailbox: its local part in another case is not permitted, and is
        // excluded, since Bouncy Castle takes the two for one.
        ("root@example.com", "root@example.com", true, false),
        ("root@Example.com", "root@example.COM", true, false),
        ("Root@example.com", "root@example.com", false, false),
        ("other@example.com", "root@example.com", false, true),
        ("root@sub.example.com", "root@example.com", false, true),
        ("*@example.com", "*@example.com", true, false),
        ("user@example.com", "*@example.com", false, true),
        ("a.b+c@example.com", "a.b+c@example.com", true, false),
        // A name that does not read.
        ("", "example.com", false, false),
        ("example.com", "example.com", false, false),
        ("@example.com", "example.com", false, false),
        ("a@", "example.com", false, false),
        ("a@b@example.com", "example.com", false, false),
        ("\"a\"@example.com", "example.org", false, false),
        (".a@example.com", "example.org", false, false),
        ("a..b@example.com", "example.org", false, false),
        ("a b@example.com", "example.org", false, false),
        ("a\0@example.com", "example.org", false, false),
        ("\u{e9}@example.com", "example.org", false, false),
        ("a@example.com.", "example.org", false, false),
        ("a@.example.com", "example.org", false, false),
        ("a@example..com", "example.org", false, false),
        ("a@*.example.com", "example.org", false, false),
        ("a@[192.0.2.1]", "example.org", false, false),
        ("a@192.0.2.1", "example.org", false, false),
        ("a@ex\0ample.com", "example.org", false, false),
        // A constraint that does not read.
        ("a@example.com", "", false, false),
        ("a@example.com", ".", false, false),
        ("a@example.com", "..example.org", false, false),
        ("a@example.com", "example.org.", false, false),
        ("a@example.com", "*.example.org", false, false),
        ("a@example.com", "@example.org", false, false),
        ("a@example.com", "b@", false, false),
        ("a@example.com", "b@.example.org", false, false),
        ("a@example.com", "b@c@example.org", false, false),
        ("a@example.com", "\"b\"@example.org", false, false),
        ("a@example.com", "ex ample.org", false, false),
    ];
    let mailbox: &[(&str, &str, bool, bool)] = &[
        ("\u{51fa}@example.com", "example.com", true, false),
        ("\u{51fa}@EXAMPLE.com", "example.com", true, false),
        ("a.\u{e9}@sub.example.com", ".example.com", true, false),
        ("\u{51fa}@example.com", ".example.com", false, true),
        ("\u{51fa}@example.org", "example.com", false, true),
        (
            "\u{533b}@xn--pss25c.example.com",
            "xn--pss25c.example.com",
            true,
            false,
        ),
        // A constraint of one mailbox permits none, and excludes its host's.
        ("\u{51fa}@example.com", "root@example.com", false, false),
        ("\u{51fa}@example.org", "root@example.com", false, true),
        // No SmtpUTF8Mailbox: an ASCII local part, and a U-label.
        ("a@example.com", "example.com", false, false),
        ("\u{51fa}@\u{51fa}.example.com", "example.org", false, false),
        ("\u{51fa}", "example.org", false, false),
        // A byte order mark, before an ASCII local part and in another.
        ("\u{feff}a@example.com", "example.com", false, false),
        ("\u{51fa}\u{feff}@example.com", "example.org", false, false),
        ("\u{51fa} x@example.com", "example.org", false, false),
    ];
    let (root, ca, leaf) = basic();
    let check = |signer: &Forged, row: &(&str, &str, bool, bool), place: &str| {
        let (name, base, permits, excludes) = *row;
        let bases = [forge::email(base)];
        for (constraint, passes) in [
            (forge::name_constraints(Some(&bases), None), permits),
            (forge::name_constraints(None, Some(&bases)), excludes),
        ] {
            // At the root and at an intermediate.
            for (ca, root) in [
                (ca.clone(), root.clone().with(constraint.clone())),
                (ca.clone().with(constraint.clone()), root.clone()),
            ] {
                match Chain::new(signer, &[&ca], &root).run() {
                    Outcome::Accepted(..) => assert!(passes, "{place}: {name:?} {base:?}"),
                    Outcome::Failed(_, text) => {
                        assert!(!passes, "{place}: {name:?} {base:?}");
                        assert_eq!(text, message(&PathError::NameConstraintViolation));
                    }
                    other => panic!("{place}: {name:?} {base:?}: {other:?}"),
                }
            }
        }
    };
    for row in ascii {
        check(
            &leaf.clone().with(forge::san(&[forge::email(row.0)])),
            row,
            "rfc822Name",
        );
        let mut subject = leaf.clone();
        subject.subject = forge::name_with_email("publisher", row.0);
        check(&subject, row, "subject");
        // Beside a subjectAltName with no email name.
        let beside = subject.with(forge::san(&[forge::dns("a.example.com")]));
        check(&beside, row, "subject beside a subjectAltName");
    }
    for row in mailbox {
        let name = forge::other_name(forge::SMTP_UTF8_MAILBOX, row.0);
        check(&leaf.clone().with(forge::san(&[name])), row, "mailbox");
    }
    // Each ASCII octet as a local part: RFC 5322's `atext` reads, no other.
    for octet in 0..=0x7f_u8 {
        let reads = octet.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&octet);
        let name = alloc::format!("{}@example.com", char::from(octet));
        check(
            &leaf.clone().with(forge::san(&[forge::email(&name)])),
            &(&name, "example.com", reads, false),
            "octet",
        );
    }
    // The longest address read, and one octet more.
    let long = |length: usize| "a".repeat(length - "@example.com".len()) + "@example.com";
    let signer = |name: &str| leaf.clone().with(forge::san(&[forge::email(name)]));
    check(
        &signer(&long(255)),
        &("255", "example.com", true, false),
        "length",
    );
    check(
        &signer(&long(256)),
        &("256", "example.com", false, false),
        "length",
    );
}

/// PATH-022 (PATH-T074): each email name of a certificate must pass, whatever
/// permitted subtree each matches, and an excluded subtree wins over a
/// permitted one. A constraint of another form is not compared with one.
#[test]
fn every_email_name_must_be_within_an_email_subtree() {
    let (root, ca, leaf) = basic();
    let (com, org) = (forge::email("example.com"), forge::email("example.org"));
    let names = |names: &[&str]| {
        let mut subject = leaf.clone();
        subject.subject = forge::seq(
            &names
                .iter()
                .map(|n| forge::email_rdn(n))
                .collect::<Vec<_>>(),
        );
        let mut multi_valued = leaf.clone();
        let attributes: Vec<_> = names.iter().map(|n| forge::email_attribute(n)).collect();
        multi_valued.subject = forge::seq(&[tlv(0x31, &attributes.concat())]);
        let san: Vec<_> = names.iter().map(|n| forge::email(n)).collect();
        [subject, multi_valued, leaf.clone().with(forge::san(&san))]
    };
    let under = |signer: &Forged, permitted: Option<&[Vec<u8>]>, excluded: Option<&[Vec<u8>]>| {
        let root = root
            .clone()
            .with(forge::name_constraints(permitted, excluded));
        match Chain::new(signer, &[&ca], &root).run() {
            Outcome::Accepted(..) => true,
            Outcome::Failed(_, text) => {
                assert_eq!(text, message(&PathError::NameConstraintViolation));
                false
            }
            other => panic!("{other:?}"),
        }
    };
    let both = [com.clone(), org.clone()];
    for signer in names(&["a@example.com", "b@example.org"]) {
        assert!(under(&signer, Some(&both), None));
        assert!(!under(&signer, Some(&both[..1]), None));
        assert!(!under(&signer, Some(&both[1..]), None));
        assert!(!under(&signer, None, Some(&both[1..])));
        assert!(!under(
            &signer,
            Some(&both),
            Some(&[forge::email("b@example.org")])
        ));
        assert!(under(
            &signer,
            Some(&both),
            Some(&[forge::email("c@example.org")])
        ));
    }
    // One name that does not read fails beside one that passes.
    for signer in names(&["a@example.com", "b"]) {
        assert!(!under(&signer, Some(&both[..1]), None));
        // Other forms: not compared, though the name does not read.
        let ip = tlv(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]);
        for base in [ip, tlv(0x86, b"example.org"), forge::dns("example.org")] {
            let base = std::slice::from_ref(&base);
            assert!(under(&signer, Some(base), None));
            assert!(under(&signer, None, Some(base)));
        }
    }
    // No email name, or none an rfc822Name constraint is on: another
    // otherName, one whose type has an arc past 128 bits among them, and an
    // emailAddress in a directoryName of the subjectAltName, which RFC 5280
    // does not name.
    let upn = forge::other_name(&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x14, 2, 3], "a@example.com");
    let directory = tlv(0xa4, &forge::name_with_email("x", "a@example.com"));
    let long = forge::other_name(
        &[&[0x2a][..], &[0xff; 20], &[0x7f]].concat(),
        "a@example.com",
    );
    for name in [upn, long, directory] {
        let signer = leaf.clone().with(forge::san(&[name]));
        assert!(under(&signer, Some(std::slice::from_ref(&org)), None));
        assert!(under(&signer, None, Some(std::slice::from_ref(&com))));
    }
}

/// PATH-022: what cannot be told from an email name, or is one of another
/// encoding, fails under any rfc822Name constraint, and passes with none.
#[test]
fn an_unreadable_email_name_fails_under_any_email_constraint() {
    let (root, ca, leaf) = basic();
    let mailbox = |content: &[u8]| {
        let id = tlv(0x06, forge::SMTP_UTF8_MAILBOX);
        leaf.clone()
            .with(forge::san(&[tlv(0xa0, &[&id, content].concat())]))
    };
    let address = "\u{51fa}@example.com".as_bytes();
    let mut utf8_attribute = leaf.clone();
    let mut attribute = forge::email_attribute("a@example.com");
    attribute[13] = 0x0c;
    utf8_attribute.subject = forge::seq(&[tlv(0x31, &attribute)]);
    let typed = |id: &[u8], after: &[u8]| {
        let value = tlv(0x16, b"a@example.com");
        let attribute = forge::seq(&[tlv(0x06, id), value, after.to_vec()]);
        let mut signer = leaf.clone();
        signer.subject = forge::seq(&[tlv(0x31, &attribute)]);
        signer
    };
    let email = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
    let padded = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x80, 0x01];
    let signers = [
        // An emailAddress that is no IA5String.
        utf8_attribute,
        // One with octets after its value, and one whose type is no DER OID.
        typed(&email, &[5, 0]),
        typed(&padded, &[]),
        // An otherName whose type is no DER OID (a padded arc), or that holds
        // no type, cannot be told from a mailbox.
        leaf.clone().with(forge::san(&[forge::other_name(
            &[0x2b, 6, 1, 5, 5, 7, 8, 0x80, 9],
            "\u{51fa}@example.com",
        )])),
        leaf.clone().with(forge::san(&[tlv(0xa0, &[])])),
        // A mailbox with no value, one of another type, one that is not
        // UTF-8, and one with octets after it, inside and outside its tag.
        mailbox(&[]),
        mailbox(&tlv(0xa0, &tlv(0x16, address))),
        mailbox(&tlv(0xa0, &tlv(0x0c, b"\xff@example.com"))),
        mailbox(&tlv(0xa0, &[tlv(0x0c, address), vec![5, 0]].concat())),
        mailbox(&[tlv(0xa0, &tlv(0x0c, address)), vec![5, 0]].concat()),
    ];
    for signer in &signers {
        Chain::new(signer, &[&ca], &root).accepts(&[0]);
        for host in ["example.com", "example.org"] {
            let bases = [forge::email(host)];
            for constraint in [
                forge::name_constraints(Some(&bases), None),
                forge::name_constraints(None, Some(&bases)),
            ] {
                Chain::new(signer, &[&ca], &root.clone().with(constraint))
                    .fails(PathError::NameConstraintViolation);
            }
        }
    }
    // A mailbox still fails any otherName constraint.
    let name = forge::other_name(forge::SMTP_UTF8_MAILBOX, "\u{51fa}@example.com");
    let signer = leaf.with(forge::san(std::slice::from_ref(&name)));
    for constraint in [
        forge::name_constraints(Some(std::slice::from_ref(&name)), None),
        forge::name_constraints(None, Some(std::slice::from_ref(&name))),
    ] {
        Chain::new(&signer, &[&ca], &root.clone().with(constraint))
            .fails(PathError::NameConstraintViolation);
    }
}

/// PATH-022: an email name in an intermediate's own subject is compared too.
#[test]
fn an_intermediates_email_name_must_be_within_the_subtree() {
    let (root, ca, leaf) = basic();
    let mut named_ca = ca;
    named_ca.subject = forge::name_with_email("issuer", "ca@example.com");
    let mut under = leaf;
    under.issuer = named_ca.subject.clone();
    let excluded = |host: &str| forge::name_constraints(None, Some(&[forge::email(host)]));
    Chain::new(
        &under,
        &[&named_ca],
        &root.clone().with(excluded("example.org")),
    )
    .accepts(&[0]);
    Chain::new(
        &under,
        &[&named_ca],
        &root.clone().with(excluded("example.com")),
    )
    .fails(PathError::NameConstraintViolation);
}

/// PATH-022 with LIMIT-001: each emailAddress of a subject counts a
/// comparison for each subtree, as a subjectAltName's name is, and only where
/// a subtree is an rfc822Name.
#[test]
fn a_subjects_email_names_are_counted_as_other_names_are() {
    let (root, ca, mut leaf) = basic();
    let emails: Vec<_> = (0..20)
        .map(|i| forge::email_rdn(&alloc::format!("n{i}@example.com")))
        .collect();
    leaf.subject = forge::seq(&emails);
    let mut bases: Vec<_> = (0..99)
        .map(|i| forge::dns(&alloc::format!("d{i}.example")))
        .collect();
    let used = |bases: &[Vec<u8>]| {
        let budget = Budget::default();
        let root = root
            .clone()
            .with(forge::name_constraints(None, Some(bases)));
        match Chain::new(&leaf, &[&ca], &root).run_in(&budget, &|_| Ok(())) {
            Outcome::Accepted(path, _) => assert_eq!(path, [0]),
            other => panic!("{other:?}"),
        }
        budget.tally.subtrees.get()
    };
    // The two subjects as directoryNames.
    assert_eq!(used(&bases), 2 * 99);
    bases.push(forge::email("example.org"));
    assert_eq!(used(&bases), (2 + 20) * 100);
}

/// A subject that does not read as far as each attribute's type, or that holds
/// an attribute whose type is no DER OID, counts as holding an emailAddress: `certificate_from_der` refuses such
/// a certificate before a verification builds a path (PATH-033), but the
/// builder does not rest on it.
#[test]
fn a_subject_that_does_not_read_counts_as_an_email_name() {
    use super::names::holds_email_address;
    let content = |name: Vec<u8>| name[2..].to_vec();
    let typed = |id: &[u8]| {
        let attribute = forge::seq(&[tlv(0x06, id), tlv(0x0c, b"x")]);
        tlv(0x31, &attribute)
    };
    assert!(!holds_email_address(&[]));
    assert!(!holds_email_address(&content(forge::name("x"))));
    assert!(holds_email_address(&content(forge::name_with_email(
        "x", "a@b"
    ))));
    for unread in [
        vec![0x31],
        tlv(0x30, &[]),
        tlv(0x31, &[0x05, 0x00]),
        tlv(0x31, &forge::seq(&[vec![0x05, 0x00]])),
        // An empty type, and emailAddress with a padded arc, with a leading
        // 0x80 and with its last arc left open.
        typed(&[]),
        typed(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x80, 0x01]),
        typed(&[0x80, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]),
        typed(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x81]),
    ] {
        assert!(holds_email_address(&unread), "{unread:02x?}");
    }
    // A DER OID of another type is not one, however long its arc.
    let long = [&[0x2a][..], &[0xff; 20], &[0x7f]].concat();
    for other in [&[0x2a, 0x03, 0x04][..], &long] {
        assert!(!holds_email_address(&typed(other)), "{other:02x?}");
    }
}

/// PATH-023 (PATH-T033): a nameConstraints with neither subtree list, or
/// with a list that holds no subtree, fails every path it is on, at a root
/// or an intermediate, before any name is compared. webpki 0.103.16 reads
/// it as no constraint (the path differential's `EmptyNameConstraints`).
#[test]
fn an_empty_subtree_list_or_none_fails_the_path() {
    let dns = forge::dns;
    let (com, org) = ([dns("example.com")], [dns("example.org")]);
    let empty = PathError::EmptyNameConstraints;
    // At the root: x509-limbo's `permitted-empty-sequence-excluded-nonempty`,
    // `permitted-nonempty-excluded-empty-sequence`, and both empty or absent.
    constrained(Some(&[]), Some(&org), &[dns("example.com")]).fails(empty.clone());
    constrained(Some(&com), Some(&[]), &[dns("example.com")]).fails(empty.clone());
    constrained(Some(&[]), Some(&[]), &[dns("example.com")]).fails(empty.clone());
    constrained(None, None, &[dns("example.com")]).fails(empty.clone());
    constrained(None, None, &[]).fails(empty.clone());
    // Before the names: one the other list excludes fails as empty.
    constrained(Some(&[]), Some(&com), &[dns("example.com")]).fails(empty.clone());
    // The same lists, each with a subtree, pass.
    constrained(Some(&com), Some(&org), &[dns("example.com")]).accepts(&[0]);
    // At an intermediate, on the paths through it only.
    let (root, ca, leaf) = basic();
    let empty_ca = ca
        .clone()
        .with(forge::name_constraints(Some(&[]), Some(&[])));
    Chain::new(&leaf, &[&empty_ca], &root).fails(empty.clone());
    let absent_ca = ca.clone().with(forge::name_constraints(None, None));
    Chain::new(&leaf, &[&absent_ca], &root).fails(empty);
    let mut plain = ca;
    plain.serial = tlv(0x02, &[77]);
    Chain::new(&leaf, &[&empty_ca, &plain], &root).accepts(&[1]);
    // Octets after the subtrees fail it as they did: not as empty.
    let trailing = forge::extension(
        &forge::id_ce(30),
        true,
        &forge::seq(&[tlv(0xa0, &[]), vec![0x05, 0x00]]),
    );
    Chain::new(&leaf, &[&plain], &root.with(trailing)).fails(PathError::BadDer);
}

/// PATH-036: a signer's own nameConstraints constrain nothing, critical or not
/// and whatever they hold, a CA signer's too (PATH-003). Whether they decode is
/// rssig's check's (PATH-013).
#[test]
fn a_signers_own_name_constraints_constrain_nothing() {
    let dns = forge::dns;
    let excluding = forge::seq(&[tlv(0xa1, &forge::seq(&[dns("example.com")]))]);
    for extension in [
        // x509-limbo's `not-allowed-in-ee-critical` and `-noncritical`.
        forge::name_constraints(Some(&[dns("example.org")]), None),
        forge::extension(&forge::id_ce(30), false, &excluding),
        forge::extension(&forge::id_ce(30), true, &excluding),
        // Refused in an issuer (PATH-023).
        forge::name_constraints(None, None),
        forge::name_constraints(Some(&[]), None),
    ] {
        for ca in [false, true] {
            signer_changed(|leaf| {
                *leaf = leaf
                    .clone()
                    .with(forge::san(&[dns("a.example.com")]))
                    .with(forge::basic_constraints(ca, None))
                    .with(extension.clone())
            })
            .accepts(&[0]);
        }
    }
    // An issuer's constraints are its own to carry (PATH-005).
    ca_changed(|ca| {
        ca.extensions
            .as_mut()
            .unwrap()
            .push(forge::name_constraints(Some(&[dns("example.com")]), None))
    })
    .accepts(&[0]);
}

/// `cert` without the extension id-ce `id_ce` (2.5.29.id_ce).
fn without(cert: &Forged, id_ce: u8) -> Forged {
    let mut cert = cert.clone();
    let oid = tlv(0x06, &forge::id_ce(id_ce));
    cert.extensions
        .as_mut()
        .unwrap()
        .retain(|extension| extension[2..2 + oid.len()] != oid[..]);
    cert
}

/// PATH-039: a path that fails the rule is never offered to rssig's check,
/// so it spends none of the search's shared
/// policy-step count (PATH-029), and the search goes on to the
/// next candidate (PATH-009). A later path valid on its own can so verify
/// where, before PATH-T032, the paths before it reached the check and spent
/// that count; the owner chose to accept it (2026-12-16, PR #298, "1 A"),
/// as for PATH-023's name-constraint comparisons (PR #275, "1 A").
#[test]
fn a_path_failed_for_its_key_identifiers_reaches_no_check() {
    const SKI: u8 = 14;
    let (root, ca, leaf) = basic();
    let rekeyed = Forged::ca("issuer", 5, "issuer", 2);
    let below = Forged::leaf("publisher", 3, "issuer", 5);
    let offered = Cell::new(0);
    let counting = |_| {
        offered.set(offered.get() + 1);
        Ok(())
    };
    // The path through the self-issued CA without a subjectKeyIdentifier fails
    // before the check; the one through the CA that has one is offered, once.
    match Chain::new(&below, &[&without(&rekeyed, SKI), &rekeyed, &ca], &root).run_with(&counting) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1, 2]),
        other => panic!("expected the path through the second CA, got {other:?}"),
    }
    assert_eq!(offered.get(), 1);
    // Where the first path reaches the check instead (here it is rejected
    // there), the check is offered both.
    offered.set(0);
    let rejecting_first = |at| {
        offered.set(offered.get() + 1);
        if at == 0 {
            Err(PathRejection::Revoked)
        } else {
            Ok(())
        }
    };
    let mut other = ca.clone();
    other.serial = tlv(0x02, &[66]);
    match Chain::new(&leaf, &[&other, &ca], &root).run_with(&rejecting_first) {
        Outcome::Accepted(path, _) => assert_eq!(path, [1]),
        other => panic!("expected the path through the second CA, got {other:?}"),
    }
    assert_eq!(offered.get(), 2);
}

/// PATH-039: only a self-issued certificate, its subject its issuer as names
/// are compared (PATH-037) or as OpenSSL alone finds them equal, must carry an authorityKeyIdentifier that names
/// something, and a self-issued intermediate or CA signer a subjectKeyIdentifier, judged on a
/// complete path; a configured root, or a copy of it at the top of the path,
/// needs neither (PATH-011). webpki 0.103.16 reads neither extension (the path
/// differential's `MissingAuthorityKeyIdentifier` and
/// `MissingSubjectKeyIdentifier`).
#[test]
fn a_self_issued_certificate_needs_its_key_identifiers() {
    const AKI: u8 = 35;
    const SKI: u8 = 14;
    let aki = |value: &[u8]| forge::extension(&forge::id_ce(AKI), false, value);
    let (root, ca, leaf) = basic();
    // Any other needs none: x509-limbo's `leaf-missing-aki`,
    // `intermediate-missing-aki` and `intermediate-missing-ski`, and one that
    // names nothing.
    let bare = without(&leaf, AKI);
    Chain::new(&bare, &[&ca], &root).accepts(&[0]);
    Chain::new(&bare.clone().with(aki(&[0x30, 0x00])), &[&ca], &root).accepts(&[0]);
    Chain::new(&leaf, &[&without(&ca, AKI)], &root).accepts(&[0]);
    Chain::new(&leaf, &[&without(&ca, SKI)], &root).accepts(&[0]);
    Chain::new(&bare, &[&without(&without(&ca, SKI), AKI)], &root).accepts(&[0]);
    // A self-issued signer without one, or with one that names nothing
    // (OpenSSL's X509_V_ERR_EMPTY_AUTHORITY_KEY_IDENTIFIER), fails; one that
    // names only the issuer and serial, or does not decode, is one here (a
    // malformed one is rssig's check's, PATH-013).
    let mut self_issued = bare.clone();
    self_issued.subject = forge::name("ISSUER");
    let missing = PathError::MissingAuthorityKeyIdentifier;
    Chain::new(&self_issued, &[&ca], &root).fails(missing.clone());
    Chain::new(&self_issued.clone().with(aki(&[0x30, 0x00])), &[&ca], &root).fails(missing.clone());
    let issuer_and_serial =
        forge::seq(&[tlv(0xa1, &tlv(0xa4, &forge::name("root"))), tlv(0x82, &[2])]);
    for value in [&issuer_and_serial[..], &[0x05, 0x00]] {
        Chain::new(&self_issued.clone().with(aki(value)), &[&ca], &root).accepts(&[0]);
    }
    // A signer that is no CA needs no subjectKeyIdentifier.
    let identified = self_issued.clone().with(aki(&issuer_and_serial));
    Chain::new(&without(&identified, SKI), &[&ca], &root).accepts(&[0]);
    // On a complete path only: with no root that issues it, the chain is
    // untrusted (`the_key_identifiers_are_judged_on_a_complete_path`).
    Chain::new(&self_issued, &[&ca], &Forged::ca("other", 9, "other", 9))
        .fails(PathError::UnknownIssuer);
    // After the issuer-independent checks and the path's signatures: an expired
    // one fails as expired, and one the CA did not sign as a bad signature.
    let mut expired = self_issued.clone();
    expired.validity = forge::validity(NOW - 2000, NOW - 1000);
    assert!(matches!(
        Chain::new(&expired, &[&ca], &root).run(),
        Outcome::Failed(_, message) if message.contains("has expired")
    ));
    let mut forged = self_issued.clone();
    forged.signed_by = 7;
    Chain::new(&forged, &[&ca], &root).fails(PathError::InvalidSignatureForPublicKey);
    // A critical one is still an extension the builder does not read
    // (PATH-006).
    Chain::new(
        &bare.clone().with(forge::extension(
            &forge::id_ce(AKI),
            true,
            &forge::seq(&[tlv(0x80, &[2; 4])]),
        )),
        &[&ca],
        &root,
    )
    .signer_fails(PathError::UnsupportedCriticalExtension);
    // A re-keyed intermediate passes with both and fails without either. (The
    // search then reports the signature `ca` fails as `below`'s issuer, which
    // ranks higher.)
    let rekeyed = Forged::ca("issuer", 5, "issuer", 2);
    let below = Forged::leaf("publisher", 3, "issuer", 5);
    Chain::new(&below, &[&rekeyed, &ca], &root).accepts(&[0, 1]);
    for (broken, error) in [
        (without(&rekeyed, AKI), missing.clone()),
        (
            without(&rekeyed, SKI),
            PathError::MissingSubjectKeyIdentifier,
        ),
    ] {
        Chain::new(&below, &[&broken, &ca], &root).fails(PathError::InvalidSignatureForPublicKey);
        // A valid candidate after it is still found.
        Chain::new(&below, &[&broken, &rekeyed, &ca], &root).accepts(&[1, 2]);
        let der = broken.der();
        assert_eq!(
            key_identifiers(&Cert::read(&der).unwrap(), Role::Issuer),
            Err(error)
        );
    }
    // A CA signer (PATH-003) needs both too, where it is self-issued.
    Chain::new(&rekeyed, &[&ca], &root).accepts(&[0]);
    Chain::new(&without(&rekeyed, AKI), &[&ca], &root).fails(missing.clone());
    Chain::new(&without(&rekeyed, SKI), &[&ca], &root)
        .fails(PathError::MissingSubjectKeyIdentifier);
    Chain::new(&without(&ca, SKI), &[], &root).accepts(&[]);
    // Names that OpenSSL alone finds equal, a PrintableString outside its
    // character set and an empty RDN, make one self-issued too.
    let common_name = |tag: u8| {
        tlv(
            0x31,
            &forge::seq(&[tlv(0x06, &[0x55, 4, 3]), tlv(tag, b"acme*")]),
        )
    };
    let written = forge::seq(&[common_name(0x0c)]);
    let mut acme = ca.clone();
    acme.subject = written.clone();
    for subject in [
        forge::seq(&[common_name(0x13)]),
        forge::seq(&[tlv(0x31, &[]), common_name(0x0c)]),
    ] {
        let named = |cert: &Forged| {
            let mut cert = cert.clone();
            cert.subject = subject.clone();
            cert.issuer = written.clone();
            cert
        };
        Chain::new(&named(&leaf), &[&acme], &root).accepts(&[0]);
        Chain::new(&named(&bare), &[&acme], &root).fails(missing.clone());
        Chain::new(&named(&without(&rekeyed, SKI)), &[&acme], &root)
            .fails(PathError::MissingSubjectKeyIdentifier);
        let mut below = leaf.clone();
        below.issuer = subject.clone();
        below.signed_by = 5;
        Chain::new(&below, &[&named(&rekeyed), &acme], &root).accepts(&[0, 1]);
        for (identifier, error) in [
            (AKI, missing.clone()),
            (SKI, PathError::MissingSubjectKeyIdentifier),
        ] {
            let broken = named(&without(&rekeyed, identifier));
            Chain::new(&below, &[&broken, &acme], &root).fails(error);
        }
        // With the root's key too: it has another name, so it is no copy.
        let mut top = root.clone();
        top.subject = written.clone();
        top.issuer = written.clone();
        let mut same_key = named(&bare);
        same_key.spki = root.spki.clone();
        same_key.signed_by = 1;
        Chain::new(&same_key, &[], &top).fails(missing.clone());
    }
    // A self-signed signer trusted as a root is the root at the top of its
    // own path, and needs neither, even with no extensions at all.
    for extensions in [None, Some(Vec::new())] {
        let mut own = Forged::leaf("publisher", 3, "publisher", 3);
        own.extensions = extensions;
        Chain::new(&own, &[], &own).accepts(&[]);
    }
    // The root is known by its name, as names are compared (PATH-037), and its
    // key: spelled otherwise it is the root, and another key under its name is
    // a certificate it issued.
    let own = without(&Forged::leaf("publisher", 3, "publisher", 3), AKI);
    let mut spelled = own.clone();
    spelled.subject = forge::name("PUBLISHER");
    Chain::new(&own, &[], &spelled).accepts(&[]);
    let other_key = without(&Forged::leaf("root", 3, "root", 1), AKI);
    Chain::new(&other_key, &[], &root).fails(missing.clone());
    // A configured root needs neither.
    Chain::new(&leaf, &[&ca], &without(&without(&root, AKI), SKI)).accepts(&[0]);
    // Ranked as the role failures: reported over a candidate that does not read.
    let mut unreadable = ca.clone();
    unreadable.trailing = vec![0];
    Chain::new(&self_issued, &[&unreadable, &ca], &root).fails(missing);
}

/// PATH-039: the key identifiers are judged on a complete path, as OpenSSL
/// judges them only on a chain it has built, after the path's signatures and
/// name constraints (an order of rssig's, for its reports) and before rssig's
/// check; a copy of the anchor at the top of the path (its name and key)
/// stands for the anchor and is not judged. So a root in the file that is not configured, and has
/// no subjectKeyIdentifier, leaves an untrusted chain untrusted; and a copy
/// of the configured root without one does not replace the failure of the
/// path that ends at the root itself.
#[test]
fn the_key_identifiers_are_judged_on_a_complete_path() {
    const SKI: u8 = 14;
    let (root, _, leaf) = basic();
    // An unconfigured root, self-signed, without a subjectKeyIdentifier, and
    // the CA it issued.
    let other = without(&Forged::ca("other", 9, "other", 9), SKI);
    let under_other = Forged::ca("issuer", 2, "other", 9);
    Chain::new(&leaf, &[&under_other, &other], &root).fails(PathError::UnknownIssuer);
    // A copy of the configured root without a subjectKeyIdentifier, offered
    // after the CA: each path is rejected by rssig's check alike, and the
    // search reports the check's rejection with or without the copy, a
    // rejection ranked below the rule's (a missing keyCertSign, ranked as an
    // unknown issuer) as well as one above it (a revocation).
    let ca = Forged::ca("issuer", 2, "root", 1);
    let copy = without(&root, SKI);
    for rejection in [lacks_cert_sign(), PathRejection::Revoked] {
        let rejecting = |_| Err(rejection.clone());
        let alone = Chain::new(&leaf, &[&ca], &root).run_with(&rejecting);
        let with_copy = Chain::new(&leaf, &[&ca, &copy], &root).run_with(&rejecting);
        assert!(matches!(alone, Outcome::Failed(..)), "{alone:?}");
        assert_eq!(alloc::format!("{alone:?}"), alloc::format!("{with_copy:?}"));
    }
    // After the path's name constraints: a self-issued signer without an
    // authorityKeyIdentifier that the root's constraints exclude fails for the
    // constraints.
    let constrained = root.clone().with(forge::name_constraints(
        Some(&[forge::dns("example.com")]),
        None,
    ));
    let mut named = without(&leaf, 35).with(forge::san(&[forge::dns("example.org")]));
    named.subject = forge::name("issuer");
    Chain::new(&named, &[&ca], &root).fails(PathError::MissingAuthorityKeyIdentifier);
    Chain::new(&named, &[&ca], &constrained).fails(PathError::NameConstraintViolation);
}

/// The failures rssig's builder gives and webpki 0.103.16 has no error for
/// (PATH-023, PATH-039): each reported in words, as
/// `certificate_chain_invalid` at `certificate_chain` with its
/// `details.failure`, and ranked as the failures it is akin to.
#[test]
fn rssigs_own_failures_are_reported_in_words() {
    for (error, words, failure) in [
        (
            PathError::EmptyNameConstraints,
            "a nameConstraints extension has no subtree list, or an empty one",
            "empty_name_constraints",
        ),
        (
            PathError::MissingAuthorityKeyIdentifier,
            "a self-issued certificate in the path below its root has no \
             authorityKeyIdentifier, or an empty one",
            "missing_authority_key_identifier",
        ),
        (
            PathError::MissingSubjectKeyIdentifier,
            "a self-issued CA certificate in the path below its root has no subjectKeyIdentifier",
            "missing_subject_key_identifier",
        ),
    ] {
        let report = serde_json::to_value(error.report()).unwrap();
        assert_eq!(report["code"], "certificate_chain_invalid", "{error:?}");
        assert_eq!(report["stage"], "certificate_chain", "{error:?}");
        assert_eq!(
            report["message"],
            alloc::format!("certificate chain validation failed: {words}")
        );
        assert_eq!(report["details"], serde_json::json!({"failure": failure}));
        assert!(!error.is_fatal() && !error.is_search_limit());
    }
    assert_eq!(
        PathError::EmptyNameConstraints.rank(),
        PathError::MalformedNameConstraint.rank()
    );
    for error in [
        PathError::MissingAuthorityKeyIdentifier,
        PathError::MissingSubjectKeyIdentifier,
    ] {
        assert_eq!(error.rank(), PathError::EndEntityUsedAsCa.rank());
    }
    // Ranked so: a path through an empty-constrained intermediate is
    // reported over a candidate that does not read, and a name constraint
    // violation over it.
    let (root, ca, leaf) = basic();
    let empty_ca = ca
        .clone()
        .with(forge::name_constraints(Some(&[]), Some(&[])));
    let mut unreadable = ca.clone();
    unreadable.trailing = vec![0];
    Chain::new(&leaf, &[&unreadable, &empty_ca], &root).fails(PathError::EmptyNameConstraints);
    let violating = ca.with(forge::name_constraints(
        Some(&[forge::dns("example.com")]),
        None,
    ));
    let mut violating = violating;
    violating.serial = tlv(0x02, &[77]);
    Chain::new(
        &leaf.with(forge::san(&[forge::dns("example.org")])),
        &[&empty_ca, &violating],
        &root,
    )
    .fails(PathError::NameConstraintViolation);
}

#[test]
fn an_issuers_constraints_apply_below_it_and_the_roots_to_all() {
    let dns = forge::dns;
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("issuer", 2, "root", 1)
        .with(forge::name_constraints(Some(&[dns("example.com")]), None));
    let ok = Forged::leaf("publisher", 3, "issuer", 2).with(forge::san(&[dns("a.example.com")]));
    let bad = Forged::leaf("publisher", 3, "issuer", 2).with(forge::san(&[dns("a.example.org")]));
    Chain::new(&ok, &[&ca], &root).accepts(&[0]);
    Chain::new(&bad, &[&ca], &root).fails(PathError::NameConstraintViolation);
    // A CA's own names are not checked against its own constraints, but are
    // against the root's.
    let named = Forged::ca("issuer", 2, "root", 1)
        .with(forge::san(&[dns("ca.example.org")]))
        .with(forge::name_constraints(Some(&[dns("example.com")]), None));
    Chain::new(&ok, &[&named], &root).accepts(&[0]);
    let root_constrained = root.with(forge::name_constraints(Some(&[dns("example.com")]), None));
    Chain::new(&ok, &[&named], &root_constrained).fails(PathError::NameConstraintViolation);
}

// Reports.

/// Each failure of the builder beside the webpki error it was matched
/// against (PATH-T028).
fn failures_and_webpki_errors() -> Vec<(PathError, webpki::Error)> {
    use webpki::Error as W;
    let at = |s| UnixTime::since_unix_epoch(Duration::from_secs(s));
    vec![
        (PathError::BadDer, W::BadDer),
        (PathError::BadDerTime, W::BadDerTime),
        (PathError::CaUsedAsEndEntity, W::CaUsedAsEndEntity),
        (PathError::CertDistrusted, W::CertDistrusted),
        (
            PathError::CertExpired {
                time: at(2),
                not_after: 1,
            },
            W::CertExpired {
                time: at(2),
                not_after: at(1),
            },
        ),
        (
            PathError::CertNotValidYet {
                time: at(1),
                not_before: 2,
            },
            W::CertNotValidYet {
                time: at(1),
                not_before: at(2),
            },
        ),
        (PathError::CertRevoked, W::CertRevoked),
        (PathError::EmptyEkuExtension, W::EmptyEkuExtension),
        (PathError::EndEntityUsedAsCa, W::EndEntityUsedAsCa),
        (PathError::ExtensionValueInvalid, W::ExtensionValueInvalid),
        (PathError::InvalidCertValidity, W::InvalidCertValidity),
        (
            PathError::InvalidNetworkMaskConstraint,
            W::InvalidNetworkMaskConstraint,
        ),
        (
            PathError::InvalidSignatureForPublicKey,
            W::InvalidSignatureForPublicKey,
        ),
        (PathError::MalformedDnsIdentifier, W::MalformedDnsIdentifier),
        (
            PathError::MalformedNameConstraint,
            W::MalformedNameConstraint,
        ),
        (
            PathError::MaximumNameConstraintComparisonsExceeded,
            W::MaximumNameConstraintComparisonsExceeded,
        ),
        (
            PathError::MaximumPathBuildCallsExceeded,
            W::MaximumPathBuildCallsExceeded,
        ),
        (
            PathError::MaximumPathDepthExceeded,
            W::MaximumPathDepthExceeded,
        ),
        (
            PathError::MaximumSignatureChecksExceeded,
            W::MaximumSignatureChecksExceeded,
        ),
        (
            PathError::NameConstraintViolation,
            W::NameConstraintViolation,
        ),
        (
            PathError::PathLenConstraintViolated,
            W::PathLenConstraintViolated,
        ),
        (
            PathError::SignatureAlgorithmMismatch,
            W::SignatureAlgorithmMismatch,
        ),
        (PathError::UnknownIssuer, W::UnknownIssuer),
        (
            PathError::UnknownRevocationStatus,
            W::UnknownRevocationStatus,
        ),
        (PathError::UnsupportedCertVersion, W::UnsupportedCertVersion),
        (
            PathError::UnsupportedCriticalExtension,
            W::UnsupportedCriticalExtension,
        ),
        (
            PathError::RequiredEkuNotFoundContext(RequiredEkuNotFoundContext {
                required: forge::CODE_SIGNING.to_vec(),
                present: vec![
                    forge::SERVER_AUTH.to_vec(),
                    vec![0x81, 0x01, 0x82, 0x80, 0x03],
                ]
                .into(),
            }),
            W::RequiredEkuNotFoundContext(webpki::RequiredEkuNotFoundContext {
                required: webpki::KeyUsage::required_if_present(forge::CODE_SIGNING),
                present: vec![
                    vec![1, 3, 6, 1, 5, 5, 7, 3, 1],
                    // webpki's decoding, as `webpki_arcs` mirrors it.
                    webpki_arcs(&[0x81, 0x01, 0x82, 0x80, 0x03]),
                ],
            }),
        ),
        (
            PathError::UnsupportedSignatureAlgorithmContext(
                error::UnsupportedSignatureAlgorithmContext {
                    signature_algorithm_id: vec![1, 2],
                    supported_algorithms: crate::crypto::ALGORITHMS
                        .iter()
                        .map(|a| a.signature_alg_id())
                        .collect(),
                },
            ),
            W::UnsupportedSignatureAlgorithmContext(webpki::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: vec![1, 2],
                supported_algorithms: crate::crypto::ALGORITHMS
                    .iter()
                    .map(|a| a.signature_alg_id())
                    .collect(),
            }),
        ),
        (
            PathError::UnsupportedSignatureAlgorithmForPublicKeyContext(
                error::UnsupportedSignatureAlgorithmForPublicKeyContext {
                    signature_algorithm_id: vec![1],
                    public_key_algorithm_id: vec![2],
                },
            ),
            W::UnsupportedSignatureAlgorithmForPublicKeyContext(
                webpki::UnsupportedSignatureAlgorithmForPublicKeyContext {
                    signature_algorithm_id: vec![1],
                    public_key_algorithm_id: vec![2],
                },
            ),
        ),
        (
            PathError::IntermediateExtensions,
            W::TrailingData(webpki::DerTypeId::RevokedCertEntry),
        ),
        // PATH-007's EKU-free rejection, as `CHAIN_CARRIES_EKU`, the error
        // webpki declares and never raises.
        #[allow(deprecated)]
        (PathError::ChainCarriesEku, W::RequiredEkuNotFound),
    ]
}

/// Every failure reads, and is reported, as the webpki error it stands for.
#[test]
fn each_failure_is_reported_as_webpki_reports_its_error() {
    use webpki::Error as W;
    let pairs = failures_and_webpki_errors();
    for structure in [
        (Structure::BitString, webpki::DerTypeId::BitString),
        (Structure::Bool, webpki::DerTypeId::Bool),
        (Structure::Certificate, webpki::DerTypeId::Certificate),
        (
            Structure::CertificateExtensions,
            webpki::DerTypeId::CertificateExtensions,
        ),
        (
            Structure::CertificateTbsCertificate,
            webpki::DerTypeId::CertificateTbsCertificate,
        ),
        (Structure::Extension, webpki::DerTypeId::Extension),
        (Structure::GeneralName, webpki::DerTypeId::GeneralName),
        (Structure::SignedData, webpki::DerTypeId::SignedData),
        (
            Structure::SubjectPublicKeyInfo,
            webpki::DerTypeId::SubjectPublicKeyInfo,
        ),
        (Structure::Time, webpki::DerTypeId::Time),
    ] {
        assert_eq!(
            alloc::format!("{:?}", structure.0),
            alloc::format!("{:?}", structure.1)
        );
    }
    let json = |e: &crate::domain::VerificationError| serde_json::to_value(e).unwrap();
    for (ours, theirs) in &pairs {
        // The sentinel's report is webpki_path's `report`, never a CRL one.
        let webpki_report = if matches!(
            ours,
            PathError::IntermediateExtensions | PathError::ChainCarriesEku
        ) {
            crate::trust::webpki_error(W::UnknownIssuer)
        } else {
            crate::trust::webpki_error(theirs.clone())
        };
        // webpki's error holds only the arcs it decoded: its report has no
        // `hex`, and reads a malformed purpose as its decoder does (PATH-T044).
        let report = json(&ours.report());
        let webpki_report = json(&webpki_report);
        let (_, report) =
            differential::PredictedDifference::predicted_report(&report, &webpki_report);
        assert_eq!(report, webpki_report, "{ours:?}");
        if !matches!(
            ours,
            PathError::IntermediateExtensions | PathError::ChainCarriesEku
        ) {
            // The EKU contexts hold octets and arcs, and a date is signed here
            // (PATH-020), which print differently.
            if !matches!(
                ours,
                PathError::RequiredEkuNotFoundContext(_)
                    | PathError::CertExpired { .. }
                    | PathError::CertNotValidYet { .. }
            ) {
                assert_eq!(alloc::format!("{ours:?}"), alloc::format!("{theirs:?}"));
            }
        }
    }
    // Ranks: each pair orders as webpki's do. webpki's `rank` is private,
    // so its order is read from its "first of the highest rank" search:
    // here, from the table this builder copies, value for value.
    let ranks: Vec<u32> = pairs.iter().map(|(ours, _)| ours.rank()).collect();
    assert_eq!(
        ranks,
        [
            10, 20, 210, 270, 290, 290, 270, 245, 210, 30, 190, 180, 260, 60, 50, 0, 0, 61, 0, 230,
            220, 250, 0, 270, 130, 130, 240, 140, 150, 40, 240
        ]
    );
}

/// An OID's arcs as webpki 0.103.16 decodes them (`verify_cert.rs`,
/// `OidDecoder`): each continuation octet shifts the arc by eight bits, not
/// seven, so an arc of two or more octets reads as webpki prints it, not as
/// its value. A test double of webpki's decoder, for the errors the tests
/// hand `webpki_error`.
fn webpki_arcs(encoded: &[u8]) -> Vec<usize> {
    let mut arcs = Vec::new();
    let mut arc = 0usize;
    for &octet in encoded {
        arc = (arc << 8) + usize::from(octet & 0x7f);
        if octet & 0x80 != 0 {
            continue;
        }
        if arcs.is_empty() {
            let (first, second) = match arc {
                ..=39 => (0, arc),
                40..=79 => (1, arc - 40),
                _ => (2, arc - 80),
            };
            arcs.push(first);
            arcs.push(second);
        } else {
            arcs.push(arc);
        }
        arc = 0;
    }
    arcs
}

/// A report writes an OID as its value, and `webpki_error` undoes webpki's
/// decoding of it (LIB-T021): both read the same octets alike.
#[test]
fn the_oid_of_a_report_is_the_value_webpki_decoded() {
    // webpki 0.103.16 `verify_cert.rs`, test `roundtrip`: [0x84, 0x37, 0x3]
    // decodes as 2.999.3, though its value is 2.487.3.
    assert_eq!(webpki_arcs(&[0x84, 0x37, 0x03]), [2, 999, 3]);
    assert_eq!(
        crate::trust::webpki_path::true_oid(&webpki_arcs(&[0x84, 0x37, 0x03])),
        "2.487.3"
    );
    assert_eq!(
        crate::oid::dotted_oid(&[0x84, 0x37, 0x03]).as_deref(),
        Some("2.487.3")
    );
    for octets in [
        forge::CODE_SIGNING,
        forge::SERVER_AUTH,
        &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 10, 3, 13],
        &[0x28],
        &[0x00],
        &[0x50],
        &[0x88, 0x37],
        &[0x2b, 0x81, 0x80, 0x01],
        // An arc left open at the end is dropped, and a leading 0x80 pads.
        &[0x2b, 0x81],
        &[0x2b, 0x80, 0x05],
        // 2^56 - 1: the largest arc webpki's decoding keeps (eight octets).
        &[0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
    ] {
        let arcs = webpki_arcs(octets);
        assert_eq!(
            Some(crate::trust::webpki_path::true_oid(&arcs)).filter(|oid| !oid.is_empty()),
            crate::oid::purpose_oid(octets),
            "{octets:02x?}"
        );
    }
    assert_eq!(crate::oid::dotted_oid(&[0x28]).as_deref(), Some("1.0"));
    assert_eq!(crate::oid::dotted_oid(&[0x00]).as_deref(), Some("0.0"));
    assert_eq!(crate::oid::dotted_oid(&[0x50]).as_deref(), Some("2.0"));
    assert_eq!(
        crate::oid::dotted_oid(&[0x2b, 0x81]).as_deref(),
        Some("1.3")
    );
    // Octets with no completed arc are not an OID: the entry has no `oid` and
    // the message says so.
    assert_eq!(crate::oid::dotted_oid(&[]), None);
    assert_eq!(crate::oid::dotted_oid(&[0x81]), None);
    assert_eq!(error::purpose_text(""), "(not an OID)");
}

/// PATH-T044: a purpose is reported as an OID only when its octets are one,
/// and always by its octets: an arc left open at the end, a leading 0x80 octet
/// and no octets are no OID, though webpki's decoder reads the first two as
/// one (`purpose_oid`); an arc past 56 bits is exact.
#[test]
fn a_purpose_that_is_no_oid_is_reported_by_its_octets() {
    for octets in [
        &[0x2b, 0x81][..],
        &[0x2b, 0x80, 0x05],
        &[0x80, 0x2b],
        &[0x81],
        &[],
    ] {
        assert_eq!(crate::oid::exact_oid(octets), None, "{octets:02x?}");
        let entry = error::oid_value(octets);
        assert_eq!(
            entry,
            serde_json::json!({"hex": crate::domain::hex(octets)}),
            "{octets:02x?}"
        );
        assert!(entry.get("oid").is_none(), "{octets:02x?}");
    }
    // An arc past 128 bits is an OID rssig does not write (the cap of
    // `dotted_oid`, as an algorithm's): its octets only.
    let mut too_long = vec![0x2b];
    too_long.extend([0xff; 23]);
    too_long.push(0x7f);
    assert_eq!(
        error::oid_value(&too_long),
        serde_json::json!({"hex": crate::domain::hex(&too_long)})
    );
    let nine = [0x2b, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(
        error::oid_value(&nine),
        serde_json::json!({"oid": "1.3.72057594037927936", "hex": "2b818080808080808000"})
    );
    assert_eq!(
        error::oid_value(forge::CODE_SIGNING),
        serde_json::json!({"oid": "1.3.6.1.5.5.7.3.3", "hex": "2b06010505070303"})
    );
}

/// webpki's `usize` arc holds eight octets' arcs, 56 bits of value, so a
/// longer arc reads in its error as its low 56 bits, which `webpki_error`
/// cannot tell from a short one. The path differential predicts that reading
/// (`purpose_oid`) for such a purpose, while a report gives the exact value
/// (`dotted_oid`, as an algorithm's; PATH-T044).
#[test]
fn an_arc_past_eight_octets_reads_as_webpki_holds_it() {
    let nine = [0x2b, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    // The value is 2^56: exact for an algorithm, 0 as webpki holds it.
    assert_eq!(
        crate::oid::dotted_oid(&nine).as_deref(),
        Some("1.3.72057594037927936")
    );
    assert_eq!(crate::oid::purpose_oid(&nine).as_deref(), Some("1.3.0"));
    let mut twelve = vec![0x2b];
    twelve.extend([0xff; 11]);
    twelve.push(0x7f);
    twelve.extend([0x82, 0x37]);
    for octets in [&nine[..], &twelve[..]] {
        assert_eq!(
            Some(crate::trust::webpki_path::true_oid(&webpki_arcs(octets))),
            crate::oid::purpose_oid(octets),
            "{octets:02x?}"
        );
    }
    // An arc past 128 bits is no OID to an algorithm.
    let mut too_long = vec![0x2b];
    too_long.extend([0xff; 23]);
    too_long.push(0x7f);
    assert_eq!(crate::oid::dotted_oid(&too_long), None);
}

/// PATH-T029, LIB-T021: each report rssig's builder gives, written out, so
/// that a change to the reports fails here even where webpki would change
/// alike: the code and stage as `main` reported the failure before the switch
/// from webpki (`webpki_error` on the webpki error it stands for,
/// `webpki_path.rs`'s `report` for the intermediate-extensions sentinel), the
/// message in words and the details with their `reason`.
#[test]
fn each_report_says_the_failure_in_words() {
    let expected: [(&str, &str, &str, &str); 31] = [
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate is not valid DER",
            r#"{"failure":"bad_der"}"#,
        ), // BadDer
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate has a time that is not valid",
            r#"{"failure":"bad_der_time"}"#,
        ), // BadDerTime
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "the signer certificate is a CA certificate",
            r#"{"failure":"ca_used_as_end_entity"}"#,
        ), // CaUsedAsEndEntity
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate's key is on the list of distrusted keys",
            r#"{"failure":"cert_distrusted"}"#,
        ), // CertDistrusted
        (
            "certificate_expired",
            "certificate_chain",
            "a certificate in the path has expired",
            r#"{"not_after":1,"validation_time":2}"#,
        ), // CertExpired
        (
            "certificate_not_yet_valid",
            "certificate_chain",
            "a certificate in the path is not yet valid",
            r#"{"not_before":2,"validation_time":1}"#,
        ), // CertNotValidYet
        (
            "certificate_revoked",
            "revocation",
            "a certificate in the path is revoked",
            r#"{}"#,
        ), // CertRevoked
        (
            "invalid_eku",
            "certificate_chain",
            "a certificate's extKeyUsage lists no purpose",
            r#"{"failure":"empty_eku_extension"}"#,
        ), // EmptyEkuExtension
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "an issuing certificate is not a CA certificate",
            r#"{"failure":"end_entity_used_as_ca"}"#,
        ), // EndEntityUsedAsCa
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate carries one of its extensions twice",
            r#"{"failure":"repeated_extension"}"#,
        ), // ExtensionValueInvalid
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate's notBefore is after its notAfter",
            r#"{"failure":"invalid_cert_validity"}"#,
        ), // InvalidCertValidity
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "an iPAddress name constraint has a mask that is not a prefix",
            r#"{"failure":"invalid_network_mask_constraint"}"#,
        ), // InvalidNetworkMaskConstraint
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate's signature does not verify under its issuer's public key",
            r#"{"failure":"invalid_signature"}"#,
        ), // InvalidSignatureForPublicKey
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a dNSName in a certificate is not a valid name",
            r#"{"failure":"malformed_dns_name"}"#,
        ), // MalformedDnsIdentifier
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a dNSName name constraint is not a valid name",
            r#"{"failure":"malformed_name_constraint"}"#,
        ), // MalformedNameConstraint
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "the path search exceeded its limit of name constraint comparisons",
            r#"{"failure":"name_constraint_comparison_limit"}"#,
        ), // MaximumNameConstraintComparisonsExceeded
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "the path search exceeded its limit of path-building steps",
            r#"{"failure":"path_build_limit"}"#,
        ), // MaximumPathBuildCallsExceeded
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a path is deeper than the path search allows",
            r#"{"failure":"path_depth_limit"}"#,
        ), // MaximumPathDepthExceeded
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "the path search exceeded its limit of signature checks",
            r#"{"failure":"signature_check_limit"}"#,
        ), // MaximumSignatureChecksExceeded
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate's name violates a name constraint",
            r#"{"failure":"name_constraint_violation"}"#,
        ), // NameConstraintViolation
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a path is longer than a certificate's pathLenConstraint allows",
            r#"{"failure":"path_length_constraint_violated"}"#,
        ), // PathLenConstraintViolated
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate's two signature algorithms differ",
            r#"{"failure":"signature_algorithm_mismatch"}"#,
        ), // SignatureAlgorithmMismatch
        (
            "untrusted_root",
            "certificate_chain",
            "no issuer chains the signer certificate to a configured trust anchor",
            r#"{}"#,
        ), // UnknownIssuer
        (
            "revocation_unknown",
            "revocation",
            "the revocation status of a certificate in the path is unknown",
            r#"{}"#,
        ), // UnknownRevocationStatus
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate is not version 3",
            r#"{"failure":"unsupported_cert_version"}"#,
        ), // UnsupportedCertVersion
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "a certificate has a critical extension that is not processed",
            r#"{"failure":"unsupported_critical_extension"}"#,
        ), // UnsupportedCriticalExtension
        (
            "invalid_eku",
            "certificate_chain",
            "a certificate's extKeyUsage does not list the required purpose 1.3.6.1.5.5.7.3.3 (it lists 1.3.6.1.5.5.7.3.1, 2.49.32771)",
            r#"{"present_ekus":[{"oid":"1.3.6.1.5.5.7.3.1","hex":"2b06010505070301"},{"oid":"2.49.32771","hex":"8101828003"}],"failure":"required_eku_not_found"}"#,
        ), // RequiredEkuNotFoundContext
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "unsupported signature algorithm with an unreadable identifier",
            r#"{"failure":"unsupported_signature_algorithm","signature_algorithm":{"hex":"0102"}}"#,
        ), // UnsupportedSignatureAlgorithmContext
        (
            "certificate_chain_invalid",
            "certificate_chain",
            "signature algorithm with an unreadable identifier does not match the issuer's public key algorithm with an unreadable identifier",
            r#"{"public_key_algorithm":{"hex":"02"},"failure":"signature_algorithm_key_mismatch","signature_algorithm":{"hex":"01"}}"#,
        ), // UnsupportedSignatureAlgorithmForPublicKeyContext
        (
            "untrusted_root",
            "certificate_chain",
            "no issuer chains the signer certificate to a configured trust anchor",
            r#"{}"#,
        ), // IntermediateExtensions
        (
            "untrusted_root",
            "certificate_chain",
            "no issuer chains the signer certificate to a configured trust anchor",
            r#"{}"#,
        ), // ChainCarriesEku
    ];
    let failures = failures_and_webpki_errors();
    assert_eq!(failures.len(), expected.len());
    let check = |error: &PathError, (code, stage, message, details): (&str, &str, &str, &str)| {
        let report = serde_json::to_value(error.report()).unwrap();
        assert_eq!(report["code"], code, "{error:?}");
        assert_eq!(report["stage"], stage, "{error:?}");
        assert_eq!(
            report["message"],
            alloc::format!("certificate chain validation failed: {message}"),
            "{error:?}"
        );
        assert_eq!(
            report["details"],
            serde_json::from_str::<serde_json::Value>(details).unwrap(),
            "{error:?}"
        );
    };
    for ((error, _), row) in failures.iter().zip(expected) {
        check(error, row);
    }
    for (structure, name, words) in [
        (Structure::BitString, "bit_string", "a BIT STRING"),
        (Structure::Bool, "bool", "a BOOLEAN"),
        (Structure::Certificate, "certificate", "a certificate"),
        (
            Structure::CertificateExtensions,
            "certificate_extensions",
            "a certificate's extensions",
        ),
        (
            Structure::CertificateTbsCertificate,
            "tbs_certificate",
            "a certificate's TBSCertificate",
        ),
        (Structure::Extension, "extension", "an extension"),
        (Structure::GeneralName, "general_name", "a general name"),
        (
            Structure::SignedData,
            "signed_data",
            "a certificate's signed part",
        ),
        (
            Structure::SubjectPublicKeyInfo,
            "subject_public_key_info",
            "a SubjectPublicKeyInfo",
        ),
        (Structure::Time, "time", "a time"),
    ] {
        check(
            &PathError::TrailingData(structure),
            (
                "certificate_chain_invalid",
                "certificate_chain",
                &alloc::format!("trailing data after {words}"),
                &alloc::format!(r#"{{"failure":"trailing_data","structure":"{name}"}}"#),
            ),
        );
    }
}

/// LIMIT-013: an algorithm identifier over 1,024 octets is given by its length and
/// SHA-256, beside its OID, and webpki's report of it is the same.
#[test]
fn a_long_algorithm_is_reported_by_its_length_and_digest() {
    // An OID that is no algorithm's, and an OCTET STRING for its parameters.
    let algorithm = |octets: usize| {
        let mut content = vec![0x06, 0x02, 0x2a, 0x03, 0x04, 0x82];
        content.extend(u16::try_from(octets - 8).unwrap().to_be_bytes());
        content.resize(octets, 7);
        content
    };
    for octets in [1024, 1025] {
        let content = algorithm(octets);
        let hex = if octets == 1024 {
            crate::domain::hex(&content).into()
        } else {
            let sha256 = crate::crypto::Hash::Sha256.digest(&content);
            serde_json::json!({"length": 1025, "sha256": crate::domain::hex(&sha256)})
        };
        let value = serde_json::json!({"oid": "1.2.3", "hex": hex});
        let pairs = [
            (
                PathError::UnsupportedSignatureAlgorithmContext(
                    error::UnsupportedSignatureAlgorithmContext {
                        signature_algorithm_id: content.clone(),
                        supported_algorithms: Vec::new(),
                    },
                ),
                webpki::Error::UnsupportedSignatureAlgorithmContext(
                    webpki::UnsupportedSignatureAlgorithmContext {
                        signature_algorithm_id: content.clone(),
                        supported_algorithms: Vec::new(),
                    },
                ),
            ),
            (
                PathError::UnsupportedSignatureAlgorithmForPublicKeyContext(
                    error::UnsupportedSignatureAlgorithmForPublicKeyContext {
                        signature_algorithm_id: content.clone(),
                        public_key_algorithm_id: content.clone(),
                    },
                ),
                webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(
                    webpki::UnsupportedSignatureAlgorithmForPublicKeyContext {
                        signature_algorithm_id: content.clone(),
                        public_key_algorithm_id: content,
                    },
                ),
            ),
        ];
        for (ours, theirs) in pairs {
            let report = serde_json::to_value(ours.report()).unwrap();
            assert_eq!(report["details"]["signature_algorithm"], value);
            let key = report["details"].get("public_key_algorithm");
            assert!(key.is_none_or(|key| *key == value));
            let theirs = serde_json::to_value(crate::trust::webpki_error(theirs)).unwrap();
            assert_eq!(report, theirs);
        }
    }
}

/// A failure that reads an algorithm identifier names its OID and keeps its
/// octets (LIB-T021): dotted in `details.signature_algorithm.oid`, with the
/// identifier's content (the OID, then the parameters) as `hex`.
#[test]
fn an_algorithm_is_reported_by_its_oid_and_octets() {
    // sha1WithRSAEncryption, with NULL parameters: the algorithm a Microsoft
    // file signed under SHA-1 carries.
    let sha1_rsa = vec![
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
    ];
    let unsupported = PathError::UnsupportedSignatureAlgorithmContext(
        error::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: sha1_rsa.clone(),
            supported_algorithms: Vec::new(),
        },
    );
    let report = serde_json::to_value(unsupported.report()).unwrap();
    assert_eq!(
        report["message"],
        "certificate chain validation failed: unsupported signature algorithm 1.2.840.113549.1.1.5"
    );
    assert_eq!(
        report["details"],
        serde_json::json!({
            "failure": "unsupported_signature_algorithm",
            "signature_algorithm": {"oid": "1.2.840.113549.1.1.5", "hex": "06092a864886f70d0101050500"},
        })
    );
    // An RSA signature under an issuer with an EC key.
    let ec_key = vec![
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 0x03, 0x01, 0x07,
    ];
    let mismatch = PathError::UnsupportedSignatureAlgorithmForPublicKeyContext(
        error::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: sha1_rsa,
            public_key_algorithm_id: ec_key,
        },
    );
    let report = serde_json::to_value(mismatch.report()).unwrap();
    assert_eq!(
        report["message"],
        "certificate chain validation failed: signature algorithm 1.2.840.113549.1.1.5 does not \
         match the issuer's public key algorithm 1.2.840.10045.2.1"
    );
    assert_eq!(
        report["details"]["public_key_algorithm"],
        serde_json::json!({
            "oid": "1.2.840.10045.2.1",
            "hex": "06072a8648ce3d020106082a8648ce3d030107",
        })
    );
    // webpki's error for the same octets is reported alike.
    let webpki_report = serde_json::to_value(crate::trust::webpki_error(
        webpki::Error::UnsupportedSignatureAlgorithmContext(
            webpki::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: vec![
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
                ],
                supported_algorithms: Vec::new(),
            },
        ),
    ))
    .unwrap();
    assert_eq!(
        webpki_report,
        serde_json::to_value(unsupported.report()).unwrap()
    );
}

/// The requested usage is read in one place: `Search::usage`, set from the
/// request, is handed to `usage_listed`, for the signer through
/// `issuer_independent` and once for each candidate a path takes up
/// (`Search::issuer_independent`), which hands it to `check_usage`, which
/// compares it with that certificate's extKeyUsage and names it in the
/// failure. A CRL signer's search asks for none (`search_crl_signer`), so
/// `usage_listed` reads none there. RDP's
/// `usage_steers_the_path` (LIMIT-T007) rests on this: a path check that
/// read the usage anywhere else, in any file under `rssig_path/` but its
/// tests (declared for tests only, and no module brought in by `#[path]`),
/// fails here.
#[cfg(feature = "std")]
pub(crate) fn usage_is_read_once() {
    use alloc::{string::String, vec::Vec};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust/rssig_path");
    let mut pending = vec![root.clone()];
    let mut files: Vec<(String, String)> = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") && name != "tests.rs" {
                files.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    files.sort();
    // This file is skipped only because it is the tests, declared so; and
    // no file of the builder is brought in from elsewhere by `#[path]`.
    let declaration = ["#[cfg(test)]", "pub(super) mod tests;"];
    let module: Vec<&str> = files
        .iter()
        .find(|(name, _)| name == "mod.rs")
        .unwrap()
        .1
        .lines()
        .map(str::trim_end)
        .collect();
    assert!(module.windows(2).any(|pair| pair == declaration));
    assert_eq!(
        module
            .iter()
            .filter(|line| line.trim_start().ends_with("mod tests;"))
            .count(),
        1
    );
    for (name, source) in &files {
        assert!(!source.contains("#[path"), "{name}");
    }
    let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    for known in [
        "cert.rs",
        "distrusted.rs",
        "error.rs",
        "mod.rs",
        "names.rs",
        "reader.rs",
    ] {
        assert!(names.contains(&known), "{known} not scanned: {names:?}");
    }
    for (name, source) in &files {
        let expected: &[&str] = if name == "mod.rs" {
            &[
                "usage: &[],",
                "usage: (first != Role::CrlSigner).then_some(request.usage),",
                "usage: Option<&'static [u8]>,",
                "issuer_independent(head, self.time, self.first, sub_cas, self.usage)?;",
                ".or_insert_with(|| usage_listed(head, self.usage))",
                "usage: Option<&[u8]>,",
                "usage_listed(cert, usage)",
                "fn usage_listed(cert: &Cert<'_>, usage: Option<&[u8]>) -> core::result::Result<(), PathError> {",
                "let Some(usage) = usage else {",
                "|value| check_usage(value, usage),",
                "usage: &[u8],",
                "if purpose == usage {",
                "required: usage.to_vec(),",
            ]
        } else {
            &[]
        };
        assert_eq!(usage_lines(source), expected, "{name}");
    }
    // The detector: a word `usage` in code counts, a longer name or a
    // comment does not.
    assert_eq!(
        usage_lines(
            "let x = usage;\nlet y = check_usage;\n// usage\nf(a, usage) // b\n\
             let c = (\"see https://x\", self.usage);\n\
             https://x/y {}\", usage)\n"
        ),
        [
            "let x = usage;",
            "f(a, usage)",
            "let c = (\"see https://x\", self.usage);",
            "https://x/y {}\", usage)"
        ]
    );
}

/// The code lines of `source` (comments cut) that name `usage` as a word.
#[cfg(feature = "std")]
fn usage_lines(source: &str) -> Vec<String> {
    source
        .lines()
        .map(|line| crate::trust::tests::boundary_tests::code_of(line).trim())
        .filter(|code| {
            code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == "usage")
        })
        .map(String::from)
        .collect()
}

/// PATH-016: a signer that does not read is a typed error from either builder,
/// so that a timestamp's tag (`invalid_timestamp`) leaves it, with the failure
/// in `details` as any path failure and its words after a prefix of its own.
#[test]
fn a_signer_that_does_not_read_is_a_typed_path_failure() {
    use crate::domain::{ErrorCode, Stage, VerificationError};
    let junk = CertificateDer::from(&[0x30u8, 0x05, 0x00][..]);
    let mut padded = Forged::ca("signer", 7, "root", 1).der();
    padded.push(0);
    let padded = CertificateDer::from(padded);
    let mut old = Forged::ca("signer", 7, "root", 1);
    old.version = Vec::new();
    let old = CertificateDer::from(old.der());
    let trailing =
        |structure: &str| serde_json::json!({"failure": "trailing_data", "structure": structure});
    for (der, words, details) in [
        (
            &junk,
            "trailing data after a certificate's signed part",
            trailing("signed_data"),
        ),
        (
            &padded,
            "trailing data after a certificate",
            trailing("certificate"),
        ),
        (
            &old,
            "a certificate is not version 3",
            serde_json::json!({"failure": "unsupported_cert_version"}),
        ),
    ] {
        for error in [
            Rssig::signer(der).err().unwrap(),
            crate::trust::webpki_path::Webpki::signer(der)
                .err()
                .unwrap(),
        ] {
            let error = VerificationError::from_internal(
                error.into(),
                ErrorCode::InvalidTimestamp,
                Stage::Timestamp,
            );
            assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
            assert_eq!(error.stage, Stage::CertificateChain);
            assert_eq!(
                error.message,
                alloc::format!("invalid signer certificate: {words}")
            );
            assert_eq!(serde_json::to_value(error.details()).unwrap(), details);
        }
    }
}

/// An algorithm identifier names an OID only when its octets are one; the OID
/// an extKeyUsage lists is read as webpki reads it (`dotted_oid`).
#[test]
fn an_algorithm_identifier_without_a_well_formed_oid_names_none() {
    // sha256WithRSAEncryption is well formed.
    assert_eq!(
        error::algorithm_oid(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
        ])
        .as_deref(),
        Some("1.2.840.113549.1.1.11")
    );
    // An arc left open at the end, a padded arc, an empty OID, a length past
    // the octets, another tag.
    for octets in [
        &[0x06u8, 0x02, 0x2a, 0x86][..],
        &[0x06, 0x03, 0x2a, 0x80, 0x01],
        &[0x06, 0x00],
        &[0x06, 0x05, 0x2a],
        &[0x04, 0x01, 0x2a],
    ] {
        assert_eq!(error::algorithm_oid(octets), None, "{octets:02x?}");
    }
    assert_eq!(
        crate::oid::dotted_oid(&[0x2a, 0x86]).as_deref(),
        Some("1.2")
    );
}

/// A CRL signer's path (CRL-007, `search_crl_signer`) is searched for as any
/// other but for what only a file's signer must be, and webpki, which has no
/// such search, does not run beside it: each check is pinned here. The signer
/// is a CA of the leaf's issuer's name below an intermediate of its own.
#[test]
fn a_crl_signers_search_makes_every_check_but_those_of_a_files_signer() {
    let root = Forged::ca("root", 1, "root", 1);
    let ca = Forged::ca("upper", 2, "root", 1);
    let signer = Forged::ca("issuer", 3, "upper", 2);
    let search = |signer: &Forged, ca: &Forged, verdict: Result<(), PathRejection>| {
        let roots = [CertificateDer::from(root.der())];
        let anchors = Rssig::anchors(&roots).unwrap();
        let candidates = [CertificateDer::from(ca.der())];
        let der = CertificateDer::from(signer.der());
        let budget = Budget::default();
        let request = CrlSignerRequest {
            time: NOW,
            algorithms: crate::crypto::ALGORITHMS,
            tally: &budget.tally,
        };
        let signer = Rssig::signer(&der).unwrap();
        let candidates = Rssig::candidates(&candidates, &budget.trust);
        search_crl_signer(&signer, &anchors, &candidates, &request, &|path| {
            assert_eq!(path.intermediates.len(), 1);
            verdict.clone()
        })
        .map(|path| path.intermediates.len())
        .map_err(|failure| failure.report.message)
    };
    let of = |signer: &Forged, ca: &Forged| search(signer, ca, Ok(()));
    let constrained = |cert: &Forged, permits: &str| {
        let permitted = [forge::dns(permits)];
        cert.clone()
            .with(forge::name_constraints(Some(&permitted), None))
    };
    let server = forge::eku(&[forge::SERVER_AUTH]);
    let without = |cert: &Forged, at: usize| {
        let mut cert = cert.clone();
        cert.extensions.as_mut().unwrap().remove(at);
        cert
    };
    // A CA or not, constrained or not, and whatever it lists.
    for (signer, ca) in [
        (signer.clone(), ca.clone()),
        (without(&signer, 0), ca.clone()),
        (constrained(&signer, "a"), ca.clone()),
        (signer.clone().with(server.clone()), ca.clone()),
        (signer.clone(), ca.clone().with(server)),
        // Neither is self-issued (PATH-039).
        (without(&signer, 2), ca.clone()),
        (signer.clone(), without(&without(&ca, 2), 1)),
    ] {
        assert_eq!(of(&signer, &ca), Ok(1));
    }
    let expired = |cert: &Forged| Forged {
        validity: forge::validity(NOW - 1000, NOW - 10),
        ..cert.clone()
    };
    let forged = |cert: &Forged| Forged {
        signed_by: 9,
        ..cert.clone()
    };
    let named_host = signer.clone().with(forge::san(&[forge::dns("b")]));
    assert_eq!(of(&named_host, &constrained(&ca, "b")), Ok(1));
    let path_len = {
        let mut ca = ca.clone();
        ca.extensions.as_mut().unwrap()[0] = forge::basic_constraints(true, Some(0));
        ca
    };
    // The signer issues nothing on its path, so a pathLenConstraint of 0
    // above it is met.
    assert_eq!(of(&signer, &path_len), Ok(1));
    for (what, signer, ca) in [
        ("an expired signer", expired(&signer), ca.clone()),
        ("a forged signer", forged(&signer), ca.clone()),
        (
            "a self-issued signer naming no key",
            Forged {
                subject: forge::name("upper"),
                ..without(&signer, 2)
            },
            ca.clone(),
        ),
        ("an expired issuer", signer.clone(), expired(&ca)),
        ("a forged issuer", signer.clone(), forged(&ca)),
        ("an issuer that is no CA", signer.clone(), without(&ca, 0)),
        ("a name outside", named_host, constrained(&ca, "a")),
    ] {
        assert!(of(&signer, &ca).is_err(), "{what}");
    }
    assert!(search(&signer, &ca, Err(PathRejection::Revoked)).is_err());
}

/// A search from `signer`, a file's signer at `at` or a CRL signer at NOW.
struct Sought<'a> {
    signer: &'a Forged,
    /// The time of a file's signer's search; none for a CRL signer's.
    at: Option<u64>,
}

/// What a search among `candidates` ends with, its failure whole, and the
/// issuers it tries and signatures it checks.
fn ends(sought: &Sought<'_>, candidates: &Candidates<'_>, budget: &Budget<'_>) -> String {
    let roots = [CertificateDer::from(Forged::ca("root", 1, "root", 1).der())];
    let anchors = Rssig::anchors(&roots).unwrap();
    let der = CertificateDer::from(sought.signer.der());
    let signer = Rssig::signer(&der).unwrap();
    let algorithms = crate::crypto::ALGORITHMS;
    let worked = || (budget.tally.issuers.get(), budget.tally.checks.get());
    let before = worked();
    let check = |_: &CandidatePath<'_>| Ok(());
    let found = match sought.at {
        Some(time) => {
            let request = PathRequest {
                time,
                usage: forge::CODE_SIGNING,
                algorithms,
                tally: &budget.tally,
                did: None,
            };
            Rssig::search(&signer, &anchors, candidates, &request, &check)
        }
        None => {
            let request = CrlSignerRequest {
                time: NOW,
                algorithms,
                tally: &budget.tally,
            };
            search_crl_signer(&signer, &anchors, candidates, &request, &check)
        }
    };
    let found = match found {
        Ok(path) => alloc::format!("Accepted {:?}", path.intermediates),
        Err(failure) => alloc::format!("{:?} {:?}", failure.decisive, failure.report),
    };
    let after = worked();
    alloc::format!("{found}, {} and {}", after.0 - before.0, after.1 - before.1)
}

/// What each of `searches` ends with ([`ends`]) among candidates of its own;
/// among shared ones each must end alike, in either order.
#[track_caller]
fn alone_and_shared(searches: &[Sought<'_>], candidates: &[&Forged]) -> Vec<String> {
    let octets: Vec<_> = candidates
        .iter()
        .map(|candidate| CertificateDer::from(candidate.der()))
        .collect();
    let alone = |sought| {
        let budget = Budget::default();
        ends(sought, &Rssig::candidates(&octets, &budget.trust), &budget)
    };
    let alone: Vec<_> = searches.iter().map(alone).collect();
    let mut order: Vec<_> = (0..searches.len()).collect();
    for _ in 0..2 {
        let budget = Budget::default();
        let shared = Rssig::candidates(&octets, &budget.trust);
        for &at in &order {
            let found = ends(&searches[at], &shared, &budget);
            assert_eq!(found, alone[at], "search {at} in the order {order:?}");
        }
        order.reverse();
    }
    alone
}

/// LIMIT-T074: the searches that share candidates each give their own signer
/// the number of its key, or none, whatever signer was searched for before. A
/// CRL signer that is a candidate, of its issuer's name, is a loop there and
/// not tried; one of that name whose key no candidate has loops with none.
#[test]
fn searches_that_share_their_candidates_find_what_each_finds_alone() {
    let among = Forged::ca("a", 20, "a", 21);
    let apart = Forged::ca("a", 30, "a", 21);
    let leaf = Forged::leaf("publisher", 3, "a", 21);
    let nowhere = Forged::ca("a", 22, "nobody", 9);
    let issuer = Forged::ca("a", 21, "root", 1);
    let of = |signer, at| Sought { signer, at };
    let ended = alone_and_shared(
        &[of(&among, None), of(&apart, None), of(&leaf, Some(NOW))],
        &[&among, &nowhere, &issuer],
    );
    // The issuer is found by each, and the first tries itself nowhere.
    assert!(
        ended.iter().all(|ended| ended.starts_with("Accepted")),
        "{ended:?}"
    );
    assert_ne!(ended[0], ended[1]);
}

/// LIMIT-T074: what a search makes of a candidate's validity and extKeyUsage
/// is its own, as its time and usage are: an issuer on the paths of a file's
/// signer and of a CRL signer that only one of them may go through.
#[test]
fn searches_that_share_an_issuer_judge_it_each_at_its_own_time_and_usage() {
    const SIGNED: u64 = NOW - 500;
    let leaf = Forged::leaf("publisher", 3, "a", 4);
    let signer = Forged::ca("x", 5, "a", 4);
    let valid = |from, to| Forged {
        validity: forge::validity(from, to),
        ..Forged::ca("a", 4, "root", 1)
    };
    for (issuer, passes) in [
        (valid(NOW - 100, NOW + 100), [false, true]),
        (valid(NOW - 1000, NOW - 100), [true, false]),
        (
            Forged::ca("a", 4, "root", 1).with(forge::eku(&[forge::SERVER_AUTH])),
            [false, true],
        ),
    ] {
        let searches = [(&leaf, Some(SIGNED)), (&signer, None)];
        let ended = alone_and_shared(
            &searches.map(|(signer, at)| Sought { signer, at }),
            &[&issuer],
        );
        let passed = [0, 1].map(|at| ended[at].starts_with("Accepted"));
        assert_eq!(passed, passes, "{ended:?}");
    }
}

/// LIMIT-T074: a candidate that does not read counts in a CRL signer's search
/// over shared candidates as in one of its own: only where it is named
/// (PATH-044). There it decides what the depth limit comes to: the limit alone
/// leaves what the signer's CRLs list unknown, which fails the verification
/// (LIMIT-011), and a failure ranked above it does not (PATH-024).
#[test]
fn a_crl_signers_path_one_issuer_too_deep_ends_alike_over_shared_candidates() {
    let name = |at: u8| alloc::format!("i{at}");
    let most = MAX_INTERMEDIATES as u8;
    let mut issuers: Vec<_> = (0..most)
        .map(|at| Forged::ca(&name(at), 10 + at, &name(at + 1), 11 + at))
        .collect();
    issuers.push(Forged::ca(&name(most), 10 + most, "root", 1));
    let signer = Forged::ca("x", 5, "i0", 10);
    let other = Forged::ca("x", 6, "i3", 13);
    let critical = forge::extension(&[0x2a, 3, 4], true, &[5, 0]);
    let unread = |subject| Forged::ca(subject, 40, "nobody", 9).with(critical.clone());
    let (named, apart) = (unread("i0"), unread("on no path"));
    for (unread, decisive) in [
        (None, "SearchLimit"),
        (Some(&named), "Builder"),
        (Some(&apart), "SearchLimit"),
    ] {
        let candidates: Vec<_> = issuers.iter().chain(unread).collect();
        let searches = [&signer, &other].map(|signer| Sought { signer, at: None });
        let ended = alone_and_shared(&searches, &candidates);
        assert!(ended[0].starts_with(decisive), "{ended:?}");
        assert!(ended[1].starts_with("Accepted"), "{ended:?}");
    }
}
