//! In which order a CRL source is asked, and what its silence decides, for a
//! file of several signatures whose certificates only a CRL of another key of
//! their issuer clears (CRL-007, CRL-T092).
use super::held_memory::{Signs, authenticode, pe_of, rdp_info, rdp_of};
use super::*;
use crate::domain::{
    ErrorCode,
    SignaturePolicy::{self, All, Any},
};
use crate::retrieval::{
    CrlRequest, CrlResponse, CrlSource, CrlSourceError, CrlSourceErrorKind, SourcedCrl, retrieve,
};
use crate::trust::{
    crl_under,
    path_forge::{self as forge, Cert},
};
use crate::verify::budget::{Budget, Counter};

const ROOT: u8 = 1;
/// The keys of signature `n`'s signer, of its issuer `X<n>` and of the other
/// certificate of that name, which signs CRLs; the signer's is its serial.
const fn keys(n: u8) -> (u8, u8, u8) {
    (10 + n, 60 + n, 110 + n)
}

/// What a signature is without revocation.
#[derive(Clone, Copy, PartialEq)]
enum Is {
    Whole,
    /// Another key than its signer's signed its SignerInfo.
    Broken,
    /// Its signer's issuer may not sign certificates.
    Pathless,
    /// Its signer lists a distribution point.
    Pointed,
    /// Its signer lists more issuer-relative points than are matched.
    Overpointed,
    /// Its signer lists a point of some reasons that OpenSSL alone finds named
    /// by [`partition`].
    PointedAlike,
}
use Is::*;

/// Which CRL the store holds for the signer of a signature.
#[derive(Clone, Copy, PartialEq)]
enum Held {
    /// The issuer's own.
    Own,
    /// The issuer's own, which lists it.
    OwnLists,
    /// One of the issuer's other certified key.
    Another,
    /// That one, below an issuer the root's CRL lists.
    AnotherBelowRevoked,
    /// One of a key that no certificate has.
    Unknown,
    Nothing,
}
use Held::*;

/// An authorityKeyIdentifier that names key `key`.
fn naming(key: u8) -> crate::x509_model::Extension {
    crate::x509_model::Extension {
        extn_id: "2.5.29.35".parse().unwrap(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0x80, &[key; 4])])).unwrap(),
    }
}

/// A CRL of `issuer` by key `key`, which it names, that lists `listed`.
fn crl(issuer: &str, key: u8, listed: impl IntoIterator<Item = u8>) -> Vec<u8> {
    crl_under(&forge::name(issuer), key, vec![naming(key)], |tbs| {
        let listed = listed
            .into_iter()
            .map(|serial| crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                revocation_date: tm(NOW - 100),
                crl_entry_extensions: None,
            });
        let listed: Vec<_> = listed.collect();
        tbs.revoked_certificates = (!listed.is_empty()).then_some(listed);
    })
}

/// The issuer's own CRL for signature `n`, which lists its signer or not.
fn own(n: u8, lists: bool) -> Vec<u8> {
    let (signer, issuer, _) = keys(n);
    crl(&format!("X{n}"), issuer, lists.then_some(signer))
}

/// Signature `n`, of the certificates of its signer and of `X<n>`'s two keys.
fn signature(n: u8, is: Is, nested: &[Vec<u8>]) -> Vec<u8> {
    signature_below(n, n, is, nested)
}

/// Signature `n`, whose signer `X<above>` issued, of that issuer's two keys.
fn signature_below(above: u8, n: u8, is: Is, nested: &[Vec<u8>]) -> Vec<u8> {
    let ((_, issuer, other), (signer, ..)) = (keys(above), keys(n));
    let name = format!("X{above}");
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert.der()
    };
    let mut leaf = Cert::leaf("signer", signer, &name, issuer);
    if is == Pointed {
        let point = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://crl.invalid/a.crl")));
        let points = forge::extension(&[0x55, 0x1d, 31], false, &seq(&[seq(&[point])]));
        leaf.extensions.as_mut().unwrap().push(points);
    }
    if is == Overpointed {
        let points: Vec<_> = (b'a'..=b'q')
            .map(|at| {
                let name = seq(&[vec![6, 3, 0x55, 4, 3], tlv(0x0c, &[at])]);
                seq(&[tlv(0xa0, &tlv(0xa1, &name))])
            })
            .collect();
        let points = forge::extension(&[0x55, 0x1d, 31], false, &seq(&points));
        leaf.extensions.as_mut().unwrap().push(points);
    }
    if is == PointedAlike {
        leaf = leaf.with(some_reasons(0x13));
    }
    let der = numbered(leaf, signer);
    let mut ca = Cert::ca(&name, issuer, "R", ROOT);
    if is == Pathless {
        let crl_sign = forge::extension(&[0x55, 0x1d, 15], true, &[3, 2, 1, 2]);
        ca.extensions.as_mut().unwrap().push(crl_sign);
    }
    let certificates = [
        der.clone(),
        numbered(ca, issuer),
        numbered(Cert::ca(&name, other, "R", ROOT), other),
    ];
    let key = if is == Broken { signer + 150 } else { signer };
    authenticode(&Signs { der, key }, &certificates, nested)
}

/// Answers for the signer of each signature it knows, by number, and records
/// which it was asked about.
struct Source<'a> {
    answers: &'a [(u8, Result<bool, CrlSourceErrorKind>)],
    asked: Vec<u8>,
}

impl CrlSource for Source<'_> {
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        let cert = crate::oid::certificate_from_der(request.certificate).unwrap();
        let n = cert.tbs_certificate.serial_number.as_bytes()[0] - 10;
        self.asked.push(n);
        match self.answers.iter().find(|(of, _)| *of == n) {
            None => Ok(CrlResponse::new()),
            Some((_, Ok(lists))) => {
                Ok(CrlResponse::new().with_crl(SourcedCrl::new(own(n, *lists))))
            }
            Some((_, Err(kind))) => Err(CrlSourceError::new(*kind, "no answer")),
        }
    }
}

/// What a file verifies to whose signatures are the first of `signatures` and
/// the others nested in it, each being that and with that CRL held, which
/// signers the source was asked about, and the path searches made.
fn searched(
    policy: SignaturePolicy,
    signatures: &[(Is, Held)],
    answers: &[(u8, Result<bool, CrlSourceErrorKind>)],
) -> (Result<(), ErrorCode>, Vec<u8>, usize) {
    let numbered = || (0u8..).zip(signatures);
    let nested: Vec<_> = numbered()
        .skip(1)
        .map(|(n, (is, _))| signature(n, *is, &[]))
        .collect();
    let file = pe_of(&signature(0, signatures[0].0, &nested));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    let revoked = numbered().filter(|(_, (_, held))| *held == AnotherBelowRevoked);
    let revoked: Vec<u8> = revoked.map(|(n, _)| keys(n).1).collect();
    store.add_crl(&crl("R", ROOT, revoked)).unwrap();
    for (n, (_, held)) in numbered() {
        let held = match held {
            Own => own(n, false),
            OwnLists => own(n, true),
            Another | AnotherBelowRevoked => crl(&format!("X{n}"), keys(n).2, None),
            Unknown => crl(&format!("X{n}"), 200, None),
            Nothing => continue,
        };
        store.add_crl(&held).unwrap();
    }
    let mut source = Source {
        answers,
        asked: vec![],
    };
    let options = VerifyOptions {
        signatures: policy,
        ..opts(Some(&store), true)
    };
    let budget = Budget::default();
    let result = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &budget,
    );
    let result = result.map(|_| ()).map_err(|error| error.code);
    (result, source.asked, budget.tally.searches.get())
}

/// [`searched`] but for the path searches.
fn verify(
    policy: SignaturePolicy,
    signatures: &[(Is, Held)],
    answers: &[(u8, Result<bool, CrlSourceErrorKind>)],
) -> (Result<(), ErrorCode>, Vec<u8>) {
    let (result, asked, _) = searched(policy, signatures, answers);
    (result, asked)
}

/// The input is verified again only where the source or its turn changed what
/// counts (CRL-080).
#[test]
fn the_input_is_verified_again_only_for_what_now_counts() {
    // A signature takes a path search, and one more for the signer of another
    // key's CRL. Four verifications: with the CRLs of the issuers' own keys,
    // without revocation, with those of other keys too, and once the second
    // signature's turn came; the source had nothing for the first's, which
    // changes nothing.
    let file = [(Whole, Nothing), (Whole, Another)];
    let searches = 2 + 2 + 3 + 3;
    assert_eq!(searched(Any, &file, &[]), (Ok(()), vec![0, 1], searches));
    // Nor again where the source stopped and nothing waits any more.
    let file = [(Whole, Another), (Whole, Nothing)];
    let stops = [(0, Err(CrlSourceErrorKind::Abort))];
    let aborted = Err(ErrorCode::CrlFetchAborted);
    assert_eq!(searched(All, &file, &stops), (aborted, vec![0], 1 + 2 + 3));
    // Nor for another key's CRL once the issuer's own is there, nor for one
    // that no certificate of the file signed.
    let lists = [(0, Ok(true))];
    let revoked = (Err(ErrorCode::CertificateRevoked), vec![0], 1 + 1 + 1);
    assert_eq!(searched(All, &[(Whole, Another)], &lists), revoked);
    let unknown = (Err(ErrorCode::RevocationUnknown), vec![0], 1 + 1);
    assert_eq!(searched(All, &[(Whole, Unknown)], &[]), unknown);
}

/// CRL-007: a CRL that the configured root's key signed for an issuer of the
/// root's name is set aside as any other key's is, and read once the source
/// had none.
#[test]
fn a_crl_of_the_roots_key_counts_after_the_source() {
    let der = Cert::leaf("signer", 10, "R", 60).der();
    let ca = Cert::ca("R", 60, "R", ROOT).der();
    let signs = Signs {
        der: der.clone(),
        key: 10,
    };
    let file = pe_of(&authenticode(&signs, &[der, ca], &[]));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    store.add_crl(&crl("R", ROOT, None)).unwrap();
    let mut source = Source {
        answers: &[],
        asked: vec![],
    };
    let options = opts(Some(&store), true);
    retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &Budget::default(),
    )
    .unwrap();
    assert_eq!(source.asked.len(), 1);
}

/// LIMIT-011: where the first verification reaches the limit, for a listing
/// beside a usable CRL of an issuer's own, the input is not verified again with
/// the CRL set aside for another certificate.
#[test]
fn a_limit_ends_the_run_before_other_keys_crls_are_read() {
    const NAMED: u8 = 99;
    const URL: &[u8] = b"http://crl.invalid/a.crl";
    /// Has the CRL at `URL` alone, and stops at the certificate above.
    struct Stops(Vec<u8>, Vec<u8>);
    impl CrlSource for Stops {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let cert = crate::oid::certificate_from_der(request.certificate).unwrap();
            let serial = cert.tbs_certificate.serial_number.as_bytes()[0];
            self.1.push(serial);
            if serial == 20 {
                let url = core::str::from_utf8(URL).unwrap();
                let crl = SourcedCrl::new(self.0.clone()).with_url(url);
                return Ok(CrlResponse::new().with_crl(crl));
            }
            if serial == 40 {
                return Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "stop"));
            }
            Ok(CrlResponse::new())
        }
    }
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert
    };
    let der = Cert::leaf("signer", 11, "X", 20).der();
    let mut pointed = Cert::ca("X", 20, "Y", 40);
    let point = tlv(0xa0, &tlv(0xa0, &tlv(0x86, URL)));
    let points = forge::extension(&[0x55, 0x1d, 31], false, &seq(&[seq(&[point])]));
    pointed.extensions.as_mut().unwrap().push(points);
    let mut certificates = vec![
        der.clone(),
        numbered(pointed, 20).der(),
        numbered(Cert::ca("X", 30, "R", ROOT), 30).der(),
        numbered(Cert::ca("Y", 40, "R", ROOT), 40).der(),
    ];
    // Nine other keys of the name `Y` share an identifier, and the last signed
    // the CRL that lists `X`.
    certificates.extend((50..59).map(|key| {
        let mut cert = numbered(Cert::ca("Y", key, "R", ROOT), key);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        cert.der()
    }));
    let listing = crl_under(&forge::name("Y"), 58, vec![naming(NAMED)], |tbs| {
        tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(20u8)),
            revocation_date: tm(NOW - 100),
            crl_entry_extensions: None,
        }]);
    });
    let file = pe_of(&authenticode(&Signs { der, key: 11 }, &certificates, &[]));
    // Also where the source returned the issuer's own CRL and then stopped: a
    // search more without revocation, and one with that CRL.
    for (own_held, asked, searches) in [(true, &[][..], 1), (false, &[11, 20, 40], 3)] {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl("X", 30, None)).unwrap();
        store.add_crl(&listing).unwrap();
        let own = crl("Y", 40, None);
        if own_held {
            store.add_crl(&own).unwrap();
            store.add_crl(&crl("R", ROOT, None)).unwrap();
        }
        let mut source = Stops(own, vec![]);
        let budget = Budget::default();
        let options = opts(Some(&store), true);
        let asking = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &budget,
        );
        assert_eq!(asking.unwrap_err().code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(source.1, asked);
        assert_eq!(budget.tally.searches.get(), searches);
    }
}

/// A file whose issuers' own CRLs the source has takes no search for a signer
/// of the other keys' CRLs held, so as many signatures verify as without them
/// (LIMIT-003): three searches for each under `any`, the more the later ones
/// repeat the first under `all` (CRL-080).
#[test]
fn other_keys_crls_cost_no_search_where_the_source_has_the_issuers_own() {
    for (policy, signatures, searches) in [(Any, 21, 63), (All, 9, 63)] {
        let answers: Vec<_> = (0..signatures).map(|n| (n, Ok(false))).collect();
        for held in [Another, Nothing] {
            let file = vec![(Whole, held); signatures.into()];
            // Under `any` the first that verifies is the file's result.
            let asked = (0..if policy == Any { 1 } else { signatures }).collect();
            let verified = (Ok(()), asked, searches);
            assert_eq!(searched(policy, &file, &answers), verified);
        }
    }
}

/// CRL-010: a signer of too many issuer-relative points waits for no source
/// beside a partition of the issuer's own, as no CRL could clear it: once the
/// source stopped it has no status, where another is cleared.
#[test]
fn a_signer_of_too_many_relative_points_waits_for_no_source() {
    let (_, issuer, other) = keys(1);
    let scope = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://a/")));
    let scope = crate::x509_model::Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(seq(&[scope])).unwrap(),
    };
    // It asks for the names of the signer's points.
    let partition = crl_under(&forge::name("X1"), issuer, vec![scope], |_| {});
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for held in [crl("R", ROOT, None), crl("X1", other, None), partition] {
        store.add_crl(&held).unwrap();
    }
    // A search for each signature, with and without revocation, and then one
    // more for the signer of the CRL of another key.
    let aborted = Err(ErrorCode::CrlFetchAborted);
    for (is, result) in [(Whole, Ok(())), (Overpointed, aborted)] {
        let mut source = Source {
            answers: &[(0, Err(CrlSourceErrorKind::Abort))],
            asked: vec![],
        };
        let options = VerifyOptions {
            signatures: Any,
            ..opts(Some(&store), true)
        };
        let budget = Budget::default();
        let file = pe_of(&signature(0, Whole, &[signature(1, is, &[])]));
        let verified = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &budget,
        );
        let code = verified.map(|_| ()).map_err(|error| error.code);
        let searched = budget.tally.searches.get();
        assert_eq!((code, source.asked, searched), (result, vec![0], 2 + 2 + 3));
    }
}

/// CRL-010 and CRL-007: where another key's partition asks for the names of
/// such a signer's points the source is asked first, beside a full CRL of that
/// key or alone: the issuer's own CRL clears the signer, as nothing is then
/// read of another key's.
#[test]
fn another_keys_partition_keeps_no_source_from_being_asked() {
    let (_, _, other) = keys(0);
    let scope = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://a/")));
    let scope = crate::x509_model::Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(seq(&[scope])).unwrap(),
    };
    let scopes = vec![scope, naming(other)];
    let partition = crl_under(&forge::name("X0"), other, scopes, |_| {});
    let file = pe_of(&signature(0, Overpointed, &[]));
    for beside in [true, false] {
        for (answers, result) in [
            (&[(0, Ok(false))][..], Ok(())),
            (&[(0, Ok(true))], Err(ErrorCode::CertificateRevoked)),
            (&[], Err(ErrorCode::InvalidCrl)),
        ] {
            let mut store = TrustStore::default();
            store
                .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
                .unwrap();
            store.add_crl(&crl("R", ROOT, None)).unwrap();
            store.add_crl(&partition).unwrap();
            if beside {
                store.add_crl(&crl("X0", other, None)).unwrap();
            }
            let mut source = Source {
                answers,
                asked: vec![],
            };
            let options = opts(Some(&store), true);
            let verified = retrieve(
                &file,
                crate::format::detect(&file, None),
                &options,
                &mut source,
                &Budget::default(),
            );
            let code = verified.map(|_| ()).map_err(|error| error.code);
            assert_eq!((code, source.asked), (result, vec![0]), "{beside}");
        }
    }
    // Nor does it wait beside a CRL that may be the issuer's own and no CRL
    // from a source replaces: the failure is the one without a source.
    use ::der::Decode as _;
    let mut own = crate::x509_model::CertificateList::from_der(&own(0, false)).unwrap();
    let sha1 = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
    own.signature_algorithm.oid = sha1.into();
    own.tbs_cert_list.signature.oid = sha1.into();
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    store.add_crl(&crl("R", ROOT, None)).unwrap();
    store.add_crl(&partition).unwrap();
    store.add_crl(&own.to_der().unwrap()).unwrap();
    let mut source = Source {
        answers: &[],
        asked: vec![],
    };
    let options = opts(Some(&store), true);
    let asking = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &Budget::default(),
    );
    assert_eq!(
        asking.unwrap_err().details()["reason"],
        "certificate_distribution_points"
    );
    assert!(source.asked.is_empty());
}

/// LIMIT-011: once a limit ended the run no source is asked, about a signature
/// that waits for it either, but about a primary signature that failed before
/// it for want of a CRL. Before it the source was asked about the certificates
/// the first failure names.
#[test]
fn a_limit_leaves_nothing_to_ask() {
    const NAMED: u8 = 99;
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert.der()
    };
    let der = Cert::leaf("signer", 11, "X", 20).der();
    // `Y` issued `X`, and eight other keys of its name share an identifier:
    // with the signer of `X`'s CRL they are nine.
    let signers = |many| {
        (0..many).map(move |n| {
            let mut cert = Cert::ca("Y", 50 + n, "R", ROOT);
            cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
            numbered(cert, 50 + n)
        })
    };
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    let named_alike = crl_under(&forge::name("Y"), 58, vec![naming(NAMED)], |_| {});
    for crl in [
        crl("R", ROOT, None),
        crl("X", 30, None),
        named_alike,
        // What the other signatures below have.
        crl("X0", keys(0).2, None),
        crl("X2", keys(2).2, None),
        own(3, true),
    ] {
        store.add_crl(&crl).unwrap();
    }
    for (many, code, asked) in [
        (8, ErrorCode::ResourceLimitExceeded, 2),
        (7, ErrorCode::RevocationUnknown, 2),
    ] {
        let certificates = [
            der.clone(),
            numbered(Cert::ca("X", 20, "Y", 40), 20),
            numbered(Cert::ca("X", 30, "R", ROOT), 30),
            numbered(Cert::ca("Y", 40, "R", ROOT), 40),
        ];
        let certificates: Vec<_> = certificates.into_iter().chain(signers(many)).collect();
        let signs = Signs {
            der: der.clone(),
            key: 11,
        };
        let signature1 = authenticode(&signs, &certificates, &[]);
        let run = |policy, file: &[u8], answers| {
            let mut source = Source {
                answers,
                asked: vec![],
            };
            let budget = Budget::default();
            let options = VerifyOptions {
                signatures: policy,
                ..opts(Some(&store), true)
            };
            let result = retrieve(
                file,
                crate::format::detect(file, None),
                &options,
                &mut source,
                &budget,
            );
            let code = result.unwrap_err().code;
            (code, source.asked.len(), budget.tally.searches.get())
        };
        let (result, requests, _) = run(All, &pe_of(&signature1), &[]);
        assert_eq!((result, requests), (code, asked));
        // Nor is the input verified again, where the source stopped at the
        // signature before: a search for that one, 2 without revocation, and
        // 2 for each with their CRLs of other keys (one whose key did not
        // sign the CRL takes a try and no search).
        if many == 8 {
            let file = pe_of(&signature(0, Whole, std::slice::from_ref(&signature1)));
            let stops = [(0, Err(CrlSourceErrorKind::Abort))];
            assert_eq!(run(All, &file, &stops), (code, 1, 1 + 2 + 4));
            // Under `any` the first signature's failure is the file's, and the
            // second waits: the third's limit ended the run all the same.
            let nested = [signature(2, Whole, &[]), signature1];
            let file = pe_of(&signature(3, Whole, &nested));
            let (result, requests, _) = run(Any, &file, &[]);
            assert_eq!((result, requests), (ErrorCode::CertificateRevoked, 0));
            let file = pe_of(&signature(4, Whole, &nested));
            assert_eq!(run(Any, &file, &[]).1, 1);
        }
    }
}

/// Each certificate that only another key's CRL clears is asked about, also
/// one of a later signature after the source had none for an earlier one.
#[test]
fn every_signer_another_keys_crl_clears_is_asked_about() {
    let revoked = Err(ErrorCode::CertificateRevoked);
    let two = [(Whole, Another), (Whole, Another)];
    assert_eq!(verify(All, &two, &[]), (Ok(()), vec![0, 1]));
    assert_eq!(verify(All, &two, &[(1, Ok(true))]), (revoked, vec![0, 1]));
    assert_eq!(verify(All, &two, &[(0, Ok(true))]), (revoked, vec![0]));
    let missing = [(Whole, Nothing), (Whole, Another)];
    let answers = [(0, Ok(false)), (1, Ok(true))];
    assert_eq!(verify(All, &missing, &answers), (revoked, vec![0, 1]));
    // A source that stops is asked no more, and the CRLs held decide.
    let stops = [(0, Err(CrlSourceErrorKind::Abort)), (1, Ok(true))];
    assert_eq!(verify(All, &two, &stops), (Ok(()), vec![0]));
}

/// Under `any` a signature that verifies ends the run with nothing more asked.
/// One that failed or has no status does not keep the source from being asked
/// about another, which could verify the file.
#[test]
fn under_any_a_signer_another_keys_crl_clears_is_asked_about_when_none_verifies() {
    let revoked = Err(ErrorCode::CertificateRevoked);
    let unknown = Err(ErrorCode::RevocationUnknown);
    let another = (Whole, Another);
    assert_eq!(verify(Any, &[another, (Whole, Own)], &[]), (Ok(()), vec![]));
    for (first, error, asked) in [(OwnLists, revoked, vec![1]), (Nothing, unknown, vec![0, 1])] {
        let file = [(Whole, first), another];
        assert_eq!(verify(Any, &file, &[]), (Ok(()), asked.clone()));
        assert_eq!(verify(Any, &file, &[(1, Ok(true))]), (error, asked));
    }
    // One that has no CRL at all is not, beside a definite failure.
    let file = [(Whole, OwnLists), (Whole, Nothing)];
    assert_eq!(verify(Any, &file, &[(1, Ok(false))]), (revoked, vec![]));
}

/// Under `any` a signature that verifies ends the run while another waits: its
/// outcome says no more than that no CRL of its issuer's own was held, as
/// before CRL-T092. Without a source the other key's CRL verifies it.
#[test]
fn under_any_a_waiting_signature_is_reported_without_a_status_beside_one_that_verifies() {
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for held in [
        crl("R", ROOT, None),
        crl("X0", keys(0).2, None),
        own(1, false),
    ] {
        store.add_crl(&held).unwrap();
    }
    let file = pe_of(&signature(0, Whole, &[signature(1, Whole, &[])]));
    let options = VerifyOptions {
        signatures: Any,
        ..opts(Some(&store), true)
    };
    let mut source = Source {
        answers: &[],
        asked: vec![],
    };
    let asking = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &Budget::default(),
    )
    .unwrap();
    let codes = |verification: &crate::Verification| {
        let signatures = verification.signatures().iter();
        signatures
            .map(|signature| signature.result().err().map(|error| error.code))
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(&asking), [Some(ErrorCode::RevocationUnknown), None]);
    assert!(source.asked.is_empty());
    let without = crate::verify::verify(&file, &options).unwrap();
    assert_eq!(codes(&without), [None, None]);
}

/// CRL-011: no source is asked about a file one of whose signatures fails
/// without revocation, under `any` either, and that failure is the result.
#[test]
fn a_signature_that_fails_without_revocation_leaves_nothing_to_ask() {
    let failed = Err(ErrorCode::InvalidSignature);
    for signatures in [
        [(Broken, Own), (Whole, Another)],
        [(Whole, Another), (Broken, Own)],
    ] {
        for policy in [All, Any] {
            assert_eq!(verify(policy, &signatures, &[]), (failed, vec![]));
        }
    }
    let revoked = Err(ErrorCode::CertificateRevoked);
    let file = [(Whole, OwnLists), (Whole, Another), (Broken, Own)];
    assert_eq!(verify(Any, &file, &[]), (failed, vec![]));
    // With nothing to ask the definite one is (CRL-029).
    let file = [(Whole, OwnLists), (Broken, Own)];
    assert_eq!(verify(Any, &file, &[]), (revoked, vec![]));
    // Of 22 signatures' reports, 22 with the CRLs of the issuers' own keys, 22
    // with those of other keys and 22 without revocation, the 65th is one of
    // the last.
    let mut many = vec![(Whole, Another); 22];
    many[0].1 = OwnLists;
    let limit = Err(ErrorCode::ResourceLimitExceeded);
    assert_eq!(verify(Any, &many, &[]), (limit, vec![]));
    // An unknown status that names nothing is no definite one (CRL-027): the
    // path's failure is the result.
    let failed = Err(ErrorCode::CertificateChainInvalid);
    for file in [
        &[(Pathless, Nothing)][..],
        &[(Pathless, Nothing), (Whole, Another)],
    ] {
        assert_eq!(verify(Any, file, &[]), (failed, vec![]));
    }
}

/// CRL-029: a revocation found with the CRLs of the issuers' own keys keeps its
/// code where reading those of other keys as well would take more than the 64
/// reports have left, also once the source stopped. With room for it that
/// verification is the result, and another path may verify the file.
#[test]
fn a_revocation_keeps_its_code_where_other_keys_crls_pass_the_count_of_reports() {
    let (signer, issuer, other) = keys(0);
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert.der()
    };
    let der = numbered(Cert::leaf("signer", signer, "X0", issuer), signer);
    let ca = |key, serial| numbered(Cert::ca("X0", key, "R", ROOT), serial);
    let revoked_alone = vec![der.clone(), ca(issuer, issuer), ca(other, other)];
    // Beside the revoked issuer, a certificate of its key that is not: the
    // signer could verify on that path, so the source is asked about it.
    let mut and_another_path = revoked_alone.clone();
    and_another_path.push(ca(issuer, 5));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    store.add_crl(&crl("R", ROOT, [issuer])).unwrap();
    store.add_crl(&crl("X0", other, None)).unwrap();
    let stops = [(0, Err(CrlSourceErrorKind::Abort))];
    // A report and a path search with the issuers' own CRLs, and one without
    // revocation before the source is asked; the next has no room.
    for (certificates, answers, asked, passes) in [
        (&revoked_alone, &[][..], &[][..], 1),
        (&and_another_path, &[], &[0], 2),
        (&and_another_path, &stops, &[0], 2),
    ] {
        let signs = Signs {
            der: der.clone(),
            key: signer,
        };
        let file = pe_of(&authenticode(&signs, certificates, &[]));
        for policy in [All, Any] {
            let options = VerifyOptions {
                signatures: policy,
                ..opts(Some(&store), true)
            };
            let run = |budget: &Budget<'_>| {
                let mut source = Source {
                    answers,
                    asked: vec![],
                };
                let format = crate::format::detect(&file, None);
                let result = retrieve(&file, format, &options, &mut source, budget);
                (result, source)
            };
            let verified = run(&Budget::default()).0.is_ok();
            assert_eq!(verified, certificates.len() == and_another_path.len());
            let budget = Budget {
                signatures_and_timestamps: Counter::new("signatures_and_timestamps", passes),
                ..Budget::default()
            };
            let (result, source) = run(&budget);
            let failure = result.unwrap_err();
            assert_eq!(failure.code, ErrorCode::CertificateRevoked);
            assert_eq!(source.asked, asked);
            assert_eq!(budget.signatures_and_timestamps.used(), passes);
            assert_eq!(budget.tally.searches.get(), passes);
            let aborted = failure.details().get("retrieval_aborted");
            assert_eq!(aborted.is_some(), !answers.is_empty());
        }
    }
}

/// The limit of LIMIT-011 is one search's, not the count of reports: it is the
/// result beside a revocation too, as without a source. And an unknown status
/// is no definite result, so the 65th report is the result over it.
#[test]
fn a_limit_is_the_result_where_no_revocation_keeps_its_code() {
    const NAMED: u8 = 99;
    let (signer, issuer, _) = keys(0);
    let der = Cert::leaf("signer", signer, "X0", issuer).der();
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert
    };
    // Nine other keys of the issuer share an identifier; the last signed.
    let mut certificates = vec![
        der.clone(),
        numbered(Cert::ca("X0", issuer, "R", ROOT), issuer).der(),
    ];
    certificates.extend((110..119).map(|key| {
        let mut cert = numbered(Cert::ca("X0", key, "R", ROOT), key);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        cert.der()
    }));
    let signs = Signs { der, key: signer };
    let nine = pe_of(&authenticode(&signs, &certificates, &[]));
    let clean = crl_under(&forge::name("X0"), 118, vec![naming(NAMED)], |_| {});
    let one = pe_of(&signature(0, Whole, &[]));
    let another = crl("X0", keys(0).2, None);
    for (file, held, revoked, reports, resource) in [
        (&nine, &clean, Some(issuer), 64, "crl_signers"),
        (&one, &another, None, 2, "signatures_and_timestamps"),
    ] {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl("R", ROOT, revoked)).unwrap();
        store.add_crl(held).unwrap();
        let mut source = Source {
            answers: &[],
            asked: vec![],
        };
        let options = opts(Some(&store), true);
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", reports),
            ..Budget::default()
        };
        let failure = retrieve(
            file,
            crate::format::detect(file, None),
            &options,
            &mut source,
            &budget,
        )
        .unwrap_err();
        assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(failure.details()["resource"], resource);
    }
}

/// A file of one signature under `X0`, beside eight certificates nobody issued
/// that share `X0`'s name and the key identifier 99; `count` CRLs of `X0` that
/// name it, which no key here signed; and the root's CRL, which lists
/// `X0` or nothing.
fn many_crls(count: u16, revoked: bool) -> (Vec<u8>, TrustStore) {
    const NAMED: u8 = 99;
    let (signer, issuer, _) = keys(0);
    let der = Cert::leaf("signer", signer, "X0", issuer).der();
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert
    };
    let mut certificates = vec![
        der.clone(),
        numbered(Cert::ca("X0", issuer, "R", ROOT), issuer).der(),
    ];
    certificates.extend((110..118).map(|key| {
        let mut cert = numbered(Cert::ca("X0", key, "nobody", NAMED), key);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        cert.der()
    }));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    let listed = revoked.then_some(issuer);
    store.add_crl(&crl("R", ROOT, listed)).unwrap();
    for mark in 0..count {
        let crl = crl_under(&forge::name("X0"), NAMED, vec![naming(NAMED)], |tbs| {
            tbs.this_update = tm(NOW - 200 - u64::from(mark));
        });
        store.add_crl(&crl).unwrap();
    }
    let signs = Signs { der, key: signer };
    (pe_of(&authenticode(&signs, &certificates, &[])), store)
}

/// What the file of [`many_crls`] ends with and which certificates the source,
/// which has nothing, was asked about.
fn retrieved(count: u16, revoked: bool) -> (VerificationError, Vec<u8>) {
    let (file, store) = many_crls(count, revoked);
    let mut source = Source {
        answers: &[],
        asked: vec![],
    };
    let options = opts(Some(&store), true);
    let failure = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &Budget::default(),
    )
    .unwrap_err();
    (failure, source.asked)
}

/// LIMIT-012: a revocation the first verification found gives way to the
/// count, which the next one reaches as it reads the CRLs of other keys, as it
/// does to the limit of LIMIT-011: neither is the count of reports. Both reject.
#[test]
fn the_count_of_crl_signature_checks_is_the_result_over_a_revocation() {
    // Nine pairs for each CRL of `X0`, and the root's.
    let (failure, _) = retrieved(113, true);
    assert_eq!(failure.code, ErrorCode::CertificateRevoked);
    let (failure, _) = retrieved(114, true);
    assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(failure.details()["resource"], "crl_signature_checks");
}

/// LIMIT-012: once the count ended the run retrieval goes to no certificate.
/// One pair short of it the signer's status is not known, and retrieval does:
/// the store is past the 64 CRLs that leave room for an answer (LIMIT-002), so
/// its report says the signer's turn came and the source gets no request.
#[test]
fn a_search_past_its_crl_signature_checks_asks_about_nothing() {
    // With no other key's CRL read yet, a pair for each CRL.
    for (count, turns) in [(1_023, 1), (1_024, 0)] {
        let (failure, asked) = retrieved(count, false);
        assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(failure.details()["resource"], "crl_signature_checks");
        let failures = failure.details()["crl_retrieval"]["failures"].as_array();
        assert_eq!(failures.map_or(0, Vec::len), turns);
        assert!(asked.is_empty());
    }
}

/// A certificate on a path that another certificate's revocation ends is not
/// asked about, as no CRL could make that path verify.
#[test]
fn a_signer_below_a_revoked_issuer_is_not_asked_about() {
    let revoked = Err(ErrorCode::CertificateRevoked);
    let below = (Whole, AnotherBelowRevoked);
    for policy in [All, Any] {
        assert_eq!(verify(policy, &[below], &[]), (revoked, vec![]));
        assert_eq!(
            verify(policy, &[below, (Broken, Own)], &[]),
            (revoked, vec![])
        );
    }
    assert_eq!(
        verify(Any, &[below, (Whole, Another)], &[]),
        (Ok(()), vec![1])
    );
}

/// CRL-061: another key's CRL clears no certificate where the source returned
/// a body of the issuer's own that does not load, expired or not, as it clears
/// none that such a CRL lists where it loads.
#[test]
fn a_body_of_the_issuers_own_that_does_not_load_keeps_another_key_from_clearing() {
    struct Fixed(Vec<u8>);
    impl CrlSource for Fixed {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.0.clone())))
        }
    }
    let (signer, issuer, other) = keys(0);
    let file = pe_of(&signature(0, Whole, &[]));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    store.add_crl(&crl("R", ROOT, None)).unwrap();
    store.add_crl(&crl("X0", other, None)).unwrap();
    for (until, loads) in [
        (NOW + 500, ErrorCode::CertificateRevoked),
        (NOW - 5, ErrorCode::CrlExpired),
    ] {
        let mut body = crl_under(&forge::name("X0"), issuer, vec![naming(issuer)], |tbs| {
            tbs.this_update = tm(NOW - 500);
            tbs.next_update = Some(tm(until));
            tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(signer)),
                revocation_date: tm(NOW - 600),
                crl_entry_extensions: None,
            }]);
        });
        for code in [loads, ErrorCode::RevocationUnknown] {
            let options = opts(Some(&store), true);
            let mut source = Fixed(body.clone());
            let result = retrieve(
                &file,
                crate::format::detect(&file, None),
                &options,
                &mut source,
                &Budget::default(),
            );
            assert_eq!(result.map(|_| ()).map_err(|e| e.code), Err(code));
            // An octet after the CRL keeps it from loading.
            body.push(0);
        }
    }
}

/// Such a body, returned for one signer, does not keep the source from being
/// asked about another signer of that issuer, whose own CRL then clears it.
#[test]
fn a_body_that_does_not_load_keeps_no_other_signer_from_being_asked_about() {
    struct Answers(Vec<u8>, usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            let body = if self.1 == 1 {
                self.0.clone()
            } else {
                own(0, false)
            };
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(body)))
        }
    }
    let (_, issuer, other) = keys(0);
    let nested = signature_below(0, 1, Whole, &[]);
    let file = pe_of(&signature(0, Whole, &[nested]));
    let mut refused = crl_under(&forge::name("X0"), issuer, vec![naming(issuer)], |tbs| {
        tbs.this_update = tm(NOW - 500);
        tbs.next_update = Some(tm(NOW - 5));
    });
    refused.push(0);
    // One that names no key, by none of the issuer's.
    let forged = crl_under(&forge::name("X0"), 200, vec![], |_| {});
    for beside in [None, Some(forged)] {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl("R", ROOT, None)).unwrap();
        store.add_crl(&crl("X0", other, None)).unwrap();
        if let Some(beside) = beside {
            store.add_crl(&beside).unwrap();
        }
        let options = VerifyOptions {
            signatures: Any,
            ..opts(Some(&store), true)
        };
        let mut source = Answers(refused.clone(), 0);
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &Budget::default(),
        );
        assert_eq!(result.map(|_| ()).map_err(|error| error.code), Ok(()));
        assert_eq!(source.1, 2);
    }
}

/// CRL-034: a point that an answer by certificate left unused is reported for
/// a certificate that only another signature's failure in the result names.
#[test]
fn an_unused_point_of_another_signatures_signer_is_reported() {
    /// Answers with an expired CRL of the issuer's own that lists the signer.
    struct Expired;
    impl CrlSource for Expired {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let (signer, issuer, _) = keys(1);
            let crl = crl_under(&forge::name("X1"), issuer, vec![naming(issuer)], |tbs| {
                tbs.this_update = tm(NOW - 900);
                tbs.next_update = Some(tm(NOW - 500));
                tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(signer)),
                    revocation_date: tm(NOW - 950),
                    crl_entry_extensions: None,
                }]);
            });
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(crl)))
        }
    }
    let file = pe_of(&signature(0, Whole, &[signature(1, Pointed, &[])]));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for crl in [
        crl("R", ROOT, None),
        own(0, true),
        crl("X1", keys(1).2, None),
    ] {
        store.add_crl(&crl).unwrap();
    }
    let options = VerifyOptions {
        signatures: Any,
        ..opts(Some(&store), true)
    };
    let budget = Budget::default();
    let error = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut Expired,
        &budget,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    let failures = error.details()["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    let points: Vec<_> = failures.iter().map(|f| f["url"].as_str()).collect();
    assert_eq!(points, [Some("http://crl.invalid/a.crl")]);
}

/// The directoryName `CN=Acme_CA`, a value of the string type `tag`.
fn acme(tag: u8) -> Vec<u8> {
    let attribute = seq(&[vec![6, 3, 0x55, 4, 3], tlv(tag, b"Acme_CA")]);
    tlv(0xa4, &seq(&[tlv(0x31, &attribute)]))
}

/// A cRLDistributionPoints of one point of some reasons, `Acme_CA` as the
/// string type `tag`.
fn some_reasons(tag: u8) -> Vec<u8> {
    let point = seq(&[tlv(0xa0, &tlv(0xa0, &acme(tag))), tlv(0x81, &[6, 0x40])]);
    forge::extension(&[0x55, 0x1d, 31], false, &seq(&[point]))
}

/// The partition of `issuer` for `Acme_CA`, a UTF8String, and for `issuer`
/// itself, older than any CRL here, which lists `listed`. It decides for a
/// certificate below `issuer` but, as OpenSSL compares names, for none whose
/// point is [`some_reasons`] of a PrintableString.
fn partition_of(issuer: &str, key: u8, listed: Option<u8>) -> Vec<u8> {
    let names = [acme(0x0c), tlv(0xa4, &forge::name(issuer))].concat();
    let scope = crate::x509_model::Extension {
        extn_id: "2.5.29.28".parse().unwrap(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0xa0, &tlv(0xa0, &names))])).unwrap(),
    };
    crl_under(&forge::name(issuer), key, vec![naming(key), scope], |tbs| {
        tbs.this_update = tm(NOW - 5000);
        tbs.revoked_certificates = listed.map(|serial| {
            vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                revocation_date: tm(NOW - 6000),
                crl_entry_extensions: None,
            }]
        });
    })
}

/// [`partition_of`] `X0`.
fn partition(listed: Option<u8>) -> Vec<u8> {
    partition_of("X0", keys(0).1, listed)
}

/// What a file gives without a source and with one, and which signers that one
/// was asked about.
type Both = (Result<(), ErrorCode>, Result<(), ErrorCode>, Vec<u8>);

fn beside_a_source(file: &[u8], crls: &[Vec<u8>]) -> Both {
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for crl in [&[crl("R", ROOT, None)], crls].concat() {
        store.add_crl(&crl).unwrap();
    }
    let mut source = Source {
        answers: &[(0, Ok(false)), (1, Ok(false))],
        asked: vec![],
    };
    let options = VerifyOptions::trusted(&store, NOW);
    let code = |error: crate::VerificationError| error.code;
    let alone = super::verify(file, &options)
        .map(|_| ())
        .map_err(|error| error.error().code);
    let with = retrieve(
        file,
        crate::format::detect(file, None),
        &options,
        &mut source,
        &Budget::default(),
    );
    (alone, with.map(|_| ()).map_err(code), source.asked)
}

/// CRL-010, CRL-041: what OpenSSL's reading alone finds unknown asks a source
/// nothing. The answer would decide for the next signature too, which rssig's
/// own reading rejects without asking, and the file would verify. That
/// rejection stays the result.
#[test]
fn what_openssls_reading_alone_leaves_unknown_asks_no_source() {
    let nested = signature_below(0, 1, Whole, &[]);
    let (_, revoked, asked) = beside_a_source(&pe_of(&nested), &[partition(Some(11))]);
    assert_eq!(revoked, Err(ErrorCode::CertificateRevoked));
    assert!(asked.is_empty());
    // The answer clears that signature, were it asked for.
    let newer = [partition(Some(11)), own(0, false)];
    assert_eq!(beside_a_source(&pe_of(&nested), &newer).0, Ok(()));
    for (nested, code) in [
        (&[][..], ErrorCode::RevocationUnknown),
        (&[nested], ErrorCode::CertificateRevoked),
    ] {
        let file = pe_of(&signature(0, PointedAlike, nested));
        let (alone, with, asked) = beside_a_source(&file, &[partition(Some(11))]);
        assert_eq!((alone, with), (Err(code), Err(code)));
        assert!(asked.is_empty());
    }
}

/// Answers every request with one CRL, and counts them.
struct Always(Vec<u8>, usize);

impl CrlSource for Always {
    fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        self.1 += 1;
        Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.0.clone())))
    }
}

/// What `file` gives with a source that always answers `answer`, and how often
/// it was asked.
fn answered(
    file: &[u8],
    policy: SignaturePolicy,
    crls: &[Vec<u8>],
    answer: Vec<u8>,
) -> (Result<(), ErrorCode>, usize) {
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for crl in crls {
        store.add_crl(crl).unwrap();
    }
    let options = VerifyOptions {
        signatures: policy,
        ..VerifyOptions::trusted(&store, NOW)
    };
    let mut source = Always(answer, 0);
    let result = retrieve(
        file,
        crate::format::detect(file, None),
        &options,
        &mut source,
        &Budget::default(),
    );
    (result.map(|_| ()).map_err(|error| error.code), source.1)
}

/// `cert` with the serial number `serial`, encoded.
fn numbered(mut cert: Cert, serial: u8) -> Vec<u8> {
    cert.serial = tlv(2, &[serial]);
    cert.der()
}

/// CRL-010: nor does an RDP signer's next usage, tried where OpenSSL's reading
/// alone fails the first, ask for what would clear the next signer. Nor where
/// a CRL signer's search met the depth limit (LIMIT-011), which fails a file
/// that verifies without that signer's CRL.
#[test]
fn an_rdp_usage_after_openssls_reading_failed_one_asks_no_source() {
    let usages: [&[u8]; 2] = [forge::CODE_SIGNING, forge::SERVER_AUTH];
    // One key's two certificates, each for one usage.
    let issuer = |usage: &[u8], point: u8, serial: u8| {
        let ca = Cert::ca("X0", 60, "R", ROOT).with(forge::eku(&[usage]));
        numbered(ca.with(some_reasons(point)), serial)
    };
    let signer = |name: &str, key: u8, issuer_key: u8| {
        let mut leaf = Cert::leaf("signer", key, name, issuer_key);
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&usages);
        numbered(leaf, key)
    };
    let (first, second) = (signer("X0", 10, 60), signer("X1", 11, 62));
    // Another key of the root's name, whose issuer is expired on one path and
    // one issuer too deep on the other.
    let mut deep = vec![
        numbered(Cert::ca("R", 70, "P0", 80), 70),
        numbered(
            Cert {
                validity: forge::validity(NOW - 200, NOW - 100),
                ..Cert::ca("P0", 80, "R", ROOT)
            },
            71,
        ),
    ];
    deep.extend((0..7u8).map(|n| {
        let above = match n {
            6 => Cert::ca("P6", 86, "R", ROOT),
            _ => Cert::ca(&format!("P{n}"), 80 + n, &format!("P{}", n + 1), 81 + n),
        };
        numbered(above, 80 + n)
    }));
    let certificates = [
        first.clone(),
        issuer(usages[0], 0x13, 60),
        issuer(usages[1], 0x0c, 61),
        numbered(Cert::ca("X1", 62, "R", ROOT), 62),
        second.clone(),
    ]
    .concat();
    let signed = |by: &[(&Vec<u8>, u8)], beside: &[Vec<u8>]| {
        let infos = by.iter().map(|(der, key)| {
            let sign = |bytes: &[u8]| {
                let signature: Signature = forge::key(*key).sign(bytes);
                signature.to_der().as_bytes().to_vec()
            };
            let cert = crate::oid::certificate_from_der(der).unwrap();
            rdp_fixtures::signer(&cert, crypto::Hash::Sha256, false, sign, false)
        });
        let cms = signed_data_parts(
            &[sha256_alg()],
            seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 7, 1])]),
            [&certificates[..], &beside.concat()].concat(),
            infos.collect::<Vec<_>>().concat(),
        );
        rdp_fixtures::frame(&cms).into_bytes()
    };
    let crls = [
        partition_of("R", ROOT, Some(62)),
        crl("X0", 60, None),
        crl("X1", 62, None),
    ];
    let said = |by: &[(&Vec<u8>, u8)], crls: &[Vec<u8>]| {
        answered(&signed(by, &[]), All, crls, crl("R", ROOT, None))
    };
    let (revoked, unknown) = (
        Err(ErrorCode::CertificateRevoked),
        Err(ErrorCode::RevocationUnknown),
    );
    assert_eq!(said(&[(&second, 11)], &crls), (revoked, 0));
    assert_eq!(said(&[(&first, 10)], &crls), (unknown, 0));
    assert_eq!(said(&[(&first, 10), (&second, 11)], &crls), (revoked, 0));
    // The answer clears both, were it asked for.
    let newer = [&crls[..], &[crl("R", ROOT, None)]].concat();
    assert_eq!(said(&[(&first, 10), (&second, 11)], &newer), (Ok(()), 0));
    let listing = |serial: u8| {
        crl_under(&forge::name("R"), 70, vec![naming(70)], |tbs| {
            tbs.this_update = tm(NOW - 5);
            tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                revocation_date: tm(NOW - 100),
                crl_entry_extensions: None,
            }]);
        })
    };
    let said = |by: (&Vec<u8>, u8), crls: &[Vec<u8>]| {
        let file = signed(&[by], &deep);
        answered(&file, All, crls, crl("R", ROOT, None))
    };
    let first_listed = [&crls[..], &[listing(60)]].concat();
    assert_eq!(said((&first, 10), &first_listed), (unknown, 0));
    let second_listed = [&newer[..], &[listing(62)]].concat();
    let too_deep = Err(ErrorCode::CertificateChainInvalid);
    assert_eq!(said((&second, 11), &newer), (Ok(()), 0));
    assert_eq!(said((&second, 11), &second_listed), (too_deep, 0));
    // Nor does the entry point of its own let the first verify.
    let mut store = TrustStore::default();
    let root = Cert::ca("R", ROOT, "R", ROOT).der();
    store.add_roots(&root).unwrap();
    for crl in &crls {
        store.add_crl(crl).unwrap();
    }
    let options = VerifyOptions::trusted(&store, NOW);
    let alone = crate::verify::verify_rdp(&signed(&[(&first, 10)], &[]), &options);
    assert_eq!(
        alone.unwrap_err().error().code,
        ErrorCode::RevocationUnknown
    );
}

/// CRL-010: nor, under `any`, does the signature tried after one that reading
/// failed, whose answer would clear a certificate of the package.
#[test]
fn a_signature_after_openssls_reading_failed_one_asks_no_source() {
    const PUBLISHER: &str = "rssig test publisher";
    let id = |der: &[u8], key: u8| Identity {
        key: forge::key(key),
        cert: ::der::Decode::from_der(der).unwrap(),
        root_key: identity().root_key.clone(),
        root: identity().root.clone(),
    };
    let first = numbered(
        Cert::leaf(PUBLISHER, 10, "X1", 61).with(some_reasons(0x13)),
        10,
    );
    // Only a CRL of its issuer's other key clears it, so it waits.
    let nested = numbered(
        Cert::leaf(PUBLISHER, 11, "X0", 60).with(some_reasons(0x0c)),
        11,
    );
    let mut tsa = Cert::leaf("tsa", 12, "X0", 60);
    tsa.extensions.as_mut().unwrap()[0] = forge::eku(&[&[43, 6, 1, 5, 5, 7, 3, 8]]);
    let tsa = numbered(tsa, 12);
    let held = [
        first.clone(),
        numbered(Cert::ca("X1", 61, "R", ROOT), 61),
        nested.clone(),
        numbered(Cert::ca("X0", 60, "R", ROOT), 60),
        numbered(Cert::ca("X0", 110, "R", ROOT), 110),
        tsa.clone(),
    ];
    let signed = |der: &[u8], key: u8, content: Vec<u8>, unsigned: Vec<Vec<u8>>| {
        failure_certificates::signed_over(&id(der, key), content, &held, unsigned)
    };
    let stamped = |content: Vec<u8>| {
        let body = der::one(&content, 0x30).unwrap().body.to_vec();
        let info = signer_info(&id(&nested, 11), &body, Some(cms::INDIRECT), vec![], vec![]);
        let signature = der::one(&info, 0x30).unwrap().children().unwrap()[5].body;
        let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW - 10));
        let counter = signer_info(&id(&tsa, 12), signature, None, vec![time], vec![]);
        signed(&nested, 11, content, vec![attr(cms::COUNTERSIGN, counter)])
    };
    let outer = |content: Vec<u8>| {
        let inner = signed(&nested, 11, content.clone(), vec![]);
        signed(&first, 10, content, vec![attr(cms::NESTED, inner)])
    };
    let parts = appx_fixtures::parts("", crypto::Hash::Sha256);
    let package = bundle_report_figures::finish(parts, false, &stamped).0;
    let bundle = bundle_report_figures::bundle_of(&package, 1, &outer).0;
    let crls = [
        crl("R", ROOT, None),
        partition_of("X1", 61, None),
        partition(Some(12)),
        crl("X0", 110, None),
    ];
    let said = |file: &[u8], crls: &[Vec<u8>]| answered(file, Any, crls, crl("X0", 60, None));
    let revoked = Err(ErrorCode::CertificateRevoked);
    assert_eq!(said(&package, &crls), (revoked, 0));
    let (result, asked) = said(&bundle, &crls);
    assert!(result.is_err());
    assert_eq!(asked, 0);
    // The answer clears the package, were it asked for.
    let newer = [&crls[..], &[crl("X0", 60, None)]].concat();
    assert_eq!(said(&package, &newer), (Ok(()), 0));
}

/// CRL-007, CRL-010: a CRL of the issuer's other key that decides only as
/// OpenSSL compares names waits for no source, which is asked nothing then.
#[test]
fn a_crl_of_another_key_that_openssls_reading_needs_waits_for_no_source() {
    let file = pe_of(&signature(0, PointedAlike, &[]));
    let another = crl("X0", keys(0).2, None);
    let (alone, with, asked) = beside_a_source(&file, &[partition(None), another]);
    assert_eq!((alone, with, asked), (Ok(()), Ok(()), vec![]));
}

/// CRL-010: a file the first verification rejects for a limit is not judged
/// last, under `any` either: a TSA only OpenSSL's reading rejects does not end
/// the primary's own check before that limit, which no nested signature clears.
#[test]
fn a_tsa_openssls_reading_alone_rejects_hides_no_limit() {
    const NAMED: u8 = 99;
    let id = |der: &[u8], key: u8| Identity {
        key: forge::key(key),
        cert: ::der::Decode::from_der(der).unwrap(),
        root_key: identity().root_key.clone(),
        root: identity().root.clone(),
    };
    let signer = numbered(Cert::leaf("signer", 10, "X1", 61), 10);
    let below = numbered(Cert::leaf("signer", 11, "X0", 60), 11);
    let mut tsa = Cert::leaf("tsa", 12, "X0", 60).with(some_reasons(0x13));
    tsa.extensions.as_mut().unwrap()[0] = forge::eku(&[&[43, 6, 1, 5, 5, 7, 3, 8]]);
    let tsa = numbered(tsa, 12);
    let issuer = numbered(Cert::ca("X0", 60, "R", ROOT), 60);
    // One more certificate of `X1` that may have signed the listing than a
    // search tries (LIMIT-011).
    let others = (50..59).map(|key| {
        let mut cert = Cert::ca("X1", key, "R", ROOT);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        numbered(cert, key)
    });
    let mut held = vec![signer.clone(), tsa.clone(), issuer.clone()];
    held.push(numbered(Cert::ca("X1", 61, "R", ROOT), 61));
    held.extend(others);
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let over = |by: &Identity, held: &[Vec<u8>], unsigned| {
        failure_certificates::signed_over(by, content.clone(), held, unsigned)
    };
    let nested = over(&id(&below, 11), &[below.clone(), issuer], vec![]);
    let body = der::one(&content, 0x30).unwrap().body.to_vec();
    let info = signer_info(&id(&signer, 10), &body, Some(cms::INDIRECT), vec![], vec![]);
    let signature = der::one(&info, 0x30).unwrap().children().unwrap()[5].body;
    let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW - 10));
    let counter = signer_info(&id(&tsa, 12), signature, None, vec![time], vec![]);
    let unsigned = vec![attr(cms::COUNTERSIGN, counter), attr(cms::NESTED, nested)];
    let file = attach(base, &over(&id(&signer, 10), &held, unsigned), true);
    let listing = crl_under(&forge::name("X1"), 58, vec![naming(NAMED)], |tbs| {
        tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(10u8)),
            revocation_date: tm(NOW - 100),
            crl_entry_extensions: None,
        }]);
    });
    let clean = [crl("R", ROOT, None), partition(None), crl("X1", 61, None)];
    let limited = [&clean[..], &[listing]].concat();
    for policy in [All, Any] {
        let said = |crls: &[Vec<u8>]| {
            let mut store = TrustStore::default();
            let root = Cert::ca("R", ROOT, "R", ROOT).der();
            store.add_roots(&root).unwrap();
            for crl in crls {
                store.add_crl(crl).unwrap();
            }
            let options = VerifyOptions {
                signatures: policy,
                ..VerifyOptions::trusted(&store, NOW)
            };
            let result = super::verify(&file, &options);
            result.map(|_| ()).map_err(|error| error.error().code)
        };
        // Without the listing the last verification is what rejects the TSA.
        let expected = match policy {
            Any => Ok(()),
            _ => Err(ErrorCode::RevocationUnknown),
        };
        assert_eq!(said(&clean), expected);
        assert_eq!(said(&limited), Err(ErrorCode::ResourceLimitExceeded));
    }
}

/// CRL-010: nor is a file that a limit rejects verified again with the CRLs of
/// other keys, once the source gave up, because OpenSSL's reading alone rejects
/// the path of a signature before it: those give both signatures another path.
#[test]
fn a_limit_after_the_source_gave_up_is_the_result() {
    const NAMED: u8 = 99;
    const URL: &str = "http://crl.invalid/a.crl";
    struct Once(Vec<u8>, usize);
    impl CrlSource for Once {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            match self.1 {
                1 => {
                    let answer = SourcedCrl::new(self.0.clone()).with_url(URL);
                    Ok(CrlResponse::new().with_crl(answer))
                }
                _ => Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "stop")),
            }
        }
    }
    let point = tlv(0xa0, &tlv(0xa0, &tlv(0x86, URL.as_bytes())));
    let points = forge::extension(&[0x55, 0x1d, 31], false, &seq(&[seq(&[point])]));
    let first = numbered(Cert::leaf("signer", 10, "X0", 60).with(points), 10);
    let second = numbered(Cert::leaf("signer", 11, "X1", 61), 11);
    // Each signer's first path is below `P`, whose CRL its other key signed.
    let shared = [70, 71].map(|key| numbered(Cert::ca("P", key, "R", ROOT), key));
    let held = [
        vec![
            first.clone(),
            numbered(Cert::ca("X0", 60, "P", 70), 20),
            numbered(Cert::ca("X0", 60, "R", ROOT).with(some_reasons(0x13)), 21),
        ],
        shared.to_vec(),
    ]
    .concat();
    let mut below = vec![
        second.clone(),
        numbered(Cert::ca("X1", 61, "P", 70), 30),
        numbered(Cert::ca("X1", 61, "Y", 40), 31),
    ];
    below.extend(shared);
    below.push(numbered(Cert::ca("Y", 40, "R", ROOT), 40));
    // More that may have signed the listing than a search tries (LIMIT-011).
    below.extend((50..59).map(|key| {
        let mut cert = Cert::ca("Y", key, "R", ROOT);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        numbered(cert, key)
    }));
    let listing = crl_under(&forge::name("Y"), 58, vec![naming(NAMED)], |tbs| {
        tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::from(31u8)),
            revocation_date: tm(NOW - 100),
            crl_entry_extensions: None,
        }]);
    });
    let nested = authenticode(
        &Signs {
            der: second,
            key: 11,
        },
        &below,
        &[],
    );
    let file = pe_of(&authenticode(
        &Signs {
            der: first,
            key: 10,
        },
        &held,
        &[nested],
    ));
    let mut store = TrustStore::default();
    let root = Cert::ca("R", ROOT, "R", ROOT).der();
    store.add_roots(&root).unwrap();
    for crl in [
        partition_of("R", ROOT, None),
        crl("P", 71, None),
        crl("X1", 61, None),
        crl("Y", 40, None),
        listing,
    ] {
        store.add_crl(&crl).unwrap();
    }
    let mut source = Once(crl("X0", 60, None), 0);
    let options = VerifyOptions::trusted(&store, NOW);
    let result = retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &Budget::default(),
    );
    let code = result.map(|_| ()).map_err(|error| error.code);
    assert_eq!(code, Err(ErrorCode::ResourceLimitExceeded));
    assert_eq!(source.1, 2);
}

/// CRL-007, CRL-010: a signature that only a CRL of another key clears, for
/// which no source was asked as another signature verified the file, verifies in
/// the last verification no more than in the first, under `any` too.
#[test]
fn a_signature_left_waiting_does_not_verify_in_the_last_verification() {
    let nested = signature(1, Whole, &[]);
    let file = pe_of(&signature(0, PointedAlike, &[nested]));
    let crls = [
        crl("R", ROOT, None),
        partition(None),
        crl("X1", keys(1).2, None),
    ];
    let mut store = TrustStore::default();
    let root = Cert::ca("R", ROOT, "R", ROOT).der();
    store.add_roots(&root).unwrap();
    for crl in &crls {
        store.add_crl(crl).unwrap();
    }
    let options = VerifyOptions {
        signatures: Any,
        ..VerifyOptions::trusted(&store, NOW)
    };
    // Without a source none waits.
    super::verify(&file, &options).unwrap();
    let answer = crl("R", ROOT, None);
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(answered(&file, Any, &crls, answer), (unknown, 0));
}

/// CRL-047: a status that only the last verification finds unknown is
/// `crl_fetch_aborted` too where the source stopped at that certificate, or
/// before it was asked about; and stays unknown where the source had nothing.
#[test]
fn an_abort_is_told_of_what_the_last_verification_finds_missing() {
    use crate::retrieval::CrlSourceErrorKind::Abort;
    let nested = signature(1, PointedAlike, &[]);
    let file = pe_of(&signature(0, Whole, &[nested]));
    let said = |held: &[Vec<u8>], answers: &[(u8, Result<bool, _>)]| {
        let mut store = TrustStore::default();
        let root = Cert::ca("R", ROOT, "R", ROOT).der();
        store.add_roots(&root).unwrap();
        for crl in held.iter().chain([&crl("R", ROOT, None)]) {
            store.add_crl(crl).unwrap();
        }
        let options = VerifyOptions::trusted(&store, NOW);
        let mut source = Source {
            answers,
            asked: vec![],
        };
        let budget = Budget::default();
        let error = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &budget,
        )
        .unwrap_err();
        assert!(budget.trust.reads_otherwise());
        (error.code, source.asked)
    };
    let own = || crl("X0", keys(0).2, None);
    let another = || partition_of("X1", keys(1).2, None);
    let aborted = ErrorCode::CrlFetchAborted;
    let answers = [(0, Ok(false))];
    let unknown = (ErrorCode::RevocationUnknown, vec![0, 1]);
    assert_eq!(said(&[another()], &answers), unknown);
    // At the second signer, and at the first, so that no turn came for it.
    let answers = [(0, Ok(false)), (1, Err(Abort))];
    assert_eq!(said(&[another()], &answers), (aborted, vec![0, 1]));
    let answers = [(0, Err(Abort))];
    assert_eq!(said(&[own(), another()], &answers), (aborted, vec![0]));
}

/// CRL-T166: a status a body that did not load makes unknown ends the
/// retrieval as one that lacks a CRL does, once the source was asked about it:
/// it is not asked about the next signature, whose newer CRL of the same issuer
/// would supersede the body. Under `any` too.
#[test]
fn a_body_that_did_not_load_has_no_source_asked_about_the_next_signature() {
    struct Answers(Vec<Vec<Vec<u8>>>, usize);
    impl CrlSource for Answers {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let answer = self.0.get(self.1).cloned().unwrap_or_default();
            self.1 += 1;
            let bodies = answer.into_iter().map(SourcedCrl::new);
            Ok(bodies.fold(CrlResponse::new(), CrlResponse::with_crl))
        }
    }
    let nested = signature_below(0, 1, Whole, &[]);
    let file = pe_of(&signature(0, Pointed, &[nested]));
    let (_, issuer, _) = keys(0);
    let dated = |when: u64, extra: Vec<crate::x509_model::Extension>| {
        let extensions = [vec![naming(issuer)], extra].concat();
        crl_under(&forge::name("X0"), issuer, extensions, |tbs| {
            tbs.this_update = tm(when);
        })
    };
    // Of the first signer's point alone.
    let uri = tlv(0x86, b"http://crl.invalid/a.crl");
    let value = seq(&[tlv(0xa0, &tlv(0xa0, &uri))]);
    let partition = dated(
        NOW - 50,
        vec![crate::x509_model::Extension {
            extn_id: "2.5.29.28".parse().unwrap(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        }],
    );
    // The outer length in one octet more than DER gives it.
    let body = {
        let crl = dated(NOW - 40, vec![]);
        let held = der::one(&crl, 0x30).unwrap().body;
        let length = u32::try_from(held.len()).unwrap().to_be_bytes();
        [&[0x30, 0x84][..], &length, held].concat()
    };
    let newer = dated(NOW - 30, vec![]);
    let said = |signatures, first: &[&Vec<u8>]| {
        let mut store = TrustStore::default();
        let root = Cert::ca("R", ROOT, "R", ROOT).der();
        store.add_roots(&root).unwrap();
        store.add_crl(&crl("R", ROOT, None)).unwrap();
        let options = VerifyOptions {
            signatures,
            ..VerifyOptions::trusted(&store, NOW)
        };
        let first = first.iter().map(|&body| body.clone()).collect();
        let mut source = Answers(vec![first, vec![newer.clone()]], 0);
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &Budget::default(),
        );
        (result.map(|_| ()).map_err(|error| error.code), source.1)
    };
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(said(All, &[&partition]), (Ok(()), 2));
    assert_eq!(said(All, &[&partition, &body]), (unknown, 1));
    assert_eq!(said(Any, &[&partition]), (Ok(()), 1));
    assert_eq!(said(Any, &[&partition, &body]), (unknown, 1));
}

/// CRL-T166: nor is it asked about the next signature for a path that only such
/// a body turned down, before one that OpenSSL's reading alone fails: both are
/// judged last. The error is that reading's, as without the body.
#[test]
fn a_path_a_body_turned_down_has_no_source_asked_about_the_next_signature() {
    /// Answers the first request alone, and keeps the serial numbers asked.
    struct Once(Vec<Vec<u8>>, Vec<u8>);
    impl CrlSource for Once {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let asked = crate::oid::certificate_from_der(request.certificate).unwrap();
            self.1
                .push(asked.tbs_certificate.serial_number.as_bytes()[0]);
            let bodies = core::mem::take(&mut self.0).into_iter();
            let bodies = bodies.map(SourcedCrl::new);
            Ok(bodies.fold(CrlResponse::new(), CrlResponse::with_crl))
        }
    }
    let first = Cert::leaf("signer", 10, "X0", 60).with(some_reasons(0x13));
    let first = numbered(first, 10);
    // Only a CRL of its issuer's other key clears it, so it waits.
    let next = numbered(Cert::leaf("signer", 11, "X1", 61), 11);
    let signs = |der: &Vec<u8>, key| Signs {
        der: der.clone(),
        key,
    };
    let below_t = [
        next.clone(),
        numbered(Cert::ca("X1", 61, "T", 5), 61),
        numbered(Cert::ca("X1", 111, "T", 5), 111),
    ];
    let nested = authenticode(&signs(&next, 11), &below_t, &[]);
    let paths = [
        first.clone(),
        numbered(Cert::ca("X0", 60, "R", ROOT), 20),
        numbered(Cert::ca("X0", 60, "S", 4), 21),
    ];
    // The outer length in one octet more than DER gives it.
    let body = {
        let crl = crl_under(&forge::name("R"), ROOT, vec![], |tbs| {
            tbs.this_update = tm(NOW - 1);
        });
        let held = der::one(&crl, 0x30).unwrap().body;
        let length = u32::try_from(held.len()).unwrap().to_be_bytes();
        [&[0x30, 0x84][..], &length, held].concat()
    };
    let mut store = TrustStore::default();
    for (name, key) in [("R", ROOT), ("S", 4), ("T", 5)] {
        let root = Cert::ca(name, key, name, key).der();
        store.add_roots(&root).unwrap();
    }
    for crl in [partition(None), crl("T", 5, None), crl("X1", 111, None)] {
        store.add_crl(&crl).unwrap();
    }
    let options = VerifyOptions {
        signatures: Any,
        ..VerifyOptions::trusted(&store, NOW)
    };
    for inner in [&[][..], &[nested]] {
        let file = pe_of(&authenticode(&signs(&first, 10), &paths, inner));
        for with_body in [false, true] {
            let mut bodies = vec![crl("R", ROOT, None), crl("S", 4, None)];
            bodies.extend(with_body.then(|| body.clone()));
            let mut source = Once(bodies, vec![]);
            let format = crate::format::detect(&file, None);
            let result = retrieve(&file, format, &options, &mut source, &Budget::default());
            let error = result.map(|_| ()).unwrap_err();
            assert_eq!(error.code, ErrorCode::RevocationUnknown);
            assert_eq!(source.1, [20]);
            if inner.is_empty() {
                let lacking = &error.details()["certificates_without_crl"];
                assert_eq!(lacking.as_array().unwrap().len(), 1);
            }
        }
    }
}

/// CRL-T166: a timestamp that fails without the body, and is judged before its
/// signature's own signer, spares the file no limit that one meets in the
/// verification made last (LIMIT-011), which a nested signature does not clear.
#[test]
fn a_timestamp_judged_without_a_body_spares_no_limit() {
    /// Answers every request with the same bodies.
    struct Same(Vec<Vec<u8>>);
    impl CrlSource for Same {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let bodies = self.0.iter().cloned().map(SourcedCrl::new);
            Ok(bodies.fold(CrlResponse::new(), CrlResponse::with_crl))
        }
    }
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    let acme = |tag: u8| {
        let attribute = seq(&[vec![6, 3, 0x55, 4, 3], tlv(tag, b"Acme_CA")]);
        seq(&[tlv(0x31, &attribute)])
    };
    const NAMED: u8 = 99;
    let id = |der: &[u8], key: u8| Identity {
        key: forge::key(key),
        cert: ::der::Decode::from_der(der).unwrap(),
        root_key: identity().root_key.clone(),
        root: identity().root.clone(),
    };
    let signer = Cert {
        issuer: acme(UTF8),
        ..Cert::leaf("signer", 10, "X", 60)
    };
    let signer = numbered(signer, 10);
    let mut tsa = Cert::leaf("tsa", 30, "TCA", 70);
    tsa.extensions.as_mut().unwrap()[0] = forge::eku(&[&[43, 6, 1, 5, 5, 7, 3, 8]]);
    let tsa = numbered(tsa, 30);
    let issuer = |key: u8| Cert {
        subject: acme(UTF8),
        ..Cert::ca("X", key, "T", 5)
    };
    let mut held = vec![
        signer.clone(),
        numbered(issuer(60), 60),
        tsa.clone(),
        numbered(Cert::ca("TCA", 70, "R", ROOT), 71),
        numbered(Cert::ca("TCA", 70, "S", 4), 72),
    ];
    // One more that may have signed the listing than a search tries.
    held.extend((100..109).map(|key| {
        let mut other = issuer(key);
        other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        numbered(other, key)
    }));
    let good = numbered(Cert::leaf("signer", 11, "X1", 61), 11);
    let below = [good.clone(), numbered(Cert::ca("X1", 61, "T", 5), 61)];
    let nested = authenticode(&Signs { der: good, key: 11 }, &below, &[]);
    let content = image_content(&base_pe(true), true, None);
    let signed = |inner: bool| {
        let octets = der::one(&content, 0x30).unwrap().body.to_vec();
        let info = signer_info(
            &id(&signer, 10),
            &octets,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        let signature = der::one(&info, 0x30).unwrap().children().unwrap()[5].body;
        let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
        let counter = signer_info(&id(&tsa, 30), signature, None, vec![time], vec![]);
        let mut unsigned = vec![attr(cms::COUNTERSIGN, counter)];
        unsigned.extend(inner.then(|| attr(cms::NESTED, nested.clone())));
        pe_of(&failure_certificates::signed_over(
            &id(&signer, 10),
            content.clone(),
            &held,
            unsigned,
        ))
    };
    // The outer length in one octet more than DER gives it.
    let body = {
        let crl = crl_under(&forge::name("R"), ROOT, vec![], |tbs| {
            tbs.this_update = tm(NOW - 1);
        });
        let held = der::one(&crl, 0x30).unwrap().body;
        let length = u32::try_from(held.len()).unwrap().to_be_bytes();
        [&[0x30, 0x84][..], &length, held].concat()
    };
    let said = |file: &[u8], limit: bool, body: Option<&Vec<u8>>| {
        let mut store = TrustStore::default();
        for (name, key) in [("R", ROOT), ("S", 4), ("T", 5)] {
            let root = Cert::ca(name, key, name, key).der();
            store.add_roots(&root).unwrap();
        }
        let own = crl_under(&acme(UTF8), 60, vec![naming(60)], |_| {});
        let listing = crl_under(&acme(PRINTABLE), NAMED, vec![naming(NAMED)], |tbs| {
            tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(SerialNumber::from(10u8)),
                revocation_date: tm(NOW - 100),
                crl_entry_extensions: None,
            }]);
        });
        let mut crls = vec![crl("T", 5, None), crl("TCA", 70, None), own];
        crls.extend(limit.then_some(listing));
        for crl in crls {
            store.add_crl(&crl).unwrap();
        }
        let options = VerifyOptions {
            signatures: Any,
            ..VerifyOptions::trusted(&store, NOW)
        };
        let mut bodies = vec![crl("R", ROOT, None), crl("S", 4, None), crl("X1", 61, None)];
        bodies.extend(body.cloned());
        let format = crate::format::detect(file, None);
        let result = retrieve(
            file,
            format,
            &options,
            &mut Same(bodies),
            &Budget::default(),
        );
        result.map(|_| ()).map_err(|error| error.code)
    };
    let (alone, beside) = (signed(false), signed(true));
    let limited = Err(ErrorCode::ResourceLimitExceeded);
    for file in [&alone, &beside] {
        assert_eq!(said(file, false, None), Ok(()));
        assert_eq!(said(file, true, None), limited);
        assert_eq!(said(file, true, Some(&body)), limited);
    }
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(said(&alone, false, Some(&body)), unknown);
    assert_eq!(said(&beside, false, Some(&body)), Ok(()));
}

/// CRL-T166: a body that did not load on a CRL signer's own path sends that
/// signer's search on, here to the depth limit (LIMIT-011), which refuses the
/// file whichever path is found: the signer is asked about on a first path that
/// is revoked, and the limit stays.
#[test]
fn a_limit_met_for_a_body_that_did_not_load_still_refuses_the_file() {
    struct Answers(Vec<u8>, Vec<Vec<u8>>, usize, Vec<Vec<u8>>);
    impl CrlSource for Answers {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.2 += 1;
            let bodies = if request.certificate == &self.0[..] {
                self.1.clone()
            } else {
                self.3.clone()
            };
            Ok(bodies
                .into_iter()
                .map(SourcedCrl::new)
                .fold(CrlResponse::new(), CrlResponse::with_crl))
        }
    }
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert.der()
    };
    let leaf = numbered(Cert::leaf("signer", 1, "X", 2), 9);
    let first = numbered(Cert::ca("X", 2, "R", 3), 11);
    let mut certs = vec![
        leaf.clone(),
        first.clone(),
        numbered(Cert::ca("X", 2, "S", 4), 12),
        numbered(Cert::ca("X", 7, "S", 4), 15),
        numbered(Cert::ca("X", 7, "R", 3), 13),
        numbered(Cert::ca("R", 3, "D1", 11), 20),
    ];
    for n in 1..=7u8 {
        let above = if n == 7 {
            ("R".into(), 3)
        } else {
            (format!("D{}", n + 1), 11 + n)
        };
        certs.push(numbered(
            Cert::ca(&format!("D{n}"), 10 + n, &above.0, above.1),
            20 + n,
        ));
    }
    let file = pe_of(&authenticode(
        &Signs {
            der: leaf.clone(),
            key: 1,
        },
        &certs,
        &[],
    ));
    let listing = crl_under(&forge::name("R"), 3, vec![], |tbs| {
        tbs.this_update = tm(NOW - 50);
        tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::new(&[11]).unwrap(),
            ),
            revocation_date: tm(NOW - 60),
            crl_entry_extensions: None,
        }]);
    });
    let body = {
        let crl = crl_under(&forge::name("R"), 3, vec![], |tbs| {
            tbs.this_update = tm(NOW - 40)
        });
        let held = der::one(&crl, 0x30).unwrap().body;
        let length = u32::try_from(held.len()).unwrap().to_be_bytes();
        [&[0x30, 0x84][..], &length, held].concat()
    };
    for with_body in [false, true] {
        let mut store = TrustStore::default();
        store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
        store.add_roots(&Cert::ca("S", 4, "S", 4).der()).unwrap();
        store
            .add_crl(&crl_under(&forge::name("S"), 4, vec![], |_| {}))
            .unwrap();
        let options = VerifyOptions::trusted(&store, NOW);
        let mut answer = vec![listing.clone()];
        if with_body {
            answer.push(body.clone());
        }
        let leafs = vec![crl_under(&forge::name("X"), 7, vec![naming(7)], |_| {})];
        let mut source = Answers(first.clone(), answer, 0, leafs);
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &Budget::default(),
        );
        let code = result.map(|_| ()).map_err(|error| error.code);
        let expected = match with_body {
            true => Err(ErrorCode::CertificateChainInvalid),
            false => Ok(()),
        };
        assert_eq!((code, source.2), (expected, 2), "{with_body}");
    }
}

/// CRL-010: each public entry point ends with the verification made last.
#[test]
fn every_entry_point_judges_an_accepted_file_last() {
    use crate::verify::{self, Verifier};
    let file = pe_of(&signature(0, PointedAlike, &[]));
    let mut store = TrustStore::default();
    let root = Cert::ca("R", ROOT, "R", ROOT).der();
    store.add_roots(&root).unwrap();
    for crl in [crl("R", ROOT, None), partition(None)] {
        store.add_crl(&crl).unwrap();
    }
    let options = VerifyOptions::trusted(&store, NOW);
    let format = crate::format::Format::Pe;
    let budget = Budget::default();
    verify::verify_inner_budget(&file, &options, format, &budget).unwrap();
    let verifier = Verifier::new(&options);
    let parsed = crate::parse::Pe::parse(&file).unwrap();
    let mut source = Always(crl("X0", keys(0).1, None), 0);
    for (name, result) in [
        ("verify", verify::verify(&file, &options)),
        ("verify_pe", verify::verify_pe(&file, &options)),
        ("verify_as", verify::verify_as(&file, format, &options)),
        ("Verifier::verify", verifier.verify(&file)),
        ("Verifier::verify_as", verifier.verify_as(&file, format)),
        ("parsed", verify::verify_parsed_pe(parsed, &options)),
        (
            "with a source",
            verifier.verify_with_crl_source(&file, None, &mut source),
        ),
    ] {
        let code = result.map(|_| ()).map_err(|error| error.error().code);
        assert_eq!(code, Err(ErrorCode::RevocationUnknown), "{name}");
    }
    assert_eq!(source.1, 0);
}

/// CRL-010: the last verification has the CRLs the source gave the first.
#[test]
fn the_last_verification_has_the_crls_the_source_gave() {
    struct Both(usize);
    impl CrlSource for Both {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.0 += 1;
            // The partition alone decides only by rssig's own reading.
            let crls = [partition(None), crl("X0", keys(0).1, None)].map(SourcedCrl::new);
            Ok(crls
                .into_iter()
                .fold(CrlResponse::new(), CrlResponse::with_crl))
        }
    }
    let file = pe_of(&signature(0, PointedAlike, &[]));
    let mut store = TrustStore::default();
    let root = Cert::ca("R", ROOT, "R", ROOT).der();
    store.add_roots(&root).unwrap();
    store.add_crl(&crl("R", ROOT, None)).unwrap();
    let options = VerifyOptions::trusted(&store, NOW);
    let mut source = Both(0);
    let budget = Budget::default();
    retrieve(
        &file,
        crate::format::detect(&file, None),
        &options,
        &mut source,
        &budget,
    )
    .unwrap();
    assert_eq!(source.0, 1);
    assert!(budget.trust.reads_otherwise());
    // Which does not hold what the first read beside its own.
    assert_eq!(budget.trust.holds(), [false, false]);
}

/// CRL-013 (PATH-T069): an issuer's own partition whose scope has a name that is
/// no Unicode text is no usable CRL, so a source is asked beside another key's
/// listing, and its newer clean CRL decides.
#[test]
fn a_partition_left_unused_for_a_name_keeps_no_source_from_being_asked() {
    let (signer, issuer, other) = keys(0);
    let uri = tlv(0x86, b"http://crl.invalid/a.crl");
    struct Fresh(Vec<u8>, usize);
    impl CrlSource for Fresh {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.1 += 1;
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(self.0.clone())))
        }
    }
    let at = |when: u64, listed: bool, key: u8, extra: Vec<crate::x509_model::Extension>| {
        crl_under(
            &forge::name("X0"),
            key,
            [vec![naming(key)], extra].concat(),
            |tbs| {
                tbs.this_update = tm(when);
                if listed {
                    tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
                        serial_number: crate::x509_model::tests::listed(SerialNumber::from(signer)),
                        revocation_date: tm(NOW - 100),
                        crl_entry_extensions: None,
                    }]);
                }
            },
        )
    };
    let revoked = Err(ErrorCode::CertificateRevoked);
    for (text, expected) in [(&b"a"[..], (revoked, 0)), (&[b'a', 0xff], (Ok(()), 1))] {
        let attribute = seq(&[vec![6, 3, 0x55, 4, 3], tlv(0x0c, text)]);
        let name = tlv(0xa4, &seq(&[tlv(0x31, &attribute)]));
        let value = seq(&[tlv(0xa0, &tlv(0xa0, &[uri.clone(), name].concat()))]);
        let idp = crate::x509_model::Extension {
            extn_id: "2.5.29.28".parse().unwrap(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        };
        let file = pe_of(&signature(0, Pointed, &[]));
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl("R", ROOT, None)).unwrap();
        store
            .add_crl(&at(NOW - 50, false, issuer, vec![idp]))
            .unwrap();
        store.add_crl(&at(NOW - 40, true, other, vec![])).unwrap();
        let mut source = Fresh(at(NOW - 5, false, issuer, vec![]), 0);
        let options = opts(Some(&store), true);
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &options,
            &mut source,
            &Budget::default(),
        );
        let said = result.map(|_| ()).map_err(|error| error.code);
        assert_eq!((said, source.1), expected, "{text:02x?}");
    }
}

/// What refuses a path before its revocation is checked.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Flaw {
    Sound,
    /// PATH-013: the signer has a name that is no Unicode text.
    Name,
    /// PATH-023: its issuer's nameConstraints has neither subtree list.
    EmptyConstraints,
    /// PATH-039: the signer, self-issued, has no authorityKeyIdentifier.
    NoAuthorityKeyIdentifier,
    /// PATH-039: its issuer, self-issued by its place in the test, has no
    /// subjectKeyIdentifier.
    NoSubjectKeyIdentifier,
    /// PATH-050: the signer's issuer name is empty.
    NoIssuerName,
}
const FLAWS: [Flaw; 4] = [
    Flaw::Name,
    Flaw::EmptyConstraints,
    Flaw::NoAuthorityKeyIdentifier,
    Flaw::NoIssuerName,
];

impl Flaw {
    fn put(self, leaf: &mut Cert, issuer: &mut Cert) {
        fn drop(cert: &mut Cert, id: u8) {
            let id = forge::id_ce(id);
            let extensions = cert.extensions.as_mut().unwrap();
            let before = extensions.len();
            // Each is a SEQUENCE that starts with its OID.
            extensions.retain(|one| !one[2..].starts_with(&tlv(6, &id)));
            assert_eq!(extensions.len(), before - 1);
        }
        let text = if self == Self::Name {
            &[b'a', 0xff][..]
        } else {
            b"a"
        };
        let attribute = seq(&[vec![6, 3, 0x55, 4, 3], tlv(0x0c, text)]);
        let name = tlv(0xa4, &seq(&[tlv(0x31, &attribute)]));
        let names = forge::extension(&forge::id_ce(17), false, &seq(&[name]));
        leaf.extensions.as_mut().unwrap().push(names);
        match self {
            Self::Sound | Self::Name => {}
            Self::EmptyConstraints => issuer
                .extensions
                .as_mut()
                .unwrap()
                .push(forge::name_constraints(None, None)),
            Self::NoAuthorityKeyIdentifier => {
                leaf.subject = leaf.issuer.clone();
                drop(leaf, 35);
            }
            Self::NoSubjectKeyIdentifier => {
                assert_eq!(issuer.subject, issuer.issuer);
                drop(issuer, 14);
            }
            Self::NoIssuerName => {
                leaf.issuer = seq(&[]);
                issuer.subject = seq(&[]);
            }
        }
    }
}

/// PATH-013 (PATH-T069), PATH-023, PATH-039 (PATH-T077) and PATH-050: a signature whose
/// path one of them refuses fails before the work of that path, so a limit only
/// that work reaches (LIMIT-011) fails no file that another signature passes
/// under `any`.
#[test]
fn under_any_a_path_refused_before_its_revocation_reaches_no_work_limit() {
    const NAMED: u8 = 99;
    let (signer, issuer, _) = keys(0);
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert
    };
    let limit = Err(ErrorCode::ResourceLimitExceeded);
    let path = Err(ErrorCode::CertificateChainInvalid);
    for (policy, broken) in [(Any, Ok(())), (All, path)] {
        for (flaw, expected) in
            core::iter::once((Flaw::Sound, limit)).chain(FLAWS.map(|flaw| (flaw, broken)))
        {
            let mut leaf = Cert::leaf("signer", signer, "X0", issuer);
            let mut above = numbered(Cert::ca("X0", issuer, "R", ROOT), issuer);
            flaw.put(&mut leaf, &mut above);
            // The name whose CRL the nine keys below may have signed.
            let named = above.subject.clone();
            let der = leaf.der();
            let mut certificates = vec![der.clone(), above.der()];
            certificates.extend((110..119).map(|key| {
                let mut cert = numbered(Cert::ca("X0", key, "R", ROOT), key);
                cert.subject = named.clone();
                cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
                cert.der()
            }));
            let signs = Signs { der, key: signer };
            let file = pe_of(&authenticode(
                &signs,
                &certificates,
                &[signature(1, Whole, &[])],
            ));
            let clean = crl_under(&named, 118, vec![naming(NAMED)], |_| {});
            let mut store = TrustStore::default();
            store
                .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
                .unwrap();
            store.add_crl(&crl("R", ROOT, None)).unwrap();
            store.add_crl(&clean).unwrap();
            store.add_crl(&own(1, false)).unwrap();
            let options = VerifyOptions {
                signatures: policy,
                ..opts(Some(&store), true)
            };
            let said = crate::verify::verify(&file, &options);
            let said = said.map(|_| ()).map_err(|error| error.error().code);
            assert_eq!(said, expected, "{policy:?} {flaw:?}");
        }
    }
}

/// PATH-023, PATH-039 (PATH-T077) and PATH-050: so does a path of one signature, and the
/// next path, valid on its own, verifies the file.
#[test]
fn a_path_refused_before_its_revocation_leaves_the_limits_to_the_next_path() {
    const NAMED: u8 = 99;
    const BELOW: u8 = 30;
    let (signer, issuer, _) = keys(0);
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert
    };
    let limit = Err(ErrorCode::ResourceLimitExceeded);
    for (below, flaw, expected) in [
        ("I", Flaw::Sound, limit),
        ("I", Flaw::EmptyConstraints, Ok(())),
        ("I", Flaw::NoIssuerName, Ok(())),
        ("X0", Flaw::Sound, limit),
        ("X0", Flaw::NoSubjectKeyIdentifier, Ok(())),
    ] {
        let mut leaf = Cert::leaf("signer", signer, below, BELOW);
        // `below` by `X0`, whose CRL nine keys may have signed, then by the root.
        let mut first = numbered(Cert::ca(below, BELOW, "X0", issuer), 31);
        let mut above = numbered(Cert::ca("X0", issuer, "R", ROOT), issuer);
        if flaw == Flaw::NoIssuerName {
            // The intermediate's own: the second path shares the signer.
            flaw.put(&mut first, &mut above);
        } else {
            flaw.put(&mut leaf, &mut first);
        }
        let named = above.subject.clone();
        let der = leaf.der();
        let mut certificates = vec![
            der.clone(),
            first.der(),
            numbered(Cert::ca(below, BELOW, "R", ROOT), 32).der(),
            above.der(),
        ];
        certificates.extend((110..119).map(|key| {
            let mut cert = numbered(Cert::ca("X0", key, "R", ROOT), key);
            cert.subject = named.clone();
            cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
            cert.der()
        }));
        let signs = Signs { der, key: signer };
        let file = pe_of(&authenticode(&signs, &certificates, &[]));
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl("R", ROOT, None)).unwrap();
        store.add_crl(&crl(below, BELOW, None)).unwrap();
        let clean = crl_under(&named, 118, vec![naming(NAMED)], |_| {});
        store.add_crl(&clean).unwrap();
        let said = crate::verify::verify(&file, &opts(Some(&store), true));
        let said = said.map(|_| ()).map_err(|error| error.error().code);
        assert_eq!(said, expected, "{below} {flaw:?}");
    }
}

/// PATH-013 (PATH-T069), PATH-023, PATH-039 (PATH-T077) and PATH-050 with CRL-039: a file
/// one of them refuses asks no source, so it no longer closes one that keeps its
/// state from file to file, and a later file can pass.
#[test]
fn a_file_refused_before_its_revocation_leaves_the_source_open_for_a_later_file() {
    struct Closes {
        hangs: bool,
        closed: bool,
    }
    impl CrlSource for Closes {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.closed |= self.hangs;
            if self.closed {
                return Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "closed"));
            }
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(own(1, false))))
        }
    }
    let (signer, issuer, _) = keys(0);
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    store.add_crl(&crl("R", ROOT, None)).unwrap();
    let aborted = Err(ErrorCode::CrlFetchAborted);
    let refused = Err(ErrorCode::CertificateChainInvalid);
    for (flaw, first, later) in core::iter::once((Flaw::Sound, aborted, aborted))
        .chain(FLAWS.map(|flaw| (flaw, refused, Ok(()))))
    {
        let mut leaf = Cert::leaf("signer", signer, "X0", issuer);
        let mut above = Cert::ca("X0", issuer, "R", ROOT);
        flaw.put(&mut leaf, &mut above);
        let der = leaf.der();
        let signs = Signs {
            der: der.clone(),
            key: signer,
        };
        let certificates = [der, above.der()];
        let file = pe_of(&authenticode(&signs, &certificates, &[]));
        let options = opts(Some(&store), true);
        let mut source = Closes {
            hangs: true,
            closed: false,
        };
        let mut said = |file: &[u8], hangs| {
            source.hangs = hangs;
            crate::retrieval::verify_with_crl_source(file, None, &options, &mut source)
                .map(|_| ())
                .map_err(|error| error.error().code)
        };
        assert_eq!(said(&file, true), first, "{flaw:?}");
        let file = pe_of(&signature(1, Whole, &[]));
        assert_eq!(said(&file, false), later, "{flaw:?}");
    }
}

/// PATH-050: an RDP signer whose issuer name is empty fails as any other's.
#[test]
fn an_rdp_signer_without_an_issuer_name_is_refused() {
    for (issuer, expected) in [
        (forge::name("R"), Ok(())),
        (seq(&[]), Err("empty_issuer_name".into())),
    ] {
        let mut leaf = Cert::leaf("signer", 1, "R", 2);
        leaf.issuer = issuer.clone();
        let mut root = Cert::ca("R", 2, "R", 2);
        root.subject = issuer;
        let mut store = TrustStore::default();
        store.add_roots(&root.der()).unwrap();
        let file = rdp_of(&[leaf.der()], rdp_info(&leaf.der()));
        let said = crate::verify::verify_rdp(&file, &opts(Some(&store), false));
        let said = said
            .map(|_| ())
            .map_err(|error| error.error().details()["reason"].clone());
        assert_eq!(said, expected);
    }
}

/// CRL-033: a source that answers for one certificate with a partition named
/// after its issuer is still asked about the issuer's other certificates of
/// the round, and the newest of its CRLs decides, whichever way that goes.
#[test]
fn a_partition_named_after_the_issuer_leaves_its_other_certificates_to_ask_about() {
    const SIGNER: u8 = 10;
    /// Two certificates of one name and key, both of the root.
    const ISSUERS: [u8; 2] = [60, 61];
    /// Answers for the first of the root's certificates it is asked about with
    /// a partition that lists `lists[0]`, for the next with a newer one.
    struct Partitions {
        lists: [&'static [u8]; 2],
        asked: Vec<u8>,
    }
    impl CrlSource for Partitions {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let cert = crate::oid::certificate_from_der(request.certificate).unwrap();
            let serial = cert.tbs_certificate.serial_number.as_bytes()[0];
            self.asked.push(serial);
            if serial == SIGNER {
                let own = crl("X", ISSUERS[0], None);
                return Ok(CrlResponse::new().with_crl(SourcedCrl::new(own)));
            }
            let turn = self.asked.len() - 2;
            let name = tlv(0xa4, &forge::name("R"));
            let scope = crate::x509_model::Extension {
                extn_id: "2.5.29.28".parse().unwrap(),
                critical: true,
                extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0xa0, &tlv(0xa0, &name))]))
                    .unwrap(),
            };
            let partition = crl_under(&forge::name("R"), ROOT, vec![naming(ROOT), scope], |tbs| {
                tbs.this_update = tm(NOW - [50, 40][turn]);
                let listed = self.lists[turn].iter();
                let listed = listed.map(|serial| crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(SerialNumber::from(*serial)),
                    revocation_date: tm(NOW - 100),
                    crl_entry_extensions: None,
                });
                let listed: Vec<_> = listed.collect();
                tbs.revoked_certificates = (!listed.is_empty()).then_some(listed);
            });
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(partition)))
        }
    }
    let numbered = |mut cert: Cert, serial| {
        cert.serial = tlv(2, &[serial]);
        cert.der()
    };
    let der = numbered(Cert::leaf("signer", SIGNER, "X", ISSUERS[0]), SIGNER);
    let [one, other] = ISSUERS.map(|n| numbered(Cert::ca("X", ISSUERS[0], "R", ROOT), n));
    let signs = Signs {
        der: der.clone(),
        key: SIGNER,
    };
    let file = pe_of(&authenticode(&signs, &[der, one, other], &[]));
    let revoked = Err(ErrorCode::CertificateRevoked);
    let cases: [([&[u8]; 2], _); 2] = [([&[], &ISSUERS], revoked), ([&ISSUERS, &[]], Ok(()))];
    for (lists, expected) in cases {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        let mut source = Partitions {
            lists,
            asked: vec![],
        };
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &opts(Some(&store), true),
            &mut source,
            &Budget::default(),
        );
        let result = result.map(|_| ()).map_err(|error| error.code);
        assert_eq!(source.asked, [SIGNER, ISSUERS[0], ISSUERS[1]], "{lists:?}");
        assert_eq!(result, expected, "{lists:?}");
    }
}

/// CRL-033: only a new full CRL that names the issuer byte for byte ends the
/// round. After one that matches by CRL-041's comparison alone the issuer's
/// other certificate is still asked about, and its newer CRL revokes: ending
/// the round there would accept the file.
#[test]
fn a_full_crl_of_the_compared_name_leaves_the_issuers_other_certificates_to_ask_about() {
    const SIGNER: u8 = 10;
    /// Two certificates of one name and key, both of the root.
    const ISSUERS: [u8; 2] = [60, 61];
    /// Answers for the first of the root's certificates it is asked about with
    /// a clean CRL that spells the root's name so, for the next with a newer
    /// one that lists both.
    struct Full(&'static str, Vec<u8>);
    impl CrlSource for Full {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            let cert = crate::oid::certificate_from_der(request.certificate).unwrap();
            let serial = cert.tbs_certificate.serial_number.as_bytes()[0];
            self.1.push(serial);
            let own = match self.1.len() {
                1 => crl("X", ISSUERS[0], None),
                2 => crl_under(&forge::name(self.0), ROOT, vec![naming(ROOT)], |tbs| {
                    tbs.this_update = tm(NOW - 50);
                }),
                _ => crl_under(&forge::name("R"), ROOT, vec![naming(ROOT)], |tbs| {
                    tbs.this_update = tm(NOW - 40);
                    let listed = ISSUERS.map(|serial| crate::x509_model::RevokedCert {
                        serial_number: crate::x509_model::tests::listed(SerialNumber::from(serial)),
                        revocation_date: tm(NOW - 100),
                        crl_entry_extensions: None,
                    });
                    tbs.revoked_certificates = Some(listed.to_vec());
                }),
            };
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(own)))
        }
    }
    let der = numbered(Cert::leaf("signer", SIGNER, "X", ISSUERS[0]), SIGNER);
    let [one, other] = ISSUERS.map(|n| numbered(Cert::ca("X", ISSUERS[0], "R", ROOT), n));
    let signs = Signs {
        der: der.clone(),
        key: SIGNER,
    };
    let file = pe_of(&authenticode(&signs, &[der, one, other], &[]));
    let revoked = Err(ErrorCode::CertificateRevoked);
    let all: &[u8] = &[SIGNER, ISSUERS[0], ISSUERS[1]];
    for (spelled, asked, expected) in [("R", &all[..2], Ok(())), ("r", all, revoked)] {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        let mut source = Full(spelled, vec![]);
        let result = retrieve(
            &file,
            crate::format::detect(&file, None),
            &opts(Some(&store), true),
            &mut source,
            &Budget::default(),
        );
        let result = result.map(|_| ()).map_err(|error| error.code);
        assert_eq!(source.1, asked, "{spelled}");
        assert_eq!(result, expected, "{spelled}");
    }
}

/// A source with CRLs for one certificate that notes whether each request
/// was about it.
struct OnlyFor {
    certificate: Vec<u8>,
    crls: Vec<Vec<u8>>,
    asked: Vec<bool>,
}
impl CrlSource for OnlyFor {
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        let held = request.certificate == &self.certificate[..];
        self.asked.push(held);
        let answer = CrlResponse::new();
        Ok(if held {
            let crls = self.crls.iter().cloned().map(SourcedCrl::new);
            crls.fold(answer, CrlResponse::with_crl)
        } else {
            answer
        })
    }
}

/// The code `file` fails with, if it does, and what `source` was asked.
fn asked_for(
    file: &[u8],
    store: &TrustStore,
    signatures: SignaturePolicy,
    mut source: OnlyFor,
) -> (Result<(), ErrorCode>, Vec<bool>) {
    let options = VerifyOptions {
        signatures,
        ..opts(Some(store), true)
    };
    let result = crate::retrieval::verify_with_crl_source(file, None, &options, &mut source);
    let result = result.map(drop).map_err(|rejection| rejection.error().code);
    (result, source.asked)
}

/// CRL-032: the primary's path is stuck on a forged CRL, and its CA has no
/// CRL. The source is asked about that CA all the same: its answer lists the
/// nested signature's signer, which a CRL of the issuer's other key alone
/// would clear.
#[test]
fn an_answer_about_a_stuck_paths_certificate_revokes_another_signature() {
    let [own, other] = [10, 11].map(|key| Cert::ca("K", key, "R", ROOT).der());
    let ca = Cert::ca("X", 20, "K", 10).der();
    let stuck = Cert::leaf("stuck", 30, "X", 20).der();
    let signer = Cert::leaf("signer", 31, "K", 10).der();
    let nested = authenticode(
        &Signs {
            der: signer.clone(),
            key: 31,
        },
        &[signer, own.clone(), other],
        &[],
    );
    let primary = Signs {
        der: stuck.clone(),
        key: 30,
    };
    let file = pe_of(&authenticode(
        &primary,
        &[stuck, ca.clone(), own],
        &[nested],
    ));
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    let mut forged = crl("X", 20, None);
    *forged.last_mut().unwrap() ^= 1;
    for held in [crl("R", ROOT, None), crl("K", 11, None), forged] {
        store.add_crl(&held).unwrap();
    }
    for (listed, result) in [
        (Some(31), Err(ErrorCode::InvalidCrlSignature)),
        (None, Ok(())),
    ] {
        let source = OnlyFor {
            certificate: ca.clone(),
            crls: vec![crl("K", 10, listed)],
            asked: vec![],
        };
        let (found, asked) = asked_for(&file, &store, Any, source);
        assert_eq!(found, result, "{listed:?}");
        assert_eq!(asked.first(), Some(&true), "{listed:?}");
    }
}

/// CRL-032: the only path is stuck on a forged CRL, and its CA has no CRL. The
/// source is asked about that CA, and its answer completes the path only where
/// it holds a good CRL in place of the forged one too. Where the CA has a CRL
/// scoped by role alone that does not decide for it, one for end-entity
/// certificates or one that its point limits to some reasons, nothing is asked;
/// where it has one for another point, the source is.
#[test]
fn an_answer_about_a_stuck_paths_certificate_can_replace_the_bad_crl() {
    let bare = || Cert::ca("X", 20, "K", 10);
    let pointed = || bare().with(some_reasons(0x0c));
    let elsewhere = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://b/")));
    // onlyContainsUserCerts, onlyContainsCACerts, and a distributionPoint.
    for (ca, scope, asks) in [
        (bare(), vec![0x81, 1, 0xff], false),
        (pointed(), vec![0x82, 1, 0xff], false),
        (pointed(), elsewhere, true),
    ] {
        asked_beside_a_forged_crl(ca.der(), &scope, asks);
    }
}

/// Whether the source is asked about `ca`, which has no CRL, one scoped by
/// `scope` (`asks_beside`), or that and one of another key.
fn asked_beside_a_forged_crl(ca: Vec<u8>, scope: &[u8], asks_beside: bool) {
    let [own, other] = [10, 11].map(|key| Cert::ca("K", key, "R", ROOT).der());
    let signer = Cert::leaf("signer", 30, "X", 20).der();
    let signs = Signs {
        der: signer.clone(),
        key: 30,
    };
    let file = pe_of(&authenticode(
        &signs,
        &[signer, ca.clone(), own, other],
        &[],
    ));
    let mut forged = crl("X", 20, None);
    *forged.last_mut().unwrap() ^= 1;
    let scope_extension = crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(tlv(0x30, scope)).unwrap(),
    };
    let scoped = crl_under(
        &forge::name("K"),
        10,
        vec![naming(10), scope_extension],
        |_| {},
    );
    let (of_ca, good) = (crl("K", 10, None), crl("X", 20, None));
    for (held, asks) in [
        (vec![], true),
        (vec![scoped.clone()], asks_beside),
        // Another key's CRL waits for the source's turn (CRL-033).
        (vec![scoped, crl("K", 11, None)], true),
    ] {
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        for crl in [crl("R", ROOT, None), forged.clone()]
            .into_iter()
            .chain(held)
        {
            store.add_crl(&crl).unwrap();
        }
        for (crls, result) in [
            (vec![of_ca.clone()], Err(ErrorCode::InvalidCrlSignature)),
            (vec![of_ca.clone(), good.clone()], Ok(())),
        ] {
            let source = OnlyFor {
                certificate: ca.clone(),
                crls,
                asked: vec![],
            };
            let expected = if asks {
                (result, vec![true])
            } else {
                (Err(ErrorCode::InvalidCrlSignature), vec![])
            };
            assert_eq!(
                asked_for(&file, &store, All, source),
                expected,
                "{scope:02x?}"
            );
        }
    }
}

/// CRL-032: as above, where the role-only CRL is signed by another key of the
/// CA's issuer, whose certificate is revoked: the forged CRL is the failure, and
/// no certificate is named as one without a CRL.
#[test]
fn a_revoked_signers_role_only_crl_leaves_a_stuck_path_its_failure() {
    let own = Cert::ca("K", 10, "R", ROOT).der();
    let other = numbered(Cert::ca("K", 11, "R", ROOT), 11);
    let ca = Cert::ca("X", 20, "K", 10).der();
    let signer = Cert::leaf("signer", 30, "X", 20).der();
    let signs = Signs {
        der: signer.clone(),
        key: 30,
    };
    let file = pe_of(&authenticode(&signs, &[signer, ca, own, other], &[]));
    let mut forged = crl("X", 20, None);
    *forged.last_mut().unwrap() ^= 1;
    let users = crate::x509_model::Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new([0x30, 3, 0x81, 1, 0xff]).unwrap(),
    };
    let of_users = crl_under(&forge::name("K"), 11, vec![naming(11), users], |_| {});
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for crl in [crl("R", ROOT, [11]), forged, of_users] {
        store.add_crl(&crl).unwrap();
    }
    let rejection = crate::verify(&file, &opts(Some(&store), true)).unwrap_err();
    let error = rejection.error();
    assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
    assert!(!error.details().contains_key("certificates_without_crl"));
}

/// CRL-032: an RDP signer's first usage is stuck on a forged CRL, and the
/// signer has no CRL. The source is asked about it all the same: its answer
/// completes the second usage.
#[test]
fn an_answer_about_a_stuck_usages_certificate_completes_another_usage() {
    const SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
    let code_signing = crate::trust::CODE_SIGNING;
    let issuers = [(3, "A", code_signing), (4, "B", SERVER_AUTH)]
        .map(|(key, root, usage)| Cert::ca("I", 2, root, key).with(forge::eku(&[usage])).der());
    let mut signer = Cert::leaf("signer", 1, "I", 2);
    signer.extensions.as_mut().unwrap()[0] = forge::eku(&[code_signing, SERVER_AUTH]);
    let signer = signer.der();
    let [first, second] = issuers;
    let file = rdp_of(&[signer.clone(), first, second], rdp_info(&signer));
    let mut store = TrustStore::default();
    for (root, key) in [("A", 3), ("B", 4)] {
        store
            .add_roots(&Cert::ca(root, key, root, key).der())
            .unwrap();
    }
    let mut forged = crl("A", 3, None);
    *forged.last_mut().unwrap() ^= 1;
    store.add_crl(&forged).unwrap();
    store.add_crl(&crl("B", 4, None)).unwrap();
    let source = OnlyFor {
        certificate: signer,
        crls: vec![crl("I", 2, None)],
        asked: vec![],
    };
    assert_eq!(asked_for(&file, &store, All, source), (Ok(()), vec![true]));
}
