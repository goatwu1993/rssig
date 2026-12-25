//! In which order a CRL source is asked, and what its silence decides, for a
//! file of several signatures whose certificates only a CRL of another key of
//! their issuer clears (CRL-007, CRL-T092).
use super::held_memory::{Signs, authenticode, pe_of};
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
fn naming(key: u8) -> x509_cert::ext::Extension {
    x509_cert::ext::Extension {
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
            .map(|serial| x509_cert::crl::RevokedCert {
                serial_number: SerialNumber::from(serial),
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
    let result = retrieve(&file, None, &options, &mut source, &budget);
    let result = result.map(|_| ()).map_err(|error| error.code);
    (result, source.asked, budget.path_searches.used())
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
/// counts.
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
    retrieve(&file, None, &options, &mut source, &Budget::default()).unwrap();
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
        tbs.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
            serial_number: SerialNumber::from(20u8),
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
        let asking = retrieve(&file, None, &options, &mut source, &budget);
        assert_eq!(asking.unwrap_err().code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(source.1, asked);
        assert_eq!(budget.path_searches.used(), searches);
    }
}

/// A file whose issuers' own CRLs the source has takes no search for a signer
/// of the other keys' CRLs held, so as many signatures verify as without them
/// (LIMIT-003): three searches for each under `any`, the more the later ones
/// repeat the first under `all`.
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
    let scope = x509_cert::ext::Extension {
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
        let verified = retrieve(&file, None, &options, &mut source, &budget);
        let code = verified.map(|_| ()).map_err(|error| error.code);
        let searched = budget.path_searches.used();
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
    let scope = x509_cert::ext::Extension {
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
            let verified = retrieve(&file, None, &options, &mut source, &Budget::default());
            let code = verified.map(|_| ()).map_err(|error| error.code);
            assert_eq!((code, source.asked), (result, vec![0]), "{beside}");
        }
    }
    // Nor does it wait beside a CRL that may be the issuer's own and no CRL
    // from a source replaces: the failure is the one without a source.
    use ::der::Decode as _;
    let mut own = x509_cert::crl::CertificateList::from_der(&own(0, false)).unwrap();
    let sha1 = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
    own.signature_algorithm.oid = sha1;
    own.tbs_cert_list.signature.oid = sha1;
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
    let asking = retrieve(&file, None, &options, &mut source, &Budget::default());
    assert_eq!(
        asking.unwrap_err().details["reason"],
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
            let result = retrieve(file, None, &options, &mut source, &budget);
            let code = result.unwrap_err().code;
            (code, source.asked.len(), budget.path_searches.used())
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
    let asking = retrieve(&file, None, &options, &mut source, &Budget::default()).unwrap();
    let codes = |bundle: &crate::domain::VerificationBundle| {
        let outcomes = bundle.signature_outcomes.iter();
        outcomes
            .map(|outcome| outcome.error.as_ref().map(|error| error.code))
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
    // Of 17 signatures' path searches, 17 with the CRLs of the issuers' own
    // keys, 33 with those of other keys and 17 without revocation, the 65th
    // is one of the last.
    let mut many = vec![(Whole, Another); 17];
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
/// code where reading those of other keys as well would take more than the work
/// budget has left, also once the source stopped. Found in round 12 of PR #395,
/// with a file of 70 MiB, which `decoded_bytes` lets be verified once.
#[test]
fn a_revocation_keeps_its_code_where_other_keys_crls_exhaust_the_budget() {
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
    // A path search with the issuers' own CRLs, and one without revocation
    // before the source is asked; the next has no room.
    for (certificates, answers, asked, searches) in [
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
            let mut source = Source {
                answers,
                asked: vec![],
            };
            let options = VerifyOptions {
                signatures: policy,
                ..opts(Some(&store), true)
            };
            let budget = Budget {
                path_searches: Counter::new("path_searches", searches),
                ..Budget::default()
            };
            let failure = retrieve(&file, None, &options, &mut source, &budget).unwrap_err();
            assert_eq!(failure.code, ErrorCode::CertificateRevoked);
            assert_eq!(source.asked, asked);
            assert_eq!(budget.path_searches.used(), searches);
            let aborted = failure.details.get("retrieval_aborted");
            assert_eq!(aborted.is_some(), !answers.is_empty());
        }
    }
}

/// The limit of LIMIT-011 is no lack of budget: it is the result beside a
/// revocation too, as without a source. And an unknown status is no definite
/// result, so the budget's limit is the result over it.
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
    for (file, held, revoked, searches, resource) in [
        (&nine, &clean, Some(issuer), 64, "crl_signers"),
        (&one, &another, None, 2, "path_searches"),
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
            path_searches: Counter::new("path_searches", searches),
            ..Budget::default()
        };
        let failure = retrieve(file, None, &options, &mut source, &budget).unwrap_err();
        assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(failure.details["resource"], resource);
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
/// which has nothing, was asked about, with `crypto_operations` out of reach.
fn retrieved(count: u16, revoked: bool) -> (VerificationError, Vec<u8>) {
    let (file, store) = many_crls(count, revoked);
    let mut source = Source {
        answers: &[],
        asked: vec![],
    };
    let budget = Budget {
        crypto: Counter::new("crypto_operations", usize::MAX),
        ..Budget::default()
    };
    let options = opts(Some(&store), true);
    let failure = retrieve(&file, None, &options, &mut source, &budget).unwrap_err();
    (failure, source.asked)
}

/// LIMIT-012: a revocation the first verification found gives way to the
/// count, which the next one reaches as it reads the CRLs of other keys, as it
/// does to the limit of LIMIT-011: neither is the budget's. Both reject.
#[test]
fn the_count_of_crl_signature_checks_is_the_result_over_a_revocation() {
    // Nine pairs for each CRL of `X0`, and the root's.
    let (failure, _) = retrieved(113, true);
    assert_eq!(failure.code, ErrorCode::CertificateRevoked);
    let (failure, _) = retrieved(114, true);
    assert_eq!(failure.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(failure.details["resource"], "crl_signature_checks");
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
        assert_eq!(failure.details["resource"], "crl_signature_checks");
        let failures = failure.details["crl_retrieval"]["failures"].as_array();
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
            tbs.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                serial_number: SerialNumber::from(signer),
                revocation_date: tm(NOW - 600),
                crl_entry_extensions: None,
            }]);
        });
        for code in [loads, ErrorCode::RevocationUnknown] {
            let options = opts(Some(&store), true);
            let mut source = Fixed(body.clone());
            let result = retrieve(&file, None, &options, &mut source, &Budget::default());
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
        let result = retrieve(&file, None, &options, &mut source, &Budget::default());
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
                tbs.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                    serial_number: SerialNumber::from(signer),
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
    let error = retrieve(&file, None, &options, &mut Expired, &budget).unwrap_err();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    let failures = error.details["crl_retrieval"]["failures"]
        .as_array()
        .unwrap();
    let points: Vec<_> = failures.iter().map(|f| f["url"].as_str()).collect();
    assert_eq!(points, [Some("http://crl.invalid/a.crl")]);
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
    let at = |when: u64, listed: bool, key: u8, extra: Vec<x509_cert::ext::Extension>| {
        crl_under(
            &forge::name("X0"),
            key,
            [vec![naming(key)], extra].concat(),
            |tbs| {
                tbs.this_update = tm(when);
                if listed {
                    tbs.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                        serial_number: SerialNumber::from(signer),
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
        let idp = x509_cert::ext::Extension {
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
        let result = retrieve(&file, None, &options, &mut source, &Budget::default());
        let said = result.map(|_| ()).map_err(|error| error.code);
        assert_eq!((said, source.1), expected, "{text:02x?}");
    }
}
