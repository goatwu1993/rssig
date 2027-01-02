//! PATH-041: a certificate whose issuer or subject is over 1 MiB, or whose
//! tbsCertificate has more than 16,384 fields, is refused as a limit, wherever
//! a file holds it; a CRL and a name that is only compared are not, as a name
//! that does not decode there would make rssig go on without the CRL that
//! revokes (LIMIT-T056).
use super::{
    appx_fixtures::parts, bundle_report_figures::finish, generated_fixtures::Generated,
    signature_policy::pe_content, *,
};
use crate::trust::path_forge::{self as forge, Cert, tlv};
use crate::x509_model::Extension;
use crate::{
    domain::{SignaturePolicy, VerificationError},
    format::Format,
};

/// The most octets of a certificate's issuer or subject.
const NAME: usize = 1 << 20;

/// A Name of one attribute, 2.5.4.`arc`, with this value.
fn name(arc: u8, tag: u8, value: &[u8]) -> Vec<u8> {
    let attribute = [tlv(6, &[0x55, 4, arc]), tlv(tag, value)].concat();
    tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
}

/// A Name of exactly `octets` octets, of one long title: an attribute a
/// report lists once, so that the result of a file that carries it stays
/// under the 8 MiB of LIMIT-007.
pub(super) fn name_of(octets: usize) -> Vec<u8> {
    name_filled(octets, 0x0c, b'a')
}

/// A Name of exactly `octets` octets, of one title of this tag that is `fill`
/// throughout.
fn name_filled(octets: usize, tag: u8, fill: u8) -> Vec<u8> {
    let around = name(12, tag, &vec![fill; octets - 100]).len() - (octets - 100);
    let name = name(12, tag, &vec![fill; octets - around]);
    assert_eq!(name.len(), octets);
    name
}

/// A certificate of this issuer that no path goes through.
fn issued_by(issuer: Vec<u8>) -> Vec<u8> {
    let mut cert = Cert::ca("another", 5, "another", 5);
    cert.issuer = issuer;
    cert.der()
}

/// `der`, a certificate, with `count` empty `[0]` fields before its extensions.
fn with_fields(der: &[u8], count: usize) -> Vec<u8> {
    let outer = der::one(der, 0x30).unwrap().children().unwrap();
    let mut tbs = Vec::new();
    for field in outer[0].children().unwrap() {
        if field.tag == 0xa3 {
            tbs.extend([0x80, 0].repeat(count));
        }
        tbs.extend(field.full);
    }
    let parts = [&tlv(0x30, &tbs)[..], outer[1].full, outer[2].full];
    tlv(0x30, &parts.concat())
}

/// As many of those fields as make 16,385 fields of a certificate that has
/// eight.
const ONE_OVER: usize = 16_385 - 8;

/// Where a signature holds a certificate it does not use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// In the certificates of its SignedData.
    Set,
    /// In those of its RFC 3161 token.
    Token,
    /// In those of its SignedData, where a PKCS#9 countersignature's signer is
    /// looked up too.
    Countersigned,
}

/// A signature of `content` by the test publisher that holds `certificate` in
/// `place`, and `nested`.
fn holding(content: &[u8], place: Place, certificate: &[u8], nested: Vec<u8>) -> Vec<u8> {
    let (id, tsa) = (identity(), tsa_identity());
    let tsa_der = tsa.cert.to_der().unwrap();
    let body = der::one(content, 0x30).unwrap().body;
    // The signature the timestamp is of: RFC 6979 signing is deterministic.
    let plain = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let signed = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let mut set = vec![id.cert.to_der().unwrap()];
    let mut unsigned = vec![];
    match place {
        Place::Set => set.push(certificate.to_vec()),
        Place::Token => {
            let info = seq(&[
                vec![2, 1, 1],
                oid(&[42, 3, 4]),
                seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(signed))]),
                vec![2, 1, 1],
                tm(NOW).to_der().unwrap(),
            ]);
            let token = token_signer_info(&tsa, &info, vec![], vec![]);
            let token = seq(&[
                vec![2, 1, 3],
                tlv(0x31, &sha256_alg()),
                seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
                tlv(0xa0, &[&tsa_der[..], certificate].concat()),
                tlv(0x31, &token),
            ]);
            let token = seq(&[oid(cms::SIGNED_DATA), tlv(0xa0, &token)]);
            unsigned.push(attr(cms::RFC3161, token));
        }
        Place::Countersigned => {
            set.extend([tsa_der, certificate.to_vec()]);
            let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
            let info = signer_info(&tsa, signed, None, vec![time], vec![]);
            unsigned.push(attr(cms::COUNTERSIGN, info));
        }
    }
    if !nested.is_empty() {
        unsigned.push(attr(cms::NESTED, nested));
    }
    unsigned.sort();
    failure_certificates::signed_over(id, content.to_vec(), &set, unsigned)
}

/// A signature of `content` by the test publisher that holds nothing else but
/// `nested`.
fn plain(content: &[u8], nested: Vec<u8>) -> Vec<u8> {
    let unsigned = match nested.is_empty() {
        true => vec![],
        false => vec![attr(cms::NESTED, nested)],
    };
    let id = identity();
    let set = [id.cert.to_der().unwrap()];
    failure_certificates::signed_over(id, content.to_vec(), &set, unsigned)
}

/// The fixtures of PATH-041: MSIX packages, whose signature part is
/// compressed, so a name of 1 MiB takes a few KB.
pub(super) fn write(out: &mut Generated) {
    let mut package = |file: &str, sign: &dyn Fn(Vec<u8>) -> Vec<u8>| {
        let parts = parts("", crypto::Hash::Sha256);
        out.put(file, finish(parts, false, sign).0);
    };
    let (most, over) = (issued_by(name_of(NAME)), issued_by(name_of(NAME + 1)));
    let fields = with_fields(&issued_by(forge::name("another")), 16_385);
    for (file, certificate, place) in [
        ("limit-certificate-name-1048576.msix", &most, Place::Set),
        ("limit-certificate-name-1048577.msix", &over, Place::Set),
        ("limit-certificate-name-in-token.msix", &over, Place::Token),
        ("limit-certificate-fields.msix", &fields, Place::Set),
    ] {
        package(file, &|content| {
            holding(&content, place, certificate, vec![])
        });
    }
    // CLI-T021: a token that holds a certificate no path goes through, for
    // what `--include certificates` lists of a token. It is here because the
    // builder of such a token is.
    let unused = issued_by(forge::name("another"));
    package("good-rfc3161-token-unused-certificate.msix", &|content| {
        holding(&content, Place::Token, &unused, vec![])
    });
    package("limit-certificate-name-nested.msix", &|content| {
        plain(&content, holding(&content, Place::Set, &over, vec![]))
    });
    // Not UTF-8 either: PATH-040's refusal would be set aside under `any`.
    let no_text = issued_by(name_filled(NAME + 1, 0x0c, 0xff));
    package("limit-certificate-name-no-text-nested.msix", &|content| {
        plain(&content, holding(&content, Place::Set, &no_text, vec![]))
    });
}

#[test]
#[ignore = "regenerates committed binary fixtures; run explicitly and review the diff"]
fn regenerate_certificate_limit_fixtures() {
    regenerate("certificate_limits::write");
}

type Verdict = Result<crate::Verification, VerificationError>;

fn verified(file: &[u8], format: Format, policy: SignaturePolicy) -> Verdict {
    let options = VerifyOptions {
        signatures: policy,
        ..VerifyOptions::integrity_only(NOW)
    };
    crate::verify::verify_inner_budget(file, &options, format, &Default::default()).map_err(
        |error| {
            let (code, stage) = (
                crate::domain::ErrorCode::InternalError,
                crate::domain::Stage::Cms,
            );
            VerificationError::from_internal(error, code, stage)
        },
    )
}

fn assert_limit(verdict: Verdict, resource: &str, what: &str) {
    use crate::domain::{ErrorCode, Stage};
    let Err(error) = verdict else {
        panic!("{what}: verifies")
    };
    let named = (error.code, error.stage, error.details().get("resource"));
    assert_eq!(
        named,
        (
            ErrorCode::ResourceLimitExceeded,
            Stage::Cms,
            Some(&resource.into())
        ),
        "{what}"
    );
}

/// The two certificates refused, each with the resource its refusal names.
fn refused() -> [(Vec<u8>, &'static str); 2] {
    let fields = with_fields(&issued_by(forge::name("another")), ONE_OVER);
    [
        (issued_by(name_of(NAME + 1)), "certificate_name_bytes"),
        (fields, "certificate_fields"),
    ]
}

/// A certificate over a limit fails the file under both policies wherever a
/// signature holds it: a nested signature that does would else be set aside
/// under `any`, with what is nested in it unread (POLICY-001, POLICY-013).
#[test]
fn a_certificate_over_a_limit_fails_the_file_wherever_it_is() {
    let content = pe_content(crypto::Hash::Sha256);
    let pe = |signature: Vec<u8>| attach(base_pe(true), &signature, true);
    for (certificate, resource) in refused() {
        for place in [Place::Set, Place::Token, Place::Countersigned] {
            for nested in [false, true] {
                let holding = holding(&content, place, &certificate, vec![]);
                let file = pe(if nested {
                    plain(&content, holding)
                } else {
                    holding
                });
                for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
                    let what = format!("{resource}, {place:?}, nested {nested}, {policy:?}");
                    assert_limit(verified(&file, Format::Pe, policy), resource, &what);
                }
            }
        }
        let package = |sign: &dyn Fn(Vec<u8>) -> Vec<u8>| {
            finish(parts("", crypto::Hash::Sha256), false, sign).0
        };
        let member = package(&|content| holding(&content, Place::Set, &certificate, vec![]));
        let sign = |content: Vec<u8>| plain(&content, vec![]);
        let bundle = bundle_report_figures::bundle_of(&member, 1, &sign).0;
        for (what, file) in [("a package", member), ("a bundle's member", bundle)] {
            let what = format!("{resource}, {what}");
            assert_limit(
                verified(&file, Format::Appx, SignaturePolicy::Any),
                resource,
                &what,
            );
        }
        let id = identity();
        let sign = |octets: &[u8]| {
            let signature: Signature = id.key.sign(octets);
            signature.to_der().as_bytes().to_vec()
        };
        let info = rdp_fixtures::signer(&id.cert, crypto::Hash::Sha256, false, sign, false);
        let signed = signed_data_parts(
            &[sha256_alg()],
            seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 7, 1])]),
            [id.cert.to_der().unwrap(), certificate].concat(),
            info,
        );
        let rdp = rdp_fixtures::frame(&signed).into_bytes();
        let what = format!("{resource}, an RDP file");
        assert_limit(
            verified(&rdp, Format::Rdp, SignaturePolicy::Any),
            resource,
            &what,
        );
    }
}

/// The length of a name is asked before what it holds: one over the cap that
/// PATH-040 or PATH-034 would refuse as well is refused as a limit. Theirs is
/// `malformed_cms`, which `any` sets aside, so the file would verify.
#[test]
fn a_name_over_the_cap_is_refused_for_its_length_whatever_it_holds() {
    let content = pe_content(crypto::Hash::Sha256);
    for (what, tag, fill) in [
        ("not UTF-8", 0x0c, 0xff),
        ("a BMPString of surrogates", 0x1e, 0xd8),
        ("the placeholder", 0xdc, 0),
    ] {
        // Within the cap each is refused for what it holds, and set aside.
        for (octets, over) in [(NAME, false), (NAME + 1, true)] {
            let certificate = issued_by(name_filled(octets, tag, fill));
            let nested = holding(&content, Place::Set, &certificate, vec![]);
            let file = attach(base_pe(true), &plain(&content, nested), true);
            for policy in [SignaturePolicy::Any, SignaturePolicy::All] {
                let what = format!("{what}, {octets}, {policy:?}");
                let verdict = verified(&file, Format::Pe, policy);
                if over {
                    assert_limit(verdict, "certificate_name_bytes", &what);
                } else if policy == SignaturePolicy::Any {
                    assert_eq!(verdict.unwrap().verified().count(), 1, "{what}");
                } else {
                    let code = verdict.unwrap_err().code;
                    assert_eq!(code, crate::domain::ErrorCode::MalformedCms, "{what}");
                }
            }
        }
    }
}

/// A file refused for the depth of its nested signatures is refused still when
/// one of them, whose own are then not read, holds a certificate over a limit.
#[test]
fn a_certificate_over_a_limit_does_not_hide_a_deeper_refusal() {
    let content = pe_content(crypto::Hash::Sha256);
    let mut below = plain(&content, vec![]);
    for _ in 0..7 {
        below = plain(&content, below);
    }
    let file = |second: Vec<u8>| attach(base_pe(true), &plain(&content, second), true);
    let deep = file(plain(&content, below.clone()));
    let error = verified(&deep, Format::Pe, SignaturePolicy::Any).unwrap_err();
    assert_eq!(error.details()["resource"], "nesting");
    for (certificate, _) in refused() {
        let file = file(holding(&content, Place::Set, &certificate, below.clone()));
        assert!(verified(&file, Format::Pe, SignaturePolicy::Any).is_err());
    }
}

/// The names PATH-040 and PATH-034 refuse are not passed by behind more
/// fields than the walk to a certificate's names reads, and no certificate
/// of so many fields is read, a UniversalString's included, which none was.
#[test]
fn a_certificate_of_many_fields_hides_no_name() {
    let short = |tag, value: &[u8]| issued_by(name(3, tag, value));
    for (what, certificate, alone) in [
        ("a short name", short(0x0c, b"a"), true),
        ("not UTF-8", short(0x0c, &[0xff]), false),
        ("a BMPString of odd length", short(0x1e, &[0]), false),
        ("a surrogate", short(0x1e, &[0xd8, 0]), false),
        ("the placeholder", short(0xdc, b"\0\0\0a"), false),
        ("a UniversalString", short(0x1c, b"\0\0\0a"), true),
        ("a long name", issued_by(name_of(4 * NAME)), false),
    ] {
        let decodes = |count| {
            crate::oid::certificate_from_der(&with_fields(&certificate, count))
                .map(|_| "it decodes".to_owned())
                .map_err(|error| error.to_string())
        };
        assert_eq!(decodes(0).is_ok(), alone, "{what}");
        // PATH-049 refuses any such field, however few, and not as a limit.
        for count in [1, ONE_OVER - 1] {
            let error = decodes(count).unwrap_err();
            assert!(!error.contains("fields"), "{what}, {count}: {error}");
        }
        for count in [ONE_OVER, 40_000] {
            let error = decodes(count).unwrap_err();
            assert!(
                error.contains("more than 16384 fields"),
                "{what}, {count}: {error}"
            );
        }
        if what == "a short name" {
            let content = pe_content(crypto::Hash::Sha256);
            let held = with_fields(&certificate, ONE_OVER);
            let signature = holding(&content, Place::Set, &held, vec![]);
            let file = attach(base_pe(true), &signature, true);
            let verdict = verified(&file, Format::Pe, SignaturePolicy::All);
            assert_limit(verdict, "certificate_fields", what);
        }
    }
}

/// PATH-049: a certificate no path uses, with one field that RFC 5280 does not
/// have after its key, is refused wherever a signature holds it.
#[test]
fn an_unused_certificate_with_a_stray_field_is_refused_wherever_it_is() {
    use crate::domain::ErrorCode;
    let content = pe_content(crypto::Hash::Sha256);
    let clean = issued_by(forge::name("another"));
    for (place, code) in [
        (Place::Set, ErrorCode::MalformedCms),
        (Place::Token, ErrorCode::InvalidTimestamp),
        (Place::Countersigned, ErrorCode::MalformedCms),
    ] {
        let verify = |certificate: &[u8]| {
            let signature = holding(&content, place, certificate, vec![]);
            let file = attach(base_pe(true), &signature, true);
            verified(&file, Format::Pe, SignaturePolicy::All)
        };
        assert!(verify(&clean).is_ok(), "{place:?}");
        let error = verify(&with_fields(&clean, 1)).unwrap_err();
        assert_eq!(error.code, code, "{place:?}");
    }
}

/// PATH-049 (owner, PR #572): `any` sets aside a nested signature whose own set
/// holds such a certificate, and does not read what is nested in it, too deep or
/// not. What is nested in one whose token holds it is read.
#[test]
fn any_sets_aside_a_nested_signature_with_a_stray_field_unread() {
    let content = pe_content(crypto::Hash::Sha256);
    let clean = issued_by(forge::name("another"));
    let mut below = plain(&content, vec![]);
    for _ in 0..7 {
        below = plain(&content, below);
    }
    let verify_in = |place, certificate: &[u8], policy| {
        let nested = holding(&content, place, certificate, below.clone());
        let file = attach(base_pe(true), &plain(&content, nested), true);
        verified(&file, Format::Pe, policy)
    };
    let verify = |certificate: &[u8], policy| verify_in(Place::Set, certificate, policy);
    let error = verify(&clean, SignaturePolicy::Any).unwrap_err();
    assert_eq!(error.details()["resource"], "nesting");
    let stray = with_fields(&clean, 1);
    let error = verify_in(Place::Token, &stray, SignaturePolicy::Any).unwrap_err();
    assert_eq!(error.details()["resource"], "nesting");
    let accepted = verify(&stray, SignaturePolicy::Any).unwrap();
    assert_eq!(accepted.verified().count(), 1);
    let error = verify(&stray, SignaturePolicy::All).unwrap_err();
    assert_eq!(error.code, crate::domain::ErrorCode::MalformedCms);
}

/// A root over a limit does not decode: `LimitExceeded`, configured or the
/// system's, not `UnsupportedAnchor`, as a root is that decodes and that the path
/// builder cannot read, such as one over 65,534 octets (PATH-016). One with
/// other fields after its key does not decode either, and passes no limit
/// (PATH-049).
#[test]
fn a_root_over_a_limit_does_not_decode() {
    use crate::TrustLoadErrorCode::{InvalidEncoding, LimitExceeded, UnsupportedAnchor};
    let named = |octets| {
        let mut root = Cert::ca("R", 3, "R", 3);
        (root.issuer, root.subject) = (name_of(octets), name_of(octets));
        root.der()
    };
    let root = Cert::ca("R", 3, "R", 3).der();
    for (what, der, code) in [
        ("a name at the cap", named(NAME), UnsupportedAnchor),
        ("a name over it", named(NAME + 1), LimitExceeded),
        (
            "16,384 fields",
            with_fields(&root, ONE_OVER - 1),
            InvalidEncoding,
        ),
        ("16,385 fields", with_fields(&root, ONE_OVER), LimitExceeded),
        ("no certificate", vec![0x30, 0], InvalidEncoding),
    ] {
        let configured = TrustStore::default().add_roots(&der).unwrap_err();
        assert_eq!(configured.code(), code, "{what}");
        let system = TrustStore::from_system_roots([&der], Vec::<String>::new());
        assert_eq!(system.err().map(|error| error.code()), Some(code), "{what}");
    }
}

/// `text` as a CN after so much white space that the name is over the cap: the
/// same name as `text` alone (CRL-041).
fn padded(text: &str) -> Vec<u8> {
    let own = forge::name(text);
    let tag = own[own.len() - text.len() - 2];
    let spaces = " ".repeat(1_100_000);
    name(3, tag, format!("{spaces}{text}").as_bytes())
}

/// A CRL of `issuer` by the test key `key` that lists `serial`.
fn revoking(issuer: &[u8], key: u8, serial: &[u8], extensions: Vec<Extension>) -> Vec<u8> {
    crate::trust::crl_under(issuer, key, extensions, |tbs| {
        let at = Duration::from_secs(NOW - 60);
        tbs.revoked_certificates = Some(vec![crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(SerialNumber::new(serial).unwrap()),
            revocation_date: Time::UtcTime(::der::asn1::UtcTime::from_unix_duration(at).unwrap()),
            crl_entry_extensions: None,
        }]);
    })
}

/// A CRL that says nothing.
fn empty_crl(issuer: &[u8], key: u8) -> Vec<u8> {
    crate::trust::crl_under(issuer, key, vec![], |_| {})
}

/// A PE signed by the forged certificate `leaf`, of key 1, that holds
/// `certificates` too.
fn forged(leaf: &Cert, certificates: &[Vec<u8>]) -> Vec<u8> {
    let root = identity();
    let der = leaf.der();
    let id = Identity {
        key: forge::key(1),
        cert: crate::oid::certificate_from_der(&der).unwrap(),
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    let set = [&[der], certificates].concat();
    let content = pe_content(crypto::Hash::Sha256);
    let signature = failure_certificates::signed_over(&id, content, &set, vec![]);
    attach(base_pe(true), &signature, true)
}

fn store_of(crls: &[&[u8]]) -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
    for crl in crls {
        store.add_crl(crl).unwrap();
    }
    store
}

/// A CRL that revokes says so through a distribution point's name however
/// long it is written: a compared name has no cap, as one that did not
/// decode would match nothing and leave the good CRL to decide.
#[test]
fn a_crl_whose_point_is_named_past_the_cap_still_revokes() {
    let point = |name: &[u8]| {
        let full = tlv(0xa0, &tlv(0xa4, name));
        tlv(0x30, &tlv(0xa0, &full))
    };
    let points = tlv(0x30, &point(&forge::name("point")));
    let mut leaf =
        Cert::leaf("signer", 1, "R", 3).with(forge::extension(&forge::id_ce(31), false, &points));
    leaf.serial = tlv(2, &[5, 6, 7]);
    let file = forged(&leaf, &[]);
    let scoped = Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(point(&padded("point"))).unwrap(),
    };
    let r = forge::name("R");
    let good = empty_crl(&r, 3);
    let bad = revoking(&r, 3, &[5, 6, 7], vec![scoped]);
    let run = |crls: &[&[u8]]| {
        let store = store_of(crls);
        verify_pe(&file, &opts(Some(&store), true))
    };
    run(&[&good]).unwrap();
    let error = format!("{:#}", run(&[&bad, &good]).unwrap_err());
    assert!(error.contains("is revoked"), "{error}");
}

/// What a source answers each request with.
#[cfg(feature = "retrieval")]
struct Bodies(Vec<Vec<u8>>);

#[cfg(feature = "retrieval")]
impl crate::retrieval::CrlSource for Bodies {
    fn crls(
        &mut self,
        _: &crate::retrieval::CrlRequest<'_>,
    ) -> Result<crate::retrieval::CrlResponse, crate::retrieval::CrlSourceError> {
        use crate::retrieval::{CrlResponse, SourcedCrl};
        let bodies = self.0.iter().cloned().map(SourcedCrl::new);
        Ok(bodies.fold(CrlResponse::new(), CrlResponse::with_crl))
    }
}

/// The code of `file`'s failure with these bodies retrieved, `None` when it
/// verifies.
#[cfg(feature = "retrieval")]
fn retrieved(
    file: &[u8],
    store: &TrustStore,
    bodies: Vec<Vec<u8>>,
) -> Option<crate::domain::ErrorCode> {
    let options = opts(Some(store), true);
    crate::retrieval::verify_with_crl_source(file, None, &options, &mut Bodies(bodies))
        .err()
        .map(|error| error.error().code)
}

/// A retrieved CRL whose issuer is written past the cap loads and revokes, in
/// whichever order the source returns it.
#[cfg(feature = "retrieval")]
#[test]
fn a_retrieved_crl_whose_issuer_is_named_past_the_cap_still_revokes() {
    let mut leaf = Cert::leaf("signer", 1, "R", 3);
    leaf.serial = tlv(2, &[5, 6, 7]);
    let file = forged(&leaf, &[]);
    let good = empty_crl(&forge::name("R"), 3);
    let bad = revoking(&padded("R"), 3, &[5, 6, 7], vec![]);
    let store = store_of(&[]);
    assert_eq!(retrieved(&file, &store, vec![good.clone()]), None);
    for bodies in [vec![bad.clone(), good.clone()], vec![good, bad]] {
        let revoked = Some(crate::domain::ErrorCode::CertificateRevoked);
        assert_eq!(retrieved(&file, &store, bodies), revoked);
    }
}

/// A body of two CRLs loads though one is of an issuer written past the cap:
/// were that one refused, the body would be, and with it the CRL that revokes
/// the signer's CA, which no request then asks about (CRL-061).
#[cfg(feature = "retrieval")]
#[test]
fn a_crl_named_past_the_cap_does_not_lose_the_one_beside_it() {
    let mut ca = Cert::ca("X", 2, "R", 3);
    ca.serial = tlv(2, &[9, 9]);
    let file = forged(&Cert::leaf("signer", 1, "X", 2), &[ca.der()]);
    let r = forge::name("R");
    let pem = |der: &[u8]| {
        ::der::pem::encode_string("X509 CRL", ::der::pem::LineEnding::LF, der).unwrap()
    };
    let both = [
        pem(&empty_crl(&padded("unrelated"), 5)),
        pem(&revoking(&r, 3, &[9, 9], vec![])),
    ];
    let of_leaf = empty_crl(&forge::name("X"), 2);
    let store = store_of(&[&empty_crl(&r, 3)]);
    assert_eq!(retrieved(&file, &store, vec![of_leaf.clone()]), None);
    let bodies = vec![both.concat().into_bytes(), of_leaf];
    let revoked = Some(crate::domain::ErrorCode::CertificateRevoked);
    assert_eq!(retrieved(&file, &store, bodies), revoked);
}
