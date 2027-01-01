use super::*;
use crate::trust::LoadedCrl;
use crate::trust::crl_reading::{Malformation, Unjudged};
use crate::x509_model::Extension;
use crate::x509_model::TbsCertList;
use ::der::Decode;
use alloc::{string::ToString, vec, vec::Vec};

/// A CRL without nextUpdate that lists the test signer, as in
/// `revocation/tests.rs`.
const BASE: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl");

fn base() -> CertificateList {
    CertificateList::from_der(BASE).unwrap()
}

fn extension(oid: &str, critical: bool, value: &[u8]) -> Extension {
    Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid).into(),
        critical,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    }
}

/// CRL-056 (LIMIT-T051): a CRL without nextUpdate whose issuer has an RDN out
/// of DER order does not encode to its own octets, so it is not judged. The
/// reader is given the octets of the file, never the copy whose RDNs are put
/// in order for x509-cert, which would pass.
#[test]
fn a_crl_without_next_update_whose_issuer_is_out_of_order_is_not_judged() {
    let node = |tag: u8, body: &[u8]| {
        let mut der = vec![tag];
        ::der::Encode::encode(&::der::Length::try_from(body.len()).unwrap(), &mut der).unwrap();
        [&der[..], body].concat()
    };
    let attribute = |kind: u8| node(0x30, &[6, 3, 0x55, 4, kind, 0x0c, 1, b'a']);
    let named = |first: u8, second: u8| {
        let rdn = node(0x31, &[attribute(first), attribute(second)].concat());
        let outer = crate::der::one(BASE, 0x30).unwrap().children().unwrap();
        let fields = outer[0].children().unwrap();
        // version, signature, issuer.
        let mut tbs: Vec<Vec<u8>> = fields.iter().map(|field| field.full.to_vec()).collect();
        tbs[2] = node(0x30, &rdn);
        let tbs = node(0x30, &tbs.concat());
        node(0x30, &[&tbs, outer[1].full, outer[2].full].concat())
    };
    let reading = |crl: &[u8]| {
        let crl = crate::trust::LoadedCrl::load(crl).unwrap();
        assert!(crl.tbs.next_update.is_none());
        crl.reading.clone()
    };
    let (sorted, unsorted) = (named(3, 10), named(10, 3));
    assert_eq!(sorted.len(), unsorted.len());
    assert!(!matches!(reading(&sorted), CrlReading::NotJudged(_)));
    assert_eq!(
        reading(&unsorted),
        CrlReading::NotJudged(Unjudged::NotCanonical)
    );
}

/// The reading of `crl` as it is, and with a nextUpdate after its
/// thisUpdate: the stand-in judges a CRL without nextUpdate as the reader
/// judges the same CRL with one.
fn readings(crl: &CertificateList) -> (CrlReading, CrlReading) {
    assert!(crl.tbs_cert_list.next_update.is_none());
    let without = read(crl, &crl.to_der().unwrap());
    let mut dated = crl.clone();
    let this_update = dated.tbs_cert_list.this_update.to_unix_duration();
    dated.tbs_cert_list.next_update = Some(x509_cert::time::Time::UtcTime(
        ::der::asn1::UtcTime::from_unix_duration(this_update + core::time::Duration::from_secs(1))
            .unwrap(),
    ));
    let with = read(&dated, &dated.to_der().unwrap());
    (without, with)
}

fn edited(edit: impl FnOnce(&mut TbsCertList)) -> CertificateList {
    let mut crl = base();
    edit(&mut crl.tbs_cert_list);
    crl
}

fn with_crl_extension(e: Extension) -> CertificateList {
    edited(|tbs| tbs.crl_extensions.get_or_insert_with(Vec::new).push(e))
}

fn with_entry_extension(e: Extension) -> CertificateList {
    edited(|tbs| {
        tbs.revoked_certificates.as_mut().unwrap()[0]
            .crl_entry_extensions
            .get_or_insert_with(Vec::new)
            .push(e)
    })
}

/// An issuingDistributionPoint with a fullName point, then `extra`.
fn idp(extra: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0xa0, 0x0c, 0xa0, 0x0a, 0x86, 0x08, b'h', b't', b't', b'p', b':', b'/', b'/', b'a',
    ];
    body.extend_from_slice(extra);
    let mut der = vec![0x30, body.len() as u8];
    der.extend(body);
    der
}

/// Every `Admitted` and `Rejected` reading is reachable from a CRL, with and
/// without nextUpdate alike, and each rejection is the defect webpki's error
/// mapped to before CRL-T093. `NotJudged` is reached in the three tests below.
#[test]
fn each_reading_is_reachable() {
    let cases: Vec<(&str, CertificateList, CrlReading)> = vec![
        ("plain", base(), CrlReading::Admitted),
        (
            "unknown critical extension",
            with_crl_extension(extension("1.2.3.4", true, &[5, 0])),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "delta",
            with_crl_extension(extension("2.5.29.27", true, &[2, 1, 1])),
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ),
        (
            "indirect",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x84, 1, 0xff]))),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "role-only issuingDistributionPoint",
            with_crl_extension(extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, 0xff])),
            CrlReading::Admitted,
        ),
        (
            "issuingDistributionPoint without a point or a role",
            with_crl_extension(extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, 0])),
            CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
        ),
        (
            "v1",
            edited(|tbs| tbs.version = x509_cert::Version::V1),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "attribute certificates only",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x85, 1, 0xff]))),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "reasons partition",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x83, 2, 0x07, 0x80]))),
            CrlReading::Rejected(CrlDefect::RevocationReasonsPartitioning),
        ),
        (
            "undefined reason",
            with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 7])),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
        (
            "certificateIssuer entry",
            with_entry_extension(extension("2.5.29.29", false, &[0x30, 0])),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "unknown critical entry extension",
            with_entry_extension(extension("1.2.3.4", true, &[5, 0])),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "negative cRLNumber",
            edited(|tbs| {
                for e in tbs.crl_extensions.iter_mut().flatten() {
                    if e.extn_id == ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20") {
                        e.extn_value = ::der::asn1::OctetString::new([0x02, 1, 0xff]).unwrap();
                    }
                }
            }),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "mismatched signature algorithms",
            edited(|tbs| {
                tbs.signature.oid =
                    ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3").into()
            }),
            malformed("SignatureAlgorithmMismatch"),
        ),
    ];
    for (name, crl, expected) in cases {
        let (without, with) = readings(&crl);
        assert_eq!(without, expected, "{name}, without nextUpdate");
        assert_eq!(with, expected, "{name}, with nextUpdate");
    }
}

/// A CRL without nextUpdate that does not re-encode to its own bytes is not
/// judged; the same CRL with nextUpdate is read as it is.
#[test]
fn a_crl_without_next_update_that_does_not_reencode_is_not_judged() {
    let crl = base();
    let mut bytes = crl.to_der().unwrap();
    assert_eq!(read(&crl, &bytes), CrlReading::Admitted);
    // Any bytes other than the canonical encoding: here one extra trailing
    // octet, which a reader of `crl` never decoded.
    bytes.push(0);
    assert_eq!(
        read(&crl, &bytes),
        CrlReading::NotJudged(Unjudged::NotCanonical)
    );
    // With nextUpdate, the bytes are read as they are: the reader rejects the
    // trailing octet itself rather than the CRL going unjudged.
    let mut dated = base();
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    let mut bytes = dated.to_der().unwrap();
    assert_eq!(read(&dated, &bytes), CrlReading::Admitted);
    bytes.push(0);
    assert!(matches!(read(&dated, &bytes), CrlReading::Rejected(_)));
}

/// CRL-071: a CRL without nextUpdate that has a date before 1970 is its own
/// encoding but for the stand-in of that date, so it is judged; with an octet
/// more it is not.
#[test]
fn a_crl_without_next_update_dated_before_1970_is_judged() {
    let mut crl = base();
    crl.tbs_cert_list.this_update = x509_cert::time::Time::UtcTime(
        ::der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(1_893_456_000))
            .unwrap(),
    );
    let mut bytes = crl.to_der().unwrap();
    let date = bytes
        .windows(13)
        .position(|at| at == b"300101000000Z")
        .unwrap();
    bytes[date] = b'5';
    let crl = crate::oid::crl_from_der(&bytes).unwrap();
    assert_eq!(read(&crl, &bytes), CrlReading::Admitted);
    bytes.push(0);
    assert_eq!(
        read(&crl, &bytes),
        CrlReading::NotJudged(Unjudged::NotCanonical)
    );
}

/// A stand-in copy that does not encode is not judged; one that does is
/// judged as the reader reads it.
#[test]
fn a_stand_in_that_does_not_encode_is_not_judged() {
    assert_eq!(
        stand_in_verdict(Err(::der::ErrorKind::Overflow.into()), verdict),
        CrlReading::NotJudged(Unjudged::StandInDoesNotEncode)
    );
    let mut dated = base();
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    assert_eq!(
        stand_in_verdict(dated.to_der(), verdict),
        CrlReading::Admitted
    );
}

/// CRL-016: only a CRL refused as delta or indirect is read again, and its
/// issuingDistributionPoint is held to its fields' order (CRL-067) and its
/// extensions to one each (CRL-060) as in the first reading, and each
/// invalidityDate to a GeneralizedTime (CRL-071). One with a
/// value of 65,535 octets is not read (CRL-076).
#[test]
fn the_entries_of_a_delta_or_indirect_crl_are_read_if_nothing_else_is_wrong() {
    let delta = ce(27, Some(&[0xff]), &[0x02, 0x01, 0x01]);
    let point = |fields: &[u8]| ce(28, Some(&[0xff]), &tlv(0x30, fields));
    let unknown = ce(46, None, &[0x05, 0x00]);
    let of_length = |octets: usize| ce(46, None, &vec![0; octets]);
    // The list around the extension is longer, and held to the same bound.
    let (longest, long) = (of_length(SIZE_LIMIT - 400), of_length(SIZE_LIMIT));
    for (extensions, read_again) in [
        (vec![CRL_NUMBER, &delta, &longest], true),
        (vec![CRL_NUMBER, &delta, &long], false),
        (vec![CRL_NUMBER, &point(&[0x84, 1, 0xff]), &long], false),
        (vec![CRL_NUMBER, &delta], true),
        (vec![CRL_NUMBER, &point(&[0x84, 1, 0xff])], true),
        (vec![CRL_NUMBER, &delta, &point(&[0x81, 1, 0xff])], true),
        (vec![CRL_NUMBER], false),
        (vec![CRL_NUMBER, &point(&[0x81, 1, 0xff])], false),
        (vec![CRL_NUMBER, &delta, &unknown, &unknown], false),
        (
            vec![CRL_NUMBER, &point(&[0x84, 1, 0xff, 0x81, 1, 0])],
            false,
        ),
    ] {
        let bytes = extended(&extensions).der();
        let crl = crate::oid::crl_from_der(&bytes).unwrap();
        let reading = read(&crl, &bytes);
        assert_eq!(
            entries_are_read(&crl, &bytes, &reading),
            read_again,
            "{reading:?}"
        );
    }
    // Nor one with an entry whose invalidityDate is a UTCTime (CRL-071).
    for (date, read_again) in [
        (&b"\x18\x0f20250101000000Z"[..], true),
        (b"\x17\x0d250101000000Z", false),
    ] {
        let mut dated = with_entry_extensions(&[&ce(24, None, date)]);
        dated.extensions = extended(&[CRL_NUMBER, &delta]).extensions;
        let bytes = dated.der();
        let crl = crate::oid::crl_from_der(&bytes).unwrap();
        let reading = read(&crl, &bytes);
        assert_eq!(reading, CrlReading::Rejected(CrlDefect::DeltaCrl));
        assert_eq!(entries_are_read(&crl, &bytes, &reading), read_again);
    }
    // One dated before 1970 too (CRL-071), which webpki's rules refuse.
    let mut early = extended(&[CRL_NUMBER, &delta]);
    early.this_update = b"\x17\x0d691231235959Z".to_vec();
    let bytes = early.der();
    let crl = crate::oid::crl_from_der(&bytes).unwrap();
    let reading = read(&crl, &bytes);
    assert_eq!(reading, CrlReading::Rejected(CrlDefect::DeltaCrl));
    assert!(entries_are_read(&crl, &bytes, &reading));
}

/// CRL-T094: a real CRL reaches the stand-in that does not encode, one of a
/// library caller's store alone: a retrieved one is at most `MAX_CRL_BYTES`. The helper's CRL is its own encoding, so it is not
/// `NotCanonical`, and its stand-in copy is 17 octets longer (the
/// fixture's thisUpdate is a GeneralizedTime): it overflows der's length
/// limit when the CRL is within 16 octets of it, the smallest CRL that can,
/// and encodes and is judged one octet further down. Each size is built and
/// dropped in turn.
#[test]
fn a_crl_too_large_for_its_stand_in_is_not_judged_for_that() {
    #[cfg(feature = "retrieval")]
    const _: () = assert!(crate::retrieval::MAX_CRL_BYTES < DER_MAX - 16);
    assert!(matches!(
        base().tbs_cert_list.this_update,
        x509_cert::time::Time::GeneralTime(_)
    ));
    for (len, unjudged) in [(DER_MAX, true), (DER_MAX - 16, true), (DER_MAX - 17, false)] {
        let (crl, bytes) = without_next_update_of_length(base(), len);
        let reading = read(&crl, &bytes);
        drop(bytes);
        let mut dated = crl;
        dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
        let encoded = dated.to_der().map(|der| der.len());
        if unjudged {
            assert_eq!(
                reading,
                CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
                "{len}"
            );
            assert_eq!(encoded.unwrap_err().kind(), ::der::ErrorKind::Overflow);
        } else {
            // Judged, and used whatever the length of its extension (CRL-076).
            assert_eq!(reading, CrlReading::Admitted, "{len}");
            assert_eq!(encoded, Ok(DER_MAX));
        }
    }
}

/// One DER element: `tag`, the shortest length, `value`.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    let length = value.len();
    if length < 0x80 {
        der.push(length as u8);
    } else {
        let octets: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&o| o == 0)
            .collect();
        der.push(0x80 | octets.len() as u8);
        der.extend(octets);
    }
    der.extend_from_slice(value);
    der
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// ecdsa-with-SHA256, as an AlgorithmIdentifier.
const ALGORITHM: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// 2025-01-01T00:00:00Z as a UTCTime.
const TIME: &[u8] = b"\x17\x0d250101000000Z";
/// cRLNumber 1, not critical.
const CRL_NUMBER: &[u8] = &[
    0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x01,
];

/// An extension with the `id-ce` arc `arc`, critical when `critical` is
/// given as the BOOLEAN's value octets.
fn ce(arc: u8, critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
    let id = [0x06, 0x03, 0x55, 0x1d, arc];
    let flag = critical.map(|octets| tlv(0x01, octets)).unwrap_or_default();
    tlv(0x30, &cat(&[&id, &flag, &tlv(0x04, value)]))
}

/// A CRL's parts, each as encoded; `der` assembles them.
#[derive(Clone)]
struct Parts {
    version: Vec<u8>,
    inner: Vec<u8>,
    issuer: Vec<u8>,
    this_update: Vec<u8>,
    next_update: Vec<u8>,
    entries: Vec<u8>,
    extensions: Vec<u8>,
    tbs_after: Vec<u8>,
    outer: Vec<u8>,
    signature: Vec<u8>,
    signed_after: Vec<u8>,
    after: Vec<u8>,
}

impl Parts {
    /// A CRL both readers admit: v2, one cRLNumber, no entries.
    fn new() -> Self {
        Self {
            version: vec![0x02, 0x01, 0x01],
            inner: ALGORITHM.to_vec(),
            issuer: vec![0x30, 0x00],
            this_update: TIME.to_vec(),
            next_update: TIME.to_vec(),
            entries: Vec::new(),
            extensions: Self::with_extensions(&[CRL_NUMBER]),
            tbs_after: Vec::new(),
            outer: ALGORITHM.to_vec(),
            signature: vec![0x03, 0x01, 0x00],
            signed_after: Vec::new(),
            after: Vec::new(),
        }
    }

    /// `crlExtensions` holding `extensions`.
    fn with_extensions(extensions: &[&[u8]]) -> Vec<u8> {
        tlv(0xa0, &tlv(0x30, &extensions.concat()))
    }

    /// The list of `entries`.
    fn with_entries(entries: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &entries.concat())
    }

    fn der(&self) -> Vec<u8> {
        let tbs = tlv(
            0x30,
            &cat(&[
                &self.version,
                &self.inner,
                &self.issuer,
                &self.this_update,
                &self.next_update,
                &self.entries,
                &self.extensions,
                &self.tbs_after,
            ]),
        );
        let crl = tlv(
            0x30,
            &cat(&[&tbs, &self.outer, &self.signature, &self.signed_after]),
        );
        cat(&[&crl, &self.after])
    }
}

/// An entry: serial 1, revoked at [`TIME`], then `rest` (its extensions).
fn entry(rest: &[u8]) -> Vec<u8> {
    tlv(0x30, &cat(&[&[0x02, 0x01, 0x01], TIME, rest]))
}

/// A CRL whose crlExtensions are `extensions`.
fn extended(extensions: &[&[u8]]) -> Parts {
    let mut parts = Parts::new();
    parts.extensions = Parts::with_extensions(extensions);
    parts
}

/// A CRL with an issuingDistributionPoint whose SEQUENCE holds `fields`.
fn point(fields: &[&[u8]]) -> Parts {
    idp_value(&tlv(0x30, &fields.concat()))
}

/// A CRL with an issuingDistributionPoint whose value is `value`.
fn idp_value(value: &[u8]) -> Parts {
    extended(&[CRL_NUMBER, &ce(28, None, value)])
}

/// A fullName distribution point naming one URI.
const FULL_NAME: &[u8] = &[0xa0, 0x07, 0xa0, 0x05, 0x86, 0x03, b'h', b':', b'x'];

/// A distribution point named `CN=x` relative to the CRL's issuer.
const RELATIVE: &[u8] = &[
    0xa0, 0x0c, 0xa1, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'x',
];

/// A CRL with one entry whose extensions are `extensions`.
fn with_entry_extensions(extensions: &[&[u8]]) -> Parts {
    let mut parts = Parts::new();
    parts.entries = Parts::with_entries(&[&entry(&tlv(0x30, &extensions.concat()))]);
    parts
}

/// The rejection webpki's error of this `Debug` name stands for.
fn malformed(webpki_name: &str) -> CrlReading {
    CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
        Malformation::from_webpki_name(webpki_name),
    ))
}

/// Every rule of the reader, each branch reached (CRL-056, CRL-057): the
/// reading pinned here, and webpki's reading of the same octets compared by
/// the CRL differential, which every test build runs (`verdict`).
#[test]
fn each_rule_reads_as_webpki_reads_it() {
    let admitted = CrlReading::Admitted;
    let edit = |f: &dyn Fn(&mut Parts)| {
        let mut parts = Parts::new();
        f(&mut parts);
        parts
    };
    let long_number = |octets: usize, first: u8| {
        let mut number = vec![first];
        number.resize(octets, 0x01);
        ce(20, None, &tlv(0x02, &number))
    };
    // An invalidityDate extension of `value`, critical, with a NULL after it.
    let early_then_null = |value: &[u8]| {
        let id = [0x06, 0x03, 0x55, 0x1d, 24];
        let fields = [
            &id[..],
            &[0x01, 0x01, 0xff],
            &tlv(0x04, value),
            &[0x05, 0x00],
        ];
        tlv(0x30, &fields.concat())
    };
    let cases: Vec<(&str, Vec<u8>, CrlReading)> = vec![
        ("plain", Parts::new().der(), admitted.clone()),
        // Rule 1: the CRL's own SEQUENCE and its three fields.
        (
            "empty",
            Vec::new(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "not a SEQUENCE",
            {
                let mut der = Parts::new().der();
                der[0] = 0x31;
                der
            },
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "a fourth field",
            edit(&|p| p.signed_after = vec![0x05, 0x00]).der(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "no tbsCertList",
            tlv(0x30, &[0x05, 0x00]),
            malformed("BadDer"),
        ),
        (
            "no signatureAlgorithm",
            edit(&|p| p.outer = Vec::new()).der(),
            malformed("BadDer"),
        ),
        (
            "a signature with unused bits",
            edit(&|p| p.signature = vec![0x03, 0x02, 0x01, 0x00]).der(),
            malformed("BadDer"),
        ),
        (
            "a signature that is no BIT STRING",
            edit(&|p| p.signature = vec![0x04, 0x01, 0x00]).der(),
            malformed("TrailingData(BitString)"),
        ),
        // Rule 2: the tbsCertList.
        (
            "no version",
            edit(&|p| {
                p.version = Vec::new();
                p.extensions = Vec::new();
            })
            .der(),
            admitted.clone(),
        ),
        (
            "v1 (CRL-077)",
            edit(&|p| {
                p.version = vec![0x02, 0x01, 0x00];
                p.entries = Parts::with_entries(&[&entry(&[])]);
                p.extensions = Vec::new();
            })
            .der(),
            admitted.clone(),
        ),
        (
            "v1 with crlExtensions",
            edit(&|p| p.version = vec![0x02, 0x01, 0x00]).der(),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "no version, with crlExtensions",
            edit(&|p| p.version = Vec::new()).der(),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "v1 with crlExtensions listing none",
            edit(&|p| {
                p.version = Vec::new();
                p.extensions = Parts::with_extensions(&[]);
            })
            .der(),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "v1 with entry extensions listing none",
            edit(&|p| {
                p.version = Vec::new();
                p.entries = Parts::with_entries(&[&entry(&[]), &entry(&[0x30, 0x00])]);
                p.extensions = Vec::new();
            })
            .der(),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "v1 with octets after an entry's date",
            edit(&|p| {
                p.version = Vec::new();
                p.entries = Parts::with_entries(&[&entry(&[0x05, 0x00])]);
                p.extensions = Vec::new();
            })
            .der(),
            malformed("BadDer"),
        ),
        (
            "v1 with a field after the entries",
            edit(&|p| {
                p.version = Vec::new();
                p.extensions = vec![0x05, 0x00];
            })
            .der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "v1 before 1970",
            edit(&|p| {
                p.version = Vec::new();
                p.this_update = b"\x17\x0d691231235959Z".to_vec();
                p.extensions = Vec::new();
            })
            .der(),
            admitted.clone(),
        ),
        (
            "v1 with octets after the CRL",
            edit(&|p| {
                p.version = Vec::new();
                p.extensions = Vec::new();
                p.after = vec![0x00];
            })
            .der(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "v1 with an inner algorithm longer than the rest",
            edit(&|p| {
                p.version = vec![0x02, 0x01, 0x00];
                p.inner = vec![0x30, 0x63];
                p.extensions = Vec::new();
            })
            .der(),
            malformed("BadDer"),
        ),
        (
            "v3 without crlExtensions",
            edit(&|p| {
                p.version = vec![0x02, 0x01, 0x02];
                p.extensions = Vec::new();
            })
            .der(),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "a version that is not DER",
            edit(&|p| p.version = vec![0x02, 0x02, 0x00, 0x01]).der(),
            malformed("BadDer"),
        ),
        (
            "a version of two octets",
            edit(&|p| p.version = vec![0x02, 0x02, 0x01, 0x00]).der(),
            malformed("BadDer"),
        ),
        (
            "another inner algorithm",
            edit(&|p| {
                let mut inner = ALGORITHM.to_vec();
                inner[11] = 0x03;
                p.inner = inner;
            })
            .der(),
            malformed("SignatureAlgorithmMismatch"),
        ),
        (
            "no inner algorithm",
            edit(&|p| p.inner = vec![0x05, 0x00]).der(),
            malformed("BadDer"),
        ),
        (
            "no issuer",
            edit(&|p| p.issuer = vec![0x31, 0x00]).der(),
            malformed("BadDer"),
        ),
        (
            "a thisUpdate in month 13",
            edit(&|p| p.this_update = b"\x17\x0d251301000000Z".to_vec()).der(),
            malformed("BadDerTime"),
        ),
        // CRL-071, which webpki refuses (`crl_differential`).
        (
            "a thisUpdate before 1970",
            edit(&|p| p.this_update = b"\x17\x0d691231235959Z".to_vec()).der(),
            admitted.clone(),
        ),
        (
            "a nextUpdate before 1970",
            edit(&|p| p.next_update = b"\x18\x0f19691231235959Z".to_vec()).der(),
            admitted.clone(),
        ),
        (
            "a GeneralizedTime nextUpdate",
            edit(&|p| p.next_update = b"\x18\x0f20250101000000Z".to_vec()).der(),
            admitted.clone(),
        ),
        (
            "no nextUpdate",
            edit(&|p| p.next_update = Vec::new()).der(),
            malformed("TrailingData(Time)"),
        ),
        (
            "no crlExtensions (CRL-077)",
            edit(&|p| p.extensions = Vec::new()).der(),
            admitted.clone(),
        ),
        (
            "an empty list of entries",
            edit(&|p| p.entries = vec![0x30, 0x00]).der(),
            admitted.clone(),
        ),
        (
            "octets after crlExtensions' SEQUENCE",
            edit(&|p| p.extensions = tlv(0xa0, &cat(&[&tlv(0x30, CRL_NUMBER), &[0x05, 0x00]])))
                .der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "crlExtensions listing none (CRL-077)",
            edit(&|p| p.extensions = Parts::with_extensions(&[])).der(),
            admitted.clone(),
        ),
        (
            "crlExtensions listing none, twice",
            edit(&|p| {
                p.extensions = Parts::with_extensions(&[]);
                p.tbs_after = Parts::with_extensions(&[]);
            })
            .der(),
            malformed("BadDer"),
        ),
        (
            "octets after an empty SEQUENCE in crlExtensions",
            edit(&|p| p.extensions = tlv(0xa0, &[0x30, 0x00, 0x05, 0x00])).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "crlExtensions holding nothing",
            edit(&|p| p.extensions = vec![0xa0, 0x00]).der(),
            malformed("TrailingData(CertRevocationListExtension)"),
        ),
        (
            "crlExtensions not a SEQUENCE",
            edit(&|p| p.extensions = tlv(0xa0, &[0x31, 0x00])).der(),
            malformed("TrailingData(CertRevocationListExtension)"),
        ),
        (
            "an extension that is no SEQUENCE",
            extended(&[&[0x31, 0x00]]).der(),
            malformed("TrailingData(CertRevocationListExtension)"),
        ),
        (
            "octets after an extension's value",
            extended(&[&tlv(0x30, &cat(&[&CRL_NUMBER[2..], &[0x05, 0x00]]))]).der(),
            malformed("TrailingData(CertRevocationListExtension)"),
        ),
        (
            "octets after crlExtensions",
            edit(&|p| p.tbs_after = vec![0x05, 0x00]).der(),
            malformed("BadDer"),
        ),
        // Rule 3: each CRL extension.
        (
            "an extnID that is no OID",
            extended(&[&tlv(0x30, &[0x05, 0x00, 0x04, 0x00])]).der(),
            malformed("BadDer"),
        ),
        (
            "a critical flag that is neither TRUE nor FALSE",
            extended(&[&ce(20, Some(&[0x05]), &[0x02, 0x01, 0x01])]).der(),
            malformed("BadDer"),
        ),
        (
            "a critical flag of two octets",
            extended(&[&ce(20, Some(&[0xff, 0x00]), &[0x02, 0x01, 0x01])]).der(),
            malformed("TrailingData(Bool)"),
        ),
        (
            "an extnValue that is no OCTET STRING",
            extended(&[&tlv(0x30, &[0x06, 0x03, 0x55, 0x1d, 0x14, 0x05, 0x00])]).der(),
            malformed("BadDer"),
        ),
        (
            "a critical extension outside id-ce",
            extended(&[&tlv(
                0x30,
                &cat(&[
                    &[0x06, 0x03, 0x2a, 0x03, 0x04],
                    &[0x01, 0x01, 0xff],
                    &[0x04, 0x00],
                ]),
            )])
            .der(),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "a noncritical extension outside id-ce",
            extended(&[&tlv(
                0x30,
                &cat(&[&[0x06, 0x03, 0x2a, 0x03, 0x04], &[0x04, 0x00]]),
            )])
            .der(),
            admitted.clone(),
        ),
        (
            "a critical id-ce arc above 127",
            extended(&[&tlv(
                0x30,
                &cat(&[
                    &[0x06, 0x04, 0x55, 0x1d, 0x81, 0x00],
                    &[0x01, 0x01, 0xff],
                    &[0x04, 0x00],
                ]),
            )])
            .der(),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "a critical id-ce extension the reader does not process",
            extended(&[CRL_NUMBER, &ce(46, Some(&[0xff]), &[0x30, 0x00])]).der(),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "a noncritical id-ce extension the reader does not process",
            extended(&[CRL_NUMBER, &ce(46, None, &[0x30, 0x00])]).der(),
            admitted.clone(),
        ),
        (
            "an explicit FALSE critical flag",
            extended(&[CRL_NUMBER, &ce(46, Some(&[0x00]), &[0x30, 0x00])]).der(),
            admitted.clone(),
        ),
        (
            "a critical authorityKeyIdentifier",
            extended(&[CRL_NUMBER, &ce(35, Some(&[0xff]), &[0x05])]).der(),
            admitted.clone(),
        ),
        (
            "a critical cRLNumber",
            extended(&[&ce(20, Some(&[0xff]), &[0x02, 0x01, 0x01])]).der(),
            admitted.clone(),
        ),
        (
            "no cRLNumber, an authorityKeyIdentifier alone (CRL-063)",
            extended(&[&ce(35, None, &[0x30, 0x00])]).der(),
            admitted.clone(),
        ),
        (
            "two cRLNumbers (CRL-060; webpki admits them)",
            extended(&[CRL_NUMBER, CRL_NUMBER]).der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "a cRLNumber of 20 octets",
            extended(&[&long_number(20, 0x7f)]).der(),
            admitted.clone(),
        ),
        (
            "a cRLNumber of 20 octets after a leading zero",
            extended(&[&long_number(21, 0x00)
                .iter()
                .enumerate()
                .map(|(i, &o)| if i == 5 { 0x80 } else { o })
                .collect::<Vec<u8>>()])
            .der(),
            admitted.clone(),
        ),
        (
            "a cRLNumber of 21 octets",
            extended(&[&long_number(21, 0x7f)]).der(),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "a negative cRLNumber",
            extended(&[&ce(20, None, &[0x02, 0x01, 0x80])]).der(),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "a cRLNumber that is no INTEGER",
            extended(&[&ce(20, None, &[0x04, 0x01, 0x01])]).der(),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "octets after the cRLNumber",
            extended(&[&ce(20, None, &[0x02, 0x01, 0x01, 0x05, 0x00])]).der(),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "a deltaCRLIndicator",
            extended(&[CRL_NUMBER, &ce(27, None, &[0x02, 0x01, 0x01])]).der(),
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ),
        (
            "two issuingDistributionPoints",
            extended(&[
                CRL_NUMBER,
                &ce(28, None, &tlv(0x30, FULL_NAME)),
                &ce(28, None, &tlv(0x30, FULL_NAME)),
            ])
            .der(),
            malformed("ExtensionValueInvalid"),
        ),
        // Rule 4: the issuingDistributionPoint.
        (
            "a fullName point",
            point(&[FULL_NAME]).der(),
            admitted.clone(),
        ),
        (
            "octets after the point's SEQUENCE",
            idp_value(&cat(&[&tlv(0x30, FULL_NAME), &[0xff]])).der(),
            admitted.clone(),
        ),
        (
            "a value that is no SEQUENCE",
            idp_value(&[0x31, 0x00]).der(),
            malformed("TrailingData(IssuingDistributionPoint)"),
        ),
        (
            "a field that does not read",
            point(&[FULL_NAME, &[0x81]]).der(),
            malformed("BadDer"),
        ),
        (
            "a field of a high tag number",
            point(&[FULL_NAME, &[0x9f, 0x01, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "two points",
            point(&[FULL_NAME, FULL_NAME]).der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "onlyContainsUserCerts",
            point(&[FULL_NAME, &[0x81, 0x01, 0xff]]).der(),
            admitted.clone(),
        ),
        // CRL-067: the fields stand once each, in DER order.
        (
            "onlyContainsCACerts, twice",
            point(&[FULL_NAME, &[0x82, 0x01, 0xff], &[0x82, 0x01, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "indirectCRL FALSE, twice",
            point(&[FULL_NAME, &[0x84, 0x01, 0x00], &[0x84, 0x01, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "onlyContainsUserCerts before the point",
            point(&[&[0x81, 0x01, 0xff], FULL_NAME]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "onlyContainsCACerts before onlyContainsUserCerts",
            point(&[FULL_NAME, &[0x82, 0x01, 0x00], &[0x81, 0x01, 0xff]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "onlyContainsUserCerts, then onlyContainsCACerts",
            point(&[FULL_NAME, &[0x81, 0x01, 0x00], &[0x82, 0x01, 0x00]]).der(),
            admitted.clone(),
        ),
        // Another rule's defect is reported first, as before CRL-067.
        (
            "indirectCRL before the point",
            point(&[&[0x84, 0x01, 0xff], FULL_NAME]).der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "a role before no point",
            point(&[&[0x82, 0x01, 0x00], &[0x81, 0x01, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
        ),
        (
            "a flag of two octets",
            point(&[FULL_NAME, &[0x81, 0x02, 0xff, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "an empty flag",
            point(&[FULL_NAME, &[0x82, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "a flag that is neither TRUE nor FALSE",
            point(&[FULL_NAME, &[0x84, 0x01, 0x01]]).der(),
            malformed("BadDer"),
        ),
        (
            "onlySomeReasons",
            point(&[FULL_NAME, &[0x83, 0x02, 0x07, 0x80]]).der(),
            CrlReading::Rejected(CrlDefect::RevocationReasonsPartitioning),
        ),
        (
            "onlySomeReasons naming none",
            point(&[FULL_NAME, &[0x83, 0x01, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::RevocationReasonsPartitioning),
        ),
        (
            "onlySomeReasons, twice",
            point(&[FULL_NAME, &[0x83, 0x01, 0x00], &[0x83, 0x01, 0x00]]).der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "onlySomeReasons with nothing",
            point(&[FULL_NAME, &[0x83, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "onlySomeReasons with 8 unused bits",
            point(&[FULL_NAME, &[0x83, 0x02, 0x08, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "onlySomeReasons with unused bits and no octet",
            point(&[FULL_NAME, &[0x83, 0x01, 0x01]]).der(),
            malformed("BadDer"),
        ),
        (
            "onlySomeReasons with an unused bit set",
            point(&[FULL_NAME, &[0x83, 0x02, 0x01, 0x81]]).der(),
            malformed("BadDer"),
        ),
        (
            "indirectCRL",
            point(&[FULL_NAME, &[0x84, 0x01, 0xff]]).der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "indirectCRL FALSE",
            point(&[FULL_NAME, &[0x84, 0x01, 0x00]]).der(),
            admitted.clone(),
        ),
        (
            "onlyContainsAttributeCerts",
            point(&[FULL_NAME, &[0x84, 0x01, 0xff], &[0x85, 0x01, 0xff]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "onlyContainsAttributeCerts FALSE",
            point(&[FULL_NAME, &[0x85, 0x01, 0x00]]).der(),
            admitted.clone(),
        ),
        (
            "another field",
            point(&[FULL_NAME, &[0x86, 0x00]]).der(),
            malformed("BadDer"),
        ),
        (
            "no point and no role",
            point(&[&[0x81, 0x01, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
        ),
        // CRL-056: a point named relative to the CRL's issuer is read, and
        // every other rule applies to its CRL.
        (
            "a point relative to the issuer",
            point(&[RELATIVE]).der(),
            admitted.clone(),
        ),
        (
            "a point relative to the issuer, then onlyContainsUserCerts",
            point(&[RELATIVE, &[0x81, 0x01, 0xff]]).der(),
            admitted.clone(),
        ),
        (
            "a relative point after onlyContainsUserCerts",
            point(&[&[0x81, 0x01, 0xff], RELATIVE]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "a relative point and indirectCRL",
            point(&[RELATIVE, &[0x84, 0x01, 0xff]]).der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "a relative point and onlySomeReasons",
            point(&[RELATIVE, &[0x83, 0x02, 0x07, 0x80]]).der(),
            CrlReading::Rejected(CrlDefect::RevocationReasonsPartitioning),
        ),
        (
            "a relative point after two cRLNumbers",
            extended(&[CRL_NUMBER, CRL_NUMBER, &ce(28, None, &tlv(0x30, RELATIVE))]).der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "octets after a CRL with a relative point",
            {
                let mut parts = point(&[RELATIVE]);
                parts.after = vec![0x00];
                parts.der()
            },
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "an undefined reasonCode in a CRL with a relative point",
            {
                let mut parts = point(&[RELATIVE]);
                parts.entries =
                    with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x07])]).entries;
                parts.der()
            },
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
        // It names no point.
        (
            "a relative point that holds nothing",
            point(&[&[0xa0, 0x02, 0xa1, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
        ),
        (
            "a point of another form",
            point(&[&[0xa0, 0x02, 0xa2, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "an empty point",
            point(&[&[0xa0, 0x00]]).der(),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "octets after the point's name",
            point(&[&[0xa0, 0x04, 0xa0, 0x00, 0x05, 0x00]]).der(),
            admitted.clone(),
        ),
        (
            "a malformed point after a defect in the tbsCertList",
            {
                let mut parts = point(&[&[0xa0, 0x00]]);
                parts.tbs_after = vec![0x05, 0x00];
                parts.der()
            },
            malformed("BadDer"),
        ),
        // Rule 5: octets after the CRL, reported after the point.
        (
            "octets after the CRL",
            edit(&|p| p.after = vec![0x00]).der(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "octets after a CRL with a malformed point",
            {
                let mut parts = point(&[&[0xa0, 0x00]]);
                parts.after = vec![0x00];
                parts.der()
            },
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        // Rule 6: each entry, read after the rest.
        (
            "an entry",
            edit(&|p| p.entries = Parts::with_entries(&[&entry(&[])])).der(),
            admitted.clone(),
        ),
        (
            "one serial listed twice (CRL-064)",
            edit(&|p| p.entries = Parts::with_entries(&[&entry(&[]), &entry(&[])])).der(),
            admitted.clone(),
        ),
        (
            "an entry with empty extensions",
            edit(&|p| p.entries = Parts::with_entries(&[&entry(&[0x30, 0x00])])).der(),
            admitted.clone(),
        ),
        (
            "an entry that is no SEQUENCE",
            edit(&|p| p.entries = Parts::with_entries(&[&[0x31, 0x00]])).der(),
            malformed("TrailingData(RevokedCertEntry)"),
        ),
        (
            "a bad entry after octets after the CRL",
            edit(&|p| {
                p.entries = Parts::with_entries(&[&[0x31, 0x00]]);
                p.after = vec![0x00];
            })
            .der(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "a serial that is no INTEGER",
            edit(&|p| p.entries = Parts::with_entries(&[&tlv(0x30, &cat(&[&[0x04, 0x00], TIME]))]))
                .der(),
            malformed("InvalidSerialNumber"),
        ),
        (
            "a negative serial of 21 octets",
            edit(&|p| {
                p.entries =
                    Parts::with_entries(&[&tlv(0x30, &cat(&[&tlv(0x02, &[0xff; 21]), TIME]))])
            })
            .der(),
            admitted.clone(),
        ),
        (
            "a revocationDate before 1970",
            edit(&|p| {
                p.entries = Parts::with_entries(&[&tlv(
                    0x30,
                    &cat(&[&[0x02, 0x01, 0x01], b"\x17\x0d691231235959Z"]),
                )])
            })
            .der(),
            admitted.clone(),
        ),
        (
            "a revocationDate in hour 24",
            edit(&|p| {
                p.entries = Parts::with_entries(&[&tlv(
                    0x30,
                    &cat(&[&[0x02, 0x01, 0x01], b"\x17\x0d250101240000Z"]),
                )])
            })
            .der(),
            malformed("BadDerTime"),
        ),
        (
            "entry extensions that are no SEQUENCE",
            edit(&|p| p.entries = Parts::with_entries(&[&entry(&[0x31, 0x00])])).der(),
            malformed("BadDer"),
        ),
        (
            "octets after an entry's extensions",
            edit(&|p| p.entries = Parts::with_entries(&[&entry(&[0x30, 0x00, 0x05, 0x00])])).der(),
            malformed("TrailingData(RevokedCertEntry)"),
        ),
        (
            "an entry extension that is no SEQUENCE",
            with_entry_extensions(&[&[0x31, 0x00]]).der(),
            malformed("TrailingData(RevokedCertificateExtension)"),
        ),
        (
            "a reasonCode",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x01])]).der(),
            admitted.clone(),
        ),
        (
            "a critical reasonCode removeFromCRL and invalidityDate",
            with_entry_extensions(&[
                &ce(21, Some(&[0xff]), &[0x0a, 0x01, 0x08]),
                &ce(24, Some(&[0xff]), b"\x18\x0f20250101000000Z"),
            ])
            .der(),
            admitted.clone(),
        ),
        (
            "two reasonCodes",
            with_entry_extensions(&[
                &ce(21, None, &[0x0a, 0x01, 0x01]),
                &ce(21, None, &[0x0a, 0x01, 0x07]),
            ])
            .der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "a reasonCode RFC 5280 does not define",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x07])]).der(),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
        (
            "a reasonCode above aACompromise",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x0b])]).der(),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
        (
            "a reasonCode that is no ENUMERATED",
            with_entry_extensions(&[&ce(21, None, &[0x02, 0x01, 0x01])]).der(),
            malformed("BadDer"),
        ),
        (
            "a reasonCode of two octets",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x02, 0x00, 0x01])]).der(),
            malformed("BadDer"),
        ),
        (
            "an empty reasonCode",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x00])]).der(),
            malformed("BadDer"),
        ),
        (
            "octets after the reasonCode",
            with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x01, 0x05, 0x00])]).der(),
            malformed("TrailingData(RevocationReason)"),
        ),
        (
            "two invalidityDates",
            with_entry_extensions(&[
                &ce(24, None, b"\x18\x0f20250101000000Z"),
                &ce(24, None, b"\x18\x0f20250101000000Z"),
            ])
            .der(),
            malformed("ExtensionValueInvalid"),
        ),
        (
            "an invalidityDate before 1970",
            with_entry_extensions(&[&ce(24, None, b"\x18\x0f19691231235959Z")]).der(),
            admitted.clone(),
        ),
        (
            "an invalidityDate that is a UTCTime (CRL-071; webpki admits it)",
            with_entry_extensions(&[&ce(24, None, b"\x17\x0d250101000000Z")]).der(),
            malformed("BadDerTime"),
        ),
        (
            "an invalidityDate that is a UTCTime before 1970",
            with_entry_extensions(&[&ce(24, None, b"\x17\x0d691231235959Z")]).der(),
            malformed("BadDerTime"),
        ),
        (
            "an invalidityDate in February's 30th",
            with_entry_extensions(&[&ce(24, None, b"\x18\x0f20250230000000Z")]).der(),
            malformed("BadDerTime"),
        ),
        (
            "octets after the invalidityDate",
            with_entry_extensions(&[&ce(24, None, b"\x18\x0f20250101000000Z\x05\x00")]).der(),
            malformed("BadDer"),
        ),
        (
            "an element after the value of an invalidityDate before 1970",
            with_entry_extensions(&[&early_then_null(b"\x18\x0f19691231235959Z")]).der(),
            malformed("TrailingData(RevokedCertificateExtension)"),
        ),
        (
            "octets after an invalidityDate before 1970, and an element after its value",
            with_entry_extensions(&[&early_then_null(b"\x18\x0f19691231235959Z\x05\x00")]).der(),
            malformed("BadDer"),
        ),
        (
            "a certificateIssuer",
            with_entry_extensions(&[&ce(29, None, &[0x30, 0x00])]).der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "a critical entry extension the reader does not process",
            with_entry_extensions(&[&ce(23, Some(&[0xff]), &[0x06, 0x01, 0x00])]).der(),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "a noncritical entry extension the reader does not process",
            with_entry_extensions(&[&ce(23, None, &[0x06, 0x01, 0x00])]).der(),
            admitted.clone(),
        ),
        (
            "the second entry's defect",
            edit(&|p| {
                p.entries = Parts::with_entries(&[
                    &entry(&[]),
                    &entry(&tlv(0x30, &ce(29, None, &[0x30, 0x00]))),
                ])
            })
            .der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
    ];
    for (name, der, expected) in cases {
        assert_eq!(verdict(&der), expected, "{name}");
    }
}

/// CRL-006 and CRL-076 in one CRL: webpki stops at a long extension before it
/// reads the issuingDistributionPoint beside it, and at that one before it
/// reads the entries. The differential compares both.
#[test]
fn a_role_alone_and_a_long_value_are_each_predicted() {
    let role = ce(28, None, &tlv(0x30, &[0x81, 1, 0xff]));
    let long = ce(46, None, &[0; SIZE_LIMIT]);
    let beside = extended(&[CRL_NUMBER, &role, &long]);
    let mut in_an_entry = extended(&[CRL_NUMBER, &role]);
    in_an_entry.entries = with_entry_extensions(&[&long]).entries;
    for (parts, role_first) in [(beside, false), (in_an_entry, true)] {
        let der = parts.der();
        assert_eq!(reading(&der), CrlReading::Admitted);
        assert_eq!(
            webpki_reading(&der),
            crate::trust::webpki_crl::verdict(&der)
        );
        assert_eq!(has_long_value(&der), !role_first);
        let without = without_role(&der);
        assert_eq!(without.is_some(), role_first);
        assert!(without.is_none_or(|without| has_long_value(&without)));
        crate::trust::crl_differential::compare(&der, &CrlReading::Admitted);
    }
}

/// CRL-077: what stands beside an empty list in its tag stays there, whole, in
/// the copy the comparisons with webpki read.
#[test]
fn what_follows_an_empty_list_is_kept() {
    let beside = |list: &[u8]| {
        let mut parts = Parts::new();
        parts.extensions = tlv(0xa0, &cat(&[list, &[0x05, 0x00]]));
        parts.der()
    };
    let unprocessed = tlv(0x30, &[0x06, 3, 42, 3, 4, 0x04, 0]);
    assert_eq!(
        completed(&beside(&[0x30, 0])),
        Some(beside(&tlv(0x30, &unprocessed)))
    );
}

/// CRL-077: a v1 CRL without nextUpdate, its version left out or written, is
/// its own encoding, so it is judged, on a copy that has both.
#[test]
fn a_v1_crl_without_next_update_is_judged() {
    for version in [&[][..], &[0x02, 0x01, 0x00]] {
        let mut parts = Parts::new();
        parts.version = version.to_vec();
        parts.next_update = Vec::new();
        parts.extensions = Vec::new();
        let mut bytes = parts.der();
        let crl = crate::oid::crl_from_der(&bytes).unwrap();
        assert!(crl.tbs_cert_list.next_update.is_none());
        assert_eq!(read(&crl, &bytes), CrlReading::Admitted);
        bytes.push(0);
        assert_eq!(
            read(&crl, &bytes),
            CrlReading::NotJudged(Unjudged::NotCanonical)
        );
    }
}

/// CRL-076: every value the reader reads may hold 65,535 octets or more, and
/// webpki takes one so long only as the CRL, its tbsCertList and its list of
/// entries: each reading without that bound is what the reader gives a short
/// value. The row of the serial shows the reader alone: the
/// decoding before it refuses it (CRL-T172).
#[test]
fn a_value_of_a_crl_may_be_of_any_length() {
    let long = [0; SIZE_LIMIT];
    let noncritical = ce(46, None, &long);
    let point = |name: &[u8]| extended(&[CRL_NUMBER, &ce(28, None, &tlv(0x30, &tlv(0xa0, name)))]);
    let mut issuer = Parts::new();
    issuer.issuer = tlv(0x30, &long);
    let mut algorithm = Parts::new();
    algorithm.inner = tlv(0x30, &long);
    algorithm.outer = algorithm.inner.clone();
    let mut signature = Parts::new();
    signature.signature = tlv(0x03, &long);
    let mut serial = Parts::new();
    serial.entries =
        Parts::with_entries(&[&tlv(0x30, &cat(&[&tlv(0x02, &[1; SIZE_LIMIT]), TIME]))]);
    let mut version = Parts::new();
    version.version = tlv(0x02, &[1; SIZE_LIMIT]);
    // webpki refuses it for the extension, rssig for the later date (CRL-071).
    let mut utc = extended(&[CRL_NUMBER, &noncritical]);
    utc.entries = with_entry_extensions(&[&ce(24, None, &tlv(0x17, b"250101000000Z"))]).entries;
    for (name, parts, reading) in [
        ("issuer", issuer, CrlReading::Admitted),
        ("AlgorithmIdentifier", algorithm, CrlReading::Admitted),
        ("signature", signature, CrlReading::Admitted),
        ("serial", serial, CrlReading::Admitted),
        (
            "extension",
            extended(&[CRL_NUMBER, &noncritical]),
            CrlReading::Admitted,
        ),
        (
            "extension's OID",
            extended(&[
                CRL_NUMBER,
                &tlv(0x30, &cat(&[&tlv(0x06, &[1; SIZE_LIMIT]), &[4, 0]])),
            ]),
            CrlReading::Admitted,
        ),
        (
            "fullName",
            point(&tlv(0xa0, &tlv(0x86, &long))),
            CrlReading::Admitted,
        ),
        (
            "nameRelativeToCRLIssuer",
            point(&tlv(0xa1, &long)),
            CrlReading::Admitted,
        ),
        (
            "entry extension",
            with_entry_extensions(&[&noncritical]),
            CrlReading::Admitted,
        ),
        // Any other rule holds, and names its own defect.
        (
            "critical extension",
            extended(&[CRL_NUMBER, &ce(46, Some(&[0xff]), &long)]),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "critical entry extension",
            with_entry_extensions(&[&ce(46, Some(&[0xff]), &long)]),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "cRLNumber",
            extended(&[&ce(20, None, &tlv(0x02, &[1; SIZE_LIMIT]))]),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        ("version", version, malformed("BadDer")),
        (
            "extension, and a UTCTime as the invalidityDate",
            utc,
            malformed("BadDerTime"),
        ),
    ] {
        let der = parts.der();
        assert_eq!(verdict(&der), reading, "{name}");
        let webpki = crate::trust::webpki_crl::verdict(&der);
        assert_eq!(webpki_reading(&der), webpki, "{name}");
        assert!(matches!(webpki, CrlReading::Rejected(_)), "{name}");
        assert_eq!(has_long_value(&der), webpki != reading, "{name}");
    }
    // A list of entries so long is no such value: webpki reads it too.
    let entries: Vec<Vec<u8>> = (0..5000).map(|_| entry(&[])).collect();
    let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let mut parts = Parts::new();
    parts.entries = Parts::with_entries(&refs);
    let der = parts.der();
    assert!(der.len() > 0x1_0000);
    assert_eq!(verdict(&der), CrlReading::Admitted);
    assert!(!has_long_value(&der));
    // The bound of all of them, 2^32 - 1 octets: no test can hold so many, so
    // it is pinned as a value, and shown to decide where the octets are present.
    assert_eq!(MAX_SIZE, 0xffff_ffff);
    let three = [0x30, 0x03, 0x00, 0x00, 0x00];
    assert!(Reader::with_limit(&three, 4).expect(SEQUENCE).is_ok());
    assert_eq!(
        Reader::with_limit(&three, 3).expect(SEQUENCE),
        Err(PathError::BadDer)
    );
}

/// Each fault is reported as the webpki error it stands for, by the fault
/// and structure the report names (LIB-T021): the shared reader's for a DER
/// failure, the reader's own otherwise.
#[test]
fn each_fault_is_named_as_webpki_names_it() {
    assert_eq!(BAD_DER.malformation(), Malformation::BadDer);
    assert_eq!(
        Fault::from(PathError::BadDerTime).malformation(),
        Malformation::BadDerTime
    );
    assert_eq!(
        Fault::TrailingData(Structure::RevokedCertEntry).malformation(),
        Malformation::TrailingData("revoked_certificate_entry")
    );
    assert_eq!(
        Fault::InvalidSerialNumber.malformation(),
        Malformation::InvalidSerialNumber
    );
    assert_eq!(
        Fault::ExtensionValueInvalid.malformation(),
        Malformation::RepeatedExtension
    );
}

/// An extension with the OID of `oid`'s contents octets, outside id-ce.
fn private(oid: &[u8], critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
    let flag = critical.map(|octets| tlv(0x01, octets)).unwrap_or_default();
    tlv(0x30, &cat(&[&tlv(0x06, oid), &flag, &tlv(0x04, value)]))
}

/// 1.2.3.4, an OID the reader does not process.
const PRIVATE_OID: &[u8] = &[0x2a, 0x03, 0x04];

/// CRL-060: a CRL or an entry that lists one extension twice is rejected as a
/// repeated extension, whichever extension, value or critical flag, wherever
/// in the list the second one is and however many others come between; a list
/// that holds each once is admitted, an entry's as the CRL's. Compared with
/// webpki by `verdict`, which predicts the difference where webpki reads past
/// the repeat.
#[test]
fn a_repeated_extension_is_rejected_in_a_crl_and_in_an_entry() {
    let repeated = malformed("ExtensionValueInvalid");
    let freshest = ce(46, None, &[0x05, 0x00]);
    let private_once = private(PRIVATE_OID, None, &[0x05, 0x00]);
    let cases: Vec<(&str, Vec<u8>, CrlReading)> = vec![
        // The CRL's extensions.
        (
            "each once",
            extended(&[
                CRL_NUMBER,
                &freshest,
                &private_once,
                &ce(35, None, &[0x30, 0x00]),
            ])
            .der(),
            CrlReading::Admitted,
        ),
        (
            "two cRLNumbers, the same",
            extended(&[CRL_NUMBER, CRL_NUMBER]).der(),
            repeated.clone(),
        ),
        (
            "two cRLNumbers, another value",
            extended(&[CRL_NUMBER, &ce(20, None, &[0x02, 0x01, 0x02])]).der(),
            repeated.clone(),
        ),
        (
            "two authorityKeyIdentifiers",
            extended(&[
                CRL_NUMBER,
                &ce(35, None, &[0x30, 0x00]),
                &ce(35, None, &[0x30, 0x00]),
            ])
            .der(),
            repeated.clone(),
        ),
        (
            "two authorityKeyIdentifiers, one critical",
            extended(&[
                CRL_NUMBER,
                &ce(35, None, &[0x30, 0x00]),
                &ce(35, Some(&[0xff]), &[0x30, 0x00]),
            ])
            .der(),
            repeated.clone(),
        ),
        (
            "an extension of id-ce the reader does not process, twice",
            extended(&[CRL_NUMBER, &freshest, &freshest]).der(),
            repeated.clone(),
        ),
        (
            "an extension outside id-ce, twice",
            extended(&[CRL_NUMBER, &private_once, &private_once]).der(),
            repeated.clone(),
        ),
        (
            "one of three, twice, not next to each other",
            extended(&[&freshest, CRL_NUMBER, &private_once, &freshest]).der(),
            repeated.clone(),
        ),
        (
            "the third of four, twice",
            extended(&[CRL_NUMBER, &freshest, &private_once, &private_once]).der(),
            repeated.clone(),
        ),
        // Where the repeat is reported: at the second occurrence, so before
        // what comes later and after what comes earlier.
        (
            "a repeat before an issuingDistributionPoint the reader rejects",
            extended(&[CRL_NUMBER, CRL_NUMBER, &ce(28, None, &idp_indirect())]).der(),
            repeated.clone(),
        ),
        (
            "a repeat before an entry the reader rejects",
            {
                let mut parts = extended(&[CRL_NUMBER, CRL_NUMBER]);
                parts.entries =
                    Parts::with_entries(&[&entry(&tlv(0x30, &ce(21, None, &[0x0a, 0x01, 0x07])))]);
                parts.der()
            },
            repeated.clone(),
        ),
        (
            "a critical extension the reader rejects, then a repeat",
            extended(&[
                &ce(46, Some(&[0xff]), &[0x05, 0x00]),
                CRL_NUMBER,
                CRL_NUMBER,
            ])
            .der(),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "a repeat whose second value is not a cRLNumber",
            extended(&[CRL_NUMBER, &ce(20, None, &[0x05, 0x00])]).der(),
            repeated.clone(),
        ),
        // An entry's extensions, alone in their list: another entry's are not
        // the same list.
        (
            "the same extension in two entries",
            {
                let mut parts = Parts::new();
                let one = entry(&tlv(0x30, &freshest));
                parts.entries = Parts::with_entries(&[&one, &one]);
                parts.der()
            },
            CrlReading::Admitted,
        ),
        (
            "each entry extension once",
            with_entry_extensions(&[
                &ce(21, None, &[0x0a, 0x01, 0x01]),
                &ce(24, None, b"\x18\x0f20250101000000Z"),
                &freshest,
                &private_once,
            ])
            .der(),
            CrlReading::Admitted,
        ),
        (
            "an entry extension of id-ce the reader does not process, twice",
            with_entry_extensions(&[&freshest, &freshest]).der(),
            repeated.clone(),
        ),
        (
            "an entry extension outside id-ce, twice",
            with_entry_extensions(&[&private_once, &private_once]).der(),
            repeated.clone(),
        ),
        (
            "an entry extension twice, not next to each other",
            with_entry_extensions(&[&freshest, &private_once, &freshest]).der(),
            repeated.clone(),
        ),
        (
            "an entry extension twice in the second entry",
            {
                let mut parts = Parts::new();
                parts.entries = Parts::with_entries(&[
                    &entry(&tlv(0x30, &freshest)),
                    &entry(&tlv(0x30, &cat(&[&freshest, &freshest]))),
                ]);
                parts.der()
            },
            repeated.clone(),
        ),
        (
            "two reasonCodes, which webpki refuses too",
            with_entry_extensions(&[
                &ce(21, None, &[0x0a, 0x01, 0x01]),
                &ce(21, None, &[0x0a, 0x01, 0x01]),
            ])
            .der(),
            repeated.clone(),
        ),
        (
            "an undefined reasonCode, then another: the first is reported",
            with_entry_extensions(&[
                &ce(21, None, &[0x0a, 0x01, 0x07]),
                &ce(21, None, &[0x0a, 0x01, 0x01]),
            ])
            .der(),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
    ];
    for (name, der, expected) in cases {
        assert_eq!(verdict(&der), expected, "{name}");
    }
}

/// CRL-060: the octets of two extnIDs are compared, so `55 1d 14` and the padded
/// `55 1d 80 14`, both 2.5.29.20 to x509-cert, are no repeat to the reader. No
/// CRL with the pair reaches it: loading refuses the padded one (PATH-033), in
/// the CRL's list and in an entry's, where it reports a repeat of one encoding.
#[test]
fn a_crl_with_two_encodings_of_one_extension_id_is_refused_before_the_reader() {
    let shortest = ce(20, None, &[0x02, 0x01, 0x01]);
    let padded = private(&[0x55, 0x1d, 0x80, 0x14], None, &[0x02, 0x01, 0x01]);
    type With = fn(&[&[u8]]) -> Parts;
    let lists: [(&str, With); 2] = [("CRL", extended), ("entry", with_entry_extensions)];
    for (list, with) in lists {
        for pair in [[&shortest[..], &padded[..]], [&padded[..], &shortest[..]]] {
            let der = with(&pair).der();
            assert!(
                x509_cert::crl::CertificateList::from_der(&der).is_ok(),
                "{list}: x509-cert"
            );
            assert_eq!(reading(&der), CrlReading::Admitted, "{list}: the reader");
            let error = LoadedCrl::load(&der).err().expect(list);
            let error = error.to_string();
            assert!(
                error.starts_with("malformed OID at DER byte "),
                "{list}: {error}"
            );
        }
        // 1.2.3, an OID of two octets (ALG-T009).
        let short = private(&[0x2a, 0x03], None, &[0x05, 0x00]);
        for twice in [&shortest, &short] {
            let repeated = with(&[twice, twice]).der();
            assert!(crate::oid::crl_from_der(&repeated).is_ok(), "{list}");
            assert_eq!(
                reading(&repeated),
                malformed("ExtensionValueInvalid"),
                "{list}"
            );
        }
    }
}

/// An issuingDistributionPoint value with a fullName and indirectCRL TRUE.
fn idp_indirect() -> Vec<u8> {
    tlv(0x30, &cat(&[FULL_NAME, &[0x84, 0x01, 0xff]]))
}

/// What the rule adds to webpki's reading (CRL-060): without it the reader
/// reads each CRL as webpki does, which admits a repeat of an extension it
/// does not refuse (the cRLNumber, authorityKeyIdentifier or one it does not
/// know) and, where a defect follows the repeat, reports that defect.
#[test]
fn webpki_admits_what_the_repeat_rule_rejects() {
    let cases: Vec<(&str, Vec<u8>, CrlReading)> = vec![
        (
            "two cRLNumbers",
            extended(&[CRL_NUMBER, CRL_NUMBER]).der(),
            CrlReading::Admitted,
        ),
        (
            "two authorityKeyIdentifiers",
            extended(&[
                CRL_NUMBER,
                &ce(35, None, &[0x30, 0x00]),
                &ce(35, None, &[0x30, 0x00]),
            ])
            .der(),
            CrlReading::Admitted,
        ),
        (
            "an unknown extension twice, in the CRL",
            extended(&[
                CRL_NUMBER,
                &ce(46, None, &[0x05, 0x00]),
                &ce(46, None, &[0x05, 0x00]),
            ])
            .der(),
            CrlReading::Admitted,
        ),
        (
            "an unknown extension twice, in an entry",
            with_entry_extensions(&[&ce(46, None, &[0x05, 0x00]), &ce(46, None, &[0x05, 0x00])])
                .der(),
            CrlReading::Admitted,
        ),
        (
            "a repeat before an issuingDistributionPoint the reader rejects",
            extended(&[CRL_NUMBER, CRL_NUMBER, &ce(28, None, &idp_indirect())]).der(),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "a repeat whose second value is not a cRLNumber",
            extended(&[CRL_NUMBER, &ce(20, None, &[0x05, 0x00])]).der(),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "two issuingDistributionPoints, which it refuses too",
            extended(&[
                CRL_NUMBER,
                &ce(28, None, &tlv(0x30, FULL_NAME)),
                &ce(28, None, &tlv(0x30, FULL_NAME)),
            ])
            .der(),
            malformed("ExtensionValueInvalid"),
        ),
    ];
    for (name, der, webpki) in cases {
        assert_eq!(webpki_reading(&der), webpki, "{name}");
        assert_eq!(
            crate::trust::webpki_crl::verdict(&der),
            webpki,
            "{name}: webpki itself"
        );
    }
}

/// What webpki makes of a point named relative to the CRL's issuer (CRL-056):
/// it refuses the CRL as one that names no point, whatever follows in it, and
/// only for such a CRL is there one that names its point in full, the same
/// octets but for the name's tag.
#[test]
fn webpki_refuses_a_point_relative_to_the_issuer() {
    let unnamed = CrlReading::Rejected(CrlDefect::IssuingDistributionPoint);
    let mut after = point(&[RELATIVE]);
    after.after = vec![0x00];
    for (name, der) in [
        ("alone", point(&[RELATIVE]).der()),
        ("then a role", point(&[RELATIVE, &[0x82, 0x01, 0xff]]).der()),
        (
            "after a role",
            point(&[&[0x81, 0x01, 0xff], RELATIVE]).der(),
        ),
        ("then octets after the CRL", after.der()),
    ] {
        assert_eq!(webpki_reading(&der), unnamed, "{name}");
        assert_eq!(crate::trust::webpki_crl::verdict(&der), unnamed, "{name}");
        let named = named_in_full(&der).expect(name);
        let changed: Vec<_> = (0..der.len()).filter(|&at| der[at] != named[at]).collect();
        let [at] = changed[..] else {
            panic!("{name}: {changed:?}");
        };
        assert_eq!((der[at], named[at]), (0xa1, 0xa0), "{name}");
        assert_eq!(der[at - 2..][..RELATIVE.len()], *RELATIVE, "{name}");
        assert_ne!(webpki_reading(&named), unnamed, "{name}");
    }
    for (name, der) in [
        ("a fullName", point(&[FULL_NAME]).der()),
        ("no point", point(&[&[0x81, 0x01, 0xff]]).der()),
        ("nothing in it", point(&[&[0xa0, 0x02, 0xa1, 0x00]]).der()),
        ("indirect", point(&[RELATIVE, &[0x84, 0x01, 0xff]]).der()),
        ("no issuingDistributionPoint", Parts::new().der()),
    ] {
        assert_eq!(named_in_full(&der), None, "{name}");
    }
}

/// CRL-006: an issuingDistributionPoint that names no point is read where a role
/// flag is TRUE, and the rest of the CRL is then held to every rule; without
/// one, or with a point that names nothing, it is refused. webpki refuses each,
/// and only for one that is read is there a CRL without the extension, the same
/// octets but for the last of its OID.
#[test]
fn a_role_without_a_point_is_read() {
    let unnamed = CrlReading::Rejected(CrlDefect::IssuingDistributionPoint);
    let misordered = CrlReading::Rejected(CrlDefect::MalformedExtensions);
    let (user, ca): (&[u8], &[u8]) = (&[0x81, 1, 0xff], &[0x82, 1, 0xff]);
    let mut after = point(&[user]);
    after.after = vec![0x00];
    let mut entry = point(&[user]);
    entry.entries = with_entry_extensions(&[&ce(21, None, &[0x0a, 0x01, 0x07])]).entries;
    for (name, der, ours) in [
        ("users", point(&[user]).der(), CrlReading::Admitted),
        ("CAs", point(&[ca]).der(), CrlReading::Admitted),
        ("both", point(&[user, ca]).der(), CrlReading::Admitted),
        (
            "users, not CAs",
            point(&[user, &[0x82, 1, 0]]).der(),
            CrlReading::Admitted,
        ),
        ("out of order", point(&[ca, user]).der(), misordered.clone()),
        ("repeated", point(&[user, &[0x81, 1, 0]]).der(), misordered),
        (
            "then octets after the CRL",
            after.der(),
            malformed("TrailingData(CertRevocationList)"),
        ),
        (
            "then an undefined reasonCode",
            entry.der(),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
    ] {
        assert_eq!(verdict(&der), ours, "{name}");
        assert_eq!(webpki_reading(&der), unnamed, "{name}");
        assert_eq!(crate::trust::webpki_crl::verdict(&der), unnamed, "{name}");
        let without = without_role(&der).expect(name);
        let changed: Vec<_> = (0..der.len())
            .filter(|&at| der[at] != without[at])
            .collect();
        let [at] = changed[..] else {
            panic!("{name}: {changed:?}");
        };
        assert_eq!(der[at - 2..=at], [0x55, 0x1d, 28], "{name}");
        assert_eq!(without[at], 35, "{name}");
    }
    for (name, der) in [
        ("nothing", point(&[]).der()),
        ("FALSE", point(&[&[0x81, 1, 0], &[0x82, 1, 0]]).der()),
        (
            "a relative name of nothing",
            point(&[&[0xa0, 2, 0xa1, 0], user]).der(),
        ),
    ] {
        assert_eq!(verdict(&der), unnamed, "{name}");
        assert_eq!(without_role(&der), None, "{name}");
    }
    for (name, der) in [
        ("a fullName", point(&[FULL_NAME, user]).der()),
        ("indirect", point(&[user, &[0x84, 1, 0xff]]).der()),
        ("no issuingDistributionPoint", Parts::new().der()),
    ] {
        assert_eq!(without_role(&der), None, "{name}");
    }
}

/// The repeat check allocates no list for an extension list of one, and finds
/// a repeat among many in as many steps as there are extensions.
#[test]
fn a_repeat_is_found_among_many_extensions() {
    let ids: Vec<[u8; 1]> = (1u8..=200).map(|arc| [arc]).collect();
    let mut seen = Seen::default();
    assert!(seen.first_of(&ids[0]));
    assert!(seen.others.is_empty());
    assert!(!seen.first_of(&ids[0]));
    for id in &ids[1..] {
        assert!(seen.first_of(id), "{id:?}");
    }
    for id in &ids {
        assert!(!seen.first_of(id), "{id:?}");
    }
    // Ids of different length are different ids.
    assert!(seen.first_of(&[1, 1]));
    // The rule applies only to the reader that has it.
    assert!(Seen::default().check(Rules::Rssig, &[1]).is_ok());
    let mut seen = Seen::default();
    assert!(seen.check(Rules::Webpki, &[1]).is_ok());
    assert!(seen.check(Rules::Webpki, &[1]).is_ok());
    let mut seen = Seen::default();
    assert!(seen.check(Rules::Rssig, &[1]).is_ok());
    assert_eq!(
        seen.check(Rules::Rssig, &[1]),
        Err(Fault::RepeatedExtension)
    );
}
