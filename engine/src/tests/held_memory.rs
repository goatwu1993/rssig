//! What a whole verification holds, on the costliest files and stores found
//! (LIMIT-T049): the inputs, `held_memory_figures`, which prints what each
//! holds and fails for one that comes within a twentieth of what it holds of
//! the memory bound of `docs/verification-budgets.md`, and the tests of what
//! keeps them under it.
use super::*;
use crate::trust::path_forge::{self as forge, Cert, tlv};
use crate::x509_model::Extension;
use rdp_fixtures::{frame, objects_held, one_object, signer as rdp_signer};

mod failures;
#[cfg(feature = "path-differential")]
mod names;
#[cfg(feature = "path-differential")]
mod structure;

/// The least octets one element of a report's lists takes in a certificate,
/// by kind: what makes a report longest for its certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    /// RDNs of one attribute, whose type is three octets, the fewest one
    /// has, and value a NULL: 11 octets.
    Rdns,
    /// RDNs of `CN=` with an empty UTF8String: 11 octets, as LIMIT-T018 used.
    EmptyCns,
    /// RDNs of `CN=` with one letter: 12 octets.
    Cns,
    /// RDNs of two attributes, each an OU of one letter in a PrintableString: 22
    /// octets, the filling found to hold the most in many certificates (LIMIT-T056).
    Pairs,
    /// RDNs of 40 attributes each, of three-octet types and two-octet values: 11
    /// octets an attribute.
    Attributes,
    /// `Rdns` of a type of one octet, the shortest DER OID (ALG-T009): 9 octets.
    ShortRdns,
    /// `Pairs` of types of one octet: 18 octets.
    ShortPairs,
    /// `Rdns` of a type of 23 octets, the fewest not held in place: 31 octets.
    LongRdns,
    /// One RDN of one attribute again and again, of a type of one octet and no
    /// value, the shortest: 7 octets (PATH-048).
    Repeats,
    /// Extensions of a three-octet type and no value: 9 octets.
    Extensions,
    /// Extensions of a one-octet type and no value: 7 octets.
    ShortExtensions,
    /// One extension of no value, whose type fills the certificate.
    LongExtension,
    /// Purposes of three octets in one extKeyUsage: 5 octets.
    Purposes,
    /// Distinct URIs of two octets in one point of a cRLDistributionPoints: 4
    /// octets.
    Uris,
}
pub(super) const SHAPES: [Shape; 14] = [
    Shape::Rdns,
    Shape::EmptyCns,
    Shape::Cns,
    Shape::Pairs,
    Shape::Attributes,
    Shape::ShortRdns,
    Shape::ShortPairs,
    Shape::LongRdns,
    Shape::Repeats,
    Shape::Extensions,
    Shape::ShortExtensions,
    Shape::LongExtension,
    Shape::Purposes,
    Shape::Uris,
];

/// A Name of about `octets` octets in `shape`, told apart by `mark`.
fn long_name(shape: Shape, mark: &str, octets: usize) -> Vec<u8> {
    let one = match shape {
        Shape::Rdns => vec![0x31, 9, 0x30, 7, 6, 3, 0x2a, 3, 4, 5, 0],
        Shape::Cns => vec![0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, b'a'],
        Shape::Pairs => {
            let attribute = |letter| [0x30, 8, 6, 3, 0x55, 4, 11, 0x13, 1, letter];
            tlv(0x31, &[attribute(b'A'), attribute(b'B')].concat())
        }
        Shape::Attributes => {
            let attributes =
                (0..40u8).flat_map(|n| [0x30, 9, 6, 3, 0x2a, 3, 4, 0x0c, 2, b'A' + n, b'a']);
            tlv(0x31, &attributes.collect::<Vec<_>>())
        }
        Shape::ShortRdns => vec![0x31, 7, 0x30, 5, 6, 1, 0x2a, 5, 0],
        Shape::ShortPairs => {
            let attribute = |letter| [0x30, 6, 6, 1, 0x2a, 0x13, 1, letter];
            tlv(0x31, &[attribute(b'A'), attribute(b'B')].concat())
        }
        Shape::LongRdns => tlv(0x31, &seq(&[oid(&[0x2a; 23]), vec![5, 0]])),
        _ => vec![0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x0c, 0],
    };
    let own = forge::name(mark);
    let filled = match shape {
        Shape::Repeats => tlv(0x31, &[0x30, 5, 6, 1, 0x2a, 5, 0].repeat(octets / 7)),
        _ => one.repeat(octets / one.len()),
    };
    tlv(0x30, &[&own[2..], &filled].concat())
}

/// A cRLDistributionPoints of one point that names `octets / 4` distinct URIs.
fn uris(octets: usize) -> Vec<u8> {
    let names: Vec<u8> = (0..octets / 4)
        .flat_map(|n| [0x86, 2, (n / 128) as u8, (n % 128) as u8])
        .collect();
    let point = tlv(0x30, &tlv(0xa0, &tlv(0xa0, &names)));
    forge::extension(&forge::id_ce(31), false, &tlv(0x30, &point))
}

/// What refuses a name over 1 MiB (PATH-041).
const OVER: &str = "ResourceLimitExceeded \"certificate_name_bytes\"";

/// The most octets of a certificate the path builder reads, but for the 600
/// or so of its other fields.
const ROOM: usize = 64_800;

/// `cert`, which no path goes through, filled to about `octets` in `shape`.
pub(super) fn filled(shape: Shape, mark: &str, octets: usize) -> Vec<u8> {
    let mut cert = Cert::ca(mark, 5, "another", 5);
    match shape {
        Shape::Extensions => {
            for _ in 0..octets / 9 {
                cert = cert.with(vec![0x30, 7, 6, 3, 0x2a, 3, 4, 4, 0]);
            }
        }
        Shape::ShortExtensions => {
            for _ in 0..octets / 7 {
                cert = cert.with(vec![0x30, 5, 6, 1, 0x2a, 4, 0]);
            }
        }
        Shape::LongExtension => {
            cert = cert.with(seq(&[oid(&vec![0x2a; octets]), vec![4, 0]]));
        }
        Shape::Purposes => {
            let purposes: Vec<&[u8]> = vec![&[0x2a, 3, 4]; octets / 5];
            cert = cert.with(forge::eku(&purposes));
        }
        Shape::Uris => cert = cert.with(uris(octets)),
        _ => {
            cert.subject = long_name(shape, mark, octets / 2);
            cert.issuer = long_name(shape, "of none", octets / 2);
        }
    }
    cert.der()
}

/// A certificate and the key that signs with it.
pub(super) struct Signs {
    pub(super) der: Vec<u8>,
    pub(super) key: u8,
}

fn identity_of(signs: &Signs) -> Identity {
    let root = identity();
    Identity {
        key: forge::key(signs.key),
        // By x509-cert alone: a signer over a limit of rssig's is made too.
        cert: ::der::Decode::from_der(&signs.der).unwrap(),
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    }
}

/// An Authenticode SignedData over `base_pe(true)` by `signer`, whose
/// certificate set is `certificates`, with `nested` in it.
pub(super) fn authenticode(
    signer: &Signs,
    certificates: &[Vec<u8>],
    nested: &[Vec<u8>],
) -> Vec<u8> {
    let content = image_content(&base_pe(true), true, None);
    let body = der::one(&content, 0x30).unwrap().body.to_vec();
    let unsigned = if nested.is_empty() {
        vec![]
    } else {
        vec![attr(cms::NESTED, nested.concat())]
    };
    let id = identity_of(signer);
    let si = signer_info(&id, &body, Some(cms::INDIRECT), vec![], unsigned);
    signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        certificates.concat(),
        si,
    )
}

pub(super) fn pe_of(signature: &[u8]) -> Vec<u8> {
    attach(base_pe(true), signature, true)
}

/// The root every path here ends at.
fn root() -> Vec<u8> {
    Cert::ca("R", 3, "R", 3).der()
}

/// A CRL of the CA `issuer`, DER, that says nothing.
fn full_crl(issuer: &[u8], key: u8) -> Vec<u8> {
    crate::trust::crl_under(issuer, key, vec![], |_| {})
}

/// A file and the roots and CRLs of its store.
#[derive(Default)]
struct Input {
    file: Vec<u8>,
    crls: Vec<Vec<u8>>,
    /// The roots of its store, or [`root`] alone when there are none here.
    roots: Vec<Vec<u8>>,
    /// Whether it is verified under `SignaturePolicy::Any`.
    any: bool,
    /// Whether only its integrity is verified, with no trust store.
    integrity_only: bool,
    /// What refuses it, as [`print_held`] says it, for
    /// a file that must not verify.
    refused: Option<&'static str>,
    /// For a file whose signatures fail, and for one of a row (l), how its
    /// verification ends, as [`failures::ended`] says it.
    ends: Option<String>,
    /// Whether the result is then asked for its certificates and its CRLs
    /// whole, as `--include certificates --include crls` asks (CLI-T021).
    included: bool,
    /// What its error's message is, where no limit refuses it.
    says: Option<String>,
    /// How many times the octets of the file and its roots it may hold, beside the
    /// 24 MiB: 40 where it says nothing.
    times: Option<usize>,
}

/// The SignerInfo of an RDP file by the certificate `der`, of key 1.
pub(super) fn rdp_info(der: &[u8]) -> Vec<u8> {
    let cert = crate::oid::certificate_from_der(der).unwrap();
    let sign = |b: &[u8]| {
        let signature: Signature = forge::key(1).sign(b);
        signature.to_der().as_bytes().to_vec()
    };
    rdp_signer(&cert, crypto::Hash::Sha256, false, sign, false)
}

/// An RDP file of these certificates and SignerInfos.
pub(super) fn rdp_of(certificates: &[Vec<u8>], infos: Vec<u8>) -> Vec<u8> {
    let cms = signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 7, 1])]),
        certificates.concat(),
        infos,
    );
    frame(&cms).into_bytes()
}

/// (a) An RDP file of `signers` signers, each with a certificate of its own
/// of as many distinct distribution points' URIs as fit, which a CRL with an
/// issuingDistributionPoint has the search read, beside one that says they
/// are good: every signer's are kept until the last is verified.
fn rdp_points(signers: u16) -> Input {
    let mut certificates = Vec::new();
    let mut infos = Vec::new();
    for n in 0..signers {
        let mut leaf = Cert::leaf("signer", 1, "R", 3).with(uris(ROOM));
        leaf.serial = tlv(2, &[&[1][..], &n.to_be_bytes()].concat());
        let der = leaf.der();
        infos.extend(rdp_info(&der));
        certificates.push(der);
    }
    // Its one name is none of theirs.
    let point = Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(tlv(
            0x30,
            &tlv(0xa0, &tlv(0xa0, &[0x86, 1, b'a'])),
        ))
        .unwrap(),
    };
    let r = forge::name("R");
    Input {
        file: rdp_of(&certificates, infos),
        crls: vec![
            crate::trust::crl_under(&r, 3, vec![point], |_| {}),
            full_crl(&r, 3),
        ],
        ..Input::default()
    }
}

/// (a) An RDP file of `signers` signers, each with a certificate of its own
/// under one issuer name in `shape` as long as fits, that lists the three usages of
/// which the issuer allows the last, beside `crls` CRLs of that issuer; and
/// `others` more certificates no signer uses.
fn rdp_signers(signers: u16, crls: usize, others: usize, shape: Shape) -> Input {
    rdp_signers_below(None, signers, crls, others, shape)
}

/// [`rdp_signers`] whose issuer has the extension `points` too.
fn rdp_signers_below(
    points: Option<Vec<u8>>,
    signers: u16,
    crls: usize,
    others: usize,
    shape: Shape,
) -> Input {
    let long = long_name(shape, "issuer", ROOM);
    let usages: [&[u8]; 3] = [
        &[43, 6, 1, 5, 5, 7, 3, 3],
        &[43, 6, 1, 5, 5, 7, 3, 1],
        &[43, 6, 1, 4, 1, 130, 55, 54, 1, 1],
    ];
    let mut ca = Cert::ca("X", 2, "R", 3).with(forge::eku(&usages[2..]));
    ca.subject = long.clone();
    if let Some(points) = points {
        ca = ca.with(points);
    }
    let mut certificates = vec![ca.der()];
    let mut infos = Vec::new();
    for n in 0..signers {
        let mut leaf = Cert::leaf("signer", 1, "X", 2);
        leaf.serial = tlv(2, &[&[1][..], &n.to_be_bytes()].concat());
        leaf.issuer = long.clone();
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&usages);
        let der = leaf.der();
        infos.extend(rdp_info(&der));
        certificates.push(der);
    }
    certificates.extend((0..others).map(|n| filled(Shape::Rdns, &format!("{n}"), ROOM)));
    let mut held: Vec<_> = (0..crls)
        .map(|n| {
            let other = Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4").into(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(vec![2, 1, n as u8]).unwrap(),
            };
            crate::trust::crl_under(&long, 2, vec![other], |_| {})
        })
        .collect();
    held.push(full_crl(&forge::name("R"), 3));
    Input {
        file: rdp_of(&certificates, infos),
        crls: held,
        ..Input::default()
    }
}

/// (d) [`rdp_signers`] of one signer and 62 CRLs, verified once more as only
/// OpenSSL finds the issuer's point in a partition of the root (CRL-010).
#[cfg(feature = "path-differential")]
fn verified_twice(shape: Shape) -> Input {
    let point = |tag: u8| {
        let name = seq(&[vec![6, 3, 0x55, 4, 3], tlv(tag, b"Acme_CA")]);
        let name = tlv(0xa4, &seq(&[tlv(0x31, &name)]));
        seq(&[tlv(0xa0, &tlv(0xa0, &name))])
    };
    let points = forge::extension(&[0x55, 0x1d, 31], false, &seq(&[point(0x13)]));
    let mut input = rdp_signers_below(Some(points), 1, 62, 0, shape);
    let scope = Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28").into(),
        critical: true,
        extn_value: ::der::asn1::OctetString::new(point(0x0c)).unwrap(),
    };
    let r = forge::name("R");
    let partition = crate::trust::crl_under(&r, 3, vec![scope], |_| {});
    input.crls.push(partition);
    input
}

/// A signature of (b): of a signer whose chain is of `cas` CAs under the root,
/// each certificate of two names in `shape` that `n` tells from another's.
fn chain(n: usize, cas: usize, shape: Shape, nested: &[Vec<u8>]) -> Vec<u8> {
    chain_of(ROOM, n, cas, shape, nested)
}

/// [`chain`], each certificate's names of `octets` octets together.
fn chain_of(octets: usize, n: usize, cas: usize, shape: Shape, nested: &[Vec<u8>]) -> Vec<u8> {
    let name = |level: usize| match level {
        0 => forge::name("R"),
        level => long_name(shape, &format!("{n} {level}"), octets / 2),
    };
    let mut certificates: Vec<_> = (1..=cas)
        .map(|level| {
            let above = if level == 1 { 3 } else { 2 };
            let mut ca = Cert::ca("X", 2, "X", above);
            (ca.subject, ca.issuer) = (name(level), name(level - 1));
            ca.serial = tlv(2, &[1, level as u8]);
            ca.der()
        })
        .collect();
    let mut leaf = Cert::leaf("signer", 1, "X", if cas == 0 { 3 } else { 2 });
    (leaf.subject, leaf.issuer) = (name(cas + 1), name(cas));
    let der = leaf.der();
    certificates.push(der.clone());
    authenticode(&Signs { der, key: 1 }, &certificates, nested)
}

/// (b) A PE of `signatures` plain signatures, 63 of them nested in the first,
/// each with a chain of its own of a signer and `cas` CAs, every certificate
/// as long as it can be, of two names in `shape`.
fn chains(signatures: usize, cas: usize, shape: Shape) -> Input {
    let nested: Vec<_> = (1..signatures).map(|n| chain(n, cas, shape, &[])).collect();
    Input {
        file: pe_of(&chain(0, cas, shape, &nested)),
        ..Input::default()
    }
}

/// (c) A PE of one signature by a short certificate under the root, beside
/// `count` certificates of `octets` octets in `shape` that no path goes
/// through; the path builder does not read one longer than [`ROOM`].
fn unused(count: usize, octets: usize, shape: Shape) -> Input {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let mut certificates = vec![der.clone()];
    certificates.extend((0..count).map(|n| filled(shape, &format!("{n}"), octets)));
    Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        crls: vec![full_crl(&forge::name("R"), 3)],
        // Half in each name.
        refused: (octets / 2 > 1 << 20).then_some(OVER),
        ..Input::default()
    }
}

/// (l) A PE of one signature whose issuer `X` has `keys` more certificates,
/// each of a public key of its own, of `octets` octets, that signs nothing,
/// and one that signed the 62 CRLs of `X` (CRL-007): each CRL names, by its key
/// identifier, all of them, so its signature is checked under each key. Found
/// by the independent judge of PR #395.
#[cfg(feature = "path-differential")]
fn long_keys_crls_name(keys: u8, octets: usize) -> Input {
    let extension = |id: &str, value: Vec<u8>| Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(id).into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let signer = 20;
    let another = |serial| {
        let mut cert = Cert::ca("X", signer, "R", 3);
        cert.serial = tlv(2, &[serial]);
        cert
    };
    let der = Cert::leaf("signer", 1, "X", 2).der();
    let mut certificates = vec![der.clone(), Cert::ca("X", 2, "R", 3).der()];
    certificates.extend((0..keys).map(|n| {
        let rsa = seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]),
            tlv(5, &[]),
        ]);
        let mut bits = vec![0, n];
        bits.resize(octets, 0x5a);
        let mut cert = another(100 + n);
        cert.spki = seq(&[rsa, tlv(3, &bits)]);
        cert.der()
    }));
    certificates.push(another(signer).der());
    let crls = (0..62).map(|mark| {
        let extensions = vec![
            extension("2.5.29.35", seq(&[tlv(0x80, &[signer; 4])])),
            extension("1.2.3.4", vec![4, 1, mark]),
        ];
        crate::trust::crl_under(&forge::name("X"), signer, extensions, |_| {})
    });
    Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        crls: crls.chain([full_crl(&forge::name("R"), 3)]).collect(),
        ..Input::default()
    }
}

/// The most octets of a name OpenSSL reads (`X509_NAME_MAX`,
/// `crypto/x509/x_name.c`), less what [`long_name`] puts before its RDNs.
#[cfg(feature = "path-differential")]
const NAME: usize = (1 << 20) - 100;

/// (c) An integrity-only PE of one signature whose signer's own certificate has
/// a subject of about `octets` octets in `shape`: the path builder, which reads
/// no certificate that long, is not asked.
#[cfg(feature = "path-differential")]
fn long_signer(octets: usize, shape: Shape) -> Input {
    let mut leaf = Cert::leaf("signer", 1, "R", 3);
    leaf.subject = long_name(shape, "signer", octets);
    let der = leaf.der();
    let signer = Signs {
        der: der.clone(),
        key: 1,
    };
    Input {
        file: pe_of(&authenticode(&signer, &[der], &[])),
        integrity_only: true,
        refused: (octets > 1 << 20).then_some(OVER),
        ..Input::default()
    }
}

/// (f) An integrity-only PE of `count` signatures, all but the first nested in
/// it, each of a signer of its own whose subject is as long as rssig reads (PATH-041).
#[cfg(feature = "path-differential")]
fn long_signers(count: usize, shape: Shape) -> Input {
    let one = |n: usize, nested: &[Vec<u8>]| {
        let mut leaf = Cert::leaf("signer", 1, "R", 3);
        leaf.subject = long_name(shape, &format!("{n}"), NAME);
        let der = leaf.der();
        let signer = Signs {
            der: der.clone(),
            key: 1,
        };
        authenticode(&signer, &[der], nested)
    };
    let nested: Vec<_> = (1..count).map(|n| one(n, &[])).collect();
    Input {
        file: pe_of(&one(0, &nested)),
        integrity_only: true,
        ..Input::default()
    }
}

/// (f) An integrity-only MSIX package whose signature holds, unused, three
/// certificates of an issuer as long as rssig reads: a few KB, as its
/// signature part is compressed, which the 4 MiB of APPX-014 bound expanded.
#[cfg(feature = "path-differential")]
fn long_names_in_a_package(shape: Shape) -> Input {
    let sign = |content: Vec<u8>| {
        let id = identity();
        let mut held = vec![id.cert.to_der().unwrap()];
        held.extend((0..3).map(|n| {
            let mut cert = Cert::ca("another", 5, "another", 5);
            cert.issuer = long_name(shape, &format!("{n}"), NAME);
            cert.der()
        }));
        failure_certificates::signed_over(id, content, &held, vec![])
    };
    let parts = appx_fixtures::parts("", crypto::Hash::Sha256);
    let (file, _) = bundle_report_figures::finish(parts, false, &sign);
    Input {
        file,
        integrity_only: true,
        ..Input::default()
    }
}

/// (g) An integrity-only package, or a bundle of `members` of it, whose signature is short:
/// beside a payload of 60 MiB, or with a manifest and content types of about 8 MiB
/// and 99,000 elements each.
#[cfg(feature = "path-differential")]
fn expanding(xml: bool, members: Option<usize>) -> Input {
    Input {
        file: bundle_report_figures::expanding(xml, members),
        integrity_only: true,
        ..Input::default()
    }
}

/// `file`, of which only the integrity is verified.
#[cfg(feature = "path-differential")]
fn integrity_of(file: Vec<u8>) -> Input {
    Input {
        file,
        integrity_only: true,
        ..Input::default()
    }
}

/// An integrity-only MSIX package whose manifest has `declared` in its root's tag
/// and holds `elements`.
#[cfg(feature = "path-differential")]
fn manifest_of(declared: &str, elements: &str) -> Input {
    integrity_of(appx_fixtures::filled_package(
        MANIFEST, "Package", declared, elements,
    ))
}

/// (g) A manifest of the most elements the parser reads, but for a few, each of
/// as many empty attributes as `XML_LIMIT` leaves room for: what is found to make
/// XML hold the most for its octets, but for namespaces.
#[cfg(feature = "path-differential")]
fn small_attributes() -> Input {
    let attributes: String = ('a'..='p').map(|name| format!(" {name}=\"\"")).collect();
    manifest_of("", &format!("<x{attributes}/>").repeat(97_000))
}

/// What refuses the documents over the limit of APPX-015.
#[cfg(feature = "path-differential")]
const APPX_015: &str =
    "InvalidAppx \"XML takes too many namespace and attribute comparisons to read\"";
/// What refuses a `.wsf` over the limit of WSH-010.
#[cfg(feature = "path-differential")]
const WSH_010: &str =
    "InvalidWsh \"XML takes too many namespace and attribute comparisons to read\"";

/// (h) A manifest that declares `count` namespaces at its root and holds 99,000
/// elements that declare one each, into every one of which the XML parser
/// copies the root's: refused since LIMIT-T058.
#[cfg(feature = "path-differential")]
fn namespaces(count: usize) -> Input {
    Input {
        refused: (count > 0).then_some(APPX_015),
        ..manifest_of(
            &xml_shapes::namespaces(count),
            &"<x xmlns:z=\"u\"/>".repeat(99_000),
        )
    }
}

/// (h) A manifest of one element of `count` empty attributes, each of which the XML
/// parser compares with every one before it: refused since LIMIT-T058.
#[cfg(feature = "path-differential")]
fn attributes(count: usize) -> Input {
    let attributes: String = (0..count).map(|n| format!(" a{n:x}=\"\"")).collect();
    let element = format!("<x{attributes}/>");
    Input {
        refused: Some(APPX_015),
        ..manifest_of("", &element)
    }
}

/// An integrity-only WSF whose job has `declared` in its tag and holds `elements`;
/// signed, or with a signature of two octets, which does not parse.
#[cfg(feature = "path-differential")]
fn wsf_of(declared: &str, elements: &str, signed: bool) -> Input {
    let body = format!("<job{declared}>{elements}</job>\r\n");
    let sign = |content: &[u8]| {
        let id = identity();
        let held = [id.cert.to_der().unwrap()];
        match signed {
            true => failure_certificates::signed_over(id, content.to_vec(), &held, vec![]),
            false => vec![0x30, 0],
        }
    };
    integrity_of(wsh_fixtures::wsf_signed_by(&body, &sign))
}

/// (h) A WSF whose job declares 300 namespaces and holds 99,000 elements
/// that declare one each, as [`namespaces`]: refused since LIMIT-T058, signed or
/// not, as the limit is asked before a signature is read.
#[cfg(feature = "path-differential")]
fn namespaces_in_a_wsf(signed: bool) -> Input {
    let elements = "<x xmlns:z=\"u\"/>".repeat(99_000);
    Input {
        refused: Some(WSH_010),
        ..wsf_of(&xml_shapes::namespaces(300), &elements, signed)
    }
}

/// What a document is filled with to the limit of APPX-015 and WSH-010.
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Xml {
    /// 8 MB of text alone, to compare with.
    Plain,
    /// The same, about as long as [`Xml::Pairs`] and [`Xml::PackedPairs`].
    ShortPlain,
    /// Namespaces at the root, above 98,000 elements that declare one each.
    Namespaces,
    /// Attributes, as many in each element as may be, in 8 MB of elements.
    Attributes,
    /// The same, with the prefix `xml`.
    Prefixed,
    /// In 8 MB of elements, attributes of one local name, each in a namespace
    /// of its own whose name of 1,000 octets differs in the last.
    LongNames,
    /// Distinct declarations in descending order, as many as may be, one to an
    /// element: the parser puts each at the front of a sorted list.
    Pairs,
    /// The same, 64 to an element.
    PackedPairs,
    /// The same, one to an element, in 8 MB of text, which allows the most.
    SparsePairs,
    /// In 8 MB, namespaces of 60 octets at the root, above elements that each declare a
    /// new one and have 20 attributes of those above and one of `xml`.
    Mixture,
    /// In so many octets, one element of as many attributes as may be, with one
    /// of `prefixes` prefixes, at random, of two namespace names
    /// ([`xml_shapes::irregular`]).
    TwoNames { octets: usize, prefixes: usize },
    /// The same, but six of ten attributes, at random, have a prefix.
    SomePrefixed { octets: usize, prefixes: usize },
    /// Namespaces at the root, all of them declared again on each of ten levels, in
    /// 8 MB of such nests.
    AllAgain,
    /// The same, but a tenth of them, at random ([`xml_shapes::tenth_again`]).
    TenthAgain,
    /// 98,000 elements inside each other that each declare one prefix again: the
    /// most the count of the limit holds of open elements.
    Open,
    /// One tag of 100,000 namespaces, which the limit refuses: what the count
    /// reads of it.
    OneTag,
}

/// A part of a package or a WSF that is filled as [`Xml`] says.
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reader {
    Manifest,
    ContentTypes,
    BlockMap,
    BundleManifest,
    /// The manifest of a bundle's one package.
    Member,
    Wsf,
}

#[cfg(feature = "path-differential")]
impl Xml {
    /// The declarations of the root and the elements below it, with `count`
    /// of what is as many as may be, each element begun by `element`, a name
    /// and the attributes the reader needs.
    fn filling(self, count: usize, element: &dyn Fn(usize) -> String) -> (String, String) {
        const OCTETS: usize = 8_380_000;
        const ELEMENTS: usize = 98_000;
        let elements = |octets: usize, attributes: &dyn Fn(usize) -> String| {
            let mut text = String::with_capacity(octets);
            for n in 0..ELEMENTS {
                let one = format!("<{}{}/>", element(n), attributes(n));
                if text.len() + one.len() > octets {
                    break;
                }
                text += &one;
            }
            text
        };
        // `count` namespaces whose names of `octets` differ at the end.
        let named = |octets: usize| -> String {
            let head = "u".repeat(octets - 3);
            let name = xml_shapes::name;
            (0..count)
                .map(|n| format!(" xmlns:{}=\"{head}{}\"", name(n), name(n)))
                .collect()
        };
        match self {
            Self::Plain => (String::new(), "t".repeat(OCTETS)),
            Self::ShortPlain => (String::new(), "t".repeat(210_000)),
            Self::Namespaces => (
                xml_shapes::namespaces(count),
                elements(OCTETS, &|_| " xmlns:z=\"u\"".into()),
            ),
            Self::Attributes | Self::Prefixed => {
                let prefix = if self == Self::Prefixed { "xml:" } else { "" };
                let attributes = xml_shapes::attributes(prefix, count);
                (String::new(), elements(OCTETS, &|_| attributes.clone()))
            }
            Self::LongNames => {
                let declared = named(1_000);
                let one = |n| format!(" {}:a=\"\"", xml_shapes::name(n));
                let attributes: String = (0..count).map(one).collect();
                let left = OCTETS - declared.len();
                (declared, elements(left, &|_| attributes.clone()))
            }
            Self::Pairs | Self::PackedPairs | Self::SparsePairs => {
                let in_one = if self == Self::PackedPairs { 64 } else { 1 };
                let descending: Vec<_> = (0..count).rev().collect();
                let one = |n: &usize| format!(" xmlns:{}=\"\"", xml_shapes::name(*n));
                let mut text = String::new();
                for (n, own) in descending.chunks(in_one).enumerate() {
                    let own: String = own.iter().map(one).collect();
                    text += &format!("<{}{own}/>", element(n));
                }
                if self == Self::SparsePairs {
                    text += &"t".repeat(OCTETS.saturating_sub(text.len()));
                }
                (String::new(), text)
            }
            Self::Mixture => {
                let used = |n| {
                    let (prefix, local) = (n % count, n / count);
                    let name = xml_shapes::name;
                    format!(" {}:{}=\"\"", name(prefix), name(local))
                };
                let attributes: String = (0..20).map(used).collect();
                let one = |n: usize| {
                    let new = xml_shapes::name(ELEMENTS - n);
                    format!(" xmlns:z=\"{new}\"{attributes} xml:a=\"\"")
                };
                (named(60), elements(OCTETS - 100 * count, &one))
            }
            Self::TwoNames { octets, prefixes } | Self::SomePrefixed { octets, prefixes } => {
                let of_ten = if matches!(self, Self::TwoNames { .. }) {
                    10
                } else {
                    6
                };
                let mut text = xml_shapes::irregular(prefixes, count, of_ten);
                text += &"t".repeat(octets.saturating_sub(text.len()));
                (String::new(), text)
            }
            Self::AllAgain => {
                let declared = xml_shapes::namespaces(count);
                let name = element(0);
                let nest =
                    format!("<{name}{declared}>").repeat(10) + &format!("</{name}>").repeat(10);
                let times = ((OCTETS - declared.len()) / nest.len()).min(ELEMENTS / 10);
                (declared, nest.repeat(times))
            }
            // Room for the root's, and for the nest that passes the octets.
            Self::TenthAgain => {
                xml_shapes::tenth_again(count, &element(0), OCTETS - 30 * count, ELEMENTS)
            }
            Self::Open => {
                let start = format!("<{}{}>", element(0), xml_shapes::namespaces(1));
                let end = format!("</{}>", element(0));
                (
                    String::new(),
                    start.repeat(ELEMENTS) + &end.repeat(ELEMENTS),
                )
            }
            Self::OneTag => {
                let element = format!("<{}{}/>", element(0), xml_shapes::namespaces(100_000));
                (String::new(), element)
            }
        }
    }
}

/// (h) A document of `reader` filled with as much of `xml` as the limit lets
/// be read there, and refused, if it is, for what it holds after it was read.
#[cfg(feature = "path-differential")]
fn at_the_limit(reader: Reader, xml: Xml) -> Input {
    // Judged in the file itself, as what else its documents declare counts too.
    let is_read = |count: usize| xml_share(&filled_with(reader, xml, count).file) <= 1.0;
    let count = match xml {
        Xml::Plain | Xml::ShortPlain | Xml::Open => 0,
        _ => {
            let (mut most, mut over) = match xml {
                // The parser itself reads no more than 65,535 distinct declarations.
                Xml::Pairs | Xml::PackedPairs | Xml::SparsePairs => (1, 65_536),
                Xml::TwoNames { .. } | Xml::SomePrefixed { .. } => (1, 65_536),
                _ => (1, 4_096),
            };
            assert!(is_read(most) && !is_read(over));
            while over - most > 1 {
                let middle = usize::midpoint(most, over);
                if is_read(middle) {
                    most = middle;
                } else {
                    over = middle;
                }
            }
            most
        }
    };
    // Printed by the process that makes the input.
    std::println!("{reader:?} of {xml:?}: {count}");
    filled_with(reader, xml, count)
}

/// A document of `reader` filled with `count` of `xml`.
#[cfg(feature = "path-differential")]
fn filled_with(reader: Reader, xml: Xml, count: usize) -> Input {
    use appx_fixtures::{BM, CT, filled_package};
    let element = |n: usize| match reader {
        Reader::ContentTypes if xml == Xml::Namespaces => {
            format!("Default Extension=\"q{n:x}\" ContentType=\"x\"")
        }
        Reader::BundleManifest => "Resource".into(),
        _ => String::from("x"),
    };
    let (declared, elements) = xml.filling(count, &element);
    let sign = |content| signed_with(crypto::Hash::Sha256, content);
    let attribute = "InvalidAppx \"unsupported XML attribute: AAA\"";
    let (input, refused) = match reader {
        Reader::Manifest => (manifest_of(&declared, &elements), None),
        Reader::ContentTypes => (
            integrity_of(filled_package(CT, "Types", &declared, &elements)),
            match xml {
                Xml::Namespaces => None,
                _ => Some("InvalidAppx \"unsupported content-types element\""),
            },
        ),
        Reader::BlockMap => (
            integrity_of(filled_package(BM, "BlockMap", &declared, &elements)),
            Some("InvalidAppx \"block map must cover every payload part exactly once\""),
        ),
        Reader::BundleManifest => {
            let child = manifest_of("", "").file;
            let file =
                bundle_report_figures::filled_bundle_of(&child, 1, &declared, &elements, &sign);
            (
                integrity_of(file.0),
                (xml == Xml::Attributes).then_some(attribute),
            )
        }
        Reader::Member => {
            let child = manifest_of(&declared, &elements).file;
            let file = bundle_report_figures::bundle_of(&child, 1, &sign).0;
            (integrity_of(file), None)
        }
        Reader::Wsf => (wsf_of(&declared, &elements, true), None),
    };
    Input { refused, ..input }
}

/// What refuses an MSI whose streams share chains too long.
#[cfg(feature = "path-differential")]
const CHAINS: &str =
    "InvalidMsi \"MSI container: MSI streams share chains that take too many steps to follow\"";

/// What refuses an MSI whose names collide too often.
#[cfg(feature = "path-differential")]
const COLLIDING: &str = "InvalidMsi \"MSI container: MSI entry names collide too often\"";

/// (i) An integrity-only MSI of `count` `entries` below `depth` storages, whose names
/// are of 31 characters of three octets each, so that a path is as long as it can be.
#[cfg(feature = "path-differential")]
fn deep_entries(
    refused: Option<&'static str>,
    entries: msi_fixtures::Entries,
    count: usize,
    depth: usize,
    siblings: msi_fixtures::Siblings,
) -> Input {
    let sign = |content: &[u8]| {
        let id = identity();
        let held = [id.cert.to_der().unwrap()];
        failure_certificates::signed_over(id, content.to_vec(), &held, vec![])
    };
    Input {
        file: msi_fixtures::deep(entries, count, depth, siblings, &sign),
        refused,
        integrity_only: true,
        ..Input::default()
    }
}

/// (f) An MSI of one signature by a short certificate under the root, beside one
/// unused of two names as long as rssig reads: its verification copies the
/// signature out of the file, which a PE's borrows.
#[cfg(feature = "path-differential")]
fn long_names_in_an_msi(shape: Shape) -> Input {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let held = [der.clone(), filled(shape, "0", 2 * NAME)];
    let id = identity_of(&Signs { der, key: 1 });
    Input {
        file: msi_fixtures::signed_by(&|content| {
            failure_certificates::signed_over(&id, content.to_vec(), &held, vec![])
        }),
        crls: vec![full_crl(&forge::name("R"), 3)],
        ..Input::default()
    }
}

/// (f) [`unused`] of `count` certificates in an MSI, or in a PowerShell script:
/// the signature is copied out of either.
#[cfg(feature = "path-differential")]
fn unused_elsewhere(script: bool, count: usize, shape: Shape) -> Input {
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let mut held = vec![der.clone()];
    held.extend((0..count).map(|n| filled(shape, &format!("{n}"), ROOM)));
    let id = identity_of(&Signs { der, key: 1 });
    let sign =
        |content: &[u8]| failure_certificates::signed_over(&id, content.to_vec(), &held, vec![]);
    Input {
        file: match script {
            true => powershell_fixtures::signed_by(&sign),
            false => msi_fixtures::signed_by(&sign),
        },
        crls: vec![full_crl(&forge::name("R"), 3)],
        ..Input::default()
    }
}

/// (f) An integrity-only MSI of one signature and its PKCS#9 countersignature, each of
/// a signer of its own whose subject is as long as rssig reads: two certificates
/// that a verification needs decoded at once.
#[cfg(feature = "path-differential")]
fn long_countersigner_in_an_msi(shape: Shape) -> Input {
    let party = |mark: &str, purpose: u8, serial: u8| {
        let mut leaf = Cert::leaf("signer", 1, "R", 3);
        leaf.subject = long_name(shape, mark, NAME);
        leaf.serial = tlv(2, &[serial]);
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&[&[43, 6, 1, 5, 5, 7, 3, purpose]]);
        let der = leaf.der();
        (
            identity_of(&Signs {
                der: der.clone(),
                key: 1,
            }),
            der,
        )
    };
    let ((signer, own), (tsa, tsa_der)) = (party("signer", 3, 5), party("authority", 8, 6));
    let sign = |content: &[u8]| {
        let body = der::one(content, 0x30).unwrap().body;
        // Deterministic, so the countersigned value is the one written below.
        let plain = signer_info(&signer, body, Some(cms::INDIRECT), vec![], vec![]);
        let value = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
        let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
        let countersignature = signer_info(&tsa, value, None, vec![time], vec![]);
        failure_certificates::signed_over(
            &signer,
            content.to_vec(),
            &[own.clone(), tsa_der.clone()],
            vec![attr(cms::COUNTERSIGN, countersignature)],
        )
    };
    Input {
        file: msi_fixtures::signed_by(&sign),
        integrity_only: true,
        ..Input::default()
    }
}

/// What fills a CRL of (d).
#[derive(Clone, Copy, Debug)]
enum Filling {
    /// Its issuer's name, in this shape.
    Issuer(Shape),
    /// Its issuer's name, the one directoryName of this kind.
    IssuerOf(Named),
    /// Entries of a one-octet serial and nothing else.
    Entries,
    /// Entries with a reasonCode.
    Reasons,
    /// Extensions of no value, in this shape.
    Extensions(Shape),
    /// One extension.
    Extension,
    /// The names of its critical issuingDistributionPoint (LIMIT-T054).
    Point(Named),
    /// The authorityCertIssuer of its authorityKeyIdentifier.
    Authority(Named),
    /// Half `Point`, half `Authority`.
    Both(Named),
}

/// What the names of a CRL's extension are.
#[derive(Clone, Copy, Debug)]
enum Named {
    /// Empty URIs, two octets each.
    EmptyUris,
    /// An x400Address, which x509-cert does not decode, and empty URIs.
    X400ThenEmptyUris,
    /// Empty URIs and an x400Address.
    EmptyUrisThenX400,
    /// URIs that differ up to 2^21, 5 octets each.
    Uris,
    /// Empty directoryNames, 4 octets each.
    EmptyDirectories,
    /// directoryNames of one attribute that differ up to 2^21, 18 octets each.
    Directories,
    /// One directoryName, in this shape: what a CRL's issuer costs, too.
    Directory(Shape),
    /// One directoryName of RDNs of one attribute, the first RDN of two that
    /// are out of order, so that the whole is copied to put them in order.
    Misordered,
    /// One RDN relative to the CRL's issuer, of attributes of types that differ
    /// and no value, 9 octets each, out of order.
    Relative,
}

impl Named {
    /// A DistributionPointName of about `octets` octets: a fullName, but for
    /// `Relative`.
    fn value(self, octets: usize) -> Vec<u8> {
        const X400: [u8; 4] = [0xa3, 2, 5, 0];
        // Three ASCII octets that differ for each `n`.
        let distinct = |n: usize| [n >> 14, n >> 7, n].map(|octet| octet as u8 & 0x7f);
        let empty = || [0x86, 0].repeat(octets / 2);
        let each = |size: usize, one: &dyn Fn([u8; 3]) -> Vec<u8>| -> Vec<u8> {
            (0..octets / size).flat_map(|n| one(distinct(n))).collect()
        };
        let attribute =
            |value: [u8; 3]| tlv(0x30, &[&[6, 3, 0x55, 4, 3, 0x0c, 3][..], &value].concat());
        let names = match self {
            Self::EmptyUris => empty(),
            Self::X400ThenEmptyUris => [&X400[..], &empty()].concat(),
            Self::EmptyUrisThenX400 => [&empty()[..], &X400].concat(),
            Self::Uris => each(5, &|value| tlv(0x86, &value)),
            Self::EmptyDirectories => [0xa4, 2, 0x30, 0].repeat(octets / 4),
            Self::Directories => each(18, &|value| {
                tlv(0xa4, &tlv(0x30, &tlv(0x31, &attribute(value))))
            }),
            Self::Directory(shape) => tlv(0xa4, &long_name(shape, "n", octets)),
            Self::Misordered => {
                let attribute = |value| [0x30, 8, 6, 3, 0x2a, 3, 4, 0x0c, 1, value];
                let head = tlv(0x31, &[attribute(b'B'), attribute(b'A')].concat());
                let one = [0x31, 9, 0x30, 7, 6, 3, 0x2a, 3, 4, 5, 0];
                let rdns = [head, one.repeat(octets / one.len())].concat();
                tlv(0xa4, &tlv(0x30, &rdns))
            }
            Self::Relative => {
                let count = octets / 9;
                let rdn = (0..count).rev().flat_map(|n| {
                    let [a, b, c] = distinct(n);
                    assert!(a < 0x56, "{count} attributes");
                    [0x30, 7, 6, 3, 0x2a + a, b, c, 0x0c, 0]
                });
                let rdn: Vec<u8> = rdn.collect();
                return tlv(0xa1, &rdn);
            }
        };
        tlv(0xa0, &names)
    }
}

/// (d) One short signature beside `count` CRLs of about `octets` octets each,
/// of the signer's issuer but for those a name fills.
fn stored(count: usize, octets: usize, filling: Filling) -> Input {
    let short = forge::name("R");
    let extension = |oid: &str, value: &[u8]| Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid).into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let mut crls: Vec<_> = (0..count)
        .map(|n| {
            let number = extension("1.2.3.4", &[2, 1, n as u8]);
            let entries = |each: usize, with: Option<Vec<Extension>>| {
                let revoked = |at: usize| crate::x509_model::RevokedCert {
                    serial_number: crate::x509_model::tests::listed(
                        SerialNumber::new(&(at as u32 + 1_000).to_be_bytes()[1..]).unwrap(),
                    ),
                    revocation_date: Time::UtcTime(
                        ::der::asn1::UtcTime::from_unix_duration(Duration::from_secs(NOW - 60))
                            .unwrap(),
                    ),
                    crl_entry_extensions: with.clone(),
                };
                (0..octets / each).map(revoked).collect::<Vec<_>>()
            };
            match filling {
                Filling::Issuer(shape) => {
                    let issuer = long_name(shape, &format!("{n}"), octets);
                    crate::trust::crl_under(&issuer, 5, vec![number], |_| {})
                }
                Filling::IssuerOf(named) => {
                    // `[0]` names, `[4]` a directoryName, the Name.
                    let names = named.value(octets);
                    let directory = der::one(&names, 0xa0).unwrap().body;
                    let issuer = der::one(directory, 0xa4).unwrap().body;
                    crate::trust::crl_under(issuer, 5, vec![number], |_| {})
                }
                Filling::Entries => crate::trust::crl_under(&short, 3, vec![number], |tbs| {
                    tbs.revoked_certificates = Some(entries(22, None));
                }),
                Filling::Reasons => crate::trust::crl_under(&short, 3, vec![number], |tbs| {
                    let reason = extension("2.5.29.21", &[10, 1, 1]);
                    tbs.revoked_certificates = Some(entries(36, Some(vec![reason])));
                }),
                Filling::Extensions(shape) => {
                    let (id, count) = match shape {
                        Shape::ShortExtensions => (vec![0x2a], octets / 7),
                        Shape::LongExtension => (vec![0x2a; octets], 1),
                        _ => (vec![0x2a, 3, 4], octets / 9),
                    };
                    let mut empty = extension("1.2.3.4", &[]);
                    empty.extn_id = crate::x509_model::Oid::unchecked(&id);
                    let filler = vec![empty; count];
                    crate::trust::crl_under(&short, 3, [vec![number], filler].concat(), |_| {})
                }
                Filling::Extension => {
                    let filler = extension("1.2.3.5", &vec![0; octets]);
                    crate::trust::crl_under(&short, 3, vec![number, filler], |_| {})
                }
                Filling::Point(_) | Filling::Authority(_) | Filling::Both(_) => {
                    let point = |named: Named, octets| {
                        let mut point =
                            extension("2.5.29.28", &tlv(0x30, &tlv(0xa0, &named.value(octets))));
                        point.critical = true;
                        point
                    };
                    let authority = |named: Named, octets| {
                        // `[1]` and a serial, as the two stand together.
                        let mut names = named.value(octets);
                        names[0] = 0xa1;
                        names.extend([0x82, 1, 1]);
                        extension("2.5.29.35", &tlv(0x30, &names))
                    };
                    let filled = match filling {
                        Filling::Point(named) => vec![point(named, octets)],
                        Filling::Authority(named) => vec![authority(named, octets)],
                        Filling::Both(named) => {
                            vec![point(named, octets / 2), authority(named, octets / 2)]
                        }
                        _ => vec![],
                    };
                    crate::trust::crl_under(&short, 3, [vec![number], filled].concat(), |_| {})
                }
            }
        })
        .collect();
    crls.push(full_crl(&short, 3));
    Input {
        crls,
        ..unused(0, 0, Shape::Rdns)
    }
}

/// Counts the octets of what a decoded value or a report holds by its lists,
/// boxes and texts, and refuses a list with room for more than it holds.
#[derive(Default)]
struct Room(usize);

impl Room {
    fn list<T>(&mut self, list: &Vec<T>, what: &str) {
        assert_eq!(list.capacity(), list.len(), "{what} has room to spare");
        self.0 += list.capacity() * size_of::<T>();
    }

    /// A text, whose room may be a few octets more than it needs.
    fn text(&mut self, text: &String) {
        self.0 += text.capacity();
    }

    fn name(&mut self, name: Name) {
        self.list(&name.0, "a decoded name");
        for rdn in name.0 {
            let attributes = rdn.0;
            self.list(&attributes, "a decoded RDN");
            self.0 += attributes
                .iter()
                .map(|attribute| attribute.oid.boxed() + attribute.value.value().len())
                .sum::<usize>();
        }
    }

    fn extensions(&mut self, extensions: Option<Vec<Extension>>) {
        let Some(extensions) = extensions else { return };
        self.list(&extensions, "a decoded list of extensions");
        self.0 += extensions
            .iter()
            .map(|extension| extension.extn_id.boxed() + extension.extn_value.as_bytes().len())
            .sum::<usize>();
    }

    fn reported_name(&mut self, name: &crate::domain::DistinguishedName) {
        self.text(&name.display);
        for texts in [
            &name.common_names,
            &name.organizations,
            &name.organizational_units,
            &name.countries,
        ] {
            self.list(texts, "the texts of a type");
            texts.iter().for_each(|text| self.text(text));
        }
        self.list(&name.rdns, "a reported name");
        for rdn in &name.rdns {
            self.list(rdn, "a reported RDN");
            for attribute in rdn {
                self.text(&attribute.oid);
                attribute.value.iter().for_each(|text| self.text(text));
                self.text(&attribute.asn1_tag);
                self.text(attribute.raw_value_hex.as_ref().unwrap());
            }
        }
    }

    fn reported_extensions(&mut self, extensions: &Vec<crate::domain::ExtensionReport>) {
        self.list(extensions, "the reported extensions");
        for extension in extensions {
            self.text(&extension.oid);
            self.text(extension.value_der_hex.as_ref().unwrap());
        }
    }
}

/// What a certificate and its report hold is a small multiple of its octets,
/// whatever fills it, and so is it for a CRL: their lists have the room they
/// need, where one of a single attribute had room for four (LIMIT-T049). The
/// lists of a certificate's report that do not grow with it are not counted.
#[test]
fn what_is_decoded_and_reported_holds_no_room_to_spare() {
    // The most found are 8.8 and 17.7 times, on a 64-bit target, but for a
    // report of `Pairs`, 18.4, of types of one octet, 18.8 (LIMIT-T056,
    // ALG-T009), and of `Repeats`, 19.8 (PATH-048).
    let decoded_times = 9;
    let reported_times = |shape| match shape {
        Shape::Pairs | Shape::ShortRdns | Shape::ShortPairs => 19,
        Shape::Repeats => 20,
        _ => 18,
    };
    let held = |what: &str, room: Room, octets: usize, times: usize| {
        assert!(
            room.0 <= times * octets,
            "{what} holds {} octets of {octets}, {:.1} times",
            room.0,
            room.0 as f64 / octets as f64
        );
    };
    for shape in SHAPES {
        let der = filled(shape, "long", 20_000);
        let certificate = crate::report::DecodedCertificate::decode(&der).unwrap();
        let report = certificate.object().report();
        let mut room = Room::default();
        room.text(report.der_hex.as_ref().unwrap());
        room.reported_name(&report.subject);
        room.reported_name(&report.issuer);
        room.reported_extensions(&report.extensions);
        if let Some(usage) = &report.extended_key_usage {
            room.list(&usage.usages, "the reported purposes");
            usage.usages.iter().for_each(|usage| room.text(&usage.oid));
        }
        held(
            &format!("the report of {shape:?}"),
            room,
            der.len(),
            reported_times(shape),
        );
        let tbs = crate::oid::certificate_from_der(&der)
            .unwrap()
            .tbs_certificate;
        let mut room = Room::default();
        room.name(tbs.subject);
        room.name(tbs.issuer);
        room.extensions(tbs.extensions);
        held(&format!("{shape:?}"), room, der.len(), decoded_times);
    }
    let fillings = SHAPES[..9].iter().map(|shape| Filling::Issuer(*shape));
    for filling in fillings.chain([
        Filling::Entries,
        Filling::Reasons,
        Filling::Extensions(Shape::Extensions),
        Filling::Extensions(Shape::ShortExtensions),
        Filling::Extensions(Shape::LongExtension),
        Filling::Extension,
    ]) {
        let der = stored(1, 20_000, filling).crls.remove(0);
        let crl = crate::oid::crl_from_der(&der).unwrap();
        let object = crate::x509::Crl::from_der(&der).unwrap();
        let mut room = Room::default();
        room.reported_name(&object.issuer());
        room.reported_extensions(&object.extensions());
        let shape = match filling {
            Filling::Issuer(shape) | Filling::Extensions(shape) => shape,
            _ => Shape::Rdns,
        };
        held(
            &format!("what the object of a CRL reports, {filling:?}"),
            room,
            der.len(),
            reported_times(shape),
        );
        let tbs = crl.tbs_cert_list;
        let mut room = Room::default();
        room.name(tbs.issuer);
        room.extensions(tbs.crl_extensions);
        if let Some(entries) = tbs.revoked_certificates {
            room.list(&entries, "a decoded CRL");
            for entry in entries {
                room.0 += entry.serial_number.as_bytes().len();
                room.extensions(entry.crl_entry_extensions);
            }
        }
        held(
            &format!("a CRL, {filling:?}"),
            room,
            der.len(),
            decoded_times,
        );
    }
}

/// Giving back the room its lists do not need changes nothing a decoded
/// certificate or CRL holds, nor its order: each is what the engine's model decodes, for
/// every committed one that it reads without help and one of each
/// shape and filling here (LIMIT-T049).
#[test]
fn a_decoded_certificate_and_crl_are_as_the_model_decodes_them() {
    use ::der::Decode;
    let (mut certificates, mut crls) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(generated_fixtures::fixtures_dir()).unwrap() {
        let path = entry.unwrap().path();
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("der") => certificates.push(std::fs::read(&path).unwrap()),
            Some("crl") => crls.push(std::fs::read(&path).unwrap()),
            _ => {}
        }
    }
    certificates.extend(SHAPES.map(|shape| filled(shape, "long", 2_000)));
    for filling in [
        Filling::Issuer(Shape::Attributes),
        Filling::Entries,
        Filling::Reasons,
        Filling::Extensions(Shape::Extensions),
    ] {
        crls.push(stored(1, 2_000, filling).crls.remove(0));
    }
    let mut compared = [0; 2];
    for der in certificates {
        if let (Ok(ours), Ok(own)) = (
            crate::oid::certificate_from_der(&der),
            Certificate::from_der(&der),
        ) {
            assert_eq!(ours, own);
            compared[0] += 1;
        }
    }
    for der in crls {
        if let (Ok(ours), Ok(own)) = (
            crate::oid::crl_from_der(&der),
            crate::x509_model::CertificateList::from_der(&der),
        ) {
            assert_eq!(ours, own);
            compared[1] += 1;
        }
    }
    assert!(
        compared[0] > 10 && compared[1] > 100,
        "only {compared:?} were compared"
    );
}

/// The result of `input`'s verification, how many
/// certificate reports it built, and the most decoded certificates it held at
/// once.
fn verified(input: &Input, format: crate::format::Format) -> (crate::Verification, usize, isize) {
    use crate::report::{DECODED_HELD, REPORTS_BUILT};
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &input.crls {
        store.add_crl(crl).unwrap();
    }
    REPORTS_BUILT.with(|built| built.set(0));
    DECODED_HELD.with(|held| held.set((0, 0)));
    let bundle = crate::verify::verify_inner_budget(
        &input.file,
        &opts(Some(&store), !input.crls.is_empty()),
        format,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let (left, most) = DECODED_HELD.with(core::cell::Cell::get);
    assert_eq!(left, 0, "a decoded certificate outlived its verification");
    (bundle, REPORTS_BUILT.with(core::cell::Cell::get), most)
}

/// A signature holds one object of each certificate its SignedData carries:
/// that its signer and its path hold, but for the configured root's, is the
/// one `certificates` lists, not a second (LIMIT-T049), and a verification
/// builds no report of one. Compared by address, for a PE of two signatures
/// and an RDP file of two signers.
#[test]
fn a_signature_holds_one_object_of_each_certificate() {
    use crate::format::Format;
    // Two signatures of a signer and two CAs each; two signers, their issuer
    // and a certificate neither uses in one SignedData.
    for (input, format, certificates, sets) in [
        (chains(2, 2, Shape::Cns), Format::Pe, 3, 2),
        (rdp_signers(2, 1, 1, Shape::Cns), Format::Rdp, 4, 1),
    ] {
        let (bundle, built, _) = verified(&input, format);
        assert_eq!(bundle.verified().count(), 2);
        for (index, signature) in bundle.verified().enumerate() {
            let listed = signature.certificates();
            assert_eq!(listed.len(), certificates);
            let is_listed =
                |held: &crate::x509::Certificate| listed.iter().any(|one| one_object(one, held));
            assert!(
                is_listed(signature.signer()),
                "signature {index} holds a second object of its signer"
            );
            let path = signature.path().unwrap().certificates();
            let (_, below) = path.split_last().unwrap();
            assert!(
                below.iter().all(is_listed),
                "signature {index} holds a second object of a certificate of its path"
            );
        }
        // And the root's, one for the file.
        assert_eq!(objects_held(&bundle), certificates * sets + 1);
        assert_eq!(built, 0);
    }
}

/// What an answer gains when it is asked for its certificates and CRLs whole
/// is their PEM, held with the room it needs: at most seven fifths of the
/// octets of each distinct certificate and of each CRL, and 64 octets of
/// markers for each, beside what the verification held (CLI-T021). Each PEM
/// is written from the octets its object holds, which are read into nothing:
/// asking leaves the result's objects where they are. A path holds an object
/// for each of its certificates, which gives its name, and two paths that
/// end at one root share the root's.
#[test]
fn what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes() {
    use crate::format::Format;
    let room = |octets: usize| octets * 7 / 5 + 64;
    for (input, format) in [
        (chains(2, 6, Shape::Pairs), Format::Pe),
        (rdp_signers(2, 2, 1, Shape::Cns), Format::Rdp),
    ] {
        let (bundle, _, _) = verified(&input, format);
        // The octets a CRL's PEM is written from are those its object held
        // before it was asked: the same allocation, not a copy made to ask.
        let held: Vec<_> = bundle.crls.iter().map(|crl| crl.der().as_ptr()).collect();
        let include = crate::Include::none().certificates(true).crls(true);
        let answer = bundle.answer(include);
        let mut objects: Vec<_> = bundle
            .verified()
            .flat_map(|signature| {
                let path = signature.path().into_iter();
                let path = path.flat_map(|path| path.certificates());
                signature.certificates().iter().chain(path)
            })
            .collect();
        objects.sort_by(|a, b| a.sha256().cmp(b.sha256()));
        objects.dedup_by(|a, b| a.sha256() == b.sha256());
        assert_eq!(answer.certificates.len(), objects.len());
        for included in &answer.certificates {
            let object = objects.iter().find(|o| o.sha256() == included.sha256);
            let object = object.unwrap();
            let octets = object.der().len();
            assert_eq!(
                included.pem,
                object.to_pem(),
                "a certificate's PEM is not of its object's own octets"
            );
            assert!(
                included.pem.capacity() <= room(octets),
                "a certificate of {octets} octets is held as {} of PEM",
                included.pem.capacity()
            );
        }
        assert_eq!(bundle.crls.len(), input.crls.len());
        assert_eq!(answer.crls.len(), input.crls.len());
        for ((crl, before), included) in bundle.crls.iter().zip(&held).zip(&answer.crls) {
            assert_eq!(crl.der().as_ptr(), *before);
            let octets = crl.der().len();
            assert_eq!(
                (&*included.sha256, &included.pem),
                (crl.sha256(), &crl.to_pem())
            );
            assert!(
                included.pem.capacity() <= room(octets),
                "a CRL of {octets} octets is held as {} of PEM",
                included.pem.capacity()
            );
            // They are a CRL the store was given.
            let stored = input.crls.iter().find(|der| ***der == *crl.der());
            assert!(stored.is_some());
        }
        // The paths of two signatures share the object of the root they end
        // at, whose subject each path's name of it is.
        let verified: Vec<_> = bundle.verified().collect();
        let [first, second] = &verified[..] else {
            panic!("two signatures")
        };
        let root = |signature: &crate::VerifiedSignature| {
            signature.path().unwrap().anchor().unwrap().clone()
        };
        assert!(one_object(&root(first), &root(second)));
        let [first, second] = &answer.signatures[..] else {
            panic!("two signatures")
        };
        let named = |signature: &crate::domain::SignatureAnswer| {
            signature.path.last().unwrap().subject.clone().unwrap()
        };
        assert_eq!(named(first), named(second));
        assert_eq!(*named(first), root(verified[0]).subject().display);
    }
}

/// A result's object of a CRL holds the store's own octets and no copy of
/// them: the allocation the store's own objects give, while the store lives
/// and after; and its `Debug` writes its SHA-256, not its octets (CLI-T021).
#[test]
fn a_result_holds_the_octets_of_its_stores_crls_and_no_copy() {
    let input = rdp_signers(2, 2, 1, Shape::Cns);
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &input.crls {
        store.add_crl(crl).unwrap();
    }
    // The budget holds what the verification read of the store, so it goes
    // before the holders are counted.
    let budget = crate::verify::budget::Budget::default();
    let bundle = crate::verify::verify_inner_budget(
        &input.file,
        &opts(Some(&store), true),
        crate::format::Format::Rdp,
        &budget,
    )
    .unwrap();
    drop(budget);
    assert_eq!(bundle.crls.len(), input.crls.len());
    // The store's own octets, by address, in the store's order.
    let stored = store.crl_objects(&Default::default()).unwrap();
    let stored: Vec<_> = stored.iter().map(|crl| crl.der().as_ptr()).collect();
    let held = |bundle: &crate::Verification| -> Vec<_> {
        bundle.crls.iter().map(|crl| crl.der().as_ptr()).collect()
    };
    assert_eq!(held(&bundle), stored);
    drop(store);
    // The entry holds them after the store.
    assert_eq!(held(&bundle), stored);
    assert_eq!(
        format!("{:?}", bundle.crls[0]),
        format!("Crl {{ sha256: {:?}, .. }}", bundle.crls[0].sha256())
    );
}

/// A PEM block is the base64 of its octets in lines of 64 characters, only
/// the last one padded, between its markers, and its text has exactly its
/// room, at every length of the last line (CLI-T021).
#[test]
fn a_pem_block_is_written_in_exactly_its_room() {
    use base64ct::{Base64, Encoding};
    for octets in 0..=200_u8 {
        let der: Vec<u8> = (0..octets).map(|n| n.wrapping_mul(7)).collect();
        let text = crate::x509::pem("X509 CRL", &der);
        assert_eq!(text.capacity(), text.len(), "{octets}");
        let mut expected = String::from("-----BEGIN X509 CRL-----\n");
        for line in Base64::encode_string(&der).as_bytes().chunks(64) {
            expected.push_str(core::str::from_utf8(line).unwrap());
            expected.push('\n');
        }
        expected.push_str("-----END X509 CRL-----\n");
        assert_eq!(text, expected, "{octets}");
    }
}

/// The object of the configured root a path ends at is the store's, the one
/// exception: a file that carries the root lists an object of its own of it,
/// equal and not the same. The signer's is the list's without a trust store
/// too, and no verification builds a report of either.
#[test]
fn a_carried_root_has_its_own_object_and_the_signer_never_has() {
    use crate::{format::Format, report::REPORTS_BUILT};
    let der = Cert::leaf("signer", 1, "R", 3).der();
    let certificates = [der.clone(), root()];
    let input = Input {
        file: pe_of(&authenticode(&Signs { der, key: 1 }, &certificates, &[])),
        ..Input::default()
    };
    let (bundle, built, _) = verified(&input, Format::Pe);
    let signature = bundle.signatures[0].result().unwrap();
    let (listed, chain) = (
        signature.certificates(),
        signature.path().unwrap().certificates(),
    );
    assert_eq!(
        (listed.len(), chain.len(), objects_held(&bundle), built),
        (2, 2, 3, 0)
    );
    assert!(one_object(&listed[0], &chain[0]));
    assert!(!one_object(&listed[1], &chain[1]));
    assert_eq!(listed[1], chain[1]);
    let json = |held: &crate::x509::Certificate| serde_json::to_value(held.report());
    assert_eq!(json(&listed[1]).unwrap(), json(&chain[1]).unwrap());

    REPORTS_BUILT.with(|built| built.set(0));
    let bundle = crate::verify::verify_inner_budget(
        &input.file,
        &opts(None, false),
        Format::Pe,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    let signature = bundle.signatures[0].result().unwrap();
    assert!(signature.path().is_none());
    assert_eq!(REPORTS_BUILT.with(core::cell::Cell::get), 0);
    assert_eq!(objects_held(&bundle), 2);
    assert!(one_object(signature.signer(), &signature.certificates()[0]));
}

/// What a verification reads of a signature's certificates beside their
/// octets and decoding (`DecodedCertificate`, with what the trust checks
/// took from each) is dropped once the signature is judged, before the
/// signatures nested in it are read: a file of four holds no more of them at
/// once than a file of one (LIMIT-T049). The result keeps each certificate's
/// object, which shares the octets and the decoding;
/// `held_memory_figures` holds what that costs to the bound.
#[test]
fn a_verified_signature_drops_its_decoded_certificates() {
    let held = |signatures| {
        let input = chains(signatures, 2, Shape::Cns);
        verified(&input, crate::format::Format::Pe).2
    };
    let one = held(1);
    assert!(one >= 3, "{one} decoded certificates were counted");
    assert_eq!(held(4), one);
}

/// A failed signature's `DecodedCertificate`s are dropped before the
/// signatures nested in it are read too, whether its path fails or its content
/// does not bind: six, each nested in the one before, hold no more of them at
/// once than one (LIMIT-T053). No case can show it.
#[test]
fn a_failed_signature_drops_its_decoded_certificates() {
    use crate::{format::Format, report::DECODED_HELD, verify::budget::Budget};
    // A signature of three certificates over another image's digest, or over
    // this one's, which fails for want of a CRL.
    let signature = |n: usize, bound: bool, nested: &[Vec<u8>]| {
        let whole = chain(n, 2, Shape::Cns, nested);
        if bound {
            return whole;
        }
        let digest = image_content(&base_pe(true), true, None);
        let digest = &digest[digest.len() - 32..];
        let at = whole.windows(32).position(|w| w == digest).unwrap();
        let mut other = whole;
        other[at] ^= 1;
        other
    };
    let most = |depth: usize, bound: bool| {
        let mut nested = vec![];
        for n in 0..depth {
            nested = vec![signature(n, bound, &nested)];
        }
        let mut store = TrustStore::default();
        store.add_roots(&root()).unwrap();
        let options = VerifyOptions {
            signatures: crate::domain::SignaturePolicy::Any,
            ..opts(Some(&store), true)
        };
        DECODED_HELD.with(|held| held.set((0, 0)));
        let file = pe_of(&nested[0]);
        let budget = Budget::default();
        let error = crate::verify::verify_inner_budget(&file, &options, Format::Pe, &budget);
        // It holds the root decoded.
        drop(budget);
        let error = error.unwrap_err();
        let error = error.downcast_ref::<crate::domain::VerificationError>();
        let error = error.unwrap();
        let outcomes = error.signatures.as_ref().unwrap();
        assert_eq!(outcomes.len(), depth, "{error:?}");
        let code = match bound {
            true => crate::domain::ErrorCode::RevocationUnknown,
            false => crate::domain::ErrorCode::ImageDigestMismatch,
        };
        for outcome in outcomes {
            assert_eq!(outcome.result().unwrap_err().code, code);
        }
        let (left, most) = DECODED_HELD.with(core::cell::Cell::get);
        assert_eq!(left, 0, "a decoded certificate outlived its verification");
        most
    };
    for bound in [true, false] {
        let one = most(1, bound);
        assert!(one >= 3, "{one} decoded certificates were counted");
        assert_eq!(most(6, bound), one, "bound {bound}");
    }
}

/// A certificate is held in one form, the decoding its object shares, so
/// listing many that no path goes through never holds them all in two, which
/// would take a file of them over 40 times its octets (LIMIT-T049): a
/// verification builds no report, the certificates it holds decoded at once
/// are no more than the certificates and a few, and each object of the result
/// has its own decoding and no second one.
#[test]
fn a_certificate_is_held_in_one_form() {
    use crate::format::Format;
    // With the signer's, and for the RDP file its issuer's.
    for (input, format, certificates) in [
        (unused(20, 600, Shape::Cns), Format::Pe, 21),
        (rdp_signers(1, 1, 20, Shape::Cns), Format::Rdp, 22),
    ] {
        let (bundle, built, decoded) = verified(&input, format);
        let signature = bundle.signatures[0].result().unwrap();
        let listed = signature.certificates();
        assert_eq!(listed.len(), certificates);
        assert_eq!(built, 0, "{format:?}");
        // The root and those of the path are decoded beside the listed.
        let most = usize::try_from(decoded).unwrap();
        assert!(
            (certificates..=certificates + 6).contains(&most),
            "{most} of {certificates} certificates were held decoded together, {format:?}"
        );
        // With the root's, which the path ends at.
        let decodings: alloc::collections::BTreeSet<_> = listed
            .iter()
            .chain(signature.path().unwrap().certificates())
            .map(|held| core::ptr::from_ref(held.decoded()))
            .collect();
        assert_eq!(decodings.len(), certificates + 1, "{format:?}");
        assert_eq!(objects_held(&bundle), certificates + 1, "{format:?}");
    }
}

/// The input that keeps the most of a certificate's distribution points has
/// each signer's names read, none left out as a repeat.
#[test]
fn the_signers_of_many_points_have_them_all_read() {
    crate::trust::point_names_read();
    let (bundle, ..) = verified(&rdp_points(2), crate::format::Format::Rdp);
    assert_eq!(bundle.verified().count(), 2);
    assert_eq!(crate::trust::point_names_read(), 2 * (ROOM / 4));
}

#[cfg(feature = "path-differential")]
const MANIFEST: &str = "AppxManifest.xml";

/// What a row is allowed for a package or bundle beside the file's own octets:
/// what its signature and XML parts, and those of a bundle's packages, expand
/// to; what the file holds them as; and the largest other entry as it expands.
/// The signature is the bound's; the XML and the entry are the package's
/// structure, which the bound leaves out (docs/parser-bounds.md).
#[cfg(feature = "path-differential")]
#[derive(Default)]
struct Expands {
    parts: usize,
    stored: usize,
    largest: usize,
}

#[cfg(feature = "path-differential")]
impl Expands {
    fn add(&mut self, bytes: &[u8]) {
        use appx_fixtures::{BM, BUNDLE_MANIFEST, CT, SIG};
        let appx = crate::appx::Appx::parse(bytes).unwrap();
        // None of a package, nor of a bundle refused for what its manifest holds.
        let packages = appx.bundle_packages().unwrap_or_default();
        for part in appx.parts() {
            if packages.iter().any(|one| one.file_name == part.name()) {
                continue;
            }
            if [SIG, CT, BM, BUNDLE_MANIFEST, MANIFEST].contains(&part.name()) {
                self.parts += part.uncompressed_size();
                self.stored += part.compressed_bytes().len();
            } else {
                self.largest = self.largest.max(part.uncompressed_size());
            }
        }
        packages.iter().for_each(|package| self.add(package.bytes));
    }
}

/// The format of a row's file.
fn format_of(file: &[u8]) -> crate::format::Format {
    use crate::format::Format;
    if file.starts_with(b"MZ") {
        Format::Pe
    } else if file.starts_with(b"PK") {
        Format::Appx
    } else if file.starts_with(&[0xd0, 0xcf]) {
        Format::Msi
    } else if file.starts_with(b"<job") {
        Format::Wsh(crate::parse::wsh::Kind::Wsf)
    } else {
        crate::format::detect(file, None).unwrap()
    }
}

/// The largest share of its limit that an XML document of a package, a bundle
/// or a WSF takes (APPX-015, WSH-010).
#[cfg(feature = "path-differential")]
fn xml_share(file: &[u8]) -> f64 {
    use appx_fixtures::{BM, BUNDLE_MANIFEST, CT};
    let share = |xml: &[u8]| crate::parse::xml::oracle::share(core::str::from_utf8(xml).unwrap());
    if !file.starts_with(b"PK") {
        return share(file);
    }
    let appx = crate::appx::Appx::parse(file).unwrap();
    let of = |part: &crate::parse::AppxPart<'_>| {
        let read = || part.read(8 << 20).unwrap();
        match part.name() {
            CT | BM | BUNDLE_MANIFEST | MANIFEST => share(&read()),
            name if name.ends_with(".appx") || name.ends_with(".msix") => xml_share(&read()),
            _ => 0.0,
        }
    };
    appx.parts().map(|part| of(&part)).fold(0.0, f64::max)
}

/// Verifies what `make` makes and prints what it took: the time, and how much of it the
/// test build spent comparing its searches with webpki's; the peak memory of
/// the process while it verified, less what it held before it read the file
/// and the store, so with both; that as a multiple of their octets, with those
/// a package's signature and XML parts expand to; what the bound of
/// `docs/verification-budgets.md` allows, and for a package what its structure may
/// hold too; for a document at the limit of APPX-015, its share of that limit; and what
/// refused it. A file that verifies
/// fails the test if it holds more, or less by under a twentieth of what it
/// holds (LIMIT-T066), as one at the limit of
/// APPX-015 does even if it is refused, and so does a row that
/// neither verifies nor is refused as its input says it
/// is, or whose process ends any other way, as one out of memory does. A file whose signatures
/// fail is held to the bound too, and to how it ends (`Input::ends`). MB and KB are of 2^20 and 2^10 octets. The input is made by
/// another process, which leaves no memory here that a verification could
/// reuse, and the peak is counted from when the store is loaded, as loading
/// a CRL takes more than holding it.
#[cfg(feature = "path-differential")]
fn print_held(what: &str, make: &dyn Fn() -> Input) {
    use crate::format::Format;
    const HELD: &str = "RSSIG_FIGURE_INPUT";
    let Ok(at) = std::env::var(HELD) else {
        let keep = std::env::var_os("RSSIG_FIGURE_KEEP");
        let at = match &keep {
            Some(directory) => std::path::Path::new(directory).join(what),
            None => std::env::temp_dir().join(format!("rssig-held-{}", std::process::id())),
        };
        // A run that was killed left its input, and this process has its number.
        if keep.is_none() && at.exists() {
            std::fs::remove_dir_all(&at).unwrap();
        }
        std::fs::create_dir(&at).unwrap();
        let mut input = make();
        if input.roots.is_empty() {
            input.roots.push(root());
        }
        std::fs::write(at.join("file"), &input.file).unwrap();
        if input.any {
            std::fs::write(at.join("any"), "").unwrap();
        }
        if input.integrity_only {
            std::fs::write(at.join("integrity_only"), "").unwrap();
        }
        if let Some(refused) = input.refused {
            std::fs::write(at.join("refused"), refused).unwrap();
        }
        if let Some(ends) = input.ends {
            std::fs::write(at.join("ends"), ends).unwrap();
        }
        if input.included {
            std::fs::write(at.join("included"), "").unwrap();
        }
        if let Some(says) = &input.says {
            std::fs::write(at.join("says"), says).unwrap();
        }
        if let Some(times) = input.times {
            std::fs::write(at.join("times"), times.to_string()).unwrap();
        }
        for (kind, held) in [("crl", &input.crls), ("root", &input.roots)] {
            for (n, der) in held.iter().enumerate() {
                std::fs::write(at.join(format!("{n}.{kind}")), der).unwrap();
            }
        }
        if keep.is_some() {
            return;
        }
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(arguments)
            .env(HELD, &at)
            .status()
            .unwrap();
        std::fs::remove_dir_all(&at).unwrap();
        // One that needs more than the `ulimit` ends on a signal: no row may.
        // Printed too: the test shows what a failing row printed, not its panic.
        if !run.success() {
            std::println!("{what}: ended with {run}");
        }
        assert!(run.success());
        return;
    };
    let read = |name: &str| std::fs::read(std::path::Path::new(&at).join(name));
    // Of the process, in octets, from the fields `/proc` gives in KB.
    let status = |field: &str| {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with(field)).unwrap();
        let kilobytes: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kilobytes * 1024
    };
    let empty = status("VmRSS");
    let file = read("file").unwrap();
    let mut store = TrustStore::default();
    let mut roots = 0;
    while let Ok(der) = read(&format!("{}.root", store.root_count())) {
        store.add_roots(&der).unwrap();
        roots += der.len();
    }
    let mut crls = 0;
    while let Ok(crl) = read(&format!("{}.crl", store.crl_count())) {
        store.add_crl(&crl).unwrap();
        crls += crl.len();
    }
    let format = format_of(&file);
    let budget = crate::verify::budget::Budget::default();
    let mut options = opts(Some(&store), crls > 0);
    if read("any").is_ok() {
        options.signatures = crate::domain::SignaturePolicy::Any;
    }
    if read("integrity_only").is_ok() {
        options.trust = None;
    }
    // Counts the peak again from here.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let loaded = status("VmHWM") - empty;
    crate::trust::time_compared();
    let start = std::time::Instant::now();
    let result =
        crate::verify::verify_inner_budget(&file, &options, format, &budget).and_then(|verified| {
            crate::verify::judged_last(verified, &file, &options, format, &budget)
        });
    let took = start.elapsed();
    assert_eq!(
        budget.trust.reads_otherwise(),
        what.contains("verified twice")
    );
    // What the options hold, and what writing it takes, is in the peak: the
    // result as the library gives it, a verification or a rejection, and the
    // answer made of it, which holds the certificates and the CRLs whole
    // when the row asks for them.
    let included = read("included").is_ok();
    let result = result.map_err(|error| failures::rejection(error, &options, format));
    let include = crate::Include::none().certificates(included).crls(included);
    let answer = match &result {
        Ok(verification) => Ok(verification.answer(include)),
        Err(rejection) => Err(rejection.answer()),
    };
    let mut listed = 0;
    if let (true, Ok(verification), Ok(answer)) = (included, &result, &answer) {
        assert!(!answer.certificates.is_empty());
        assert_eq!(answer.crls.len(), verification.crls.len());
        assert!(answer.crls.iter().all(|crl| !crl.pem.is_empty()));
        listed = answer.certificates.len() + answer.crls.len();
    }
    let (peak, compared) = (status("VmHWM") - empty, crate::trust::time_compared());
    drop(answer);
    let verifies = result.is_ok();
    let ends = read("ends").ok();
    let ends = ends.map(|text| String::from_utf8(text).unwrap());
    let ended = ends.as_ref().map(|_| failures::ended(&result));
    // Of an error that is no limit's, whose message has its own words.
    let message = result.as_ref().err().and_then(|error| {
        let error = error.error();
        (!error.details().contains_key("resource")).then(|| error.message.clone())
    });
    let said = match result {
        Ok(bundle) => format!("{} signatures good", bundle.verified().count()),
        Err(rejection) => {
            let error = rejection.error();
            format!(
                "{:?} {}",
                error.code,
                error
                    .details()
                    .get("resource")
                    .unwrap_or(&error.message.as_str().into())
            )
        }
    };
    let said = ended.clone().unwrap_or(said);
    // Counted after the peak is read, as it takes memory itself.
    let mut expands = Expands::default();
    if format == Format::Appx {
        expands.add(&file);
    }
    let times = read("times").map_or(40, |times| {
        String::from_utf8(times).unwrap().parse().unwrap()
    });
    // A package's signature is counted as it expands.
    // One that expands to less than it is counts as the file holds it.
    let counted = file.len().max(file.len() - expands.stored + expands.parts) + roots;
    let mut bound = times * counted + 50 * crls + (24 << 20) + expands.largest;
    if included {
        // CLI-T021: seven fifths of each certificate and CRL held as PEM
        // and 1 KiB for each that is listed, within the allowance of
        // docs/verification-budgets.md for an answer asked for both.
        bound += 3 * counted + 2 * crls + (listed << 10);
    }
    let at_the_limit = what.contains("at the limit");
    let share = match at_the_limit {
        true => format!(", {:.1} % of the limit's steps", 100.0 * xml_share(&file)),
        false => String::new(),
    };
    std::println!(
        "{what}: file {} KB, CRLs {} KB{}: searches in {took:.2?}, \
         {compared:.2?} of it webpki's, holds {} MB ({} loaded), {:.1} times, {} MB allowed{share}, {said}",
        file.len() / 1024,
        crls / 1024,
        match expands.parts {
            0 => String::new(),
            octets => format!(", expanded {} KB", octets / 1024),
        },
        peak >> 20,
        loaded >> 20,
        peak as f64 / (file.len() + crls + expands.parts) as f64,
        bound >> 20,
    );
    assert_eq!(ended, ends, "{what}: how it ends");
    if let (Ok(says), Some(message)) = (read("says"), message) {
        assert_eq!(message, String::from_utf8(says).unwrap(), "{what}");
    }
    if ends.is_none() {
        let refused = read("refused").ok();
        let refused = refused.map(|text| String::from_utf8(text).unwrap());
        let ended = (!verifies).then_some(said);
        assert_eq!(ended, refused, "{what}: what refuses it, if anything");
    }
    // A document at the limit of APPX-015 is read whole, whatever refuses it after.
    let asserted = verifies || ends.is_some() || at_the_limit;
    // The peak of a row near its bound varies by about 2 % between runs: one
    // nearer it than a twentieth of what it holds could pass in one run and
    // fail in the next (LIMIT-T066).
    let margin = peak / 20;
    assert!(
        !asserted || peak + margin <= bound,
        "{what} holds {peak} octets, and {margin} of margin, of {bound}"
    );
}

/// `(ulimit -v 9000000; cargo test --release --locked -p rssig-engine --lib held_memory_figures -- --ignored --nocapture)`
///
/// `RSSIG_FIGURE_ONLY=<text>` prints only the rows whose input contains the
/// text, as `(f)` does for those of LIMIT-T056. `RSSIG_FIGURE_KEEP=<directory>`
/// verifies nothing: it writes each row's input to a directory of the row's
/// name there, for a product build to be timed on (LIMIT-T057).
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn held_memory_figures() {
    type Row = (String, Box<dyn Fn() -> Input>);
    let mut inputs: Vec<Row> = vec![
        (
            "(a) 64 RDP signers".into(),
            Box::new(|| rdp_signers(64, 62, 0, Shape::Cns)),
        ),
        (
            "(a) and 50 other certificates".into(),
            Box::new(|| rdp_signers(64, 62, 50, Shape::Cns)),
        ),
        (
            "(a) and 50 other certificates of OIDs of one octet".into(),
            Box::new(|| rdp_signers(64, 62, 50, Shape::ShortPairs)),
        ),
        (
            "(a) 1 RDP signer and 112 other certificates".into(),
            Box::new(|| rdp_signers(1, 1, 112, Shape::Cns)),
        ),
    ];
    inputs.push((
        "(a) 64 RDP signers of 16,200 distribution point names".into(),
        Box::new(|| rdp_points(64)),
    ));
    for shape in [
        Shape::Rdns,
        Shape::Cns,
        Shape::Pairs,
        Shape::Attributes,
        Shape::ShortRdns,
        Shape::ShortPairs,
        Shape::LongRdns,
        Shape::Repeats,
    ] {
        inputs.push((
            format!("(b) 64 chains of 7, {shape:?}"),
            Box::new(move || chains(64, 6, shape)),
        ));
        inputs.push((
            format!("(b) 36 chains of 7, {shape:?}"),
            Box::new(move || chains(36, 6, shape)),
        ));
    }
    // Files far smaller than the rows above, held to the same bound.
    for signatures in [1, 3] {
        inputs.push((
            format!("(b) {signatures} chains of 7, Cns"),
            Box::new(move || chains(signatures, 6, Shape::Cns)),
        ));
    }
    for shape in SHAPES {
        inputs.push((
            format!("(c) 250 unused, {shape:?}"),
            Box::new(move || unused(250, ROOM, shape)),
        ));
    }
    inputs.push((
        "(c) 21 unused of 1 MB, Cns".into(),
        Box::new(|| unused(21, 1_000_000, Shape::Cns)),
    ));
    // As many as the 128 MiB the command line reads hold.
    for shape in [
        Shape::Cns,
        Shape::Pairs,
        Shape::ShortRdns,
        Shape::ShortPairs,
        Shape::LongRdns,
        Shape::Repeats,
        Shape::Extensions,
        Shape::ShortExtensions,
    ] {
        inputs.push((
            format!("(c) 2,050 unused, {shape:?}"),
            Box::new(move || unused(2_050, ROOM, shape)),
        ));
    }
    // One certificate of 120 MB, filled by extensions.
    for shape in [
        Shape::Extensions,
        Shape::ShortExtensions,
        Shape::LongExtension,
    ] {
        inputs.push((
            format!("(c) 1 unused of 120 MB, {shape:?}"),
            Box::new(move || Input {
                refused: None,
                ..unused(1, 120_000_000, shape)
            }),
        ));
    }
    // CRLs a search judges, which are kept decoded, by an RDP file of one
    // signer.
    for shape in [Shape::Cns, Shape::Pairs] {
        inputs.push((
            format!("(d) 62 CRLs of the signer's issuer, {shape:?}"),
            Box::new(move || rdp_signers(1, 62, 0, shape)),
        ));
        inputs.push((
            format!("(d) the same verified twice, {shape:?}"),
            Box::new(move || verified_twice(shape)),
        ));
    }
    for (count, octets, filling) in [
        (62, ROOM, Filling::Issuer(Shape::Rdns)),
        (62, ROOM, Filling::Issuer(Shape::Cns)),
        (62, ROOM, Filling::Issuer(Shape::Pairs)),
        (3, 8_000_000, Filling::Issuer(Shape::Rdns)),
        (3, 8_000_000, Filling::Issuer(Shape::Cns)),
        (1, 8_000_000, Filling::Issuer(Shape::Pairs)),
        (3, 8_000_000, Filling::Issuer(Shape::Pairs)),
        (62, ROOM, Filling::Issuer(Shape::Attributes)),
        (1, 8_000_000, Filling::Issuer(Shape::Attributes)),
        (3, 8_000_000, Filling::Issuer(Shape::Attributes)),
        (3, 8_000_000, Filling::Issuer(Shape::EmptyCns)),
        (1, 8_000_000, Filling::IssuerOf(Named::Misordered)),
        (3, 8_000_000, Filling::IssuerOf(Named::Misordered)),
        (3, 8_000_000, Filling::Entries),
        (3, 8_000_000, Filling::Reasons),
        (3, 8_000_000, Filling::Extensions(Shape::Extensions)),
        // OIDs as short and as long as DER has them (ALG-T009).
        (3, 8_000_000, Filling::Extensions(Shape::ShortExtensions)),
        (3, 8_000_000, Filling::Extensions(Shape::LongExtension)),
        (62, ROOM, Filling::Issuer(Shape::ShortRdns)),
        (1, 8_000_000, Filling::Issuer(Shape::ShortRdns)),
        (3, 8_000_000, Filling::Issuer(Shape::ShortRdns)),
        (62, ROOM, Filling::Issuer(Shape::ShortPairs)),
        (1, 8_000_000, Filling::Issuer(Shape::ShortPairs)),
        (3, 8_000_000, Filling::Issuer(Shape::ShortPairs)),
        (3, 8_000_000, Filling::Issuer(Shape::LongRdns)),
        (62, ROOM, Filling::Issuer(Shape::Repeats)),
        (1, 8_000_000, Filling::Issuer(Shape::Repeats)),
        (3, 8_000_000, Filling::Issuer(Shape::Repeats)),
        (3, 8_000_000, Filling::Extension),
        // The names of an extension (LIMIT-T054): of one CRL, as reading each
        // is over before the next. A list that doubles its room holds the most
        // just past a power of two: 2^21 and 2^19 names.
        (1, 8_000_000, Filling::Point(Named::EmptyUris)),
        (3, 8_000_000, Filling::Point(Named::EmptyUris)),
        (1, 4_400_000, Filling::Point(Named::EmptyUris)),
        (1, 1_100_000, Filling::Point(Named::EmptyUris)),
        (1, 8_000_000, Filling::Point(Named::X400ThenEmptyUris)),
        (1, 8_000_000, Filling::Point(Named::EmptyUrisThenX400)),
        (1, 8_000_000, Filling::Point(Named::Uris)),
        (1, 8_000_000, Filling::Point(Named::EmptyDirectories)),
        (1, 8_000_000, Filling::Point(Named::Directories)),
        (1, 8_000_000, Filling::Point(Named::Relative)),
        (1, 8_000_000, Filling::Point(Named::Directory(Shape::Rdns))),
        (1, 8_000_000, Filling::Point(Named::Directory(Shape::Cns))),
        (1, 8_000_000, Filling::Point(Named::Misordered)),
        (
            1,
            8_000_000,
            Filling::Authority(Named::Directory(Shape::Rdns)),
        ),
        (
            1,
            8_000_000,
            Filling::Authority(Named::Directory(Shape::Cns)),
        ),
        // Types of one octet, which x509-cert refuses (ALG-T018).
        (
            1,
            8_000_000,
            Filling::Authority(Named::Directory(Shape::ShortRdns)),
        ),
        (
            1,
            8_000_000,
            Filling::Authority(Named::Directory(Shape::ShortPairs)),
        ),
        (1, 8_000_000, Filling::Authority(Named::Misordered)),
        (1, 1_100_000, Filling::Authority(Named::Misordered)),
        (1, 8_000_000, Filling::Both(Named::Misordered)),
        (1, 8_000_000, Filling::Authority(Named::EmptyUris)),
        (1, 1_100_000, Filling::Authority(Named::EmptyUris)),
        (1, 8_000_000, Filling::Both(Named::EmptyUris)),
    ] {
        inputs.push((
            format!("(d) {count} CRLs, {filling:?}"),
            Box::new(move || stored(count, octets, filling)),
        ));
    }
    // (f) Names of many attributes (LIMIT-T056): in one certificate as long as
    // the file, which is refused (PATH-041), and in as many of two names of the
    // most octets read as fill one.
    for shape in [
        Shape::Cns,
        Shape::Pairs,
        Shape::ShortRdns,
        Shape::ShortPairs,
        Shape::LongRdns,
        Shape::Repeats,
    ] {
        for megabytes in [20, 32, 48, 127] {
            inputs.push((
                format!("(f) 1 unused of {megabytes} MB, {shape:?}"),
                Box::new(move || unused(1, megabytes << 20, shape)),
            ));
        }
        for count in [1, 2, 16, 63] {
            inputs.push((
                format!("(f) {count} unused of two names of 1 MB, {shape:?}"),
                Box::new(move || unused(count, 2 * NAME, shape)),
            ));
        }
        inputs.push((
            format!("(f) 16 signers of own subjects of 1 MB, {shape:?}"),
            Box::new(move || long_signers(16, shape)),
        ));
        inputs.push((
            format!("(f) a package of three unused with issuers of 1 MB, {shape:?}"),
            Box::new(move || long_names_in_a_package(shape)),
        ));
        inputs.push((
            format!("(f) an MSI of 1 unused of two names of 1 MB, {shape:?}"),
            Box::new(move || long_names_in_an_msi(shape)),
        ));
        // As many as the 16 MiB a script's signature may take as text hold.
        for (what, script) in [("an MSI", false), ("a PowerShell script", true)] {
            inputs.push((
                format!("(f) {what} of 180 unused, {shape:?}"),
                Box::new(move || unused_elsewhere(script, 180, shape)),
            ));
        }
        inputs.push((
            format!("(f) an MSI of a signer and a countersigner of 1 MB, {shape:?}"),
            Box::new(move || long_countersigner_in_an_msi(shape)),
        ));
        for (megabytes, octets) in [(1, NAME), (32, 32 << 20)] {
            inputs.push((
                format!("(f) the signer's own subject of {megabytes} MB, {shape:?}"),
                Box::new(move || long_signer(octets, shape)),
            ));
        }
    }
    // (g) Packages and bundles whose other parts expand: found by the independent judge of
    // PR #386, past the bound as first stated.
    for (what, xml, members) in [
        ("a package beside a payload of 60 MB", false, None),
        ("a package of two XML parts of 8 MB", true, None),
        ("a bundle of 4 beside payloads of 60 MB", false, Some(4)),
        ("a bundle of 15 of two XML parts of 8 MB", true, Some(15)),
    ] {
        inputs.push((
            format!("(g) {what}"),
            Box::new(move || expanding(xml, members)),
        ));
    }
    inputs.push((
        "(g) a package's manifest of 97,000 elements of 16 attributes".into(),
        Box::new(small_attributes),
    ));
    // (h) What the limit of APPX-015 and WSH-010 refuses (LIMIT-T058).
    for count in [0, 300, 600] {
        inputs.push((
            format!("(h) a package's manifest of {count} namespaces"),
            Box::new(move || namespaces(count)),
        ));
    }
    for (what, signed) in [("a WSF", true), ("a WSF of no signature", false)] {
        inputs.push((
            format!("(h) {what} of 300 namespaces"),
            Box::new(move || namespaces_in_a_wsf(signed)),
        ));
    }
    for count in [40_000, 80_000, 160_000] {
        inputs.push((
            format!("(h) a package's manifest of one element of {count} attributes"),
            Box::new(move || attributes(count)),
        ));
    }
    inputs.push((
        "(h) a WSF of one element of 100000 namespaces".into(),
        Box::new(|| Input {
            refused: Some(WSH_010),
            ..filled_with(Reader::Wsf, Xml::OneTag, 0)
        }),
    ));
    // The most it lets be read. The bound on the time, 0.4 s for each MiB of the
    // document's text and 10 ms, is for each time it is read.
    let (manifest, wsf) = (Reader::Manifest, Reader::Wsf);
    let two_names = |octets, prefixes| Xml::TwoNames { octets, prefixes };
    let some_prefixed = |octets, prefixes| Xml::SomePrefixed { octets, prefixes };
    for (reader, read, xml) in [
        (manifest, "once", Xml::Plain),
        (manifest, "once", Xml::ShortPlain),
        (manifest, "once", Xml::Namespaces),
        (manifest, "once", Xml::Attributes),
        (manifest, "once", Xml::Prefixed),
        (manifest, "once", Xml::LongNames),
        (manifest, "once", Xml::Pairs),
        (manifest, "once", Xml::PackedPairs),
        (manifest, "once", Xml::SparsePairs),
        (manifest, "once", Xml::Mixture),
        (manifest, "once", two_names(1_000_000, 60)),
        (manifest, "once", two_names(8_380_000, 60)),
        (manifest, "once", some_prefixed(1_000_000, 60)),
        (manifest, "once", some_prefixed(8_380_000, 60)),
        (manifest, "once", Xml::AllAgain),
        (manifest, "once", Xml::TenthAgain),
        (manifest, "once", Xml::Open),
        (Reader::ContentTypes, "once", Xml::Namespaces),
        (Reader::ContentTypes, "once", Xml::Attributes),
        (Reader::BlockMap, "once", Xml::Namespaces),
        (Reader::BlockMap, "once", Xml::Attributes),
        (Reader::BundleManifest, "twice", Xml::Namespaces),
        (Reader::BundleManifest, "once", Xml::Attributes),
        (Reader::Member, "twice", Xml::Namespaces),
        (wsf, "once", Xml::Plain),
        (wsf, "once", Xml::ShortPlain),
        (wsf, "once", Xml::Namespaces),
        (wsf, "once", Xml::Attributes),
        (wsf, "once", Xml::Pairs),
        (wsf, "once", Xml::PackedPairs),
        (wsf, "once", Xml::SparsePairs),
        (wsf, "once", two_names(1_000_000, 60)),
        (wsf, "once", two_names(8_380_000, 60)),
        (wsf, "once", some_prefixed(1_000_000, 60)),
        (wsf, "once", some_prefixed(8_380_000, 60)),
        (wsf, "once", Xml::AllAgain),
        (wsf, "once", Xml::TenthAgain),
        (wsf, "once", Xml::Open),
        // Near the 64 MiB a script may have.
        (wsf, "once", two_names(66_000_000, 2_000)),
        (wsf, "once", some_prefixed(66_000_000, 60)),
    ] {
        inputs.push((
            format!("(h) at the limit, {reader:?} of {xml:?}, read {read}"),
            Box::new(move || at_the_limit(reader, xml)),
        ));
    }
    // (i) The directory of an MSI (docs/parser-bounds.md), to the deepest storage
    // and nearly the most entries allowed.
    use msi_fixtures::{
        Entries::{Chained, Colliding, Octets, Passing, Sectors, Storages, Streams},
        Siblings::{LeftSpine, Shallow},
    };
    let chained = |more| Chained {
        more,
        shuffled: false,
    };
    let over = chained(1_000_000);
    let shuffled = Chained {
        more: 2_500_000,
        shuffled: true,
    };
    for (entries, count, depth, siblings) in [
        (Streams, 10_000, 0, Shallow),
        (Streams, 10_000, 32, Shallow),
        (Streams, 10_000, 32, LeftSpine),
        (Streams, 99_000, 32, Shallow),
        (Streams, 99_000, 32, LeftSpine),
        // Each is read too, once for each digest algorithm.
        (Octets, 99_000, 32, LeftSpine),
        // The chains followed are nearly as long together as the file may have them.
        (chained(127), 99_000, 32, LeftSpine),
        (shuffled, 4, 0, Shallow),
        (Sectors(40_000), 500, 0, Shallow),
        // Over it.
        (over, 40_000, 0, Shallow),
        (Sectors(40_000), 5_000, 0, Shallow),
        // The storages are the 32nd.
        (Storages, 99_000, 31, LeftSpine),
        // Names chosen to collide in the map `cfb` keeps, as many as rssig lets it have, and
        // over that.
        (Colliding(64), 99_000, 32, Shallow),
        (Passing(2_150), 99_000, 32, Shallow),
        (Colliding(66), 99_000, 32, Shallow),
    ] {
        let refused = match entries {
            Colliding(66) => Some(COLLIDING),
            _ if entries == over || (entries, count) == (Sectors(40_000), 5_000) => Some(CHAINS),
            _ => None,
        };
        inputs.push((
            format!("(i) an MSI of {count} {entries:?} at depth {depth}, {siblings:?}"),
            Box::new(move || deep_entries(refused, entries, count, depth, siblings)),
        ));
    }
    // (l) Keys that CRLs are checked under and that sign none (CRL-T092): the
    // bound is nearest where one key fills the file.
    for (keys, megabytes) in [(1, 2), (7, 1), (7, 3), (7, 16)] {
        inputs.push((
            format!("(l) {keys} CRL signers of keys of {megabytes} MB that 62 CRLs name"),
            Box::new(move || long_keys_crls_name(keys, megabytes << 20)),
        ));
    }
    // (e) and (k) Files whose signatures fail (LIMIT-T053).
    inputs.extend(failures::rows(false).into_iter().map(|row| {
        let what = row.what.clone();
        let make = move || {
            failures::room_for(&row.what, row.need());
            (row.make)()
        };
        (what, Box::new(make) as Box<dyn Fn() -> Input>)
    }));
    // (j) A result asked for its certificates and its CRLs whole (CLI-T021),
    // of the rows that hold the most of their bound: paths of long
    // certificates, a store's CRLs, a certificate as long as rssig reads,
    // and the most of them a file of the command line's 128 MiB holds.
    type Made = Box<dyn Fn() -> Input>;
    let asked: [(&str, Made); 6] = [
        (
            "64 chains of 7, Pairs",
            Box::new(|| chains(64, 6, Shape::Pairs)),
        ),
        (
            "62 CRLs of the signer's issuer, Pairs",
            Box::new(|| rdp_signers(1, 62, 0, Shape::Pairs)),
        ),
        (
            "1 unused of two names of 1 MB, Pairs",
            Box::new(|| unused(1, 2 * NAME, Shape::Pairs)),
        ),
        (
            "an MSI of a signer and a countersigner of 1 MB, Pairs",
            Box::new(|| long_countersigner_in_an_msi(Shape::Pairs)),
        ),
        (
            "63 unused of two names of 1 MB, Pairs",
            Box::new(|| unused(63, 2 * NAME, Shape::Pairs)),
        ),
        // A package's signature is compressed: what is listed is counted
        // as it expands, not as the file holds it.
        (
            "an MSIX of three unused of an issuer of 1 MB, Pairs",
            Box::new(|| long_names_in_a_package(Shape::Pairs)),
        ),
    ];
    for (what, make) in asked {
        inputs.push((
            format!("(j) {what}, with its certificates and CRLs included"),
            Box::new(move || Input {
                included: true,
                ..make()
            }),
        ));
    }
    // (l) Certificates filled by what judging their extensions reads (LIMIT-T061).
    inputs.extend(names::rows());
    // (n) The structure of each other format (docs/parser-bounds.md).
    inputs.extend(structure::rows());
    // (m) Signatures whose tokens carry certificates no path uses, of which a
    // result keeps the decoding: many signatures of a few each, and one of
    // many (LIMIT-T043).
    for (signatures, count) in [(32, 3), (1, 120)] {
        inputs.push((
            format!("(m) {signatures} signatures, each with a token of {count} unused of {ROOM}"),
            Box::new(move || names::tokens_of_unused(signatures, count, ROOM, Shape::Pairs)),
        ));
    }
    // Before the rows are numbered: each process sees the same list.
    if let Ok(only) = std::env::var("RSSIG_FIGURE_ONLY") {
        inputs.retain(|(what, _)| what.contains(&only));
        // A text that matches no row would run nothing and pass.
        assert!(
            !inputs.is_empty(),
            "RSSIG_FIGURE_ONLY={only:?} matches no row"
        );
    }
    let rows: Vec<Box<dyn Fn()>> = inputs
        .into_iter()
        .map(|(what, make)| Box::new(move || print_held(&what, &make)) as Box<dyn Fn()>)
        .collect();
    let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
    crate::trust::each_in_its_own_process("tests::held_memory::held_memory_figures", &rows);
}
