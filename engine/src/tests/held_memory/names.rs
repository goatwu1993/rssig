//! What judging a certificate's extensions holds (LIMIT-T061): the rows (l) of
//! `held_memory_figures`, certificates filled by the smallest elements of the
//! extensions that list names, points, subtrees or mappings.
use super::*;

/// What fills one extension of a certificate.
#[derive(Clone, Copy, Debug)]
pub(super) enum Fills {
    /// A subjectAltName of empty dNSNames, two octets each.
    Names,
    /// A subjectAltName of empty URIs, two octets each.
    Uris,
    /// A cRLDistributionPoints of points that name one empty URI each, 8 octets.
    Points,
    /// One of empty points, two octets each, which PATH-038 refuses.
    EmptyPoints,
    /// A nameConstraints of permitted empty dNSNames, 4 octets each.
    Subtrees,
    /// An authorityKeyIdentifier whose authorityCertIssuer is empty URIs.
    Issuers,
    /// A policyMappings of issuerDomainPolicies that differ up to 2^21, 10 octets each.
    Mappings,
    /// Half `Names`, half `Subtrees`.
    Both,
    /// A subjectAltName of one directoryName of RDNs in a [`Shape`].
    Directory(Shape),
    /// A subjectAltName of one directoryName, [`compared`]'s.
    Compared,
    /// The same, and a short directoryName, [`OTHER`]'s, after it.
    ComparedThenOther,
    /// A subjectAltName of one directoryName of one RDN of distinct attributes
    /// of one octet, 10 octets each, out of order.
    OneRdn,
}

/// The name a token's `tsa` field gives in place of its TSA's subject.
const OTHER: &str = "someone else";

/// The Name found to hold the most for its octets while TSA-006 compares it:
/// an RDN of two attributes out of order, so that the whole is copied to put
/// them in order, then RDNs of `CN=` with `letter`, 12 octets each.
fn compared(letter: u8, octets: usize) -> Vec<u8> {
    let unit = |letter| [0x30, 8, 6, 3, 0x55, 4, 11, 0x1a, 1, letter];
    let head = tlv(0x31, &[unit(b'B'), unit(b'A')].concat());
    let one = [0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, letter];
    tlv(0x30, &[head, one.repeat(octets / one.len())].concat())
}

/// The path builder's words for a signer over 65,534 octets.
const NOT_READ: &str =
    "invalid signer certificate: trailing data after a certificate's signed part";

impl Fills {
    /// The extension's last id-ce octet and its value of about `octets` octets;
    /// `None` for `Both`, which is two.
    fn value(self, octets: usize) -> Option<(u8, Vec<u8>)> {
        let repeated = |one: &[u8]| one.repeat(octets / one.len());
        let point = |field: u8, name: &[u8]| tlv(0x30, &tlv(field, &tlv(0xa0, name)));
        // Three octets that differ for each `n`, no arc of them padded.
        let distinct = |n: usize| {
            let arc = |shift: usize| (n >> shift) as u8 & 0x7f;
            [arc(14), arc(7), arc(0)]
        };
        let directory = |shape| tlv(0xa4, &long_name(shape, "filled", octets));
        Some(match self {
            Self::Names => (17, tlv(0x30, &repeated(&[0x82, 0]))),
            Self::Uris => (17, tlv(0x30, &repeated(&[0x86, 0]))),
            Self::Points => (31, tlv(0x30, &repeated(&point(0xa0, &[0x86, 0])))),
            Self::EmptyPoints => (31, tlv(0x30, &repeated(&[0x30, 0]))),
            Self::Subtrees => {
                let subtrees = tlv(0xa0, &repeated(&[0x30, 2, 0x82, 0]));
                (30, tlv(0x30, &subtrees))
            }
            Self::Issuers => {
                let issuers = tlv(0xa1, &repeated(&[0x86, 0]));
                (35, tlv(0x30, &[issuers, vec![0x82, 1, 1]].concat()))
            }
            Self::Mappings => {
                let mapping = |n| {
                    let [a, b, c] = distinct(n);
                    [0x30, 8, 6, 3, a, b, c, 6, 1, 1]
                };
                let mappings: Vec<u8> = (0..octets / 10).flat_map(mapping).collect();
                (33, tlv(0x30, &mappings))
            }
            Self::Directory(shape) => (17, tlv(0x30, &directory(shape))),
            Self::Compared => (17, tlv(0x30, &tlv(0xa4, &compared(b'a', octets)))),
            Self::ComparedThenOther => {
                let long = tlv(0xa4, &compared(b'a', octets));
                let names = [long, tlv(0xa4, &forge::name(OTHER))].concat();
                (17, tlv(0x30, &names))
            }
            Self::OneRdn => {
                let attribute = |n: usize| {
                    let [a, b, c] = distinct(n >> 8);
                    [0x30, 8, 6, 3, a, b, c, 4, 1, n as u8]
                };
                let attributes: Vec<u8> = (0..octets / 10).rev().flat_map(attribute).collect();
                (
                    17,
                    tlv(0x30, &tlv(0xa4, &tlv(0x30, &tlv(0x31, &attributes)))),
                )
            }
            Self::Both => return None,
        })
    }

    /// `cert` with about `octets` octets of it, in place of an extension of
    /// the same kind.
    pub(super) fn fill(self, cert: Cert, octets: usize) -> Cert {
        let Some((id, value)) = self.value(octets) else {
            return Self::Subtrees.fill(Self::Names.fill(cert, octets / 2), octets / 2);
        };
        let mut cert = cert;
        // An extension is a SEQUENCE that begins with its OID.
        let oid = tlv(6, &forge::id_ce(id));
        if let Some(extensions) = &mut cert.extensions {
            extensions.retain(|held| !der::one(held, 0x30).unwrap().body.starts_with(&oid));
        }
        cert.with(forge::extension(&forge::id_ce(id), false, &value))
    }
}

/// A code signer under the root, filled.
pub(super) fn signer(filling: Fills, octets: usize) -> Vec<u8> {
    filling.fill(Cert::leaf("signer", 1, "R", 3), octets).der()
}

/// A short one.
fn plain() -> Vec<u8> {
    Cert::leaf("signer", 1, "R", 3).der()
}

fn signs(der: &[u8]) -> Signs {
    Signs {
        der: der.to_vec(),
        key: 1,
    }
}

/// A PE signed by the certificate `der`.
pub(super) fn pe(der: Vec<u8>) -> Input {
    Input {
        file: pe_of(&authenticode(&signs(&der), &[der], &[])),
        ..Input::default()
    }
}

/// An MSI signed by the certificate `der`, with the attributes `unsigned`
/// makes of its signature value.
fn msi(der: Vec<u8>, unsigned: &dyn Fn(&[u8]) -> Vec<Vec<u8>>) -> Input {
    let id = identity_of(&signs(&der));
    let sign = |content: &[u8]| {
        let unsigned = unsigned(&value_over(&id, content));
        failure_certificates::signed_over(
            &id,
            content.to_vec(),
            std::slice::from_ref(&der),
            unsigned,
        )
    };
    Input {
        file: msi_fixtures::signed_by(&sign),
        ..Input::default()
    }
}

/// The signature value of `id` over the SpcIndirectDataContent `content`:
/// deterministic, so the one its SignedData will hold.
fn value_over(id: &Identity, content: &[u8]) -> Vec<u8> {
    let body = der::one(content, 0x30).unwrap().body;
    let plain = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let fields = der::one(&plain, 0x30).unwrap().children().unwrap();
    fields[5].body.to_vec()
}

/// How a certificate of [`tsa`] stamps a signature.
#[derive(Clone, Copy)]
enum Stamp {
    /// An RFC 3161 token, whose `tsa` field is no name or [`OTHER`]'s
    /// directoryName or a dNSName.
    Token,
    TokenOf(&'static str),
    TokenOfDns,
    /// The directoryName of `Fills::Compared` of so many octets, its CNs'
    /// letters in the other case: the same name in other octets.
    TokenOfSame(usize),
    /// A PKCS#9 countersignature.
    Countersignature,
}

/// A TSA's certificate under the root, filled.
fn tsa(filling: Fills, octets: usize) -> Vec<u8> {
    let mut cert = Cert::leaf("authority", 1, "R", 3);
    cert.serial = vec![2, 1, 9];
    let usage = tlv(0x30, &tlv(6, &[43, 6, 1, 5, 5, 7, 3, 8]));
    cert.extensions.as_mut().unwrap()[0] = forge::extension(&forge::id_ce(37), true, &usage);
    filling.fill(cert, octets).der()
}

/// The attribute of `stamp` by the certificate `der` over `value`.
fn stamped(der: &[u8], value: &[u8], stamp: Stamp) -> Vec<u8> {
    stamped_beside(der, &[], value, stamp)
}

/// [`stamped`], whose token carries the certificates `beside` too.
fn stamped_beside(der: &[u8], beside: &[u8], value: &[u8], stamp: Stamp) -> Vec<u8> {
    let id = identity_of(&signs(der));
    let field = match stamp {
        Stamp::Countersignature => {
            let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
            let info = signer_info(&id, value, None, vec![time], vec![]);
            return attr(cms::COUNTERSIGN, info);
        }
        Stamp::Token => vec![],
        Stamp::TokenOf(name) => tlv(0xa0, &tlv(0xa4, &forge::name(name))),
        Stamp::TokenOfSame(octets) => tlv(0xa0, &tlv(0xa4, &compared(b'A', octets))),
        Stamp::TokenOfDns => tlv(0xa0, &[0x82, 1, b'x']),
    };
    let imprint = tlv(4, &crypto::Hash::Sha256.digest(value));
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[sha256_alg(), imprint]),
        vec![2, 1, 1],
        forge::generalized(NOW),
        field,
    ]);
    let signed = signer_info(&id, &info, Some(cms::TST_INFO), vec![], vec![]);
    let token = seq(&[
        vec![2, 1, 3],
        tlv(0x31, &sha256_alg()),
        seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
        tlv(0xa0, &[der, beside].concat()),
        tlv(0x31, &signed),
    ]);
    let token = seq(&[oid(cms::SIGNED_DATA), tlv(0xa0, &token)]);
    attr(cms::RFC3161, token)
}

/// A PE of a short signer, stamped by the TSA whose certificate is `der`.
fn pe_stamped(der: Vec<u8>, stamp: Stamp) -> Input {
    let own = plain();
    let id = identity_of(&signs(&own));
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let unsigned = vec![stamped(&der, &value_over(&id, &content), stamp)];
    let mut held = vec![own];
    if matches!(stamp, Stamp::Countersignature) {
        held.push(der);
    }
    let signature = failure_certificates::signed_over(&id, content, &held, unsigned);
    Input {
        file: attach(base, &signature, true),
        ..Input::default()
    }
}

/// (m) A PE of `signatures` signatures, all but the first nested in it, each
/// stamped by an RFC 3161 token that carries `count` certificates of `octets`
/// octets no path uses. A result keeps the decoding of each, which its
/// timestamp gives as an object (LIMIT-T043), where a report kept its octets.
pub(super) fn tokens_of_unused(
    signatures: usize,
    count: usize,
    octets: usize,
    shape: Shape,
) -> Input {
    let own = plain();
    let id = identity_of(&signs(&own));
    let mut tsa = Cert::leaf("authority", 1, "R", 3);
    tsa.serial = vec![2, 1, 9];
    let usage = tlv(0x30, &tlv(6, &[43, 6, 1, 5, 5, 7, 3, 8]));
    tsa.extensions.as_mut().unwrap()[0] = forge::extension(&forge::id_ce(37), true, &usage);
    let tsa = tsa.der();
    let one = |signature: usize, nested: &[Vec<u8>]| {
        let content = image_content(&base_pe(true), true, None);
        let unused = |n| filled(shape, &format!("{signature} {n}"), octets);
        let beside: Vec<u8> = (0..count).flat_map(unused).collect();
        let value = value_over(&id, &content);
        let mut unsigned = vec![stamped_beside(&tsa, &beside, &value, Stamp::Token)];
        if !nested.is_empty() {
            unsigned.push(attr(cms::NESTED, nested.concat()));
        }
        failure_certificates::signed_over(&id, content, core::slice::from_ref(&own), unsigned)
    };
    let nested: Vec<_> = (1..signatures).map(|n| one(n, &[])).collect();
    Input {
        file: pe_of(&one(0, &nested)),
        crls: vec![full_crl(&forge::name("R"), 3)],
        ..Input::default()
    }
}

/// A PE of a short signature that verifies, and nested in it one by the
/// certificate `der`, which `any` sets aside.
fn nested(der: Vec<u8>) -> Input {
    let own = plain();
    let inner = authenticode(&signs(&der), &[der], &[]);
    Input {
        file: pe_of(&authenticode(&signs(&own), &[own], &[inner])),
        any: true,
        ..Input::default()
    }
}

/// An RDP file signed by the certificate `der`.
fn rdp(der: Vec<u8>) -> Input {
    let info = rdp_info(&der);
    Input {
        file: rdp_of(&[der], info),
        ..Input::default()
    }
}

/// An MSIX package whose signer, its publisher, holds `octets` octets of
/// `Names`.
fn msix(octets: usize) -> Input {
    let sign = |content: Vec<u8>| {
        let own = identity();
        let mut cert = own.cert.clone();
        let (_, value) = Fills::Names.value(octets).unwrap();
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(Extension {
                extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.17"),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
        let id = Identity {
            key: own.key.clone(),
            cert,
            root_key: own.root_key.clone(),
            root: own.root.clone(),
        };
        let held = [id.cert.to_der().unwrap()];
        failure_certificates::signed_over(&id, content, &held, vec![])
    };
    let parts = appx_fixtures::parts("", crypto::Hash::Sha256);
    Input {
        file: bundle_report_figures::finish(parts, false, &sign).0,
        ..Input::default()
    }
}

/// A PE of 64 signatures, 63 of them nested in the first, each of a chain of
/// a signer and six CAs of its own, every certificate and the root filled by
/// `Uris` to the most octets a path's may have.
fn full_chains() -> Input {
    let one = |n: usize, nested: &[Vec<u8>]| {
        let name = |level: usize| match level {
            0 => "R".to_owned(),
            level => format!("{n} {level}"),
        };
        let mut certificates: Vec<_> = (1..=6)
            .map(|level| {
                let above = if level == 1 { 3 } else { 2 };
                let mut ca = Cert::ca(&name(level), 2, &name(level - 1), above);
                ca.serial = tlv(2, &[1, level as u8]);
                Fills::Uris.fill(ca, ROOM).der()
            })
            .collect();
        let leaf = Cert::leaf("signer", 1, &name(6), 2);
        let der = Fills::Uris.fill(leaf, ROOM).der();
        certificates.push(der.clone());
        authenticode(&signs(&der), &certificates, nested)
    };
    let nested: Vec<_> = (1..64).map(|n| one(n, &[])).collect();
    Input {
        file: pe_of(&one(0, &nested)),
        roots: vec![Fills::Uris.fill(Cert::ca("R", 3, "R", 3), ROOM).der()],
        ..Input::default()
    }
}

/// The rows (l). What a file whose certificate the fillings fill holds is at most
/// 15 times its octets and its roots', and 24 MiB, however it ends, but for
/// the rows of 40 times (docs/verification-budgets.md): one RDN, whose attributes
/// are held together, and a name TSA-006 compares, which is decoded whole. `MB` are of 2^20 octets, of the filled certificate.
pub(super) fn rows() -> Vec<(String, Box<dyn Fn() -> Input>)> {
    use Fills::*;
    const MB: usize = 1 << 20;
    /// What a row is of.
    type Make = Box<dyn Fn(usize) -> Input>;
    // How a row ends: as `failures::ended` says it, and its error's message. The
    // one signature's failure is the file's.
    let own = |code: &str, says: &str| (format!("{code}, 1 {code}"), Some(says.to_owned()));
    let chain = own("CertificateChainInvalid", NOT_READ);
    let stamp = own("InvalidTimestamp", NOT_READ);
    let good = ("verifies".to_owned(), None);
    let own_usage = own("InvalidEku", "signer certificate lacks required EKU");
    let mismatch = own(
        "InvalidTimestamp",
        "TSTInfo tsa does not name the TSA certificate",
    );
    let many = own("InvalidTimestamp", "too many DER elements");
    let nameless = own(
        "CertificateChainInvalid",
        "certificate extension 2.5.29.31 has a distribution point with neither a \
         distributionPoint nor a cRLIssuer name",
    );
    let integrity = |make: Make| -> Make {
        Box::new(move |octets| Input {
            integrity_only: true,
            ..make(octets)
        })
    };
    let pe_signer = |filling| -> Make { Box::new(move |octets| pe(signer(filling, octets))) };
    // A signer whose one usage is serverAuth.
    let other_usage = |octets| {
        let mut cert = Cert::leaf("signer", 1, "R", 3);
        cert.extensions.as_mut().unwrap()[0] = forge::eku(&[&[43, 6, 1, 5, 5, 7, 3, 1]]);
        Names.fill(cert, octets).der()
    };
    let token = |filling, stamp| -> Make {
        Box::new(move |octets| pe_stamped(tsa(filling, octets), stamp))
    };
    type Ends = ([String; 2], Option<String>);
    type Said = (String, Option<String>);
    let short = |(ends, says): &Said| -> Ends { ([ends.clone(), ends.clone()], says.clone()) };
    let refused = |counter: &str, (ends, says): &Said| -> Ends {
        let limit = format!("ResourceLimitExceeded {counter}");
        ([limit, ends.clone()], says.clone())
    };
    let mut rows: Vec<(String, usize, usize, Ends, Make)> = Vec::new();
    let mut row = |what: &str, octets: usize, times: usize, ends: Ends, make: Make| {
        let size = (octets * 10 / MB) as f64 / 10.0;
        rows.push((format!("(l) {what}, {size} MB"), octets, times, ends, make));
    };
    for filling in [
        Names,
        Points,
        Subtrees,
        Issuers,
        Mappings,
        Both,
        Directory(Shape::Pairs),
    ] {
        let what = format!("a PE signer of {filling:?}");
        row(&what, 23 * MB, 15, short(&chain), pe_signer(filling));
    }
    for (megabytes, counter) in [(48, "decoded_bytes"), (127, "cms_bytes")] {
        let ends = refused(counter, &chain);
        let make = pe_signer(Names);
        row("a PE signer of Names", megabytes * MB, 15, ends, make);
    }
    row(
        "a PE signer of OneRdn",
        23 * MB,
        40,
        short(&chain),
        pe_signer(OneRdn),
    );
    row(
        "a PE signer of EmptyPoints",
        23 * MB,
        15,
        short(&nameless),
        pe_signer(EmptyPoints),
    );
    row(
        "a PE signer of Names for another usage",
        23 * MB,
        15,
        short(&own_usage),
        Box::new(move |octets| pe(other_usage(octets))),
    );
    row(
        "an MSI signer of Names for another usage",
        22 * MB,
        15,
        short(&own_usage),
        Box::new(move |octets| msi(other_usage(octets), &|_| vec![])),
    );
    row(
        "an MSI signer of Mappings",
        22 * MB,
        15,
        short(&chain),
        Box::new(|octets| msi(signer(Mappings, octets), &|_| vec![])),
    );
    row(
        "an RDP signer of Names",
        11 * MB,
        15,
        short(&chain),
        Box::new(|octets| rdp(signer(Names, octets))),
    );
    row(
        "an MSIX signer of Names",
        39 * MB / 10,
        15,
        short(&chain),
        Box::new(msix),
    );
    row(
        "a TSA of Names",
        31 * MB,
        15,
        short(&stamp),
        token(Names, Stamp::Token),
    );
    row(
        "a TSA of Names, its tsa field another, integrity only",
        31 * MB,
        15,
        short(&many),
        integrity(token(Names, Stamp::TokenOfDns)),
    );
    row(
        "a TSA of Names, its tsa field another, integrity only",
        100 * MB,
        15,
        refused("cms_bytes", &many),
        integrity(token(Names, Stamp::TokenOfDns)),
    );
    row(
        "a TSA of a name compared, integrity only",
        31 * MB,
        40,
        short(&mismatch),
        integrity(token(Compared, Stamp::TokenOf(OTHER))),
    );
    row(
        "a TSA of a name compared, integrity only",
        127 * MB,
        40,
        refused("cms_bytes", &mismatch),
        integrity(token(Compared, Stamp::TokenOf(OTHER))),
    );
    row(
        "a TSA of a name compared, in an MSI, integrity only",
        126 * MB,
        40,
        refused("cms_bytes", &mismatch),
        integrity(Box::new(move |octets| {
            let der = tsa(Compared, octets);
            msi(plain(), &|value| {
                vec![stamped(&der, value, Stamp::TokenOf(OTHER))]
            })
        })),
    );
    // The second verifies, with the most a file that does was found to hold.
    for (megabytes, ends) in [(31, short(&good)), (127, refused("cms_bytes", &good))] {
        row(
            "a TSA of a name compared before the one that matches, integrity only",
            megabytes * MB,
            40,
            ends,
            integrity(token(ComparedThenOther, Stamp::TokenOf(OTHER))),
        );
    }
    // One name, the token's `tsa` field but for its letters' case, so each is
    // half the file, and both are held. They verify.
    for (megabytes, ends) in [(31, short(&good)), (127, refused("cms_bytes", &good))] {
        let what = "a TSA of a name that matches, integrity only";
        let make = integrity(Box::new(move |octets| {
            pe_stamped(tsa(Compared, octets / 2), Stamp::TokenOfSame(octets / 2))
        }));
        row(what, megabytes * MB, 40, ends, make);
    }
    for (megabytes, ends) in [(31, short(&good)), (126, refused("cms_bytes", &good))] {
        let what = "a TSA of a name that matches, in an MSI, integrity only";
        let make = integrity(Box::new(move |octets| {
            let der = tsa(Compared, octets / 2);
            msi(plain(), &|value| {
                vec![stamped(&der, value, Stamp::TokenOfSame(octets / 2))]
            })
        }));
        row(what, megabytes * MB, 40, ends, make);
    }
    // In an MSI, which holds more for its signature than a PE does: one that
    // verifies, and one whose RDN is judged and held.
    let msi_signer =
        |filling| -> Make { Box::new(move |octets| msi(signer(filling, octets), &|_| vec![])) };
    row(
        "an MSI signer of Names, integrity only",
        126 * MB,
        15,
        refused("cms_bytes", &good),
        integrity(msi_signer(Names)),
    );
    row(
        "an MSI signer of OneRdn",
        126 * MB,
        40,
        refused("cms_bytes", &chain),
        msi_signer(OneRdn),
    );
    row(
        "a countersigner of Names",
        23 * MB,
        15,
        short(&stamp),
        token(Names, Stamp::Countersignature),
    );
    row(
        "a nested signer of Names, under any",
        20 * MB,
        15,
        short(&("verifies, 1 CertificateChainInvalid".to_owned(), None)),
        Box::new(|octets| nested(signer(Names, octets))),
    );
    row(
        "64 chains of seven and a root of Uris",
        64 * 7 * ROOM,
        15,
        refused("hash_bytes", &good),
        Box::new(|_| full_chains()),
    );
    row(
        "an unused certificate of Names",
        48 * MB,
        15,
        refused("decoded_bytes", &good),
        Box::new(|octets| {
            let der = plain();
            let mut other = Cert::leaf("another", 5, "R", 3);
            other.serial = vec![2, 1, 9];
            let held = [der.clone(), Names.fill(other, octets).der()];
            Input {
                file: pe_of(&authenticode(&signs(&der), &held, &[])),
                ..Input::default()
            }
        }),
    );
    row(
        "a PE signer of Names, integrity only",
        48 * MB,
        15,
        refused("decoded_bytes", &good),
        integrity(pe_signer(Names)),
    );
    rows.into_iter()
        .map(|(what, octets, times, ends, make)| {
            let name = what.clone();
            let make = move || {
                failures::room_for(&name, times * octets + (24 << 20));
                Input {
                    ends: Some(ends.0.clone()),
                    says: ends.1.clone(),
                    times: Some(times),
                    ..make(octets)
                }
            };
            (what, Box::new(make) as Box<dyn Fn() -> Input>)
        })
        .collect()
}

/// A signer's certificate of 2 MB of empty names holds a few times the file
/// while it is judged and refused, where decoding the names whole took 43 times
/// (LIMIT-T061): what verifying adds to the peak of a process of its own. Only
/// empty dNSNames: `judging_an_extension_holds_one_name_at_a_time` and
/// `judging_policy_mappings_makes_no_map` have the other elements.
#[cfg(target_os = "linux")]
#[test]
fn a_certificate_filled_with_names_holds_a_few_times_its_octets() {
    const FILE: &str = "RSSIG_NAMES_INPUT";
    const NAME: &str = concat!(
        "tests::held_memory::names::",
        "a_certificate_filled_with_names_holds_a_few_times_its_octets"
    );
    if let Ok(at) = std::env::var(FILE) {
        let file = std::fs::read(at).unwrap();
        let mut store = TrustStore::default();
        store.add_roots(&root()).unwrap();
        let peak = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status.lines().find(|line| line.starts_with("VmHWM"));
            let kilobytes = line.unwrap().split_whitespace().nth(1).unwrap();
            kilobytes.parse::<usize>().unwrap() * 1024
        };
        // Counts the peak again from here.
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = peak();
        let result = crate::verify::verify_inner_budget(
            &file,
            &opts(Some(&store), false),
            crate::format::Format::Pe,
            &crate::verify::budget::Budget::default(),
        );
        let added = peak() - before;
        let error = result.unwrap_err();
        std::println!("ended {error:#} added {added} octets.");
        return;
    }
    let file = pe(signer(Fills::Names, 2_000_000)).file;
    let at = std::env::temp_dir().join(format!("rssig-names-{}", std::process::id()));
    std::fs::write(&at, &file).unwrap();
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--nocapture", "--exact", NAME])
        .env(FILE, &at)
        .output();
    std::fs::remove_file(&at).unwrap();
    let run = run.unwrap();
    let printed = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "{printed}");
    // Refused for its length, which is asked once its extensions are judged.
    let (_, said) = printed.split_once("ended ").expect("the child verified");
    let (error, said) = said.split_once(" added ").unwrap();
    assert!(error.contains(NOT_READ), "{error}");
    let added: usize = said.split_once(" octets.").unwrap().0.parse().unwrap();
    let bound = 15 * file.len() + (8 << 20);
    assert!(added <= bound, "added {added} octets of {bound}");
}
