//! What the certificate reports of an MSIX/AppX package and of a bundle cost
//! when their signatures are stored compressed (LIMIT-T050): time, peak
//! memory and the JSON of the result or the failure, with the counters of
//! today's budget and with `reports` alone, which LIMIT-T027 keeps.
//! The files are built here, with public test-only keys, and never run.
use super::{
    appx_fixtures::{BM, BUNDLE_MANIFEST, CT, Part, SIG, block_map, content, part, parts, zip},
    failure_certificates::{edited, key, named, signed_over, store_with_crl},
    set_aside_figures::{chosen, each_row, ending, given_row},
    *,
};
use crate::{
    domain::{SignaturePolicy, VerificationError},
    format::Format,
    verify::{
        budget::{Budget, Counter},
        verify_inner_budget,
    },
};

pub(super) const MIB: usize = 1024 * 1024;
const LATER: u64 = NOW + 10000;
/// What a package's signature part may expand to, its `PKCX` included.
const PART: usize = 4 * MIB;
/// The octets of a long name: a path's certificates hold values of at most
/// 65,534.
const NAME: usize = 60_000;

/// What fills the certificates.
#[derive(Clone, Copy, Debug)]
pub(super) enum Fill {
    /// Names of one value of control characters, which take the most JSON.
    Control,
    /// Names of small attributes, one to an RDN; `Dense` takes more memory
    /// and time.
    Attributes,
    /// Names of the most attributes for their octets, ten each: RDNs of
    /// one-octet CN, O, OU and C values, in DER order.
    Dense,
    /// An extension's value.
    Padding,
    /// An extKeyUsage of codeSigning and thousands of purposes of three
    /// octets, the shortest rssig reads, five each. Only [`many_chains`]
    /// makes it.
    Purposes,
}

/// What one signature holds beside the signature of the test publisher.
#[derive(Clone, Copy, Debug)]
enum Holds {
    /// Certificates no path uses, which a verified signature's report lists.
    Unused(Fill),
    /// A nested signature whose path has no CRL and whose failure, set aside
    /// under `any`, lists every CA certificate of it.
    FailingNested(Fill),
    /// Failing signatures alone, so the file fails and its error repeats the
    /// first one's.
    Failing(Fill),
    /// One failing signature that lists all its certificates: 14 chains of six
    /// CAs, which spend 98 of the search's 100 signature checks, each under
    /// the root without a CRL.
    Chains(Fill),
    /// [`Holds::Chains`] nested beside a verified signature.
    ChainsNested(Fill),
    /// One certificate, the publisher's, which integrity-only verification
    /// reports as `certificate` and among the embedded ones.
    OneLarge(Fill),
    /// A signer on a trusted path, its certificate and its CA's of about 60
    /// KB each or less: the report lists the signer's three times, as
    /// `certificate`, embedded and in `trust.chain`, and the CA's twice.
    /// Revocation is not checked.
    Trusted(Fill),
    /// 77 certificates no path uses, each with one RDN of 3,157 attributes in
    /// reverse DER order, which `der` alone would take time quadratic in them
    /// to decode (LIMIT-T051).
    Reversed,
    /// Three signatures of 16,000 of the smallest certificates each.
    Minimal,
    /// 60 nested signatures that fail, each after a search of 33 paths, each
    /// path comparing 85 dNSNames of 250 octets with 85 excluded subtrees:
    /// what one path search may spend (LIMIT-001), not what is reported.
    ConstraintSearches,
    /// 63 nested signatures that fail, each after 100 signature checks under
    /// a P-384 root: what a path search may spend, as above.
    SignatureSearches,
    /// The test publisher's certificate alone, beside a payload of 60 MiB.
    Payload,
    /// The same, beside a manifest and content types of about 8 MiB and 99,000
    /// elements each.
    Xml,
    /// 16,383 nested signatures of two octets each, which do not parse and
    /// which `reports` refuses since LIMIT-T052.
    Unparsable,
}

/// A name of about `octets` octets that differs by `tag`.
fn filled_name(fill: Fill, tag: &str, octets: usize) -> Name {
    let own = tlv(0x31, &seq(&[oid(&[85, 4, 3]), tlv(0x0c, tag.as_bytes())]));
    let filling = match fill {
        Fill::Control => tlv(
            0x31,
            &seq(&[oid(&[85, 4, 11]), tlv(0x0c, &vec![1; octets])]),
        ),
        Fill::Attributes => {
            let rdn = tlv(0x31, &seq(&[oid(&[41, 1, 1]), tlv(0x0c, b"a")]));
            rdn.repeat(octets / rdn.len())
        }
        Fill::Dense => dense_rdns(octets),
        Fill::Padding | Fill::Purposes => vec![],
    };
    crate::universal_string::name_from_der(&tlv(0x30, &[own, filling].concat())).unwrap()
}

/// RDNs of `octets` octets at most, each of the CN, O, OU and C attributes of
/// every letter and digit, as DER orders them; the last holds what fits.
fn dense_rdns(octets: usize) -> Vec<u8> {
    let values = (b'0'..=b'9').chain(b'A'..=b'Z').chain(b'a'..=b'z');
    let attributes: Vec<Vec<u8>> = [3, 6, 10, 11]
        .into_iter()
        .flat_map(|id| {
            let of_id = |value| seq(&[oid(&[85, 4, id]), tlv(0x0c, &[value])]);
            values.clone().map(of_id).collect::<Vec<_>>()
        })
        .collect();
    let whole = tlv(0x31, &attributes.concat());
    let mut rdns = whole.repeat(octets / whole.len());
    let fit = (octets % whole.len()).saturating_sub(4) / attributes[0].len();
    if fit > 0 {
        rdns.extend(tlv(0x31, &attributes[..fit].concat()));
    }
    rdns
}

fn issue(
    serial: u32,
    subject: Name,
    own: &SigningKey,
    issuer: Name,
    by: &SigningKey,
    leaf: bool,
    padding: usize,
) -> Certificate {
    let profile = if leaf {
        Profile::Leaf {
            issuer: issuer.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        }
    } else {
        Profile::SubCA {
            issuer: issuer.clone(),
            path_len_constraint: None,
        }
    };
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(LATER),
        },
        named("replaced"),
        SubjectPublicKeyInfoOwned::from_key(*own.verifying_key()).unwrap(),
        by,
    )
    .unwrap();
    if leaf {
        builder
            .add_extension(&ExtendedKeyUsage(vec![
                "1.3.6.1.5.5.7.3.3".parse().unwrap(),
            ]))
            .unwrap();
    }
    let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    edited(cert, by, |tbs| {
        tbs.subject = subject;
        tbs.issuer = issuer;
        if padding > 0 {
            let extensions = tbs.extensions.as_mut().unwrap();
            extensions.push(crl_applicability::padding_extension(padding));
        }
    })
}

/// The key of a second root, which signs no CRL.
const BARE: u32 = 2;

/// The certificate of the second root.
pub(super) fn bare_root() -> Vec<u8> {
    let (name, own) = (named("root without a CRL"), key(BARE));
    let root = issue(50, name.clone(), &own, name, &own, false, 0);
    root.to_der().unwrap()
}

/// A signer whose issuer has as many certificates as take `octets`, but at
/// most 48, which keeps the search within its 100 signature checks: each is a
/// path of its own to the second root, so a failure for want of a CRL lists
/// them all. The certificates, the signer's first.
fn many_paths(fill: Fill, octets: usize) -> (Identity, Vec<Vec<u8>>) {
    let root = identity();
    let long = NAME.min(octets / 4);
    let name = filled_name(fill, "issuer", long);
    let (ca_key, own) = (key(1), key(3));
    let padding = match fill {
        Fill::Padding => long,
        _ => 0,
    };
    let signer = root.cert.tbs_certificate.subject.clone();
    let cert = issue(51, signer, &own, name.clone(), &ca_key, true, padding);
    let mut held = vec![cert.to_der().unwrap()];
    let mut total = held[0].len();
    // The signer's identifier repeats its issuer's name.
    let room = octets - octets.min(long);
    for serial in 100..148 {
        let bare = (named("root without a CRL"), key(BARE));
        let ca = issue(
            serial,
            name.clone(),
            &ca_key,
            bare.0,
            &bare.1,
            false,
            padding,
        );
        let ca = ca.to_der().unwrap();
        if total + ca.len() > room {
            break;
        }
        total += ca.len();
        held.push(ca);
    }
    let id = Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, held)
}

/// A signer below 14 chains of six CAs, each to the root without a CRL and of
/// names of its own but for the signer's issuer; the 85 certificates and the
/// signer's identifier, which repeats a name, take about `octets`.
pub(super) fn many_chains(fill: Fill, octets: usize) -> (Identity, Vec<Vec<u8>>) {
    const CHAINS: usize = 14;
    const CAS: usize = 6;
    let root = identity();
    // Two names a CA but for the last of a chain, which has the root's; two
    // more for the signer.
    let long = (octets - 40_000) / (CHAINS * (2 * CAS - 1) + 2);
    let (ca_key, own) = (key(7), key(8));
    let name = |chain: usize, level: usize| match level {
        0 => filled_name(fill, "issuer", long),
        CAS => named("root without a CRL"),
        _ => filled_name(fill, &format!("{chain} {level}"), long),
    };
    let signer = root.cert.tbs_certificate.subject.clone();
    let cert = issue(80, signer, &own, name(0, 0), &ca_key, true, 0);
    let mut held = vec![cert.to_der().unwrap()];
    for chain in 0..CHAINS {
        for level in 0..CAS {
            let by = if level + 1 == CAS {
                &key(BARE)
            } else {
                &ca_key
            };
            let serial = 200 + (chain * CAS + level) as u32;
            let (subject, issuer) = (name(chain, level), name(chain, level + 1));
            let mut ca = issue(serial, subject, &ca_key, issuer, by, false, 0);
            if matches!(fill, Fill::Purposes) {
                let each = (octets - 40_000) / (CHAINS * CAS);
                ca = edited(ca, by, |tbs| {
                    tbs.extensions.as_mut().unwrap().push(purposes(each));
                });
            }
            held.push(ca.to_der().unwrap());
        }
    }
    let id = Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, held)
}

/// An extKeyUsage of codeSigning and as many purposes of 1.2.3.4 as take
/// `octets`.
fn purposes(octets: usize) -> x509_cert::ext::Extension {
    let code_signing = oid(&[43, 6, 1, 5, 5, 7, 3, 3]);
    let other = oid(&[42, 3, 4]);
    let more = other.repeat(octets / other.len());
    x509_cert::ext::Extension {
        extn_id: "2.5.29.37".parse().unwrap(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(seq(&[code_signing, more])).unwrap(),
    }
}

/// `count` of the smallest certificates rssig decodes, whose names, key and
/// signature are empty.
pub(super) fn minimal(count: usize) -> Vec<u8> {
    names(&[], &[]).repeat(count)
}

/// The smallest certificate, but for names of these RDNs.
pub(super) fn names(issuer: &[u8], subject: &[u8]) -> Vec<u8> {
    let algorithm = seq(&[oid(&[42, 3, 4])]);
    let bits = vec![3, 1, 0];
    let time = tlv(0x17, b"270101000000Z");
    let tbs = seq(&[
        vec![2, 1, 1],
        algorithm.clone(),
        tlv(0x30, issuer),
        seq(&[time.clone(), time]),
        tlv(0x30, subject),
        seq(&[algorithm.clone(), bits.clone()]),
    ]);
    seq(&[tbs, algorithm, bits])
}

/// A signer below 33 CAs of one name, each issued by one CA that the root
/// without a CRL issued and whose nameConstraints exclude 85 dNSNames; the
/// signer has 85 others. All are of 250 octets and differ in the last three, so
/// each comparison reads them nearly whole.
fn constrained_signer() -> (Identity, Vec<Vec<u8>>) {
    let root = identity();
    let (low, high) = (named("low"), named("high"));
    let (low_key, high_key, own) = (key(9), key(10), key(11));
    let names = |mark: u8| -> Vec<Vec<u8>> {
        (0..85u8)
            .map(|n| {
                let mut last = vec![b'x'; 58];
                last.extend([mark, b'0' + n / 10, b'0' + n % 10]);
                let label: &[u8] = &[b'x'; 62];
                let name = [label, label, label, &last].join(&b'.');
                assert_eq!(name.len(), 250);
                tlv(0x82, &name)
            })
            .collect()
    };
    let extended = |cert: Certificate, by: &SigningKey, id: &str, value: Vec<u8>| {
        edited(cert, by, |tbs| {
            let extensions = tbs.extensions.as_mut().unwrap();
            extensions.push(x509_cert::ext::Extension {
                extn_id: id.parse().unwrap(),
                critical: id == "2.5.29.30",
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
        })
    };
    let bare = (named("root without a CRL"), key(BARE));
    let top = issue(90, high.clone(), &high_key, bare.0, &bare.1, false, 0);
    let subtrees: Vec<Vec<u8>> = names(b'b').into_iter().map(|name| seq(&[name])).collect();
    let excluded = seq(&[tlv(0xa1, &subtrees.concat())]);
    let top = extended(top, &bare.1, "2.5.29.30", excluded);
    let signer = root.cert.tbs_certificate.subject.clone();
    let cert = issue(91, signer, &own, low.clone(), &low_key, true, 0);
    let cert = extended(cert, &low_key, "2.5.29.17", seq(&names(b'a')));
    let mut held = vec![cert.to_der().unwrap(), top.to_der().unwrap()];
    held.extend((300..333).map(|serial| {
        let (subject, issuer) = (low.clone(), high.clone());
        let ca = issue(serial, subject, &low_key, issuer, &high_key, false, 0);
        ca.to_der().unwrap()
    }));
    let id = Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, held)
}

/// A root of a P-384 key.
fn p384_root() -> Vec<u8> {
    let key384 = p384::ecdsa::SigningKey::from_bytes((&[0x31; 48]).into()).unwrap();
    let (name, own) = (named("P-384 root"), key(12));
    let root = issue(95, name.clone(), &own, name, &own, false, 0);
    let root = edited(root, &own, |tbs| {
        tbs.subject_public_key_info =
            SubjectPublicKeyInfoOwned::from_key(*key384.verifying_key()).unwrap();
    });
    root.to_der().unwrap()
}

/// A signer below three levels of five CAs each, 125 paths to the P-384 root,
/// which signed none of the top ones: each path is one signature check that
/// fails.
fn forged_signer() -> (Identity, Vec<Vec<u8>>) {
    let root = identity();
    let (ca_key, own) = (key(13), key(14));
    let names = ["a", "b", "c", "P-384 root"].map(named);
    let sha384 = "1.2.840.10045.4.3.3".parse().unwrap();
    let signer = root.cert.tbs_certificate.subject.clone();
    let cert = issue(96, signer, &own, names[0].clone(), &ca_key, true, 0);
    let mut held = vec![cert.to_der().unwrap()];
    for level in 0..3 {
        for index in 0..5 {
            let serial = 400 + 5 * level as u32 + index;
            let (subject, issuer) = (names[level].clone(), names[level + 1].clone());
            let ca = issue(serial, subject, &ca_key, issuer, &ca_key, false, 0);
            // ecdsa-with-SHA384, which a P-384 key is checked with.
            let mut ca = edited(ca, &ca_key, |tbs| tbs.signature.oid = sha384);
            ca.signature_algorithm.oid = sha384;
            held.push(ca.to_der().unwrap());
        }
    }
    let id = Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, held)
}

/// The publisher under a CA with a long name that the test root issued, and
/// both certificates, in about `octets` with the signer's identifier, which
/// repeats the name.
fn trusted_signer(fill: Fill, octets: usize) -> (Identity, Vec<Vec<u8>>) {
    let root = identity();
    let name = filled_name(fill, "issuer", NAME.min(octets.saturating_sub(6000) / 3));
    let (ca_key, own) = (key(1), key(5));
    let issuer = root.root.tbs_certificate.subject.clone();
    let ca = issue(60, name.clone(), &ca_key, issuer, &root.root_key, false, 0);
    let signer = root.cert.tbs_certificate.subject.clone();
    let cert = issue(61, signer, &own, name, &ca_key, true, 0);
    let held = vec![cert.to_der().unwrap(), ca.to_der().unwrap()];
    let id = Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, held)
}

/// A certificate whose subject is one RDN of `count` attributes in reverse
/// DER order. Nothing checks its signature.
fn reversed(count: usize) -> Vec<u8> {
    let attributes: Vec<Vec<u8>> = (0..count)
        .map(|n| {
            let id = [41, 0x81 + (n >> 7) as u8, (n & 0x7f) as u8];
            seq(&[oid(&id), tlv(0x0c, b"a")])
        })
        .collect();
    let rdn = tlv(0x31, &attributes.concat());
    let subject = crate::universal_string::name_from_der(&tlv(0x30, &rdn)).unwrap();
    let issuer = identity();
    let by = &issuer.root_key;
    let name = issuer.root.tbs_certificate.subject.clone();
    let mut der = issue(70, subject, &key(6), name, by, false, 0)
        .to_der()
        .unwrap();
    let sorted = attributes.concat();
    let at = der.windows(sorted.len()).position(|w| w == sorted).unwrap();
    let backwards: Vec<u8> = attributes.iter().rev().flatten().copied().collect();
    der[at..at + sorted.len()].copy_from_slice(&backwards);
    der
}

/// The signature of `content` that `holds` describes, of at most `octets`.
fn signature(holds: Holds, octets: usize, content: Vec<u8>) -> Vec<u8> {
    let id = identity();
    let own = || vec![id.cert.to_der().unwrap()];
    // What the envelopes and signers take beside the certificates.
    let room = octets - octets.min(5000);
    match holds {
        Holds::Unused(fill) => {
            let mut held = own();
            // Small enough that they fill a small part too.
            let unused = match fill {
                Fill::Purposes => many_chains(fill, room).1,
                _ => many_paths(fill, room / 4).1,
            };
            let mut left = room;
            for cert in unused.iter().cycle() {
                left = left.saturating_sub(cert.len());
                if left == 0 {
                    break;
                }
                held.push(cert.clone());
            }
            signed_over(id, content, &held, vec![])
        }
        Holds::Failing(fill) => {
            // What one search cannot list is a nested signature's, which
            // fails alike.
            let (signer, held) = many_paths(fill, room);
            let rest = room.saturating_sub(held.concat().len() + 2 * NAME);
            let nested = if rest > MIB / 2 {
                let (signer, held) = many_paths(fill, rest);
                let nested = signed_over(&signer, content.clone(), &held, vec![]);
                vec![attr(cms::NESTED, nested)]
            } else {
                vec![]
            };
            signed_over(&signer, content, &held, nested)
        }
        Holds::FailingNested(fill) => {
            let (signer, held) = many_paths(fill, room);
            let nested = signed_over(&signer, content.clone(), &held, vec![]);
            signed_over(id, content, &own(), vec![attr(cms::NESTED, nested)])
        }
        Holds::Chains(fill) => {
            let (signer, held) = many_chains(fill, room);
            signed_over(&signer, content, &held, vec![])
        }
        Holds::ChainsNested(fill) => {
            let (signer, held) = many_chains(fill, room);
            let nested = signed_over(&signer, content.clone(), &held, vec![]);
            signed_over(id, content, &own(), vec![attr(cms::NESTED, nested)])
        }
        Holds::Minimal => {
            let held = [own(), vec![minimal(16_000)]].concat();
            let nested = signed_over(id, content.clone(), &held, vec![]).repeat(2);
            signed_over(id, content, &held, vec![attr(cms::NESTED, nested)])
        }
        Holds::ConstraintSearches | Holds::SignatureSearches => {
            let ((signer, held), count) = match holds {
                Holds::ConstraintSearches => (constrained_signer(), 60),
                _ => (forged_signer(), 63),
            };
            let nested = signed_over(&signer, content.clone(), &held, vec![]).repeat(count);
            signed_over(id, content, &own(), vec![attr(cms::NESTED, nested)])
        }
        Holds::Payload | Holds::Xml => signed_over(id, content, &own(), vec![]),
        Holds::OneLarge(_) => {
            let id = large_signer(holds, octets);
            signed_over(&id, content, &[id.cert.to_der().unwrap()], vec![])
        }
        Holds::Trusted(fill) => {
            let (signer, held) = trusted_signer(fill, octets);
            signed_over(&signer, content, &held, vec![])
        }
        Holds::Reversed => {
            let mut held = own();
            held.extend(vec![reversed(3157); 77]);
            signed_over(id, content, &held, vec![])
        }
        Holds::Unparsable => {
            let nested = [0x30, 0].repeat(16_383);
            signed_over(id, content, &own(), vec![attr(cms::NESTED, nested)])
        }
    }
}

/// The most octets of a certificate's issuer that PATH-041 reads, tag and
/// length included. Written out, not taken from the limit: a lower limit is to
/// refuse the rows that hold such a name, not to shorten it.
const LONGEST_NAME: usize = 1_048_576;

/// A name of [`LONGEST_NAME`] octets.
fn longest_name(fill: Fill) -> Name {
    // Its first RDN, which is not filling, takes what the filling leaves.
    let of = |tag: &str| filled_name(fill, tag, LONGEST_NAME - 100);
    let octets = |name: &Name| crate::universal_string::name_der(name).unwrap().len();
    let left = LONGEST_NAME - octets(&of("issuer"));
    let name = of(&format!("issuer{}", "r".repeat(left)));
    assert_eq!(octets(&name), LONGEST_NAME);
    name
}

/// The publisher with a certificate whose extension is long, or its issuer's
/// name, which the signer's identifier repeats: together about `octets`, but
/// for a name no longer than rssig reads (PATH-041), so at most about 2 MiB.
/// The subject cannot be long: the package's manifest names it.
fn large_signer(holds: Holds, octets: usize) -> Identity {
    let root = identity();
    let Holds::OneLarge(fill) = holds else {
        unreachable!()
    };
    // The signer's identifier repeats the issuer's name.
    let room = match fill {
        Fill::Padding => octets - 5000,
        _ => (octets - 5000) / 2,
    };
    let subject = root.cert.tbs_certificate.subject.clone();
    let padding = match fill {
        Fill::Padding => room,
        _ => 0,
    };
    let own = key(4);
    let issuer = match fill {
        Fill::Padding => filled_name(fill, "issuer", room),
        _ if room > LONGEST_NAME - 100 => longest_name(fill),
        _ => filled_name(fill, "issuer", room),
    };
    let cert = issue(4, subject, &own, issuer, &root.root_key, true, padding);
    Identity {
        key: own,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    }
}

/// `p` signed as `sign` says over its digests, the signature compressed; and
/// the octets the signature part expands to.
pub(super) fn finish(
    mut p: Vec<Part>,
    bundle: bool,
    sign: &dyn Fn(Vec<u8>) -> Vec<u8>,
) -> (Vec<u8>, usize) {
    let hash = crypto::Hash::Sha256;
    let (unsigned, directory) = zip(&p, false, false);
    let data = |name: &str| {
        p.iter()
            .find(|part| part.name == name)
            .unwrap()
            .data
            .clone()
    };
    let (types, map) = (data(CT), data(BM));
    let mut digests = b"APPX".to_vec();
    for (tag, bytes) in [
        (b"AXPC", &unsigned[..directory]),
        (b"AXCD", &unsigned[directory..]),
        (b"AXCT", &types),
        (b"AXBM", &map),
    ] {
        digests.extend(tag);
        digests.extend(hash.digest(bytes));
    }
    let blob = [b"PKCX".to_vec(), sign(content(hash, &digests, bundle))].concat();
    p.push(part(SIG, &blob, true));
    (zip(&p, false, false).0, blob.len())
}

/// A bundle of `members` copies of `child`, signed by the certificate that
/// signed them; and what its own signature part expands to.
pub(super) fn bundle_of(
    child: &[u8],
    members: usize,
    sign: &dyn Fn(Vec<u8>) -> Vec<u8>,
) -> (Vec<u8>, usize) {
    filled_bundle_of(child, members, "", "", sign)
}

/// [`bundle_of`], whose own manifest has `declared` in its root's tag and
/// `resources` in the entry of its last package.
pub(super) fn filled_bundle_of(
    child: &[u8],
    members: usize,
    declared: &str,
    resources: &str,
    sign: &dyn Fn(Vec<u8>) -> Vec<u8>,
) -> (Vec<u8>, usize) {
    let (mut p, mut entries, mut end) = (Vec::new(), String::new(), 0);
    for index in 0..members {
        let name = format!("p{index:02}.appx");
        let offset = end + 30 + name.len();
        entries.push_str(&format!("<Package Type=\"application\" Version=\"1.0.0.0\" Architecture=\"neutral\" FileName=\"{name}\" Offset=\"{offset}\" Size=\"{}\"/>", child.len()));
        p.push(part(&name, child, false));
        end = offset + child.len();
    }
    if !resources.is_empty() {
        entries.truncate(entries.len() - "/>".len());
        entries.push_str(&format!("><Resources>{resources}</Resources></Package>"));
    }
    p.push(part(BUNDLE_MANIFEST, format!("<Bundle{declared} xmlns=\"http://schemas.microsoft.com/appx/2013/bundle\" SchemaVersion=\"1.0\"><Identity Name=\"rssig.test\" Publisher=\"CN=rssig test publisher\" Version=\"1.0.0.0\"/><Packages>{entries}</Packages></Bundle>").as_bytes(), !resources.is_empty()));
    let map = block_map(&p, crypto::Hash::Sha256, true);
    p.push(part(BM, map.as_bytes(), false));
    p.push(part(CT, format!("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"appx\" ContentType=\"application/vnd.ms-appx\"/><Default Extension=\"xml\" ContentType=\"application/vnd.ms-appx.manifest+xml\"/><Override PartName=\"/{BUNDLE_MANIFEST}\" ContentType=\"application/vnd.ms-appx.bundlemanifest+xml\"/><Override PartName=\"/AppxBlockMap.xml\" ContentType=\"application/vnd.ms-appx.blockmap+xml\"/><Override PartName=\"/AppxSignature.p7x\" ContentType=\"application/vnd.ms-appx.signature\"/></Types>").as_bytes(), false));
    finish(p, true, sign)
}

/// A file to measure: a package, or a bundle of `members`, each signature
/// part of which expands to at most `octets`.
#[derive(Clone, Copy, Debug)]
struct Input {
    holds: Holds,
    members: Option<usize>,
    octets: usize,
}

/// The parts of the package that `holds` describes, but its signature.
fn unsigned_parts(holds: Holds) -> Vec<Part> {
    const ELEMENTS: usize = 99_000;
    /// 99,000 elements of this length take 7.9 MiB.
    const ELEMENT: usize = 84;
    let mut p = parts("", crypto::Hash::Sha256);
    let elements = |start: &dyn Fn(usize) -> String| -> String {
        (0..ELEMENTS)
            .map(|n| {
                let start = start(n);
                format!("{start}{}\"/>", "x".repeat(ELEMENT - 3 - start.len()))
            })
            .collect()
    };
    let grown = |part: &Part, end: &str, more: &str| {
        let text = core::str::from_utf8(&part.data).unwrap();
        text.replace(end, &format!("{more}{end}")).into_bytes()
    };
    match holds {
        Holds::Payload => p[0] = part("data.bin", &vec![0; 60 * MIB], true),
        Holds::Xml => {
            let more = elements(&|_| "<x y=\"".into());
            p[1] = part(&p[1].name, &grown(&p[1], "</Package>", &more), true);
            let more = elements(&|n| format!("<Default Extension=\"e{n}\" ContentType=\""));
            let types = p.iter_mut().find(|part| part.name == CT).unwrap();
            *types = part(CT, &grown(types, "</Types>", &more), true);
        }
        _ => return p,
    }
    let map = block_map(&p, crypto::Hash::Sha256, false);
    let old = p.iter_mut().find(|part| part.name == BM).unwrap();
    *old = part(BM, map.as_bytes(), true);
    p
}

/// The file, and what its signature parts expand to together.
fn build(input: Input) -> (Vec<u8>, usize) {
    let sign = |content| signature(input.holds, input.octets - 4, content);
    let (child, expanded) = finish(unsigned_parts(input.holds), false, &sign);
    assert!(expanded <= input.octets, "{expanded}");
    let Some(members) = input.members else {
        return (child, expanded);
    };
    let (file, own) = bundle_of(&child, members, &|content| {
        // The bundle's own signature is as small as its members' signer
        // allows; it shares their certificate, which binds them.
        if let Holds::Trusted(fill) = input.holds {
            let (id, held) = trusted_signer(fill, input.octets - 4);
            return signed_over(&id, content, &held, vec![]);
        }
        let id = match input.holds {
            Holds::OneLarge(_) => &large_signer(input.holds, input.octets - 4),
            _ => identity(),
        };
        signed_over(id, content, &[id.cert.to_der().unwrap()], vec![])
    });
    (file, own + expanded * members)
}

/// The file of a row [`Holds::Payload`] or [`Holds::Xml`], for `held_memory_figures`.
#[cfg(feature = "path-differential")]
pub(super) fn expanding(xml: bool, members: Option<usize>) -> Vec<u8> {
    let holds = if xml { Holds::Xml } else { Holds::Payload };
    let input = Input {
        holds,
        members,
        octets: PART,
    };
    build(input).0
}

/// A package, or a bundle of `members` of it, whose one failing signature lists the 84
/// CAs of [`many_chains`], each of an extKeyUsage of purposes, alone or, `beside`,
/// nested in one that verifies; its signature parts expand to at most `octets` each.
pub(super) fn failing_chains(beside: bool, members: Option<usize>, octets: usize) -> Vec<u8> {
    let holds = if beside {
        Holds::ChainsNested(Fill::Purposes)
    } else {
        Holds::Chains(Fill::Purposes)
    };
    let input = Input {
        holds,
        members,
        octets,
    };
    build(input).0
}

/// Today's budget, or one with every counter but `reports` out of reach.
pub(super) fn budget(today: bool) -> Budget<'static> {
    if today {
        return Budget::default();
    }
    let open = |name| Counter::new(name, usize::MAX);
    Budget {
        cms_objects: open("cms_objects"),
        cms_bytes: open("cms_bytes"),
        certificates: open("certificates"),
        report_certificates: open("report_certificates"),
        decoded_bytes: open("decoded_bytes"),
        hash_bytes: open("hash_bytes"),
        containers: open("containers"),
        path_searches: open("path_searches"),
        path_work: open("path_work"),
        name_constraint_comparisons: open("name_constraint_comparisons"),
        policy_steps: open("policy_steps"),
        crypto: open("crypto_operations"),
        ..Budget::default()
    }
}

/// Counts what is written, so that JSON is measured without being held.
#[derive(Default)]
struct Count(usize);
impl std::io::Write for Count {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(super) fn json(value: &impl serde::Serialize) -> usize {
    let mut count = Count::default();
    serde_json::to_writer(&mut count, value).unwrap();
    count.0
}

fn run(
    input: Input,
    file: &[u8],
    today: bool,
) -> Result<crate::Verification, crate::result::Rejection> {
    let mut store = store_with_crl(LATER, &[]);
    store.add_roots(&bare_root()).unwrap();
    if matches!(input.holds, Holds::SignatureSearches) {
        store.add_roots(&p384_root()).unwrap();
    }
    let integrity_only = matches!(input.holds, Holds::OneLarge(_));
    let revocation = !integrity_only && !matches!(input.holds, Holds::Trusted(_));
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..opts((!integrity_only).then_some(&store), revocation)
    };
    verify_inner_budget(file, &options, Format::Appx, &budget(today)).map_err(|error| {
        let error = VerificationError::from_internal(
            error,
            crate::domain::ErrorCode::InternalError,
            crate::domain::Stage::Cms,
        );
        crate::result::Rejection::new(error, crate::domain::Policy::of(&options, false))
    })
}

/// Counts the peak again from here, without what building the file took. It
/// must succeed where the peak can be read; where there is no `/proc` to read,
/// as off Linux, it does nothing, and [`peak`] and [`processor_time`] are 0.
/// What building the file freed and the allocator kept still counts as held,
/// so a verification that uses it again shows less than it takes: about 10 MiB
/// in small files, hundreds in one of 32 MiB. `set_aside_figures` builds its
/// files in another process for that reason; this test does not.
pub(super) fn reset_peak() {
    if std::path::Path::new("/proc/self/status").exists() {
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
    }
}

/// The most memory this process has held since [`reset_peak`], in KiB.
pub(super) fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|line| line.starts_with("VmHWM"));
    line.and_then(|line| line.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

/// The processor time this process has taken, in the hundredths of a second
/// Linux counts it in: its user and system time, fields 14 and 15 of its
/// `stat`, whose second field ends with the last parenthesis.
pub(super) fn processor_time() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let ticks = |field: usize| fields.split_whitespace().nth(field - 3);
    let read = |field| ticks(field).and_then(|text| text.parse::<f64>().ok());
    (read(14).unwrap_or(0.0) + read(15).unwrap_or(0.0)) / 100.0
}

fn print_row(input: Input, today: bool, ends: &str) {
    let (file, expanded) = build(input);
    reset_peak();
    let (before, spent) = (peak(), processor_time());
    let start = std::time::Instant::now();
    let result = run(input, &file, today);
    let (took, spent) = (start.elapsed(), processor_time() - spent);
    // The peak is of the result and the answer its JSON is written from.
    let answer = match &result {
        Ok(result) => Ok(result.answer(crate::Include::none())),
        Err(rejection) => Err(rejection.answer()),
    };
    let after = peak();
    let size = match &answer {
        Ok(answer) => json(answer),
        Err(answer) => json(answer),
    };
    let ended = ending(&result);
    let shape = input
        .members
        .map_or("package".into(), |n| format!("bundle of {n}"));
    std::println!(
        "row: {shape}, {:?}, {}: file {} KiB, signatures {:.1} MiB, {took:.2?} ({spent:.2} s of processor time), peak {} MiB ({} before), JSON {:.1} MiB, {ended}",
        input.holds,
        if today { "today" } else { "only reports" },
        file.len() / 1024,
        expanded as f64 / MIB as f64,
        after / 1024,
        before / 1024,
        size as f64 / MIB as f64,
    );
    assert_eq!(ended, ends, "{input:?} today={today}");
}

/// What each input costs, with today's budget and with only `reports` left, and
/// how it ends ([`ending`]), which each row says: the test fails, when every
/// row has run, if one ends otherwise. Each line is of a process of its own;
/// its peak is that process's while it verifies, the input included.
///
/// The bound with only `reports` (TEST-T062), of each row but those named
/// below: at most 40 times the octets of the file, its signature parts counted
/// as they expand, and 24 MiB, so 184 MiB for the 4 MiB they may take
/// (`docs/verification-budgets.md`); 1 s of processor time and 1 s for each MiB
/// they expand to, so 5 s; and 20 octets of JSON for each octet they expand to,
/// so 80 MiB, 84 with what else a result holds.
///
/// - `Trusted`, whose report lists a signer's certificate three times, has
///   LIMIT-T050's bound of JSON, 320 MiB, and the others above.
/// - `Payload` and `Xml`, whose cost is not their signatures', keep LIMIT-T050's
///   bound: 10 s of processor time, 3 GiB, set before LIMIT-T053 lowered what a
///   failure holds, and 320 MiB of JSON. Today `decoded_bytes` refuses both;
///   LIMIT-T027, which removes it, states theirs.
/// - The path searches of `ConstraintSearches` and `SignatureSearches` are
///   LIMIT-T027's and LIMIT-T030's to bound.
///
/// `Xml` has the highest peak of the rows, under a tenth of the 3 GiB. It
/// differs from one build of this test to the next, by what building the file
/// leaves to the allocator ([`reset_peak`]).
///
/// `RSSIG_FIGURE_ONLY=<text>` in the environment runs only the rows whose
/// `<members> <what the signature holds> <octets> today=<bool>` contains the
/// text, such as `None Chains(Dense)` or `Some(63) Trusted`.
///
/// `(ulimit -v 9000000; cargo test --release --locked -p rssig-engine --features retrieval --lib bundle_report_figures -- --ignored --nocapture)`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn bundle_report_figures() {
    const VERIFIES: &str = "verifies";
    const NO_CRL: &str =
        "RevocationUnknown (no usable authoritative CRL for a certificate on the path)";
    const TOO_LARGE: &str = "InvalidAppx (bundle packages' total signature size limit)";
    const CERTIFICATES: &str = "ResourceLimitExceeded (certificates)";
    const DECODED: &str = "ResourceLimitExceeded (decoded_bytes)";
    let failing = |count: usize| format!("{NO_CRL}; {count} {NO_CRL}");
    let aside = |count: usize| format!("verifies; {count} {NO_CRL}");
    let mut rows = Vec::new();
    let mut add = |holds, members, octets, ends: [&str; 2]| {
        for (today, ends) in [true, false].into_iter().zip(ends) {
            let input = Input {
                holds,
                members,
                octets,
            };
            rows.push((input, today, ends.to_owned()));
        }
    };
    use Fill::*;
    for fill in [Control, Attributes, Padding] {
        // One package at its 4 MiB.
        add(Holds::Unused(fill), None, PART, [VERIFIES; 2]);
        add(Holds::Failing(fill), None, PART, [&failing(2); 2]);
        // Of the two whose name is long, about 2 MiB (PATH-041).
        add(Holds::OneLarge(fill), None, PART, [VERIFIES; 2]);
        // `reports` allows 63 members of one report each, or 31 of two; 62
        // of the large certificates. Those of a bundle share the 4 MiB with
        // its own signature (APPX-014).
        for (holds, members, ends) in [
            (Holds::Unused(fill), 63, [CERTIFICATES, VERIFIES]),
            (Holds::OneLarge(fill), 62, [VERIFIES; 2]),
            (Holds::FailingNested(fill), 31, [&aside(31); 2]),
        ] {
            add(holds, Some(members), PART / (members + 1), ends);
        }
        add(Holds::Unused(fill), Some(8), PART / 9, [VERIFIES; 2]);
        add(Holds::OneLarge(fill), Some(8), PART / 9, [VERIFIES; 2]);
        add(
            Holds::FailingNested(fill),
            Some(8),
            PART / 9,
            [&aside(8); 2],
        );
    }
    for fill in [Control, Attributes] {
        // Two names of nearly the most octets fill the 4 MiB.
        add(Holds::OneLarge(fill), Some(1), PART / 2, [VERIFIES; 2]);
        add(Holds::Trusted(fill), Some(63), PART / 64, [VERIFIES; 2]);
    }
    // Refused, each part being 4 MiB: one that lists certificates of many
    // attributes, and the one APPX-014 quotes for its 7.9 GB.
    for (holds, members) in [
        (Holds::Unused(Attributes), 63),
        (Holds::FailingNested(Attributes), 31),
    ] {
        add(holds, Some(members), PART, [TOO_LARGE; 2]);
    }
    // One signature that lists its whole part.
    let one = &failing(1);
    add(Holds::Chains(Dense), None, PART, [one; 2]);
    add(Holds::Chains(Attributes), None, PART, [one; 2]);
    add(Holds::Chains(Dense), Some(1), PART - 5000, [one; 2]);
    add(Holds::ChainsNested(Dense), None, PART, [&aside(1); 2]);
    add(Holds::Chains(Purposes), None, PART, [one; 2]);
    add(Holds::Chains(Purposes), Some(1), PART - 5000, [one; 2]);
    add(Holds::ChainsNested(Purposes), None, PART, [&aside(1); 2]);
    add(Holds::Unused(Purposes), None, PART, [VERIFIES; 2]);
    add(Holds::Unused(Dense), None, PART, [VERIFIES; 2]);
    add(Holds::Trusted(Dense), Some(63), PART / 64, [VERIFIES; 2]);
    add(Holds::Minimal, None, PART, [CERTIFICATES, VERIFIES]);
    // What a bundle's other parts cost, up to its 256 MiB.
    add(Holds::Payload, Some(4), PART, [DECODED, VERIFIES]);
    add(Holds::Xml, Some(15), PART, [DECODED, VERIFIES]);
    // The path searches 64 reports allow, which are LIMIT-T027's.
    let searched = &aside(60);
    add(
        Holds::ConstraintSearches,
        None,
        PART,
        [CERTIFICATES, searched],
    );
    let checks = "ResourceLimitExceeded (crypto_operations)";
    let searched = "verifies; 63 CertificateChainInvalid (signature_check_limit)";
    add(Holds::SignatureSearches, None, PART, [checks, searched]);
    add(Holds::Reversed, None, PART, [VERIFIES; 2]);
    let refused = ["cms_objects", "reports"].map(|by| format!("ResourceLimitExceeded ({by})"));
    let refused = [&*refused[0], &*refused[1]];
    add(Holds::Unparsable, None, PART, refused);
    add(Holds::Unparsable, Some(63), PART, refused);
    if let Some(row) = given_row() {
        let (input, today, ends) = &rows[row];
        return print_row(*input, *today, ends);
    }
    let rows = rows.iter().map(|(input, today, _)| {
        let Input {
            holds,
            members,
            octets,
        } = input;
        format!("{members:?} {holds:?} {octets} today={today}")
    });
    let test = "tests::bundle_report_figures::bundle_report_figures";
    each_row(test, &chosen(rows));
}

/// The rows of [`bundle_report_figures()`] whose certificates have the longest
/// names rssig reads end as they say, with today's counters and, of the filling
/// that takes the most time, with `reports` alone. A new limit that refuses
/// such a name fails this; one that refuses another row, only that test, which
/// is run by hand.
#[test]
fn the_longest_names_of_the_figure_rows_end_as_their_rows_say() {
    for (fill, modes) in [
        (Fill::Control, &[true, false][..]),
        (Fill::Attributes, &[false]),
    ] {
        for (members, octets) in [(None, PART), (Some(1), PART / 2)] {
            let input = Input {
                holds: Holds::OneLarge(fill),
                members,
                octets,
            };
            let (file, _) = build(input);
            for &today in modes {
                let ended = ending(&run(input, &file, today));
                assert_eq!(ended, "verifies", "{input:?} today={today}");
            }
        }
    }
}
