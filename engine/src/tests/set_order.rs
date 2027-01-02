//! LIMIT-T051: what a SET OF whose members are not in DER order costs to
//! decode, for every place rssig decodes one: a name's RDNs, as `der` reads
//! them (`SetOfVec`), in certificates, CRLs, extensions and timestamps.
//!
//! The certificates and CRLs are built from DER bytes, as x509-cert writes a
//! SET OF sorted.
use super::*;
use crate::set_order::{
    HoldsNames, Shape, authority_key, certificate_extension_value, extension_value, given_by_judge,
};
use crate::universal_string::{Kind, readable};
use crate::x509_model::extensions;

/// The order a SET OF's members are written in.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Order {
    Der,
    /// The worst for a sort by insertion.
    Reversed,
    /// Neither, as a sort may find a reversed run at once.
    Shuffled,
    /// One member again and again (PATH-048).
    Alike,
}

/// `count` attributes in one RDN, none alike but in `Order::Alike`, of 9 octets
/// each: a type of three octets and an empty value.
fn wide_rdn(count: usize, order: Order) -> Vec<u8> {
    let attribute = |n: usize| {
        let n = match order {
            Order::Der => n,
            Order::Reversed => count - 1 - n,
            // A prime over every count, so each member comes once.
            Order::Shuffled => n * 7_368_787 % count,
            Order::Alike => 0,
        };
        // Each octet of the type is an arc or two of its own, so that these
        // are in DER order as `n` is.
        let kind = [
            0x2a + (n >> 16) as u8,
            (n >> 9) as u8 & 0x7f,
            (n >> 2) as u8 & 0x7f,
        ];
        assert!(kind[0] < 120, "{count} attributes");
        seq(&[oid(&kind), tlv([4, 0x0c, 0x13, 0x16][n % 4], &[])])
    };
    tlv(0x31, &(0..count).flat_map(attribute).collect::<Vec<_>>())
}

/// An RDN of `count` attributes of 9 to 69 octets, whose order by length, which
/// DER's is, is another than their contents' order. None are alike but in
/// `Order::Alike`, whose are of the middle length.
fn mixed_rdn(count: usize, order: Order) -> Vec<u8> {
    let attribute = |n: usize| {
        let kind = [
            0x2a + (n >> 14) as u8,
            (n >> 7) as u8 & 0x7f,
            n as u8 & 0x7f,
        ];
        assert!(kind[0] < 120, "{count} attributes");
        seq(&[oid(&kind), tlv(4, &vec![0; n * 37 % 61])])
    };
    let mut attributes: Vec<_> = (0..count).map(attribute).collect();
    attributes.sort();
    match order {
        Order::Der => {}
        Order::Reversed => attributes.reverse(),
        Order::Alike => attributes = vec![attributes[count / 2].clone(); count],
        Order::Shuffled => {
            attributes = (0..count)
                .map(|n| attributes[n * 7_368_787 % count].clone())
                .collect();
        }
    }
    tlv(0x31, &attributes.concat())
}

/// A Name of [`wide_rdn`] alone.
fn wide_name(count: usize, order: Order) -> Vec<u8> {
    seq(&[wide_rdn(count, order)])
}

/// A directoryName GeneralName of [`wide_name`].
fn wide_directory(count: usize, order: Order) -> Vec<u8> {
    tlv(0xa4, &wide_name(count, order))
}

/// The certificate or CRL `der` with the fields of what it signs changed, each
/// as it is written, and signed again by `key`.
fn rewritten(der: &[u8], key: &SigningKey, change: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let outer = rdp_fixtures::fields(der);
    let mut tbs = rdp_fixtures::fields(&outer[0]);
    change(&mut tbs);
    let tbs = seq(&tbs);
    let signature: Signature = key.sign(&tbs);
    let bits = [&[0], signature.to_der().as_bytes()].concat();
    seq(&[tbs, outer[1].clone(), tlv(3, &bits)])
}

/// Give a tbsCertificate or tbsCertList, whose last field is its extensions,
/// the extension `id` of `value`, in place of the one it has.
fn extend(tbs: &mut [Vec<u8>], id: [u8; 3], value: &[u8]) {
    let last = tbs.last_mut().unwrap();
    let tag = last[0];
    let list = der::one(last, tag).unwrap().body;
    let mut extensions = rdp_fixtures::fields(list);
    extensions.retain(|extension| rdp_fixtures::fields(extension)[0] != oid(&id));
    extensions.push(seq(&[oid(&id), tlv(4, value)]));
    *last = tlv(tag, &seq(&extensions));
}

/// A good PE signature by the test publisher, whose SignedData holds
/// `certificates` in place of the publisher's and the root's.
fn pe_holding(certificates: &[Vec<u8>], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    pe_signed(identity(), certificates, unsigned)
}

/// The same by `id`.
fn pe_signed(id: &Identity, certificates: &[Vec<u8>], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let content = signature_policy::pe_content(crypto::Hash::Sha256);
    let body = der::one(&content, 0x30).unwrap().body;
    let signer = signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
    let content = seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]);
    let signed = signed_data_parts(&[sha256_alg()], content, certificates.concat(), signer);
    attach(base_pe(true), &signed, true)
}

/// An extension of shape `SHAPE` that keeps the octets the decoder is given.
struct Given<const SHAPE: u8>(Vec<u8>);

impl<'a, const SHAPE: u8> ::der::Decode<'a> for Given<SHAPE> {
    fn decode<R: ::der::Reader<'a>>(reader: &mut R) -> ::der::Result<Self> {
        let left = reader.remaining_len();
        reader.read_vec(left).map(Self)
    }
}

impl<const SHAPE: u8> ::der::oid::AssociatedOid for Given<SHAPE> {
    const OID: ::der::asn1::ObjectIdentifier = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4");
}

impl<const SHAPE: u8> HoldsNames for Given<SHAPE> {
    const SHAPE: Shape = match SHAPE {
        0 => <extensions::SubjectAltName as HoldsNames>::SHAPE,
        1 => <extensions::IssuerAltName as HoldsNames>::SHAPE,
        2 => <extensions::NameConstraints as HoldsNames>::SHAPE,
        3 => <extensions::CrlDistributionPoints as HoldsNames>::SHAPE,
        4 => <extensions::IssuingDistributionPoint as HoldsNames>::SHAPE,
        _ => <extensions::AuthorityKeyIdentifier as HoldsNames>::SHAPE,
    };
}

/// What the decoder is given of an extension's value, whether it is decoded whole
/// or judged one element at a time.
fn of_extension<const SHAPE: u8>(value: &[u8]) -> Vec<u8> {
    let given = extension_value::<Given<SHAPE>>(value).unwrap().0;
    // `None` for a value whose fields do not ascend, which is judged malformed.
    let judged = given_by_judge::<Given<SHAPE>>(value, Given::<SHAPE>::SHAPE).ok();
    assert!(judged.is_none_or(|judged| judged.0 == given));
    given
}

/// What the decoder is given of an encoding of `kind`.
fn of(kind: Kind) -> impl Fn(&[u8]) -> Vec<u8> {
    move |der| readable(der, kind).unwrap().into_owned()
}

/// A place an RDN is decoded: what the decoder is given there, and the encoding
/// that holds an RDN of these contents.
type Place = (
    &'static str,
    Box<dyn Fn(&[u8]) -> Vec<u8>>,
    Box<dyn Fn(&[u8]) -> Vec<u8>>,
);

fn place(
    what: &'static str,
    given: impl Fn(&[u8]) -> Vec<u8> + 'static,
    holding: impl Fn(&[u8]) -> Vec<u8> + 'static,
) -> Place {
    (what, Box::new(given), Box::new(holding))
}

fn name_of(rdn: &[u8]) -> Vec<u8> {
    seq(&[tlv(0x31, rdn)])
}

fn directory_of(rdn: &[u8]) -> Vec<u8> {
    tlv(0xa4, &name_of(rdn))
}

/// The certificate or CRL with `change` made to the fields of what it signs,
/// and its signature as it was: nothing here checks it.
fn with_fields(der: Vec<u8>, change: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut outer = rdp_fixtures::fields(&der);
    let mut tbs = rdp_fixtures::fields(&outer[0]);
    change(&mut tbs);
    outer[0] = seq(&tbs);
    seq(&outer)
}

fn publisher() -> Vec<u8> {
    identity().cert.to_der().unwrap()
}

/// Every place an RDN is decoded, in the encoding as it is commonly written.
fn places() -> Vec<Place> {
    vec![
        place("a certificate", of(Kind::Certificate), |rdn| {
            with_fields(publisher(), |tbs| {
                (tbs[3], tbs[5]) = (name_of(rdn), name_of(rdn));
            })
        }),
        place("a CRL", of(Kind::Crl), |rdn| {
            with_fields(crl(true, false), |tbs| tbs[2] = name_of(rdn))
        }),
        // The second RDN of three.
        place("a Name", of(Kind::Name), |rdn| {
            let other = tlv(0x31, &seq(&[oid(&[0x55, 4, 3]), tlv(0x0c, b"x")]));
            seq(&[other.clone(), tlv(0x31, rdn), other])
        }),
        place("a GeneralName", of(Kind::GeneralName), directory_of),
        place("subjectAltName", of_extension::<0>, |rdn| {
            seq(&[uri_general_name("http://a/"), directory_of(rdn)])
        }),
        place("issuerAltName", of_extension::<1>, |rdn| {
            seq(&[directory_of(rdn)])
        }),
        place("nameConstraints", of_extension::<2>, |rdn| {
            let subtree = seq(&[directory_of(rdn)]);
            seq(&[tlv(0xa0, &subtree), tlv(0xa1, &subtree)])
        }),
        place("cRLDistributionPoints", of_extension::<3>, |rdn| {
            let mut relative = tlv(0x31, rdn);
            relative[0] = 0xa1;
            let of_issuer = tlv(0xa2, &directory_of(rdn));
            seq(&[
                seq(&[dp_full_name(&[directory_of(rdn)])]),
                seq(&[tlv(0xa0, &relative), of_issuer]),
            ])
        }),
        place("issuingDistributionPoint", of_extension::<4>, |rdn| {
            seq(&[dp_full_name(&[directory_of(rdn)]), vec![0x81, 1, 0xff]])
        }),
        place("one named relative", of_extension::<4>, |rdn| {
            seq(&[tlv(0xa0, &tlv(0xa1, rdn))])
        }),
        place("authorityKeyIdentifier", of_extension::<5>, |rdn| {
            seq(&[
                vec![0x80, 1, 7],
                tlv(0xa1, &directory_of(rdn)),
                vec![0x82, 1, 1],
            ])
        }),
    ]
}

/// What each of `places` gives the decoder of an RDN of `count` attributes out
/// of order is what it gives of one in order, of one length and of many.
fn assert_given_in_order(places: &[Place], count: usize) {
    for rdn in [wide_rdn, mixed_rdn] {
        let contents = |order| der::one(&rdn(count, order), 0x31).unwrap().body.to_vec();
        let sorted = contents(Order::Der);
        for (what, given, holding) in places {
            let expected = holding(&sorted);
            assert!(given(&expected) == expected, "{what}, in order");
            for order in [Order::Reversed, Order::Shuffled] {
                let written = holding(&contents(order));
                assert!(written != expected, "{what}, {order:?}");
                assert!(given(&written) == expected, "{what}, {order:?}");
            }
        }
    }
}

/// LIMIT-T051: `der` sorts by insertion what it is given out of order, so it
/// is given each RDN in order, however wide: here past the 16,384 elements
/// `Node::children` reads. The time it saves is `set_order_figures`'s.
#[test]
fn the_decoder_is_handed_every_rdn_in_order() {
    assert_given_in_order(&places(), 16_500);
}

/// The same of UniversalStrings (PATH-034), which the tag each is read under puts
/// in another order beside a BMPString: the answer is right without it, since
/// `der` sorts too, and only its time is not.
#[test]
fn x509_cert_is_handed_an_rdn_of_universal_strings_in_order() {
    use crate::set_order::{Shape, judged_copy};
    const COUNT: u32 = 300;
    // `count` organizationalUnits of one length: under `tag`, or a BMPString.
    let attributes = |tag: u8| {
        let unit = move |n: u32| {
            let tag = if n.is_multiple_of(3) { 0x1e } else { tag };
            seq(&[oid(&[85, 4, 11]), tlv(tag, &n.to_be_bytes())])
        };
        (0..COUNT).map(unit).collect::<Vec<_>>()
    };
    let mut expected = attributes(0xdc);
    expected.sort();
    let expected = expected.concat();
    let mut written = attributes(0x1c);
    for turn in 0..3 {
        match turn {
            0 => written.sort(),
            1 => written.reverse(),
            _ => written.rotate_left(7),
        }
        let rdn = written.concat();
        assert!(
            of(Kind::Name)(&name_of(&rdn)) == name_of(&expected),
            "{turn}"
        );
        let names = seq(&[directory_of(&rdn)]);
        let judged = judged_copy(&names, Shape::GeneralNames);
        assert!(*judged == seq(&[directory_of(&expected)]), "{turn}");
    }
}

/// `der` sorts an RDN before it reads what comes next, so what follows, whole
/// or not, changes nothing; nor does a field where none is expected, which
/// `der` may pass over (`ContextSpecific::decode_with`).
#[test]
fn an_rdn_is_put_in_order_whatever_follows_it() {
    let broken = || vec![0x30, 0x7f, 0];
    let then = move |mut der: Vec<u8>| {
        der.extend(broken());
        der
    };
    let general_names = |rdn: &[u8], after: Vec<u8>| {
        let many = [0x82, 1, b'a'].repeat(16_400);
        seq(&[many, directory_of(rdn), after])
    };
    let places = [
        place("no validity", of(Kind::Certificate), move |rdn| {
            with_fields(publisher(), |tbs| {
                tbs[3] = name_of(rdn);
                tbs[4] = broken();
            })
        }),
        place("many fields after it", of(Kind::Certificate), |rdn| {
            with_fields(publisher(), |tbs| {
                tbs[3] = name_of(rdn);
                tbs.extend(vec![vec![5, 0]; 16_400]);
            })
        }),
        place("a version 1 certificate", of(Kind::Certificate), |rdn| {
            with_fields(publisher(), |tbs| {
                tbs.remove(0);
                (tbs[2], tbs[4]) = (name_of(rdn), name_of(rdn));
            })
        }),
        place("octets after it", of(Kind::Certificate), move |rdn| {
            then(with_fields(publisher(), |tbs| tbs[5] = name_of(rdn)))
        }),
        place("no thisUpdate", of(Kind::Crl), move |rdn| {
            with_fields(crl(true, false), |tbs| {
                tbs[2] = name_of(rdn);
                tbs[3] = broken();
            })
        }),
        place("no RDN after it", of(Kind::Name), move |rdn| {
            seq(&[tlv(0x31, rdn), broken()])
        }),
        place("octets after a Name", of(Kind::Name), move |rdn| {
            then(name_of(rdn))
        }),
        place("many names", of_extension::<0>, move |rdn| {
            then(general_names(rdn, broken()))
        }),
        // `[0]` twice before the `[1]` it wants.
        place("fields passed over", of_extension::<5>, |rdn| {
            let key = vec![0x80, 1, 7];
            seq(&[key.clone(), key, tlv(0xa1, &directory_of(rdn))])
        }),
        place("subtrees passed over", of_extension::<2>, |rdn| {
            let empty = tlv(0xa0, &[]);
            let subtree = seq(&[directory_of(rdn)]);
            seq(&[empty.clone(), empty, tlv(0xa1, &subtree), vec![0x9f]])
        }),
        place("reasons passed over", of_extension::<3>, |rdn| {
            let reasons = vec![0x81, 2, 6, 0x40];
            let issuer = tlv(0xa2, &directory_of(rdn));
            seq(&[seq(&[reasons.clone(), reasons, issuer])])
        }),
        // Refused, but once it is read.
        place("a field not marked constructed", of_extension::<5>, |rdn| {
            seq(&[tlv(0x81, &directory_of(rdn))])
        }),
        place("a point and more", of_extension::<4>, move |rdn| {
            then(seq(&[tlv(0xa0, &then(tlv(0xa1, rdn)))]))
        }),
    ];
    assert_given_in_order(&places, 20);
}

/// Every order of `items`.
fn orders(items: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    (0..items.len())
        .flat_map(|first| {
            let mut others = items.to_vec();
            let first = others.remove(first);
            orders(&others).into_iter().map(move |mut order| {
                order.insert(0, first.clone());
                order
            })
        })
        .collect()
}

/// LIMIT-T051: what is put in order is read as what was written is, by the
/// engine's types and by x509-cert's: the same value or the same error at the same octet, of attributes
/// that differ in their type, their value's type, its length and its octets,
/// of a repeated one, of one that does not decode, and of a value that holds a
/// SET of its own.
#[test]
fn what_is_put_in_order_decodes_as_what_was_written() {
    let attribute = |kind: &[u8], tag: u8, value: &[u8]| seq(&[oid(kind), tlv(tag, value)]);
    let (cn, org) = (&[0x55, 4, 3][..], &[0x55, 4, 10][..]);
    let set = tlv(0x31, &[tlv(4, b"b"), tlv(4, b"a")].concat());
    let inputs = [
        // By length before type; past 127 octets; by the value's type before
        // its octets; a SET left as it is.
        vec![
            attribute(org, 0x0c, b"a"),
            attribute(cn, 0x0c, &[b'a'; 130]),
            attribute(cn, 0x13, b"a"),
            attribute(cn, 0x0c, b"b"),
        ],
        vec![
            attribute(cn, 0x30, &set),
            attribute(cn, 0x0c, b"zzzzzzz"),
            attribute(org, 0x0c, b"aaaaaaa"),
        ],
        // The longer first by its contents, so that an order by contents
        // before length is another.
        vec![
            attribute(cn, 0x0c, b"aaaa"),
            attribute(org, 0x0c, b"a"),
            attribute(org, 0x0c, b"aaa"),
            attribute(cn, 0x0c, b"zz"),
        ],
        // A repeat.
        vec![
            attribute(cn, 0x0c, b"a"),
            attribute(org, 0x0c, b"a"),
            attribute(cn, 0x0c, b"a"),
        ],
        // One of a type `der` does not read, one that has no value and one
        // that has more than it.
        vec![
            attribute(cn, 0x1c, &[0, 0, 0, b'a']),
            attribute(cn, 0x0c, b"b"),
            attribute(cn, 0x0c, b"a"),
        ],
        vec![
            seq(&[oid(cn)]),
            attribute(cn, 0x0c, b"b"),
            attribute(cn, 0x0c, b"a"),
        ],
        vec![
            seq(&[oid(cn), tlv(0x0c, b"a"), tlv(5, &[])]),
            attribute(org, 0x0c, b"b"),
            attribute(cn, 0x0c, b"a"),
        ],
    ];
    let (mut read, mut unlike) = (0, 0);
    for (_, _, holding) in places() {
        for rdn in inputs.iter().flat_map(|attributes| orders(attributes)) {
            let der = holding(&rdn.concat());
            crate::set_order::check(&der).unwrap();
            read += 1;
            unlike += usize::from(!rdn.is_sorted());
        }
    }
    assert!(read > 500 && unlike > 400, "{read} {unlike}");
    // Every committed certificate and CRL, and those of the signatures whose
    // names differ in the order of a SET alone.
    let mut committed = 0;
    for entry in std::fs::read_dir(generated_fixtures::fixtures_dir()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let bytes = || std::fs::read(&path).unwrap();
        if name.ends_with(".der") || name.ends_with(".crl") {
            committed += usize::from(crate::set_order::check(&bytes()).is_some());
        } else if name.contains("set-order") && name.ends_with(".exe") {
            let pe = bytes();
            let parsed = pe::Pe::parse(&pe).unwrap();
            let signed = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
            for certificate in &signed.certs {
                crate::set_order::check(certificate.der()).unwrap();
                committed += 1;
            }
        }
    }
    assert!(committed > 100, "{committed}");
    // A repeat is read in a certificate and in a CRL, in order or not, and each
    // attribute written back in DER order (PATH-048).
    for attributes in orders(&inputs[3]) {
        let rdn = attributes.concat();
        let in_order = {
            let mut attributes = attributes.to_vec();
            attributes.sort();
            name_of(&attributes.concat())
        };
        let written =
            |name: &crate::x509_model::Name| crate::universal_string::name_der(name).unwrap();
        // The issuer alone, and the subject alone.
        for field in [3, 5] {
            let certificate = with_fields(publisher(), |tbs| tbs[field] = name_of(&rdn));
            let certificate = crate::oid::certificate_from_der(&certificate).unwrap();
            let tbs = &certificate.tbs_certificate;
            let name = if field == 3 {
                &tbs.issuer
            } else {
                &tbs.subject
            };
            assert_eq!(written(name), in_order, "field {field}");
        }
        let crl = crate::oid::crl_from_der(&places()[1].2(&rdn)).unwrap();
        assert_eq!(written(&crl.tbs_cert_list.issuer), in_order);
    }
    // Beside a UniversalString, which is re-tagged in the same copy: the name
    // is read, and written again as it was but for its order.
    let universal = tlv(0x31, &attribute(cn, 0x1c, &[0, 0, 0, b'a']));
    let (a, b) = (attribute(cn, 0x0c, b"a"), attribute(cn, 0x0c, b"b"));
    let sorted = tlv(0x31, &[a.clone(), b.clone()].concat());
    let unsorted = tlv(0x31, &[b.clone(), a.clone()].concat());
    for [written, expected] in [
        [
            seq(&[universal.clone(), unsorted.clone()]),
            seq(&[universal.clone(), sorted.clone()]),
        ],
        [
            seq(&[unsorted.clone(), universal.clone()]),
            seq(&[sorted, universal]),
        ],
    ] {
        let name = crate::universal_string::name_from_der(&written).unwrap();
        assert_eq!(crate::universal_string::name_der(&name).unwrap(), expected);
    }
    // A value refused is the first the file holds, not the first in order
    // (PATH-040): the BMPString of one octet, at octet 11, not the UTF8String.
    let refused = [attribute(cn, 0x1e, &[1]), attribute(cn, 0x0c, &[0xff])].concat();
    let error = crate::universal_string::name_from_der(&name_of(&refused)).unwrap_err();
    let tag = ::der::Tag::BmpString;
    assert_eq!(error.kind(), ::der::ErrorKind::Value { tag });
    assert_eq!(error.position(), Some(::der::Length::new(11)));
}

/// Whether a certificate's extension `T` is read, by each of the two readers:
/// with its fields judged (PATH-013) and without.
fn read_by<T: HoldsNames>(value: &[u8]) -> (bool, bool) {
    (
        certificate_extension_value::<T>(value).is_ok(),
        extension_value::<T>(value).is_ok(),
    )
}

/// PATH-013 (PATH-T071): a certificate's extension that holds names is read
/// only when each tagged field stands once and in the order of its number,
/// also where `der` skips the field that does not; fields in order, some of
/// them absent, are read.
#[test]
fn a_certificate_extension_is_read_only_with_its_fields_once_and_in_order() {
    const READ: (bool, bool) = (true, true);
    /// `der` skips a field: only the judged reading fails.
    const SKIPPED: (bool, bool) = (false, true);
    const FAILS: (bool, bool) = (false, false);
    let uri = |name: &str| dp_full_name(&[uri_general_name(name)]);
    let (a, b) = (uri("a"), uri("b"));
    let reasons = tlv(0x81, &[6, 0x40]);
    let crl_issuer = tlv(0xa2, &uri_general_name("i"));
    let point = |fields: &[&Vec<u8>]| seq(&fields.iter().map(|f| f.to_vec()).collect::<Vec<_>>());
    for (fields, expected) in [
        (&[&a, &reasons, &crl_issuer][..], READ),
        (&[&a, &crl_issuer], READ),
        (&[&reasons], READ),
        (&[], READ),
        (&[&a, &b], SKIPPED),
        (&[&a, &b, &crl_issuer], SKIPPED),
        (&[&a, &reasons, &b], SKIPPED),
        (&[&reasons, &a], SKIPPED),
        (&[&reasons, &reasons, &crl_issuer], SKIPPED),
        (&[&crl_issuer, &a], FAILS),
        (&[&crl_issuer, &crl_issuer], FAILS),
    ] {
        let points = [point(&[&a]), point(fields)];
        for value in [
            seq(&points[1..]),
            seq(&points),
            seq(&[points[1].clone(), points[0].clone()]),
        ] {
            let read = read_by::<extensions::CrlDistributionPoints>(&value);
            assert_eq!(read, expected, "{value:02x?}");
        }
    }
    let key = |id: u8| tlv(0x80, &[id]);
    let issuer = tlv(0xa1, &uri_general_name("i"));
    let serial = tlv(0x82, &[1]);
    for (fields, expected) in [
        (vec![key(1), issuer.clone(), serial.clone()], READ),
        (vec![issuer.clone(), serial.clone()], READ),
        (vec![], READ),
        (vec![key(1), key(2)], SKIPPED),
        (vec![issuer.clone(), key(1)], SKIPPED),
        (vec![issuer.clone(), key(1), serial.clone()], SKIPPED),
        (vec![issuer.clone(), issuer.clone()], SKIPPED),
        (vec![serial.clone(), key(1)], FAILS),
        (vec![serial.clone(), serial.clone()], FAILS),
    ] {
        let value = seq(&fields);
        let read = read_by::<extensions::AuthorityKeyIdentifier>(&value);
        assert_eq!(read, expected, "{value:02x?}");
    }
    let subtree = |rest: &[Vec<u8>]| seq(&[&[tlv(0x82, b"a")][..], rest].concat());
    let list = |tag, rest: &[Vec<u8>]| tlv(tag, &subtree(rest));
    let (minimum, maximum) = (tlv(0x80, &[1]), tlv(0x81, &[2]));
    for (fields, expected) in [
        (vec![list(0xa0, &[]), list(0xa1, &[])], READ),
        (vec![list(0xa1, &[])], READ),
        // The base's own tag, [2], is no field's number.
        (vec![list(0xa0, &[minimum.clone(), maximum.clone()])], READ),
        (vec![list(0xa1, std::slice::from_ref(&maximum))], READ),
        (vec![list(0xa0, &[]), list(0xa0, &[])], SKIPPED),
        (
            vec![list(0xa0, &[]), list(0xa0, &[]), list(0xa1, &[])],
            SKIPPED,
        ),
        (
            vec![list(0xa0, &[minimum.clone(), minimum.clone()])],
            SKIPPED,
        ),
        (vec![list(0xa1, &[]), list(0xa0, &[])], FAILS),
        (vec![list(0xa1, &[]), list(0xa1, &[])], FAILS),
        (vec![list(0xa1, &[maximum.clone(), minimum.clone()])], FAILS),
    ] {
        let value = seq(&fields);
        let read = read_by::<extensions::NameConstraints>(&value);
        assert_eq!(read, expected, "{value:02x?}");
    }
}

/// The names of a GeneralNames stand in any order and repeat, and an
/// ediPartyName, the one SEQUENCE of tagged fields among them, does not decode
/// when its fields do not ascend, so `fields_ascend` asks nothing of a
/// GeneralNames.
#[test]
fn a_general_names_is_read_in_any_order_and_never_with_misordered_fields() {
    let names = [
        uri_general_name("a"),
        tlv(0x82, b"b"),
        tlv(0x81, b"c"),
        tlv(0x82, b"b"),
    ];
    let read = read_by::<extensions::SubjectAltName>(&seq(&names));
    assert_eq!(read, (true, true));
    let assigner = tlv(0xa0, &tlv(0x0c, b"a"));
    let party = tlv(0xa1, &tlv(0x0c, b"p"));
    for (fields, expected) in [
        (vec![assigner.clone(), party.clone()], true),
        (vec![party.clone()], true),
        (
            vec![assigner.clone(), assigner.clone(), party.clone()],
            false,
        ),
        (vec![party.clone(), assigner.clone()], false),
        (vec![party.clone(), party.clone()], false),
    ] {
        let value = seq(&[tlv(0xa5, &fields.concat())]);
        let read = read_by::<extensions::SubjectAltName>(&value);
        assert_eq!(read, (expected, expected), "{value:02x?}");
    }
}

/// An RDN of one commonName of these octets under this tag.
fn rdn_of(tag: u8, text: &[u8]) -> Vec<u8> {
    tlv(0x31, &seq(&[oid(&[0x55, 4, 3]), tlv(tag, text)]))
}

/// PATH-013, CRL-085, CRL-010 (PATH-T069): an extension that holds names is
/// read only when each UTF8String and BMPString of them, at any place of a
/// name, is Unicode text; each reader of one says so, with the octet of the
/// first that is not. A CRL's authorityKeyIdentifier alone is read with one
/// (CRL-044).
#[test]
fn an_extension_with_a_name_that_is_no_unicode_text_is_not_read() {
    type Holding = fn(&[u8]) -> Vec<u8>;
    type Reading = fn(&[u8]) -> Vec<Option<::der::Error>>;
    fn read<T: HoldsNames>(value: &[u8]) -> Vec<Option<::der::Error>> {
        vec![
            extension_value::<T>(value).err(),
            certificate_extension_value::<T>(value).err(),
        ]
    }
    // Beside a name that is read, so that no one name decides alone.
    fn general_names(rdns: &[u8]) -> Vec<u8> {
        [uri_general_name("a"), tlv(0xa4, &tlv(0x30, rdns))].concat()
    }
    let point = [
        (|rdns| seq(&[seq(&[dp_full_name(&[general_names(rdns)])])])) as Holding,
        // Relative to the CRL's issuer: the attributes of one RDN.
        |rdns| {
            let relative = tlv(0xa1, one(rdns, 0x31));
            seq(&[seq(&[tlv(0xa0, &relative)])])
        },
        |rdns| seq(&[seq(&[tlv(0xa2, &general_names(rdns))])]),
    ];
    fn one(rdns: &[u8], tag: u8) -> &[u8] {
        der::take(&mut &*rdns).unwrap().expect(tag).unwrap().body
    }
    let key: Holding = |rdns| {
        let serial = tlv(0x82, &[1]);
        seq(&[tlv(0x80, &[1]), tlv(0xa1, &general_names(rdns)), serial])
    };
    let places: [(u8, Holding, Reading); 9] = [
        (
            17,
            |rdns| seq(&[general_names(rdns)]),
            read::<extensions::SubjectAltName>,
        ),
        (
            18,
            |rdns| seq(&[general_names(rdns)]),
            read::<extensions::IssuerAltName>,
        ),
        (
            30,
            |rdns| seq(&[tlv(0xa0, &seq(&[tlv(0xa4, &tlv(0x30, rdns))]))]),
            read::<extensions::NameConstraints>,
        ),
        (
            30,
            |rdns| seq(&[tlv(0xa1, &seq(&[tlv(0xa4, &tlv(0x30, rdns))]))]),
            read::<extensions::NameConstraints>,
        ),
        (31, point[0], read::<extensions::CrlDistributionPoints>),
        (31, point[1], read::<extensions::CrlDistributionPoints>),
        (31, point[2], read::<extensions::CrlDistributionPoints>),
        (35, key, read::<extensions::AuthorityKeyIdentifier>),
        (
            28,
            |rdns| seq(&[dp_full_name(&[general_names(rdns)])]),
            read::<extensions::IssuingDistributionPoint>,
        ),
    ];
    let utf8 = rdn_of(0x0c, &[b'a', 0xff]);
    let odd = rdn_of(0x1e, &[0, b'a', 0]);
    let surrogate = rdn_of(0x1e, &[0xd8, 0]);
    let text = [rdn_of(0x0c, "\u{e9}".as_bytes()), rdn_of(0x1e, &[0, b'a'])];
    // The octets of a type that says nothing of text (PATH-040).
    let other = rdn_of(0x14, &[b'a', 0xff]);
    for (id, holding, reading) in places {
        let judged = |value: &[u8]| {
            (id != 18 && id != 28).then(|| {
                crate::trust::check_judged(id, value)
                    .expect("one of the five")
                    .is_none()
            })
        };
        for rdn in text.iter().chain([&other]) {
            let value = holding(rdn);
            assert_eq!(reading(&value), [None, None], "{id} {value:02x?}");
            assert_ne!(judged(&value), Some(false), "{id} {value:02x?}");
        }
        for (bad, octets) in [
            (&utf8, &utf8[9..]),
            (&odd, &odd[9..]),
            (&surrogate, &surrogate[9..]),
        ] {
            let value = holding(bad);
            let at = value.windows(octets.len()).position(|w| w == octets);
            for error in reading(&value) {
                let position = error.expect("refused").position();
                let position = position.map(|at| usize::try_from(at).unwrap());
                assert_eq!(position, at, "{id} {value:02x?}");
            }
            assert_ne!(judged(&value), Some(true), "{id} {value:02x?}");
            if id == 35 {
                let (key, names): (_, Option<Vec<_>>) =
                    authority_key(&value, <[u8]>::to_vec).unwrap();
                assert_eq!(key.key_identifier.unwrap().as_bytes(), [1]);
                // The URI beside it is no directoryName.
                assert_eq!(names.map(|names| names.len()), Some(1));
            }
        }
    }
    // The fuzz target takes one for a name alone too, which is judged as it
    // decodes: `universal_string` refuses its text before.
    for bad in [&utf8, &odd, &surrogate] {
        let name = tlv(0x30, bad);
        crate::set_order::check(&name).unwrap();
        crate::set_order::check(&tlv(0xa4, &name)).unwrap();
    }
    // Of two such attributes in one name, the octet of the first.
    let value = seq(&[general_names(&[&utf8[..], &surrogate].concat())]);
    let first = value.windows(4).position(|w| w == [0x0c, 2, b'a', 0xff]);
    for error in read::<extensions::SubjectAltName>(&value) {
        let position = error.expect("refused").position();
        let position = position.map(|at| usize::try_from(at).unwrap());
        assert_eq!(position, Some(first.unwrap()), "{value:02x?}");
    }
    // The second RDN of a name, and the second attribute of an RDN.
    let attribute = |kind: u8, text: &[u8]| seq(&[oid(&[0x55, 4, kind]), tlv(0x0c, text)]);
    for rdns in [
        [text[0].clone(), utf8.clone()].concat(),
        tlv(0x31, &[attribute(3, b"a"), attribute(10, &[0xff])].concat()),
    ] {
        let read = read_by::<extensions::SubjectAltName>(&seq(&[general_names(&rdns)]));
        assert_eq!(read, (false, false), "{rdns:02x?}");
    }
}

/// A name in order, as nearly every one is, is read where it is.
#[test]
fn a_name_in_order_is_not_copied() {
    let name = wide_name(100, Order::Der);
    let given = readable(&name, Kind::Name).unwrap();
    assert!(matches!(given, std::borrow::Cow::Borrowed(_)));
    let certificate = publisher();
    let given = readable(&certificate, Kind::Certificate).unwrap();
    assert!(matches!(given, std::borrow::Cow::Borrowed(_)));
}

/// What a reading gives: the octets read, the time it took and what it said.
type Reading = (usize, String, String);

/// A place a SET OF is decoded: the count of its members, and what reads it with
/// them in an order.
type Row<'a> = (&'a str, usize, &'a dyn Fn(usize, Order) -> Reading);

fn said<T, E: std::fmt::Display>(result: Result<T, E>) -> String {
    result.map_or_else(|error| error.to_string(), |_| "good".into())
}

/// The most attributes in one name of the rows of the widest spare issuers, the
/// 1,047,610 octets of OpenSSL's 1 MiB row, near the 1,048,576 a certificate's
/// name may take (PATH-041). Written out: a lower limit is to refuse them.
const WIDEST: usize = 116_400;

/// The publisher's certificate as many times over, each with a serial of its
/// own, as `count` attributes need, at most [`WIDEST`] in the one RDN of each
/// issuer: certificates no path uses.
fn spares(count: usize, order: Order) -> Vec<Vec<u8>> {
    let id = identity();
    let publisher = id.cert.to_der().unwrap();
    let one = |n: usize| {
        rewritten(&publisher, &id.root_key, |tbs| {
            tbs[1] = tlv(2, &[1, n as u8]);
            tbs[3] = wide_name(WIDEST.min(count - n * WIDEST), order);
        })
    };
    (0..count.div_ceil(WIDEST)).map(one).collect()
}

/// How long this thread has been on a processor, which other jobs on the
/// machine change less than the time that passes. The reading of a file is one
/// thread's.
fn on_processor() -> Duration {
    let schedule = std::fs::read_to_string("/proc/thread-self/schedstat");
    let schedule = schedule.expect("Linux says what a thread has run");
    let run = schedule.split_whitespace().next().unwrap();
    Duration::from_nanos(run.parse().unwrap())
}

/// The processor time and peak memory of each place, for the same input with
/// the members of its one large SET OF in DER order, in reverse and in
/// neither. LIMIT-T051's bound: out of order at most 2 times the row in
/// order, or 100 ms more; at most 1 s for a row of at most 116,400 members and
/// 35 s for any; and at most the peak of the row in order, with one copy of
/// the certificate, CRL or extension value that holds the name, 16 octets for
/// each member and 2 MB. The rows of a SEQUENCE OF and of
/// `SetOfVec::try_from` are outside it: they call `der` alone and show the
/// cause, the second taking over a minute in reverse. In a row of several
/// certificates the bound allows a copy of one, and 16 octets for each of its
/// members.
///
/// Each row says what its reading says, in every order: the test fails, when
/// every row has run, if one says otherwise.
///
/// `cargo test --release --locked -p rssig-engine --lib set_order_figures -- --ignored --nocapture`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn set_order_figures() {
    use crate::x509_model::AttributeTypeAndValue;
    use ::der::Decode;
    use set_aside_figures::{each_row, given_row};
    /// Members that fit in the 65,535 octets the path builder reads of a
    /// certificate.
    const CERTIFICATE: usize = 7_200;
    let id = identity();
    let (publisher, root) = (id.cert.to_der().unwrap(), id.root.to_der().unwrap());
    let authority = id.cert.tbs_certificate.extensions.iter().flatten();
    let authority = authority
        .filter(|extension| extension.extn_id.as_bytes() == [0x55, 0x1d, 0x23])
        .map(|extension| extension.extn_value.as_bytes().to_vec())
        .next()
        .unwrap();
    // The issuer of a certificate no path uses.
    let spare = |count, order| {
        rewritten(&publisher, &id.root_key, |tbs| {
            tbs[3] = wide_name(count, order);
        })
    };
    let spare_twice = |count, order| {
        rewritten(&publisher, &id.root_key, |tbs| {
            tbs[3] = wide_name(count, order);
            tbs[5] = wide_name(count, order);
        })
    };
    let rdp = |spares: &[Vec<u8>]| {
        let signer = rdp_fixtures::ec_signer(&id.cert, true);
        let hash = crypto::Hash::Sha256;
        rdp_fixtures::frame(&rdp_fixtures::envelope(&id.cert, hash, &signer, spares)).into_bytes()
    };
    let of_pe = |file: &[u8], store: Option<&TrustStore>, revocation| {
        let start = on_processor();
        let said = said(verify_pe(file, &opts(store, revocation)));
        (file.len(), format!("{:.2?}", on_processor() - start), said)
    };
    // The publisher's certificate with an extension of a wide name, with a
    // CRL of its issuer.
    let extension = |id_of: [u8; 3], value: Vec<u8>| {
        let signer = rewritten(&publisher, &id.root_key, |tbs| extend(tbs, id_of, &value));
        let mut store = trust();
        store.add_crl(&crl(false, false)).unwrap();
        // One with an issuing point, for which a certificate's points and
        // its issuer's other names are read.
        let partition = rewritten(&crl(false, false), &id.root_key, |tbs| {
            extend(
                tbs,
                [0x55, 0x1d, 0x1c],
                &seq(&[single_uri_point("http://a/")]),
            );
        });
        store.add_crl(&partition).unwrap();
        let file = pe_holding(&[signer, root.clone()], vec![]);
        of_pe(&file, Some(&store), true)
    };
    let beside_crl = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let wide = rewritten(&crl(false, false), &id.root_key, change);
        let file = make_pe(true, false, false);
        let mut store = trust();
        let start = on_processor();
        let loaded = said(store.add_crl(&wide));
        let loading = on_processor() - start;
        let (_, verifying, verified) = of_pe(&file, Some(&store), true);
        let took = format!("loaded in {loading:.2?}, verified in {verifying}");
        (wide.len(), took, format!("{loaded}; {verified}"))
    };
    let timed = |octets: usize, read: &dyn Fn() -> String| {
        let start = on_processor();
        let said = read();
        (octets, format!("{:.2?}", on_processor() - start), said)
    };
    let stamped = |count, order, integrity_only: bool| {
        let name = wide_directory(count, order);
        let tsa = tsa_identity();
        let content = signature_policy::pe_content(crypto::Hash::Sha256);
        let body = der::one(&content, 0x30).unwrap().body;
        let signer = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
        let value = &rdp_fixtures::fields(&signer)[5];
        let value = der::one(value, 4).unwrap().body;
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(value))]),
            vec![2, 1, 1],
            tm(NOW - 100).to_der().unwrap(),
            tlv(0xa0, &name),
        ]);
        let der = tsa.cert.to_der().unwrap();
        let der = rewritten(&der, &tsa.root_key, |tbs| {
            match order {
                // No extension is read whose name repeats an attribute.
                // A subject costs a path more, so compare the time with that of
                // another order put here, not with the other rows.
                Order::Alike => tbs[5] = wide_name(count, order),
                _ => extend(tbs, [0x55, 0x1d, 0x11], &tlv(0x30, &name)),
            }
        });
        // The token names that certificate (TSA-011).
        let named = seq(&[tlv(4, &crypto::Hash::Sha256.digest(&der))]);
        let named = attr(cms::SIGNING_CERTIFICATE_V2, seq(&[seq(&[named])]));
        let token = signer_info(&tsa, &info, Some(cms::TST_INFO), vec![named], vec![]);
        let token = signed_data_parts(
            &[sha256_alg()],
            seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
            [der, root.clone()].concat(),
            token,
        );
        let held = [publisher.clone(), root.clone()];
        let file = pe_holding(&held, vec![attr(cms::RFC3161, token)]);
        let store = trust();
        of_pe(&file, (!integrity_only).then_some(&store), false)
    };
    let of_name = |id_of: u8, wrap: &'static dyn Fn(Vec<u8>) -> Vec<u8>| {
        move |count, order| extension([0x55, 0x1d, id_of], wrap(wide_directory(count, order)))
    };
    let beside_spares = |count, order| {
        let mut held = vec![publisher.clone(), root.clone()];
        held.extend(spares(count, order));
        held
    };
    let rows: &[Row<'_>] = &[
        ("a Name alone", 48_000, &|count, order| {
            let name = wide_name(count, order);
            timed(name.len(), &|| {
                said(crate::universal_string::name_from_der(&name))
            })
        }),
        ("its members as a SEQUENCE OF", 48_000, &|count, order| {
            let mut name = wide_rdn(count, order);
            name[0] = 0x30;
            timed(name.len(), &|| {
                said(Vec::<AttributeTypeAndValue>::from_der(&name))
            })
        }),
        ("those, `SetOfVec::try_from`", 48_000, &|count, order| {
            let mut name = wide_rdn(count, order);
            name[0] = 0x30;
            let members = Vec::<AttributeTypeAndValue>::from_der(&name).unwrap();
            timed(name.len(), &|| {
                said(::der::asn1::SetOfVec::try_from(members.clone()))
            })
        }),
        ("a Name of OpenSSL's 1 MiB", 116_400, &|count, order| {
            let name = wide_name(count, order);
            timed(name.len(), &|| {
                said(crate::universal_string::name_from_der(&name))
            })
        }),
        (
            "RDP, a spare certificate's issuer",
            24_000,
            &|count, order| {
                let file = rdp(&[spare(count, order)]);
                timed(file.len(), &|| {
                    said(verify_rdp(&file, &opts(Some(&trust()), false)))
                })
            },
        ),
        ("the same, twice as wide", 48_000, &|count, order| {
            let file = rdp(&[spare(count, order)]);
            timed(file.len(), &|| {
                said(verify_rdp(&file, &opts(Some(&trust()), false)))
            })
        }),
        (
            "PE, a spare certificate's issuer",
            24_000,
            &|count, order| {
                let held = [publisher.clone(), root.clone(), spare(count, order)];
                of_pe(&pe_holding(&held, vec![]), Some(&trust()), false)
            },
        ),
        ("the same, no validity after it", 24_000, &|count, order| {
            let broken = rewritten(&publisher, &id.root_key, |tbs| {
                tbs[3] = wide_name(count, order);
                tbs[4] = vec![5, 1];
            });
            let held = [publisher.clone(), root.clone(), broken];
            of_pe(&pe_holding(&held, vec![]), Some(&trust()), false)
        }),
        ("PE, its issuer and subject", 24_000, &|count, order| {
            let held = [publisher.clone(), root.clone(), spare_twice(count, order)];
            of_pe(&pe_holding(&held, vec![]), Some(&trust()), false)
        }),
        ("the same, integrity only", 24_000, &|count, order| {
            let held = [publisher.clone(), root.clone(), spare_twice(count, order)];
            of_pe(&pe_holding(&held, vec![]), None, false)
        }),
        ("PE, a spare issuer, `parse`", 21_000, &|count, order| {
            let held = [publisher.clone(), root.clone(), spare(count, order)];
            let file = pe_holding(&held, vec![]);
            timed(file.len(), &|| said(crate::inspect::pe(&file)))
        }),
        (
            "PE, the issuer its path goes through",
            CERTIFICATE,
            &|count, order| {
                let ca = rewritten(&root, &id.root_key, |tbs| {
                    tbs[1] = vec![2, 1, 9];
                    extend(tbs, [0x55, 0x1d, 0x23], &authority);
                    tbs[5] = wide_name(count, order);
                });
                let signer = rewritten(&publisher, &id.root_key, |tbs| {
                    tbs[3] = wide_name(count, order);
                });
                let mut named = Identity {
                    key: id.key.clone(),
                    cert: id.cert.clone(),
                    root_key: id.root_key.clone(),
                    root: id.root.clone(),
                };
                // The SignerInfo spells the issuer in DER order (CMS-003).
                let spelled = match order {
                    Order::Alike => order,
                    _ => Order::Der,
                };
                named.cert.tbs_certificate.issuer =
                    crate::x509_model::Name::from_der(&wide_name(count, spelled)).unwrap();
                of_pe(
                    &pe_signed(&named, &[signer, ca], vec![]),
                    Some(&trust()),
                    false,
                )
            },
        ),
        (
            "PE, a spare issuer, mixed lengths",
            16_000,
            &|count, order| {
                let spare = rewritten(&publisher, &id.root_key, |tbs| {
                    tbs[3] = seq(&[mixed_rdn(count, order)]);
                });
                let held = [publisher.clone(), root.clone(), spare];
                of_pe(&pe_holding(&held, vec![]), Some(&trust()), false)
            },
        ),
        ("a configured root's subject", 24_000, &|count, order| {
            let wide = rewritten(&root, &id.root_key, |tbs| {
                tbs[5] = wide_name(count, order);
            });
            timed(wide.len(), &|| said(TrustStore::default().add_roots(&wide)))
        }),
        ("a CRL's issuer", 24_000, &|count, order| {
            beside_crl(&|tbs| tbs[2] = wide_name(count, order))
        }),
        ("a CRL's issuing point", 24_000, &|count, order| {
            beside_crl(&|tbs| {
                let point = seq(&[dp_full_name(&[wide_directory(count, order)])]);
                extend(tbs, [0x55, 0x1d, 0x1c], &point);
            })
        }),
        (
            "a CRL's issuing point, relative",
            24_000,
            &|count, order| {
                beside_crl(&|tbs| {
                    let mut rdn = wide_rdn(count, order);
                    rdn[0] = 0xa1;
                    extend(tbs, [0x55, 0x1d, 0x1c], &seq(&[tlv(0xa0, &rdn)]));
                })
            },
        ),
        ("a CRL's authority key's issuer", 24_000, &|count, order| {
            beside_crl(&|tbs| {
                let issuer = tlv(0xa1, &wide_directory(count, order));
                extend(tbs, [0x55, 0x1d, 0x23], &seq(&[issuer, vec![0x82, 1, 1]]));
            })
        }),
        (
            "a signer's subjectAltName",
            CERTIFICATE,
            &of_name(0x11, &|name| seq(&[name])),
        ),
        (
            "a signer's issuerAltName",
            CERTIFICATE,
            &of_name(0x12, &|name| seq(&[name])),
        ),
        (
            "a signer's nameConstraints",
            CERTIFICATE,
            &of_name(0x1e, &|name| seq(&[tlv(0xa1, &seq(&[name]))])),
        ),
        (
            "a signer's distribution point",
            CERTIFICATE,
            &of_name(0x1f, &|name| seq(&[seq(&[dp_full_name(&[name])])])),
        ),
        (
            "the same, its cRLIssuer",
            CERTIFICATE,
            &of_name(0x1f, &|name| {
                seq(&[seq(&[single_uri_point("http://a/"), tlv(0xa2, &name)])])
            }),
        ),
        ("the same, relative", CERTIFICATE, &|count, order| {
            let mut rdn = wide_rdn(count, order);
            rdn[0] = 0xa1;
            extension([0x55, 0x1d, 0x1f], seq(&[seq(&[tlv(0xa0, &rdn)])]))
        }),
        (
            "a signer's authority key's issuer",
            CERTIFICATE,
            &of_name(0x23, &|name| seq(&[tlv(0xa1, &name), vec![0x82, 1, 1]])),
        ),
        (
            "a token's tsa, in its signer's names",
            CERTIFICATE,
            &|count, order| stamped(count, order, false),
        ),
        ("a token's tsa, integrity only", 24_000, &|count, order| {
            stamped(count, order, true)
        }),
        (
            "MSIX, a spare certificate's issuer",
            24_000,
            &|count, order| {
                let held = [publisher.clone(), root.clone(), spare(count, order)];
                let (file, _) = failure_certificates::compressed_msix(id, &held);
                timed(file.len(), &|| {
                    said(verify_appx(&file, &opts(Some(&trust()), false)))
                })
            },
        ),
        (
            "RDP, the widest spare issuers",
            1_386_000,
            &|count, order| {
                let file = rdp(&spares(count, order));
                timed(file.len(), &|| {
                    said(verify_rdp(&file, &opts(Some(&trust()), false)))
                })
            },
        ),
        (
            "PE, the widest spare issuers",
            2_800_000,
            &|count, order| {
                let held = beside_spares(count, order);
                of_pe(&pe_holding(&held, vec![]), Some(&trust()), false)
            },
        ),
        (
            "the same, more of them, integrity only",
            4_530_000,
            &|count, order| {
                let held = beside_spares(count, order);
                of_pe(&pe_holding(&held, vec![]), None, false)
            },
        ),
        ("a CRL's widest issuer", 930_000, &|count, order| {
            beside_crl(&|tbs| tbs[2] = wide_name(count, order))
        }),
        ("a CRL's widest issuing point", 930_000, &|count, order| {
            beside_crl(&|tbs| {
                let point = seq(&[dp_full_name(&[wide_directory(count, order)])]);
                extend(tbs, [0x55, 0x1d, 0x1c], &point);
            })
        }),
        (
            "MSIX, the widest spare issuers",
            465_000,
            &|count, order| {
                let held = beside_spares(count, order);
                let (file, _) = failure_certificates::compressed_msix(id, &held);
                timed(file.len(), &|| {
                    said(verify_appx(&file, &opts(Some(&trust()), false)))
                })
            },
        ),
    ];
    // What each says, in every order; of a CRL's, how it loads and how the file
    // it is for is verified.
    let says = |what: &str| match what {
        "the same, no validity after it" => {
            "invalid embedded certificate: unexpected ASN.1 DER tag: \
             expected SEQUENCE, got NULL at DER byte 432069"
        }
        "a configured root's subject" => "unsupported trust anchor in trust input entry 1",
        "a CRL's issuer" | "a CRL's widest issuer" => {
            "good; no usable authoritative CRL for a certificate on the path"
        }
        "a CRL's issuing point"
        | "a CRL's issuing point, relative"
        | "a CRL's widest issuing point" => {
            "good; CRL is scoped to a distribution point that the certificate does not list"
        }
        "a CRL's authority key's issuer" => "good; good",
        _ => "good",
    };
    // Each in a process of its own, for its peak memory.
    const ORDERS: [Order; 4] = [Order::Der, Order::Reversed, Order::Shuffled, Order::Alike];
    // What holds the name in an extension, or reads it by `der`'s own SET OF,
    // refuses a repeat (PATH-048).
    let refuses_alike = |what: &str| {
        let held = [
            "issuing point",
            "a signer's",
            "key's",
            "cRLIssuer",
            "relative",
        ];
        what.contains("SetOfVec") || held.iter().any(|held| what.contains(held))
    };
    if let Some(row) = given_row() {
        let (what, count, read) = rows[row / ORDERS.len()];
        let order = ORDERS[row % ORDERS.len()];
        let (octets, took, said) = read(count, order);
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
        let peak = peak.unwrap_or("unknown").trim();
        std::println!(
            "row: {what}, {count} {order:?}, {octets} octets: {took}, {said}; peak {peak}"
        );
        assert_eq!(said, says(what), "{what}, {order:?}");
        return;
    }
    let rows: Vec<_> = rows
        .iter()
        .flat_map(|(what, ..)| ORDERS.map(|order| (*what, order)))
        .enumerate()
        .filter(|(_, (what, order))| *order != Order::Alike || !refuses_alike(what))
        .map(|(row, (what, order))| (row, format!("{what}, {order:?}")))
        .collect();
    each_row("tests::set_order::set_order_figures", &rows);
}

/// PATH-048, PATH-013: a name that repeats an attribute fails the path when a
/// certificate's extension holds it, where the same name of two attributes that
/// differ does not.
#[test]
fn an_extension_whose_name_repeats_an_attribute_fails_the_path() {
    let id = identity();
    let (publisher, root) = (id.cert.to_der().unwrap(), id.root.to_der().unwrap());
    let subject_names = |name| seq(&[name]);
    let constraints = |name| seq(&[tlv(0xa1, &seq(&[name]))]);
    let points = |name| seq(&[seq(&[dp_full_name(&[name])])]);
    let authority = |name: Vec<u8>| seq(&[tlv(0xa1, &name), vec![0x82, 1, 1]]);
    type Holding<'a> = &'a dyn Fn(Vec<u8>) -> Vec<u8>;
    let extensions: [(u8, Holding<'_>); 4] = [
        (0x11, &subject_names),
        (0x1e, &constraints),
        (0x1f, &points),
        (0x23, &authority),
    ];
    for (id_of, value) in extensions {
        let judged = |order| {
            let value = value(wide_directory(2, order));
            let signer = rewritten(&publisher, &id.root_key, |tbs| {
                extend(tbs, [0x55, 0x1d, id_of], &value);
            });
            let file = pe_holding(&[signer, root.clone()], vec![]);
            said(verify_pe(&file, &opts(Some(&trust()), false)))
        };
        assert_eq!(judged(Order::Der), "good", "{id_of:#x}");
        let repeated = judged(Order::Alike);
        assert!(
            repeated.contains("does not decode"),
            "{id_of:#x}: {repeated}"
        );
    }
}

/// Two spare certificates of the issuers the widest rows of
/// [`set_order_figures`] hold are read, and the file that holds them verifies. A
/// new limit that refuses one fails this; one that refuses a file of many,
/// only that test, which is run by hand.
#[test]
fn a_file_of_two_of_the_widest_spare_certificates_verifies() {
    let id = identity();
    let mut held = vec![id.cert.to_der().unwrap(), id.root.to_der().unwrap()];
    held.extend(spares(2 * WIDEST, Order::Shuffled));
    let result = verify_pe(&pe_holding(&held, vec![]), &opts(Some(&trust()), false)).unwrap();
    let signature = result.verified().next().unwrap();
    assert_eq!(signature.certificates().len(), 4);
}
