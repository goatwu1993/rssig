//! PATH-033 (ALG-T008, ALG-T009): a certificate or CRL is decoded only when
//! every OID in it is a DER OID, whatever its length and its arcs, at every
//! position its decoder reads an OID, and every OID is written from its octets.
use super::*;
use crate::x509_model::{CertificateList, Oid};
use ::der::{Decode, Encode, asn1::ObjectIdentifier};

const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/path-root.der");
const ROOT_CRL: &[u8] = include_bytes!("../../../tests/fixtures/path-root.crl");
const ENTRY_EXTENSION_CRL: &[u8] =
    include_bytes!("../../../tests/fixtures/crl-root-entry-critical-extension.crl");

/// The valid DER OIDs const-oid refuses (and so x509-cert), by class: the name
/// the fixtures and cases give the class, the octets, and the OID they write.
pub(super) fn refused_by_const_oid() -> [(&'static str, Vec<u8>, String); 4] {
    let mut long = vec![0x2a];
    long.extend([0x01; 40]);
    [
        // Fewer than three content octets.
        ("short", vec![0x2a, 0x03], "1.2.3".into()),
        // 41 octets.
        ("long", long, format!("1.2{}", ".1".repeat(40))),
        // A first sub-identifier of 120 or more.
        ("root-2", vec![0x88, 0x37, 0x01], "2.999.1".into()),
        // An arc of six octets.
        (
            "six-octet-arc",
            vec![0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x01],
            "1.2.34359738369".into(),
        ),
    ]
}

/// The content octets of an OID, with the OID rssig reads, `None` where it
/// refuses them, and whether x509-cert holds them.
fn contents() -> Vec<(Vec<u8>, Option<String>, bool)> {
    let wide = |octets: &[u8], dotted: &str| (octets.to_vec(), Some(dotted.to_owned()), true);
    // An arc of `octets` octets whose first holds the bits `first`.
    let arc = |octets: usize, first: u8| {
        let mut content = vec![0x2a, 0x80 | first];
        content.extend(vec![0xff; octets - 2]);
        content.push(0x7f);
        content
    };
    let very_long = [&[0x2a][..], &[0x01; 300]].concat();
    let mut contents = vec![
        // const-oid prints them 1.2.4294967183 and 1.2.0.
        wide(&[0x2a, 0xff, 0xff, 0xff, 0xff, 0x0f], "1.2.34359738255"),
        wide(&[0x2a, 0x90, 0x80, 0x80, 0x80, 0x00], "1.2.4294967296"),
        // Five octets, the last 0x10 or more.
        (
            vec![0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f],
            Some("1.2.4294967295".into()),
            false,
        ),
        // The largest arc read, 2^128 - 1, and an OID whose length takes the
        // long form.
        (arc(19, 3), Some(format!("1.2.{}", u128::MAX)), false),
        (very_long, Some(format!("1.2{}", ".1".repeat(300))), false),
        // No DER OID: commonName's arc 3 padded with a 0x80 octet, which
        // const-oid prints 2.5.4.3; a short one padded; a last arc not ended;
        // no octet at all.
        (vec![0x55, 0x04, 0x80, 0x03], None, true),
        (vec![0x80, 0x2a], None, false),
        (vec![0x2a, 0x03, 0x81], None, false),
        (vec![], None, false),
        // A DER OID with an arc of 2^128, and of 20 octets, which rssig does
        // not write.
        (
            [&[0x2a, 0x84][..], &[0x80; 17], &[0x00]].concat(),
            None,
            false,
        ),
        (arc(20, 1), None, false),
    ];
    contents
        .extend(refused_by_const_oid().map(|(_, octets, dotted)| (octets, Some(dotted), false)));
    contents
}

/// An OID of a decoded `T`, at the position its name says.
type Position<T> = (&'static str, fn(&mut T) -> Oids<'_>);

/// Where one OID is set and read, in a set too, whose members are not lent.
enum Oids<'a> {
    One(&'a mut Oid),
    OfName(&'a mut Name),
}

impl Oids<'_> {
    fn set(self, oid: Oid) {
        match self {
            Self::One(place) => *place = oid,
            Self::OfName(name) => name.0[0].0[0].oid = oid,
        }
    }

    fn octets(self) -> Vec<u8> {
        match self {
            Self::One(place) => place.as_bytes().to_vec(),
            Self::OfName(name) => name.0[0].0[0].oid.as_bytes().to_vec(),
        }
    }
}

/// Each OID of [`contents`] at each of `positions` of `base`: read from its
/// octets and written back as it was, or `malformed OID`. Where x509-cert
/// decodes the file, as `X`, what refuses it is the rule and no limit of it.
fn at_every_position<T: Clone + Encode, X: for<'a> Decode<'a>>(
    base: &T,
    positions: &[Position<T>],
    read: impl Fn(&[u8]) -> Result<T, String>,
) {
    for (content, dotted, held) in contents() {
        for (position, at) in positions {
            let what = format!("{position}: {content:02x?}");
            let mut changed = base.clone();
            at(&mut changed).set(Oid::unchecked(&content));
            let der = changed.to_der().unwrap();
            assert_eq!(X::from_der(&der).is_ok(), held, "{what}: x509-cert");
            match (read(&der), &dotted) {
                (Err(error), None) => {
                    assert!(
                        error.starts_with("malformed OID at DER byte "),
                        "{what}: {error}"
                    );
                }
                (Ok(mut read), Some(dotted)) => {
                    assert_eq!(read.to_der().unwrap(), der, "{what}");
                    let octets = at(&mut read).octets();
                    assert_eq!(octets, content, "{what}");
                    assert_eq!(crate::oid::dotted(&octets), *dotted, "{what}");
                }
                (read, _) => panic!("{what}: {:?}, expected {dotted:?}", read.err()),
            }
        }
    }
}

#[test]
fn a_certificate_oid_is_read_exactly_or_refused_at_every_position() {
    at_every_position::<_, x509_cert::Certificate>(
        &Certificate::from_der(ROOT).unwrap(),
        &[
            ("tbsCertificate signature", |c| {
                Oids::One(&mut c.tbs_certificate.signature.oid)
            }),
            ("subjectPublicKeyInfo algorithm", |c| {
                Oids::One(&mut c.tbs_certificate.subject_public_key_info.algorithm.oid)
            }),
            ("signatureAlgorithm", |c| {
                Oids::One(&mut c.signature_algorithm.oid)
            }),
            ("issuer attribute", |c| {
                Oids::OfName(&mut c.tbs_certificate.issuer)
            }),
            ("subject attribute", |c| {
                Oids::OfName(&mut c.tbs_certificate.subject)
            }),
            ("extension id", |c| {
                Oids::One(&mut c.tbs_certificate.extensions.as_mut().unwrap()[0].extn_id)
            }),
        ],
        |der| crate::oid::certificate_from_der(der).map_err(|error| error.to_string()),
    );
}

#[test]
fn a_crl_oid_is_read_exactly_or_refused_at_every_position() {
    at_every_position::<_, x509_cert::crl::CertificateList>(
        &CertificateList::from_der(ENTRY_EXTENSION_CRL).unwrap(),
        &[
            ("tbsCertList signature", |c| {
                Oids::One(&mut c.tbs_cert_list.signature.oid)
            }),
            ("signatureAlgorithm", |c| {
                Oids::One(&mut c.signature_algorithm.oid)
            }),
            ("issuer attribute", |c| {
                Oids::OfName(&mut c.tbs_cert_list.issuer)
            }),
            ("crl extension id", |c| {
                Oids::One(&mut c.tbs_cert_list.crl_extensions.as_mut().unwrap()[0].extn_id)
            }),
            ("crl entry extension id", |c| {
                let entries = c.tbs_cert_list.revoked_certificates.as_mut().unwrap();
                Oids::One(&mut entries[0].crl_entry_extensions.as_mut().unwrap()[0].extn_id)
            }),
        ],
        |der| crate::oid::crl_from_der(der).map_err(|error| error.to_string()),
    );
    assert!(crate::oid::crl_from_der(ROOT_CRL).is_ok());
}

/// Reads an extension's value and gives what its type writes, or the error.
type ReadValue = fn(&[u8]) -> Result<Vec<u8>, String>;

/// An extension's value that holds the OID `id` at the position named, how
/// rssig reads it, and how x509-cert does.
type ExtensionPosition = (&'static str, fn(&[u8]) -> Vec<u8>, ReadValue, ReadValue);

fn written<T: for<'a> Decode<'a> + Encode>(value: &[u8]) -> Result<Vec<u8>, String> {
    let read = T::from_der(value).map_err(|error| error.to_string())?;
    read.to_der().map_err(|error| error.to_string())
}

/// As [`written`], with the decision a path takes of the value (PATH-013).
macro_rules! judged {
    ($extension:ty) => {
        |value| {
            let judged = crate::set_order::judge::<$extension>(value);
            let read = crate::set_order::extension_value::<$extension>(value);
            assert_eq!(judged.is_ok(), read.is_ok(), "{value:02x?}");
            let read = read.map_err(|error| error.to_string())?;
            read.to_der().map_err(|error| error.to_string())
        }
    };
}

/// A directoryName of one attribute of the type `id`.
fn directory_name(id: &[u8]) -> Vec<u8> {
    tlv(0xa4, &seq(&[relative_name(0x31, id)]))
}

/// An RDN of one attribute of the type `id`, with the tag `tag`.
fn relative_name(tag: u8, id: &[u8]) -> Vec<u8> {
    tlv(tag, &seq(&[oid(id), tlv(0x0c, b"x")]))
}

fn registered_id(id: &[u8]) -> Vec<u8> {
    tlv(0x88, id)
}

/// A cRLDistributionPoints, or an issuingDistributionPoint in it, of one point
/// whose field `tag` holds `names`.
fn point(tag: u8, names: &[u8]) -> Vec<u8> {
    seq(&[match tag {
        0xa2 => tlv(0xa2, names),
        name => tlv(0xa0, &tlv(name, names)),
    }])
}

fn extension_positions() -> Vec<ExtensionPosition> {
    use crate::x509_model::extensions::*;
    use x509_cert::ext::pkix;
    vec![
        (
            "subjectAltName directoryName",
            |id| seq(&[directory_name(id)]),
            judged!(SubjectAltName),
            written::<pkix::SubjectAltName>,
        ),
        (
            "subjectAltName otherName",
            |id| {
                let value = tlv(0xa0, &tlv(0x0c, b"x"));
                seq(&[tlv(0xa0, &[oid(id), value].concat())])
            },
            judged!(SubjectAltName),
            written::<pkix::SubjectAltName>,
        ),
        (
            "subjectAltName registeredID",
            |id| seq(&[registered_id(id)]),
            judged!(SubjectAltName),
            written::<pkix::SubjectAltName>,
        ),
        (
            "nameConstraints",
            |id| {
                let permitted = tlv(0xa0, &seq(&[directory_name(id)]));
                seq(&[permitted, tlv(0xa1, &seq(&[registered_id(id)]))])
            },
            judged!(NameConstraints),
            written::<pkix::NameConstraints>,
        ),
        (
            "cRLDistributionPoints fullName",
            |id| seq(&[point(0xa0, &registered_id(id))]),
            judged!(CrlDistributionPoints),
            written::<pkix::CrlDistributionPoints>,
        ),
        (
            "cRLDistributionPoints nameRelativeToCRLIssuer",
            |id| seq(&[seq(&[tlv(0xa0, &relative_name(0xa1, id))])]),
            judged!(CrlDistributionPoints),
            written::<pkix::CrlDistributionPoints>,
        ),
        (
            "cRLDistributionPoints cRLIssuer",
            |id| seq(&[point(0xa2, &directory_name(id))]),
            judged!(CrlDistributionPoints),
            written::<pkix::CrlDistributionPoints>,
        ),
        (
            "authorityKeyIdentifier",
            |id| {
                let names = [directory_name(id), registered_id(id)].concat();
                seq(&[tlv(0x80, &[1]), tlv(0xa1, &names), tlv(0x82, &[1])])
            },
            judged!(AuthorityKeyIdentifier),
            written::<pkix::AuthorityKeyIdentifier>,
        ),
        (
            "extKeyUsage",
            |id| seq(&[oid(id)]),
            written::<ExtendedKeyUsage>,
            written::<pkix::ExtendedKeyUsage>,
        ),
    ]
}

/// PATH-033 (ALG-T018): an OID in an extension's value is read from its octets
/// and written back as it was. A padded one stays read where x509-cert holds
/// it, as it was before the engine had types of its own; every other one is
/// refused.
#[test]
fn an_oid_in_an_extensions_value_is_read_exactly_at_every_position() {
    for (content, dotted, held) in contents() {
        for (position, value, read, by_x509_cert) in extension_positions() {
            let what = format!("{position}: {content:02x?}");
            let value = value(&content);
            assert_eq!(by_x509_cert(&value).is_ok(), held, "{what}: x509-cert");
            match read(&value) {
                Ok(written) => {
                    assert!(dotted.is_some() || held, "{what}");
                    assert_eq!(written, value, "{what}");
                }
                Err(error) => {
                    assert!(dotted.is_none() && !held, "{what}: {error}");
                    assert!(error.starts_with("malformed OID"), "{what}: {error}");
                }
            }
        }
    }
}

/// What `order_names` fuzzes holds of each of these values, and of each with one
/// bit changed, a length that runs past its parent among them (ALG-T018).
#[test]
fn the_types_of_an_extension_read_all_else_as_x509_cert_does() {
    let check = |value: &[u8]| crate::set_order::check(value).unwrap();
    // A padded one too long for const-oid.
    let mut ids = vec![[&[0x2a, 0x80][..], &[1; 40]].concat()];
    ids.extend(contents().into_iter().map(|(content, ..)| content));
    for id in ids {
        let text = seq(&[oid(&id), tlv(0x0c, &[0xf8])]);
        let mut values: Vec<_> = extension_positions()
            .iter()
            .map(|(_, value, ..)| value(&id))
            .collect();
        values.extend([
            point(0xa0, &registered_id(&id)),
            seq(&[tlv(0xa0, &relative_name(0xa1, &id))]),
            // An x400Address beside it (PATH-T012).
            seq(&[tlv(0xa3, &seq(&[])), registered_id(&id)]),
            point(0xa0, &[tlv(0xa3, &seq(&[])), registered_id(&id)].concat()),
            // No Unicode text beside it.
            seq(&[tlv(0xa0, &tlv(0xa1, &text))]),
            seq(&[tlv(0xa0, &tlv(0xa0, &tlv(0xa4, &seq(&[tlv(0x31, &text)]))))]),
        ]);
        for mut value in values {
            check(&value);
            if value.len() > 64 {
                continue;
            }
            for bit in 0..8 * value.len() {
                value[bit / 8] ^= 1 << (bit % 8);
                check(&value);
                value[bit / 8] ^= 1 << (bit % 8);
            }
        }
    }
}

/// PATH-048, PATH-033: a token's name whose RDN repeats an attribute of an OID
/// const-oid refuses is read, and such a name is one that is compared. An
/// extension's is refused.
#[test]
fn a_repeat_of_such_an_oid_is_read_in_a_tokens_name_alone() {
    use crate::set_order::{check, extension_value, judge_compared_name, judge_general_name};
    use crate::x509_model::extensions::SubjectAltName;
    for (class, id, _) in refused_by_const_oid() {
        let attribute = seq(&[oid(&id), tlv(0x0c, b"x")]);
        let name = seq(&[tlv(0x31, &attribute.repeat(2))]);
        let general = tlv(0xa4, &name);
        assert_eq!(judge_general_name(&general), Ok(()), "{class}");
        assert_eq!(judge_compared_name(&name), Ok(()), "{class}");
        let extension = seq(core::slice::from_ref(&general));
        assert!(
            extension_value::<SubjectAltName>(&extension).is_err(),
            "{class}"
        );
        for value in [&name, &general, &extension] {
            check(value).unwrap();
        }
    }
}

/// PATH-033: an RDN with a padded OID, which a certificate, a CRL or a Name
/// refuses, is left as it is written there, so that the error is at the octet
/// it is at.
#[test]
fn an_rdn_with_a_padded_oid_is_not_put_in_order_where_it_is_refused() {
    use crate::set_order::check;
    use crate::trust::path_forge::Cert;
    // commonName, its arc 3 padded, after an attribute that is longer.
    let long = seq(&[oid(&[0x55, 4, 10]), tlv(0x0c, b"long")]);
    let padded = seq(&[oid(&[0x55, 4, 0x80, 3]), tlv(0x0c, b"x")]);
    let name = seq(&[tlv(0x31, &[long, padded].concat())]);
    check(&name).unwrap();
    let mut cert = Cert::ca("X", 2, "X", 2);
    cert.subject = name;
    check(&cert.der()).unwrap();
}

/// PATH-013, PATH-033: an OID const-oid refuses and an x400Address, which
/// x509-cert has no choice for, are read in one value.
#[test]
fn an_x400_address_beside_such_an_oid_is_read() {
    use crate::set_order::{authority_key, extension_value};
    use crate::x509_model::extensions::{CrlDistributionPoints, SubjectAltName};
    for (class, id, _) in refused_by_const_oid() {
        let names = [
            tlv(0xa3, &seq(&[])),
            registered_id(&id),
            directory_name(&id),
        ];
        let read = extension_value::<SubjectAltName>(&seq(&names));
        assert_eq!(read.unwrap().0.len(), 3, "{class}");
        let points = seq(&[point(0xa0, &names.concat())]);
        assert!(
            extension_value::<CrlDistributionPoints>(&points).is_ok(),
            "{class}"
        );
        let key = seq(&[tlv(0xa1, &names.concat()), tlv(0x82, &[1])]);
        // Of its names, the directoryName alone is given.
        let (_, issuers): (_, Option<Vec<_>>) = authority_key(&key, <[u8]>::to_vec).unwrap();
        let written = crate::der::one(&names[2], 0xa4).unwrap().body;
        assert_eq!(issuers.unwrap(), [written], "{class}");
    }
}

/// PATH-033, CRL-010: an issuerAltName and a CRL's issuingDistributionPoint
/// with an OID const-oid does not hold are left to `trust::written_names`,
/// which is stricter of what stands beside such a name.
#[test]
fn a_scope_or_an_issuer_alternative_name_with_such_an_oid_is_read_as_written_alone() {
    use crate::set_order::{extension_value, issuing_point};
    use crate::x509_model::extensions::{IssuerAltName, IssuingDistributionPoint};
    for (content, _, held) in contents() {
        let other_name = tlv(0xa0, &[oid(&content), tlv(0xa0, &[5, 0])].concat());
        for name in [
            directory_name(&content),
            registered_id(&content),
            other_name,
        ] {
            let what = format!("{name:02x?}");
            let names = extension_value::<IssuerAltName>(&seq(core::slice::from_ref(&name)));
            assert_eq!(names.is_ok(), held, "{what}");
            let scope = point(0xa0, &name);
            let whole = extension_value::<IssuingDistributionPoint>(&scope);
            assert_eq!(whole.is_ok(), held, "{what}");
            let read = issuing_point::<(), Vec<()>>(&scope, |_| None, |_| vec![]);
            assert_eq!(read.is_ok(), held, "{what}");
        }
        let scope = seq(&[tlv(0xa0, &relative_name(0xa1, &content))]);
        let read = issuing_point::<(), Vec<()>>(&scope, |_| None, |_| vec![]);
        assert_eq!(read.is_ok(), held, "relative {content:02x?}");
    }
}

/// The certificates of the SignedData `cms` (a ContentInfo), decoded with
/// x509-cert and not checked, for a file that rssig refuses at them (PATH-033):
/// the fixture generators check what a refused fixture holds by them.
pub(super) fn raw_certificates(cms: &[u8]) -> Vec<Certificate> {
    let content_info = crate::der::one(cms, 0x30).unwrap().children().unwrap();
    let signed_data = crate::der::one(content_info[1].body, 0x30).unwrap();
    let certificates = signed_data
        .children()
        .unwrap()
        .into_iter()
        .find(|field| field.tag == 0xa0)
        .expect("a SignedData with certificates");
    certificates
        .children()
        .unwrap()
        .iter()
        .map(|node| x509_cert::Certificate::from_der(node.full).unwrap().into())
        .collect()
}

/// PATH-048: an attribute of an OID const-oid refuses is read twice as any is,
/// and two that differ are put in order before `der` reads them (LIMIT-T051).
#[test]
fn a_repeat_of_an_oid_const_oid_refuses_is_read() {
    use crate::trust::path_forge::{Cert, tlv};
    use crate::universal_string::{Kind, readable};
    for (class, octets, _) in refused_by_const_oid() {
        let attribute = |value: u8| seq(&[oid(&octets), tlv(0x0c, &[value])]);
        let name = |values: [u8; 2]| tlv(0x30, &tlv(0x31, &values.map(attribute).concat()));
        let distinct = name(*b"ab");
        let mut cert = Cert::ca("X", 2, "X", 2);
        cert.subject = distinct.clone();
        let certificate = cert.der();
        let crl = crate::trust::crl_under(&distinct, 2, vec![], |_| {});
        // `der` with another name of the same length in the place of its own.
        let with = |der: &[u8], values| {
            let at = der.windows(distinct.len()).position(|at| at == distinct);
            let mut der = der.to_vec();
            der[at.unwrap()..][..distinct.len()].copy_from_slice(&name(values));
            der
        };
        for values in [*b"ab", *b"ba", *b"aa"] {
            let what = format!("{class}, {values:?}");
            let certificate = crate::oid::certificate_from_der(&with(&certificate, values));
            let subject = certificate.expect(&what).tbs_certificate.subject;
            assert_eq!(subject.0[0].0.len(), 2, "{what}");
            let crl = crate::oid::crl_from_der(&with(&crl, values));
            let issuer = crl.expect(&what).tbs_cert_list.issuer;
            assert_eq!(issuer.0[0].0.len(), 2, "{what}");
        }
        for (der, kind) in [(&certificate, Kind::Certificate), (&crl, Kind::Crl)] {
            let ordered = with(der, *b"ab");
            assert!(
                *readable(&with(der, *b"ba"), kind).unwrap() == *ordered,
                "{class}"
            );
        }
    }
}

/// An OID that is a DER OID is neither refused nor changed: every certificate
/// and CRL fixture that x509-cert decodes passes, except the ones that exist to
/// carry a padded OID.
#[test]
fn every_fixture_certificate_and_crl_that_decodes_is_read_except_the_padded_ones() {
    let mut checked = 0;
    for entry in std::fs::read_dir(generated_fixtures::fixtures_dir())
        .unwrap()
        .map(Result::unwrap)
    {
        let name = entry.file_name().into_string().unwrap();
        let (is_certificate, is_crl) = (name.ends_with(".der"), name.ends_with(".crl"));
        if !(is_certificate || is_crl) {
            continue;
        }
        let der = std::fs::read(entry.path()).unwrap();
        // A name is written as x509-cert writes it, unless it holds a type
        // const-oid prints wrongly (`good-path-leaf-name-oid-wide-arc.exe` is no
        // `.der`): `name_display` is the string of every name here.
        if is_certificate && let Ok(certificate) = Certificate::from_der(&der) {
            for name in [
                &certificate.tbs_certificate.subject,
                &certificate.tbs_certificate.issuer,
            ] {
                assert_eq!(
                    crate::report::name_display(name),
                    name.to_string(),
                    "{name}"
                );
            }
        }
        let refused = if is_certificate {
            x509_cert::Certificate::from_der(&der).is_ok()
                && crate::oid::certificate_from_der(&der).is_err()
        } else {
            x509_cert::crl::CertificateList::from_der(&der).is_ok()
                && crate::oid::crl_from_der(&der).is_err()
        };
        // Only the fixtures of PATH-033, the CRL of PATH-034 whose name value
        // is written under the tag a UniversalString is read under, and the
        // CRL and root of PATH-040 whose names hold a value that is no
        // Unicode text, and those of PATH-051 whose names hold a
        // VisibleString.
        assert_eq!(
            refused,
            name.contains("oid-padded")
                || name.contains("private-28")
                || name.starts_with("crl-name-")
                || name == "root-name-utf8-not-utf8.der"
                || name == "root-name-visible-string.der"
                || name == "crl-root-issuer-visible.crl"
                || name == "crl-issuer-visible-string-revoked.crl",
            "{name}"
        );
        checked += 1;
    }
    assert!(checked > 100, "{checked} fixtures");
}

/// The OIDs a report prints are written from the octets, not from const-oid's
/// reading of them: an arc of 2^32 or more is not cut to 32 bits.
#[test]
fn a_report_writes_an_oid_from_its_octets() {
    let [wide, past] = [
        [0xff, 0xff, 0xff, 0xff, 0x0f],
        [0x90, 0x80, 0x80, 0x80, 0x00],
    ]
    .map(|arc| ObjectIdentifier::from_bytes(&[&[0x2a], &arc[..]].concat()).unwrap());
    assert_eq!(
        crate::oid::dotted(&ObjectIdentifier::new_unwrap("2.5.4.3")),
        "2.5.4.3"
    );
    assert_eq!(wide.to_string(), "1.2.4294967183");
    assert_eq!(crate::oid::dotted(&wide), "1.2.34359738255");
    assert_eq!(past.to_string(), "1.2.0");
    assert_eq!(crate::oid::dotted(&past), "1.2.4294967296");
}

/// The part of `text` before its first test module: a `mod` with a body at a
/// line start that is `tests` or follows a `cfg(test)` attribute. A module
/// declared in another file (`mod tests;`) ends nothing.
fn production_part(text: &str) -> &str {
    let mut offset = 0;
    let mut cfg_test = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end();
        let module_body = trimmed.starts_with("mod ") && trimmed.ends_with(" {");
        if module_body && (cfg_test || trimmed == "mod tests {") {
            return &text[..offset];
        }
        if trimmed.starts_with("#[") {
            cfg_test =
                cfg_test || trimmed.contains("cfg(test)") || trimmed.contains("cfg(all(test");
        } else {
            cfg_test = false;
        }
        offset += line.len();
    }
    text
}

/// A certificate or CRL is decoded in the engine only by
/// `oid::certificate_from_der` and `oid::crl_from_der`, which refuse an OID
/// that x509-cert reads other than as written: a call of x509-cert's own
/// decoder in code that is not a test would read one unchecked.
#[test]
fn a_certificate_or_crl_is_decoded_only_through_the_oid_check() {
    // Each is how x509-cert (through der's `Decode`, or its `pem` feature)
    // reads a certificate or CRL. Split so this source does not match itself.
    let forbidden = [
        concat!("Certificate", "::from_der("),
        concat!("Certificate", "::from_der_partial("),
        concat!("Certificate", "::decode("),
        concat!("Certificate", "::from_pem("),
        concat!("Certificate", "::load_pem_chain("),
        concat!("Certificate", "::try_from("),
        concat!("CertificateList", "::from_der("),
        concat!("CertificateList", "::from_der_partial("),
        concat!("CertificateList", "::from_pem("),
        concat!("CertificateList", "::try_from("),
        // `<CertificateList as Decode>::from_der(`, however the trait is named.
        concat!("Certificate", " as "),
        concat!("CertificateList", " as "),
        concat!("decode::<", "Certificate"),
        concat!("decode::<x509_cert::", "Certificate"),
        // The decoders of `universal_string`, which `oid` alone calls: one
        // place decodes either.
        // Any use, a call or a function value (`and_then(...)`) or an import.
        concat!("universal_string::decode_", "certificate"),
        concat!("universal_string::decode_", "crl"),
    ];
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        let test_file = path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/oid.rs"
            // The boundary that reads a UniversalString name, which x509-cert
            // cannot, and then decodes (PATH-034); `oid` reads through it.
            || path == "src/universal_string.rs";
        if test_file {
            continue;
        }
        let production = production_part(&text);
        scanned += production.len();
        for call in forbidden {
            // Not the end of a longer name (`DecodedCertificate::decode(`).
            let named = production.match_indices(call).any(|(at, _)| {
                !production[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            assert!(
                !named,
                "{path} decodes with `{call}`: use crate::oid::certificate_from_der or crl_from_der"
            );
        }
    }
    assert!(
        scanned > 500_000,
        "only {scanned} bytes of production code scanned"
    );
    // A `mod tests;` declaration is not a test module: the code after it counts.
    let lib = production_part("#[cfg(test)]\nmod tests;\nfn after() {}\n");
    assert!(lib.contains("fn after"));
    let split = production_part("fn before() {}\n#[cfg(test)]\nmod unit {\nfn x() {}\n}\n");
    assert_eq!(split, "fn before() {}\n#[cfg(test)]\n");
}

/// A name is decoded and written back only through `universal_string`
/// (PATH-034): x509-cert holds a UniversalString under a placeholder tag, so a
/// name written back by x509-cert alone would carry the placeholder where the
/// file has the UniversalString, and one decoded by it alone would not decode.
/// This finds the spellings below in a run of `cargo test`; a name bound to
/// another variable no scan of the text finds: `make lint-decoders` reads it
/// from the compiled code (`tests/repository/name_decoders.rs`).
#[test]
fn a_name_is_decoded_and_encoded_only_through_the_universal_string_boundary() {
    // Whitespace is left out of the text searched, so a chain that rustfmt
    // has broken over lines is found too.
    let forbidden = [
        concat!("Name", "::from_der("),
        concat!("name::Name", "::from_der("),
        ".issuer.to_der(",
        ".subject.to_der(",
        // A whole certificate or CRL written back by x509-cert alone.
        "crl.to_der(",
        "certificate.to_der(",
        "cert.to_der(",
        "synthetic.to_der(",
    ];
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        let test_file = path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/universal_string.rs";
        if test_file {
            continue;
        }
        let production: String = production_part(&text)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        scanned += production.len();
        for call in forbidden {
            let call: String = call.chars().filter(|c| !c.is_whitespace()).collect();
            let named = production.match_indices(&call).any(|(at, _)| {
                !production[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            assert!(
                !named,
                "{path} uses `{call}`: use crate::universal_string::name_from_der or name_der"
            );
        }
        // `Encode::to_der(&x.issuer)`, the same call written the other way.
        for (at, _) in production.match_indices("to_der(&") {
            let argument = production[at + "to_der(&".len()..]
                .split(')')
                .next()
                .unwrap_or_default();
            assert!(
                !(argument.ends_with(".issuer") || argument.ends_with(".subject")),
                "{path} encodes `{argument}`: use crate::universal_string::name_der"
            );
        }
    }
    assert!(
        scanned > 400_000,
        "only {scanned} bytes of production code scanned"
    );
}

/// LIMIT-T051: a name, or an extension that holds one, is decoded in the
/// engine only by `universal_string` and by `set_order::extension_value`,
/// `certificate_extension_value`, `extension`, `judge`, `issuing_point` and
/// `authority_key`, which give `der` each RDN in order: another call of a
/// decoder in code that is not a test would let `der` sort an RDN by insertion. This finds one that names the type, as
/// `decoded_out_of_order` says, in a run of `cargo test`; one whose type
/// `rustc` infers, or that goes by an alias, and a set built from members, no
/// scan of the text finds: `make lint-decoders` reads those from the compiled
/// code (`tests/repository/name_decoders.rs`).
#[test]
fn a_name_or_its_extension_is_decoded_only_in_order() {
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/")
            || path.starts_with("src/tests")
            || path.ends_with("/tests.rs")
            || path.contains("/tests/")
            || path == "src/set_order.rs"
            || path == "src/universal_string.rs"
        {
            continue;
        }
        let production = production_part(&text);
        scanned += production.len();
        // A comment may name a decoder, webpki's among them.
        let code = |line: &&str| !line.trim_start().starts_with("//");
        let code: String = production.split_inclusive('\n').filter(code).collect();
        let found = decoded_out_of_order(&code);
        assert!(
            found.is_none(),
            "{path} decodes with `{}`: use crate::set_order or crate::universal_string",
            found.unwrap()
        );
    }
    assert!(scanned > 500_000, "only {scanned} bytes scanned");
    // Each spelling it must find, and those it must not.
    for call in [
        "Name::from_der(raw)",
        "crate::x509_model::Name::decode(reader)",
        "NameConstraints::from_der_partial(value)",
        "as_type::<NameConstraints>(value)",
        "decoded::<x509_cert::ext::pkix::AuthorityKeyIdentifier>(tbs, out)",
        "tbs.get::<CrlDistributionPoints>()",
        "tbs.filter::<IssuerAltName>()",
        "<GeneralName as ::der::Decode>::from_der(value)",
        "value.decode_as::<RelativeDistinguishedName>()",
        "value.map(SubjectAltName::from_der)",
        "SetOfVec::<Any>::from_der(value)",
        "Vec::<GeneralName>::from_der(value)",
        "Vec::<Vec<GeneralName>>::from_der(value)",
        "<Vec<GeneralName> as Decode>::from_der(value)",
        "<Name>::from_der(value)",
        "decoded::<Vec<GeneralName>>(tbs, out)",
        "tbs.get::<Option<(bool, Vec<x509_cert::ext::pkix::name::GeneralName>)>>()",
        "tbs.get::<\n    CrlDistributionPoints,\n>()",
        "crate::x509_model::Name\n    ::from_der(value)",
        "Name::from_pem(value)",
        "AuthorityInfoAccessSyntax::from_der(value)",
        "Vec::<AccessDescription>::from_der(value)",
        "TbsCertList::decode(reader)",
        "names::<NameConstraints>(value)",
        // `judge` is `set_order`'s only where the call says so.
        "judge::<NameConstraints>(value)",
        "policy::judge::<NameConstraints>(value)",
        "other_set_order::judge::<NameConstraints>(value)",
        "other::set_order::judge::<NameConstraints>(value)",
        "set_order::judged::<NameConstraints>(value)",
        "set_order::judge::<NameConstraints>(NameConstraints::from_der(value))",
        "as_type::<x509_cert::ext::pkix::FreshestCrl>(value)",
        "<SubjectAltName as ::der::Decode>\n    ::from_der(value)",
        "DistinguishedName::from_der(value)",
        "Vec::<crate::x509_model::Certificate>::from_der(value)",
        "<crate::x509_model::CertificateList>::from_der(value)",
        "x509_cert::certificate::PkiPath::from_der(value)",
        "x509_cert::anchor::TrustAnchorChoice::from_der(value)",
    ] {
        assert!(decoded_out_of_order(call).is_some(), "{call}");
    }
    for call in [
        "extension_value::<NameConstraints>(value)",
        "certificate_extension_value::<NameConstraints>(value)",
        "crate::set_order::extension::<CrlDistributionPoints>(tbs)",
        "set_order::judge::<NameConstraints>(value)",
        "crate::set_order::judge::<x509_cert::ext::pkix::SubjectAltName>(value)",
        "BasicConstraints::from_der(value)",
        "OtherFileName::from_der(value)",
        "Name::from_str(text)",
        "<SubjectAltName as AssociatedOid>::OID",
        "extension_value::<\n    NameConstraints,\n>(value)",
        "Vec::<Name>::new()",
        "fn f(a: &Name) -> Vec<Name> { BasicConstraints::from_der(a) }",
        "if a < b { let x: Vec<Name> = c; } BasicConstraints::from_der(a)",
    ] {
        assert!(decoded_out_of_order(call).is_none(), "{call}");
    }
}

/// A certificate's validity as x509-cert decodes it may be a stand-in, and so
/// may what x509-cert writes of it, so no other module reads the one, and none
/// writes a decoded certificate without the octets it was read from. The path
/// builder reads its own `validity`, from the octets.
#[test]
fn a_validity_is_read_only_here() {
    let mut scanned = 0;
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/")
            || path.contains("/tests")
            || path == "src/early_time.rs"
            || path == "src/universal_string.rs"
        {
            continue;
        }
        let production: String = production_part(&text)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect();
        scanned += production.len();
        if !path.starts_with("src/trust/rssig_path/") {
            assert!(!production.contains(".validity"), "{path}: use early_time");
        }
        // The one it builds has no date before 1970.
        if path != "src/verify/timestamp.rs" && path != "src/report.rs" {
            assert!(
                !production.contains("universal_string::certificate_der("),
                "{path}: use read_certificate_der"
            );
        }
    }
    assert!(scanned > 400_000, "only {scanned} bytes scanned");
}

/// A CRL's date as x509-cert decodes it may be a stand-in too (CRL-071), so no
/// production code but `early_time` turns one into seconds. The other sites that
/// turn a decoded time into them, each with how often: a CMS attribute's and a
/// token's time; an invalidityDate and the times of a CRL that did not load,
/// where one before 1970 does not decode.
#[test]
fn a_crls_dates_are_read_only_here() {
    const OTHERS: [(&str, usize); 3] = [
        ("src/parse/nested.rs", 3),
        ("src/trust/loaded_crl.rs", 1),
        ("src/trust/loading.rs", 2),
    ];
    let mut found = Vec::new();
    for (path, text) in generated_fixtures::rust_sources() {
        if path.starts_with("tests/") || path.contains("/tests") || path == "src/early_time.rs" {
            continue;
        }
        let production = production_part(&text);
        let reads = production.matches("to_unix_duration").count()
            + production.matches("to_date_time").count();
        if reads > 0 {
            found.push((path.clone(), reads));
        }
    }
    found.sort();
    let found: Vec<_> = found.iter().map(|(path, n)| (path.as_str(), *n)).collect();
    assert_eq!(found, OTHERS, "use early_time");
}

/// `source` in one line, with no blank but around `as`, so that a call reads
/// alike however it is laid out.
fn unspaced(source: &str) -> String {
    source
        .replace(" as ", "\u{0}")
        .split_whitespace()
        .fold(String::new(), |mut line, word| {
            let word_ends = |c: char| c.is_alphanumeric() || c == '_';
            let apart = line.ends_with(word_ends) && word.starts_with(word_ends);
            line.push_str(if apart { " " } else { "" });
            line + word
        })
        .replace('\u{0}', " as ")
}

/// The first call in `source` that decodes a type holding an RDN with
/// x509-cert's own decoder: the type before `::from_der` or another name of a
/// decoder, also as `<T as Decode>`, or as the type argument, on any line and
/// inside any other type, of such a type or of a call that is not one of
/// `IN_ORDER`. A type `rustc` infers and an alias are not seen.
fn decoded_out_of_order(source: &str) -> Option<String> {
    const HOLDING: [&str; 35] = [
        "Certificate",
        "CertificateList",
        "PkiPath",
        "TrustAnchorChoice",
        "TrustAnchorInfo",
        "CertPathControls",
        "Name",
        "DistinguishedName",
        "RdnSequence",
        "RelativeDistinguishedName",
        "SetOfVec",
        "SetOf",
        "Attribute",
        "Attributes",
        "CertReq",
        "CertReqInfo",
        "TbsCertificate",
        "TbsCertificateInner",
        "TbsCertList",
        "GeneralName",
        "GeneralNames",
        "GeneralSubtree",
        "GeneralSubtrees",
        "DistributionPointName",
        "DistributionPoint",
        "SubjectAltName",
        "IssuerAltName",
        "NameConstraints",
        "CrlDistributionPoints",
        "FreshestCrl",
        "IssuingDistributionPoint",
        "AuthorityKeyIdentifier",
        "AuthorityInfoAccessSyntax",
        "SubjectInfoAccessSyntax",
        "AccessDescription",
    ];
    let source = unspaced(source);
    let word = |c: char| c.is_alphanumeric() || c == '_';
    HOLDING.iter().find_map(|name| {
        source.match_indices(name).find_map(|(at, _)| {
            let end = at + name.len();
            let whole = !source[..at].ends_with(word) && !source[end..].starts_with(word);
            let from = at.saturating_sub(30);
            let decodes = whole && decodes_type(&source, at, end);
            decodes.then(|| source.get(from..end + 30).unwrap_or(name).to_owned())
        })
    })
}

/// Whether the type at `start..end` of `source`, or one it is an argument of,
/// is decoded by a call that names it.
fn decodes_type(source: &str, start: usize, end: usize) -> bool {
    const IN_ORDER: [&str; 3] = [
        "extension_value",
        "certificate_extension_value",
        "extension",
    ];
    let word = |c: char| c.is_alphanumeric() || c == '_';
    // What follows the bracket that closes the one open before `rest`.
    let closed = |rest: &str| {
        let mut depth = 1;
        for (at, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' if !rest[..at].ends_with(['-', '=']) => depth -= 1,
                ';' | '{' | '}' => return None,
                _ => {}
            }
            if depth == 0 {
                return Some(rest.len() - at - 1);
            }
        }
        None
    };
    let decoder = |rest: &str| {
        ["::from_der", "::decode", "::from_pem", "::load_pem"]
            .iter()
            .any(|call| rest.starts_with(call))
    };
    let mut after = &source[end..];
    // Its own arguments, `SetOfVec::<T>` or `SetOfVec<T>`.
    let arguments = after.strip_prefix("::<").or(after.strip_prefix('<'));
    if let Some(left) = arguments.and_then(closed) {
        after = &source[source.len() - left..];
    }
    if decoder(after) {
        return true;
    }
    // The bracket it is in, past what closed before it.
    let mut depth = 0;
    let open = source[..start].char_indices().rev().find(|(at, c)| {
        match c {
            '>' if !source[..*at].ends_with(['-', '=']) => depth += 1,
            '<' if depth > 0 => depth -= 1,
            '<' | ';' | '{' | '}' => return true,
            _ => {}
        }
        false
    });
    let Some((open, '<')) = open else {
        return false;
    };
    let Some(left) = closed(&source[open + 1..]) else {
        return false;
    };
    let (before, after) = (&source[..open], source.len() - left);
    let path = before.trim_end_matches("::");
    let of = &path[path.trim_end_matches(word).len()..];
    if of.is_empty() {
        // `<T>::from_der` and `<T as Decode>::from_der`.
        decoder(&source[after..])
    } else if of.starts_with(char::is_lowercase) {
        // `judge` is too common a word to be taken for `set_order`'s alone.
        let module = path.trim_end_matches(word).strip_suffix("::");
        let of_set_order = module.is_some_and(|module| {
            let parent = module.strip_suffix("set_order");
            parent.is_some_and(|parent| {
                let of_crate = parent.strip_suffix("crate::");
                let parent = of_crate.unwrap_or(parent);
                !parent.ends_with(word) && !parent.ends_with(':')
            })
        });
        let in_order = IN_ORDER.contains(&of) || (of == "judge" && of_set_order);
        before.ends_with("::") && !in_order
    } else {
        // An argument of another type, which is then the one decoded.
        decoder(&source[after..]) || decodes_type(source, path.len() - of.len(), after)
    }
}
