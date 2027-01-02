//! TSA-011: what the signer of an RFC 3161 token signs of its certificate.
use super::cms_audit::{
    primary_beside_a_nested_signature, rfc3161_pe_token, rfc3161_token_signer,
    token_without_a_signing_certificate,
};
use super::*;
use crate::cms::{SIGNING_CERTIFICATE, SIGNING_CERTIFICATE_V2};
use crate::crypto::Hash;

/// An ID that holds `digest` and then `more`.
fn id(digest: &[u8], more: &[u8]) -> Vec<u8> {
    seq(&[tlv(4, digest), more.to_vec()])
}

/// The ID of `cert` by its digest with `hash` alone.
fn id_of(cert: &Certificate, hash: Hash) -> Vec<u8> {
    id(&hash.digest(&cert.to_der().unwrap()), &[])
}

/// An ID of no certificate.
fn other_id() -> Vec<u8> {
    id(&[7; 32], &[])
}

/// A directoryName that holds `name`.
fn directory(name: &[u8]) -> Vec<u8> {
    tlv(0xa4, name)
}

/// The IssuerSerial of `names`, each a GeneralName, and `serial`, an INTEGER.
fn issuer_serial(names: &[Vec<u8>], serial: &[u8]) -> Vec<u8> {
    seq(&[seq(names), serial.to_vec()])
}

fn issuer(cert: &Certificate) -> Vec<u8> {
    cert.tbs_certificate.issuer.to_der().unwrap()
}

fn serial(cert: &Certificate) -> Vec<u8> {
    cert.tbs_certificate.serial_number.to_der().unwrap()
}

/// The attribute `kind` whose value lists `ids`.
fn listing(kind: &[u8], ids: &[Vec<u8>]) -> Vec<u8> {
    attr(kind, seq(&[seq(ids)]))
}

/// The value of an attribute that names the TSA by digest, issuer and serial.
fn whole_id(cert: &Certificate, hash: Hash) -> Vec<u8> {
    let issuer_serial = issuer_serial(&[directory(&issuer(cert))], &serial(cert));
    id(&hash.digest(&cert.to_der().unwrap()), &issuer_serial)
}

/// A token of `signature` whose signer also signs what `signed` makes of the
/// TSA's certificate.
fn token(signature: &[u8], signed: impl FnOnce(&Certificate) -> Vec<Vec<u8>>) -> Vec<u8> {
    rfc3161_token_signer(signature, |tsa, info| {
        let signed = signed(&tsa.cert);
        signer_info(tsa, info, Some(cms::TST_INFO), signed, vec![])
    })
}

/// A PE with that token.
fn pe_with(signed: impl FnOnce(&Certificate) -> Vec<Vec<u8>>) -> Vec<u8> {
    rfc3161_pe_token(vec![], |signature| token(signature, signed))
}

/// `good-rdp-rfc3161.rdp` whose token's signer signs no signing certificate.
fn rdp_without() -> Vec<u8> {
    use super::rdp_fixtures::{ec_signer, envelope, fields, frame};
    let signer = identity();
    let mut parts = fields(&ec_signer(&signer.cert, false));
    let signature = der::one(parts.last().unwrap(), 4).unwrap().body;
    let token = token_without_a_signing_certificate(signature);
    parts.push(tlv(0xa1, &attr(cms::RFC3161, token)));
    let tsa = tsa_identity().cert.to_der().unwrap();
    frame(&envelope(&signer.cert, Hash::Sha256, &seq(&parts), &[tsa])).into_bytes()
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let v1 = |ids: &[Vec<u8>]| listing(SIGNING_CERTIFICATE, ids);
    let v2 = |ids: &[Vec<u8>]| listing(SIGNING_CERTIFICATE_V2, ids);
    let sha256 = |tsa: &Certificate| id_of(tsa, Hash::Sha256);
    vec![
        (
            "good-rfc3161-signing-certificate.exe",
            pe_with(|tsa| vec![v1(&[whole_id(tsa, Hash::Sha1)])]),
        ),
        (
            "good-rfc3161-signing-certificate-both.exe",
            pe_with(|tsa| {
                vec![
                    v1(&[id_of(tsa, Hash::Sha1)]),
                    v2(&[whole_id(tsa, Hash::Sha256)]),
                ]
            }),
        ),
        (
            "good-rfc3161-signing-certificate-later-id.exe",
            pe_with(|tsa| vec![v2(&[sha256(tsa), other_id()])]),
        ),
        (
            "bad-rfc3161-signing-certificate-missing.exe",
            pe_with(|_| vec![]),
        ),
        (
            "bad-rfc3161-signing-certificate-hash.exe",
            pe_with(|_| vec![v1(&[id(&[7; 20], &[])])]),
        ),
        (
            "bad-rfc3161-signing-certificate-v2-hash.exe",
            pe_with(|_| vec![v2(&[other_id()])]),
        ),
        (
            "bad-rfc3161-signing-certificate-second.exe",
            pe_with(|tsa| vec![v2(&[other_id(), sha256(tsa)])]),
        ),
        (
            "bad-rfc3161-signing-certificate-serial.exe",
            pe_with(|tsa| {
                let named = issuer_serial(&[directory(&issuer(tsa))], &tlv(2, &[99]));
                let digest = Hash::Sha256.digest(&tsa.to_der().unwrap());
                vec![v2(&[id(&digest, &named)])]
            }),
        ),
        (
            "bad-rfc3161-signing-certificate-both-disagree.exe",
            pe_with(|tsa| vec![v1(&[id_of(tsa, Hash::Sha1)]), v2(&[other_id()])]),
        ),
        (
            "bad-rfc3161-signing-certificate-malformed-later-id.exe",
            pe_with(|tsa| vec![v2(&[sha256(tsa), tlv(4, &[7; 32])])]),
        ),
        (
            "bad-rfc3161-signing-certificate-missing-beside-nested.exe",
            primary_beside_a_nested_signature(&tsa_identity(), vec![], |signature| {
                let token = token_without_a_signing_certificate(signature);
                vec![attr(cms::RFC3161, token)]
            }),
        ),
        (
            "bad-rdp-rfc3161-signing-certificate-missing.rdp",
            rdp_without(),
        ),
    ]
}

pub(super) fn write(out: &mut Generated) {
    for (name, bytes) in fixtures() {
        out.put(name, bytes);
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_signing_certificate_fixtures() {
    regenerate("signing_certificates::write");
}

/// TSA-011: how a token fails whose signer signs `signed`.
fn failure(signed: impl FnOnce(&Certificate) -> Vec<Vec<u8>>) -> Option<String> {
    use crate::domain::{ErrorCode, Stage};
    let rejection = verify_pe(&pe_with(signed), &opts(None, false)).err()?;
    let error = rejection.error();
    let expected = (ErrorCode::InvalidTimestamp, Stage::Timestamp);
    assert_eq!((error.code, error.stage), expected, "{}", error.message);
    Some(error.message.clone())
}

const BOTH: [(&[u8], Hash, &str); 2] = [
    (SIGNING_CERTIFICATE, Hash::Sha1, "signingCertificate"),
    (SIGNING_CERTIFICATE_V2, Hash::Sha256, "signingCertificateV2"),
];

#[test]
fn a_token_needs_a_signing_certificate_that_names_its_signer_first() {
    let missing = failure(|_| vec![]).unwrap();
    assert!(
        missing.contains("has no signingCertificate or"),
        "{missing}"
    );
    for (kind, hash, name) in BOTH {
        // A value of one ID, with the digest right and then as `change` has it.
        let with = |change: &dyn Fn(&Certificate) -> Vec<Vec<u8>>| {
            failure(|tsa| vec![listing(kind, &change(tsa))])
        };
        let digest = |tsa: &Certificate| hash.digest(&tsa.to_der().unwrap());
        let named = |names: &dyn Fn(&Certificate) -> Vec<Vec<u8>>, number: Option<&[u8]>| {
            with(&|tsa| {
                let number = number.map_or_else(|| serial(tsa), <[u8]>::to_vec);
                vec![id(&digest(tsa), &issuer_serial(&names(tsa), &number))]
            })
        };
        let own = |tsa: &Certificate| vec![directory(&issuer(tsa))];
        assert_eq!(with(&|tsa| vec![id_of(tsa, hash)]), None, "{name}");
        assert_eq!(named(&own, None), None, "{name}");
        // A later ID names another certificate, or none.
        let later = |tsa: &Certificate| vec![id_of(tsa, hash), other_id()];
        assert_eq!(with(&later), None, "{name}");

        let other = format!("the token's {name} does not name the TSA certificate first");
        let refused = |result: Option<String>, wanted: &str, what: &str| {
            let message = result.unwrap_or_else(|| panic!("{name}, {what}: verified"));
            assert!(message.contains(wanted), "{name}, {what}: {message}");
        };
        refused(with(&|_| vec![other_id()]), &other, "another digest");
        let short = |tsa: &Certificate| vec![id(&digest(tsa)[..19], &[])];
        refused(with(&short), &other, "a digest cut short");
        let publisher = |_: &Certificate| vec![id_of(&identity().cert, hash)];
        refused(with(&publisher), &other, "the publisher");
        let second = |tsa: &Certificate| vec![other_id(), id_of(tsa, hash)];
        refused(with(&second), &other, "named second");
        refused(named(&own, Some(&tlv(2, &[99]))), &other, "another serial");
        let subject = |tsa: &Certificate| {
            let subject = tsa.tbs_certificate.subject.to_der().unwrap();
            vec![directory(&subject)]
        };
        refused(named(&subject, None), &other, "another issuer");

        let malformed = format!("the token's {name} is malformed");
        let two = |tsa: &Certificate| [own(tsa), own(tsa)].concat();
        refused(named(&two, None), &malformed, "two issuers");
        let dns = |_: &Certificate| vec![tlv(0x82, b"example.invalid")];
        refused(named(&dns, None), &malformed, "a dNSName for issuer");
        refused(named(&|_| vec![], None), &malformed, "no issuer");
        refused(named(&own, Some(&[4, 1, 1])), &malformed, "no INTEGER");
        refused(with(&|_| vec![]), &malformed, "no ID");
        let dns = || [tlv(0x82, b"example.invalid")];
        let pair = |names: &[Vec<u8>], serial: &[u8]| id(&[7; 32], &issuer_serial(names, serial));
        for number in [&[2, 1, 1][..], &[2, 1, 0xff]] {
            let later = |tsa: &Certificate| vec![id_of(tsa, hash), pair(&dns(), number)];
            assert_eq!(with(&later), None, "{name}");
        }
        // An OID const-oid refuses in a name of it (PATH-033, ALG-T018).
        for id in super::certificate_oids::refused_by_const_oid().map(|(_, id, _)| id) {
            let attribute = seq(&[oid(&id), tlv(0x0c, b"x")]);
            for issuer in [directory(&seq(&[tlv(0x31, &attribute)])), tlv(0x88, &id)] {
                let later = |tsa: &Certificate| {
                    let names = core::slice::from_ref(&issuer);
                    vec![id_of(tsa, hash), pair(names, &[2, 1, 1])]
                };
                assert_eq!(with(&later), None, "{name}: {issuer:02x?}");
            }
        }
        // A UniversalString (PATH-034), in an ediPartyName and in a directoryName
        // beside another attribute.
        let party = |tag: u8, text: &[u8]| {
            let party = tlv(0xa5, &tlv(0xa1, &tlv(tag, text)));
            pair(&[party], &[2, 1, 1])
        };
        let attribute =
            |kind: u8, tag: u8, text: &[u8]| seq(&[oid(&[0x55, 4, kind]), tlv(tag, text)]);
        let shared = [attribute(3, 12, b"a"), attribute(11, 0x1c, b"\0\0\0a")];
        let shared = directory(&seq(&[tlv(0x31, &shared.concat())]));
        for read in [
            party(12, b"a"),
            party(0x1c, b"\0\0\0a"),
            pair(&[shared], &[2, 1, 1]),
        ] {
            let later = |tsa: &Certificate| vec![id_of(tsa, hash), read.clone()];
            assert_eq!(with(&later), None, "{name}");
        }
        for (what, broken) in [
            ("a party of no text", party(0x1c, &[0, 0, 0xd8, 0])),
            ("an OCTET STRING", tlv(4, &[7; 32])),
            ("an empty ID", seq(&[])),
            ("three fields", id(&[7; 32], &[seq(&[]), seq(&[])].concat())),
            ("no pair", id(&[7; 32], &seq(&[]))),
            ("no digest", seq(&[tlv(2, &[7])])),
            ("an empty digest", id(&[], &[])),
            ("no name", pair(&[], &[2, 1, 1])),
            ("a NULL for name", pair(&[vec![5, 0]], &[2, 1, 1])),
            ("an x400Address", pair(&[tlv(0xa3, &seq(&[]))], &[2, 1, 1])),
            ("names of no DER", pair(&[vec![0xff, 0xff]], &[2, 1, 1])),
            ("an empty INTEGER", pair(&dns(), &[2, 0])),
            ("a padded INTEGER", pair(&dns(), &[2, 3, 0, 0, 1])),
        ] {
            refused(with(&|_| vec![broken.clone()]), &malformed, what);
            let later = |tsa: &Certificate| vec![id_of(tsa, hash), broken.clone()];
            refused(with(&later), &malformed, &format!("{what} second"));
        }
        // The policies after the IDs.
        let policies = |more: &[Vec<u8>]| {
            failure(|tsa| {
                let ids = seq(&[id_of(tsa, hash)]);
                vec![attr(kind, seq(&[vec![ids], more.to_vec()].concat()))]
            })
        };
        let policy = || seq(&[seq(&[oid(&[42, 3, 4])])]);
        assert_eq!(policies(&[policy()]), None, "{name}");
        assert_eq!(policies(&[seq(&[])]), None, "{name}");
        let qualified = |qualifiers: Vec<u8>| vec![seq(&[seq(&[oid(&[42, 3, 4]), qualifiers])])];
        let qualifier = |id: Vec<u8>| seq(&[id, vec![5, 0]]);
        let good = seq(&[qualifier(oid(&[42, 3, 4]))]);
        assert_eq!(policies(&qualified(good)), None, "{name}");
        for (what, more) in [
            ("an empty policy", vec![seq(&[seq(&[])])]),
            ("a policy of no DER", vec![seq(&[tlv(0x30, &[0xff; 3])])]),
            ("an INTEGER for policy", vec![seq(&[seq(&[tlv(2, &[1])])])]),
            ("a policy of an empty OID", vec![seq(&[seq(&[oid(&[])])])]),
            (
                "a policy of three fields",
                vec![seq(&[seq(&[oid(&[42, 3, 4]), seq(&[]), seq(&[])])])],
            ),
            ("qualifiers of no SEQUENCE", qualified(tlv(4, &[]))),
            ("an empty qualifier", qualified(seq(&[seq(&[])]))),
            (
                "a qualifier of no OID",
                qualified(seq(&[qualifier(tlv(2, &[1]))])),
            ),
            ("policies of no SEQUENCE", vec![tlv(4, &[])]),
            ("a policy of no SEQUENCE", vec![seq(&[tlv(4, &[])])]),
            ("a third field", vec![policy(), policy()]),
        ] {
            refused(policies(&more), &malformed, what);
        }
    }
}

#[test]
fn each_signing_certificate_a_token_has_names_its_signer() {
    for (wrong, (.., name)) in BOTH.iter().enumerate() {
        let message = failure(|tsa| {
            let attributes = BOTH.iter().enumerate().map(|(at, (kind, hash, _))| {
                let id = if at == wrong {
                    other_id()
                } else {
                    id_of(tsa, *hash)
                };
                listing(kind, &[id])
            });
            attributes.collect()
        });
        let wanted = format!("the token's {name} does not name");
        assert!(message.unwrap().contains(&wanted));
    }
}

#[test]
fn a_signing_certificate_v2_names_its_digest_algorithm() {
    let v2 = |hash: Hash, algorithm: Vec<u8>| {
        let file = pe_with(|tsa| {
            let digest = tlv(4, &hash.digest(&tsa.to_der().unwrap()));
            vec![listing(
                SIGNING_CERTIFICATE_V2,
                &[seq(&[algorithm, digest])],
            )]
        });
        verify_pe(&file, &opts(None, false))
            .map(|_| ())
            .map_err(|error| error.error().code)
    };
    use crate::domain::ErrorCode;
    // SHA-256, the default, may be written.
    for hash in [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        assert_eq!(v2(hash, hash_alg(hash)), Ok(()), "{hash:?}");
    }
    let refused = Err(ErrorCode::InvalidTimestamp);
    assert_eq!(v2(Hash::Sha384, hash_alg(Hash::Sha256)), refused);
    assert_eq!(v2(Hash::Sha256, seq(&[])), refused);
    let unknown = seq(&[oid(&[42, 3, 4])]);
    let unsupported = Err(ErrorCode::UnsupportedAlgorithm);
    assert_eq!(v2(Hash::Sha256, unknown), unsupported);
    // A later ID's algorithm may be unknown, but its OID is one.
    let later = |octets: &[u8]| {
        let id = seq(&[seq(&[oid(octets)]), tlv(4, &[7; 32])]);
        failure(|tsa| {
            vec![listing(
                SIGNING_CERTIFICATE_V2,
                &[id_of(tsa, Hash::Sha256), id],
            )]
        })
    };
    assert_eq!(later(&[42, 3, 4]), None);
    for octets in [&[][..], &[42, 0x80, 1]] {
        assert!(later(octets).unwrap().contains("V2 is malformed"));
    }
    // An ESSCertID has no algorithm.
    let v1 = failure(|tsa| {
        let digest = tlv(4, &Hash::Sha1.digest(&tsa.to_der().unwrap()));
        let id = seq(&[hash_alg(Hash::Sha1), digest]);
        vec![listing(SIGNING_CERTIFICATE, &[id])]
    });
    assert!(v1.unwrap().contains("signingCertificate is malformed"));
}

/// PATH-048: an ID's issuer that repeats an attribute names a certificate whose
/// issuer does too, and none whose issuer holds it once; nor the other way.
#[test]
fn an_issuer_that_repeats_an_attribute_names_such_a_certificate() {
    use crate::verify::timestamp::{fuzz_certificate, fuzz_signing_certificate};
    let attribute = seq(&[oid(&[85, 4, 3]), tlv(0x0c, b"x")]);
    let name = |count| seq(&[tlv(0x31, &attribute.repeat(count))]);
    for held in [1, 2] {
        let cert = fuzz_certificate(&name(held), &[]).unwrap();
        let digest = Hash::Sha256.digest(cert.der());
        for listed in [1, 2] {
            let issuer = directory(&name(listed));
            let serial = cert.tbs_certificate.serial_number.to_der().unwrap();
            let value = seq(&[seq(&[id(&digest, &issuer_serial(&[issuer], &serial))])]);
            // By the first attribute's SHA-1 it names none.
            let named = fuzz_signing_certificate(&[name(held), value].concat());
            assert_eq!(named, Some([false, held == listed]), "{held} {listed}");
        }
    }
}

#[test]
fn the_fuzz_input_of_a_signing_certificate_reaches_the_comparison() {
    // What the `match_signing_certificate` target runs: a Name, then the value.
    // The function itself holds that the value made of the certificate names it.
    use crate::verify::timestamp::fuzz_signing_certificate;
    let name = issuer(&identity().cert);
    let run = |value: Vec<u8>| fuzz_signing_certificate(&[name.clone(), value].concat());
    assert_eq!(run(seq(&[seq(&[other_id()])])), Some([false; 2]));
    assert_eq!(run(vec![]), None);
    assert_eq!(fuzz_signing_certificate(&tlv(4, &[])), None);
}
