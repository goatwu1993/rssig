//! Signer files whose embedded certificates hold decoy issuers before the
//! real one, so that a search makes many path-build calls (LIMIT-001). One
//! repeats its decoys (PATH-009, PATH-032, PATH-T049): enough copies that,
//! were each a candidate of its own, the search would stop at the limit before
//! it reached the real issuer. Two hold more decoys, once each: a search of
//! 212,023 calls, which the limit of 262,144 allows and webpki's 200,000 does
//! not, and one the limit stops.
use super::*;

/// Decoys of the real intermediate's name, `CN=rssig intermediate`, each with
/// a key of its own, issued by `CN=rssig crossing`.
const NAMED: u8 = 6;
/// Decoys the other way around: `CN=rssig crossing`, issued by
/// `CN=rssig intermediate`. With as many as [`NAMED`] the search makes 77,659
/// path-build calls: the decoy paths up to the intermediate depth limit, the
/// real intermediate tried at every node of its name, and the pushes the depth
/// limit refuses.
const CROSSING: u8 = 6;
/// Copies of each decoy the file holds. Each is a candidate of its own unless
/// copies are one: the same search then tries `2^depth` times the paths,
/// more than 1,000,000 calls.
const COPIES: usize = 2;

/// A CA `CN=rssig <subject>` that names `CN=rssig <issuer>` as its issuer,
/// with the key `[200 + index; 32]`, signed by that key. It is never the
/// signer's issuer in fact (the signer's signature is not under its key), but
/// the builder tries it wherever a certificate names its subject. It is not
/// self-issued, so the real intermediate, whose pathLenConstraint is 0,
/// stands above none (PATH-004), and the builder finds that before it checks
/// a signature.
fn decoy(index: u8, subject: &str, issuer: &str) -> Vec<u8> {
    let key = SigningKey::from_bytes((&[200 + index; 32]).into()).unwrap();
    let name = |name| Name::from_str(&format!("CN=rssig {name}")).unwrap();
    CertificateBuilder::new(
        Profile::SubCA {
            issuer: name(issuer),
            path_len_constraint: None,
        },
        SerialNumber::from(300 + u32::from(index)),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        name(subject),
        SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap(),
        &key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap()
    .to_der()
    .unwrap()
}

/// `good-intermediate.exe` with `copies` byte-identical copies of each of
/// `decoys` between its signer and its intermediate.
fn behind_decoys(out: &Generated, decoys: &[Vec<u8>], copies: usize) -> Vec<u8> {
    let position = std::cell::Cell::new(0);
    noncanonical_certificates::rewrite_certificates(
        &out.read("good-intermediate.exe"),
        true,
        |certificate| {
            let index = position.replace(position.get() + 1);
            if index == 0 {
                return certificate.to_vec();
            }
            assert_eq!(index, 1, "good-intermediate.exe embeds two certificates");
            let mut held = Vec::new();
            for _ in 0..copies {
                for decoy in decoys {
                    held.extend_from_slice(decoy);
                }
            }
            held.extend_from_slice(certificate);
            held
        },
    )
}

pub(super) fn write(out: &mut Generated) {
    let decoys = |crossing: u8| -> Vec<Vec<u8>> {
        (0..NAMED)
            .map(|index| decoy(index, "intermediate", "crossing"))
            .chain((NAMED..NAMED + crossing).map(|i| decoy(i, "crossing", "intermediate")))
            .collect()
    };
    // How many cross decides how many calls the search asks for: 212,023 with
    // eight, more than the limit with nine.
    for (name, crossing, copies) in [
        (
            "good-intermediate-behind-repeated-decoys.exe",
            CROSSING,
            COPIES,
        ),
        ("good-intermediate-behind-crossing-decoys.exe", 8, 1),
        ("bad-intermediate-behind-more-crossing-decoys.exe", 9, 1),
    ] {
        let bytes = behind_decoys(out, &decoys(crossing), copies);
        out.put(name, bytes);
    }
}

#[test]
#[ignore = "regenerates the decoy fixtures; review the binaries and update manifest"]
fn regenerate_path_limit_certificate_fixtures() {
    regenerate("path_limit_certificates::write");
}
