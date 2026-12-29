//! Signer files whose embedded certificates hold decoy issuers before the
//! real one, so that a search makes many path-build calls (LIMIT-001). One
//! repeats its decoys (PATH-009, PATH-032, PATH-T049): enough copies that,
//! were each a candidate of its own, the search would stop at the limit before
//! it reached the real issuer. Two hold one decoy more, once each: a search of
//! 240,403 calls, which the limit of 262,144 allows and webpki's 200,000 does
//! not, and one the limit stops.
use super::*;

/// Distinct decoy issuers: self-issued CAs of the real intermediate's name,
/// each with a key of its own. One copy of each, the search makes 98,241
/// path-build calls (the decoy paths up to the intermediate depth limit, the
/// real intermediate tried at every node, and the pushes the depth limit
/// refuses), about three eighths of the 262,144 the limit allows; a ninth
/// decoy as free as these would pass the limit with no repeated copy.
const DECOYS: u8 = 8;
/// Copies of each decoy the file holds. Each is a candidate of its own unless
/// copies are one: the same search then tries `2^depth` times the paths,
/// more than 1,000,000 calls.
const COPIES: usize = 2;

/// The self-issued CA `CN=rssig intermediate` (the real intermediate's name)
/// with the key `[200 + index; 32]`, signed by that key. It is never the
/// signer's issuer in fact (the signer's signature is not under its key), but
/// it matches the signer's issuer name, so the builder tries it. With a
/// pathLenConstraint `path_len` it stands on a path above at most so many
/// issuers.
fn decoy(index: u8, path_len: Option<u8>) -> Vec<u8> {
    let key = SigningKey::from_bytes((&[200 + index; 32]).into()).unwrap();
    let name = Name::from_str("CN=rssig intermediate").unwrap();
    CertificateBuilder::new(
        Profile::SubCA {
            issuer: name.clone(),
            path_len_constraint: path_len,
        },
        SerialNumber::from(300 + u32::from(index)),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        name,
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
    let free: Vec<Vec<u8>> = (0..DECOYS).map(|index| decoy(index, None)).collect();
    let bytes = behind_decoys(out, &free, COPIES);
    out.put("good-intermediate-behind-repeated-decoys.exe", bytes);
    // The ninth decoy decides how many calls the search asks for: 240,403 with
    // pathLenConstraint 2, 339,859 with none.
    for (name, ninth) in [
        ("good-intermediate-behind-nine-decoys.exe", Some(2)),
        ("bad-intermediate-behind-nine-free-decoys.exe", None),
    ] {
        let mut decoys = free.clone();
        decoys.push(decoy(DECOYS, ninth));
        let bytes = behind_decoys(out, &decoys, 1);
        out.put(name, bytes);
    }
}

#[test]
#[ignore = "regenerates the decoy fixtures; review the binaries and update manifest"]
fn regenerate_path_limit_certificate_fixtures() {
    regenerate("path_limit_certificates::write");
}
