//! A signer file whose embedded certificates repeat decoy issuers (PATH-009,
//! PATH-032, PATH-T049): enough repeated copies that, were each copy a
//! candidate of its own, the search for the signer's issuer would stop at the
//! path-build call limit (LIMIT-001) before it reached the real issuer, which
//! the file holds last.
use super::*;

/// Distinct decoy issuers: self-issued CAs of the real intermediate's name,
/// each with a key of its own. One copy of each, the search makes 98,241
/// path-build calls (the decoy paths up to the intermediate depth limit, the
/// real intermediate tried at every node, and the pushes the depth limit
/// refuses), about half the 200,000 the limit allows; a ninth decoy would
/// pass the limit with no repeated copy.
const DECOYS: u8 = 8;
/// Copies of each decoy the file holds. Each is a candidate of its own unless
/// copies are one: the same search then tries `2^depth` times the paths,
/// more than 1,000,000 calls.
const COPIES: usize = 2;

/// The self-issued CA `CN=rssig intermediate` (the real intermediate's name)
/// with the key `[200 + index; 32]`, signed by that key. It is never the
/// signer's issuer in fact (the signer's signature is not under its key), but
/// it matches the signer's issuer name, so the builder tries it.
fn decoy(index: u8) -> Vec<u8> {
    let key = SigningKey::from_bytes((&[200 + index; 32]).into()).unwrap();
    let name = Name::from_str("CN=rssig intermediate").unwrap();
    CertificateBuilder::new(
        Profile::SubCA {
            issuer: name.clone(),
            path_len_constraint: None,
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

/// `good-intermediate.exe` with the decoys, `COPIES` byte-identical copies of
/// each, between its signer and its intermediate.
fn repeated_decoys(out: &Generated) -> Vec<u8> {
    let decoys: Vec<Vec<u8>> = (0..DECOYS).map(decoy).collect();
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
            for _ in 0..COPIES {
                for decoy in &decoys {
                    held.extend_from_slice(decoy);
                }
            }
            held.extend_from_slice(certificate);
            held
        },
    )
}

pub(super) fn write(out: &mut Generated) {
    let bytes = repeated_decoys(out);
    out.put("good-intermediate-behind-repeated-decoys.exe", bytes);
}

#[test]
#[ignore = "regenerates the repeated-decoy fixture; review the binary and update manifest"]
fn regenerate_path_limit_certificate_fixtures() {
    regenerate("path_limit_certificates::write");
}
