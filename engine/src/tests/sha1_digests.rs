//! ALG-001 fixtures: a SHA-1 digest elsewhere than over a file's content. A
//! timestamp's messageImprint, the SignerInfo digest of a timestamp token's
//! and of a countersignature's signer, which `--allow-sha1` allows, and the
//! SignerInfo digest of an Authenticode signer over a SHA-256 content digest,
//! which CMS-018 rejects with the opt-in too. Each of those breaks nothing else: with
//! SHA-256 in place of the SHA-1 it verifies
//! (`each_sha1_digest_fixture_differs_only_by_its_sha1_digest`). A SHA-1
//! signer needs an RSA key (ALG-005), so every timestamp signer here is one.
//! One more token only lists SHA-1, and verifies without the opt-in.
//! Public deterministic test-only keys; never execute these files.
use super::*;
use crate::crypto::Hash;
use crate::domain::{ErrorCode, Stage};

/// signingTime, a countersignature's signed attribute.
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
/// contentType, a token signer's signed attribute.
const CONTENT_TYPE: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 3];

/// A TSA certificate under the test root for the RSA publisher's key.
fn tsa() -> &'static Certificate {
    static TSA: OnceLock<Certificate> = OnceLock::new();
    TSA.get_or_init(|| {
        rsa_leaf(
            &rsa_publisher().key,
            19,
            "CN=rssig test RSA TSA",
            "1.3.6.1.5.5.7.3.8",
        )
    })
}

/// A PE signed by the test publisher with SHA-256, whose SignerInfo carries
/// the unsigned attribute `timestamp` makes of its signature value.
fn timestamped(timestamp: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let id = identity();
    signature_policy::pe_signed_by(&|content| {
        let body = der::one(content, 0x30).unwrap().body;
        let signed = |unsigned| signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
        let bare = signed(vec![]);
        // The P-256 signature is deterministic: the timestamped SignerInfo
        // has the value the timestamp is made over.
        let value = der::one(&bare, 0x30).unwrap().children().unwrap()[5].body;
        signed_data_extra(
            id,
            content.to_vec(),
            cms::INDIRECT,
            signed(vec![timestamp(value)]),
            vec![tsa().to_der().unwrap()],
        )
    })
}

/// A PE with an RFC 3161 token whose messageImprint digests with `imprint`
/// and whose signer digests with `signer`, the algorithm digestAlgorithms
/// lists alone.
fn token(imprint: Hash, signer: Hash) -> Vec<u8> {
    token_listing(&[signer], imprint, signer)
}

/// `token`, with digestAlgorithms listing `listed`.
fn token_listing(listed: &[Hash], imprint: Hash, signer: Hash) -> Vec<u8> {
    let listed: Vec<Vec<u8>> = listed.iter().map(|hash| hash_alg(*hash)).collect();
    timestamped(|value| {
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[hash_alg(imprint), tlv(4, &imprint.digest(value))]),
            vec![2, 1, 1],
            tm(NOW).to_der().unwrap(),
        ]);
        let signed = vec![
            attr(CONTENT_TYPE, oid(cms::TST_INFO)),
            signing_certificate_v2(tsa()),
        ];
        attr(
            cms::RFC3161,
            signed_data_parts(
                &listed,
                seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
                tsa().to_der().unwrap(),
                rsa_signer_info_by(tsa(), signer, &info, signed, vec![]),
            ),
        )
    })
}

/// A PE with a PKCS#9 countersignature whose signer digests with `signer`.
fn countersignature(signer: Hash) -> Vec<u8> {
    timestamped(|value| {
        let signed = vec![attr(SIGNING_TIME, utc_time(NOW))];
        attr(
            cms::COUNTERSIGN,
            rsa_signer_info_by(tsa(), signer, value, signed, vec![]),
        )
    })
}

/// A PE whose SHA-256 image digest an RSA publisher signs with `signer`.
fn signer_over_sha256(signer: Hash) -> Vec<u8> {
    signature_policy::pe_signed_by(&|content| digest_algorithms::rsa_signed(signer, content))
}

/// A fixture's name, the file with `hash` in its place, and how the file with
/// SHA-1 there fails without the opt-in.
type Fixture = (&'static str, fn(Hash) -> Vec<u8>, (ErrorCode, Stage));
const FIXTURES: [Fixture; 4] = [
    (
        "alg-sha1-timestamp-imprint.exe",
        |hash| token(hash, Hash::Sha256),
        (ErrorCode::WeakAlgorithm, Stage::Timestamp),
    ),
    (
        "alg-sha1-timestamp-token-signer.exe",
        |hash| token(Hash::Sha256, hash),
        (ErrorCode::WeakAlgorithm, Stage::Timestamp),
    ),
    (
        "alg-sha1-countersignature-signer.exe",
        countersignature,
        (ErrorCode::WeakAlgorithm, Stage::Timestamp),
    ),
    (
        "alg-sha1-signer-over-sha256-content.exe",
        signer_over_sha256,
        (ErrorCode::InvalidSignature, Stage::Cms),
    ),
];

/// The one fixture that verifies without the opt-in: a token that uses
/// SHA-256 alone and lists SHA-1 beside it.
const LISTED: &str = "alg-sha1-listed-by-timestamp-token.exe";

/// Builds every fixture.
pub(super) fn write(out: &mut Generated) {
    for (name, build, _) in FIXTURES {
        out.put(name, build(Hash::Sha1));
    }
    out.put(
        LISTED,
        token_listing(&[Hash::Sha1, Hash::Sha256], Hash::Sha256, Hash::Sha256),
    );
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_sha1_digest_fixtures() {
    regenerate("sha1_digests::write");
}

/// Each fixture fails without the opt-in as ALG-001 says, and verifies
/// without it once its SHA-1 digest is SHA-256, so the SHA-1 alone fails it.
/// With the opt-in a timestamp's verifies, and an Authenticode signer's over
/// a SHA-256 content digest fails with the same code and stage (CMS-018).
#[test]
fn each_sha1_digest_fixture_differs_only_by_its_sha1_digest() {
    let store = trust();
    let default = opts(Some(&store), false);
    let mut allowed = opts(Some(&store), false);
    allowed.allow_sha1 = true;
    for (name, build, refused) in FIXTURES {
        let sha1 = build(Hash::Sha1);
        let failure = |options| {
            verify(&sha1, options)
                .map(|_| ())
                .map_err(|error| (error.error().code, error.error().stage))
        };
        assert_eq!(failure(&default), Err(refused), "{name}");
        let expected = match refused.0 {
            ErrorCode::WeakAlgorithm => Ok(()),
            _ => Err(refused),
        };
        assert_eq!(failure(&allowed), expected, "{name}");
        let sha256 = verify(&build(Hash::Sha256), &default);
        assert!(sha256.is_ok(), "{name}: {:?}", sha256.err());
    }
}
