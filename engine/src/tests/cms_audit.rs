use super::*;
use crate::cms::{CONTENT_TYPE, SIGNING_CERTIFICATE, SIGNING_CERTIFICATE_V2};

pub(super) fn write(out: &mut Generated) {
    let id = identity();
    for (name, sd_version, si_version, values, null_signature) in [
        ("good-cms-structure.exe", 1, 1, vec![1, 2], false),
        ("bad-cms-signeddata-version.exe", 9, 1, vec![1, 2], false),
        ("bad-cms-signer-version.exe", 1, 3, vec![1, 2], false),
        ("bad-cms-value-order.exe", 1, 1, vec![2, 1], false),
        ("bad-cms-ecdsa-parameters.exe", 1, 1, vec![1, 2], true),
    ] {
        let base = base_pe(true);
        let content = image_content(&base, true, None);
        let custom = seq(&[
            oid(&[42, 3, 4]),
            tlv(
                0x31,
                &values
                    .iter()
                    .flat_map(|v| tlv(2, &[*v]))
                    .collect::<Vec<_>>(),
            ),
        ]);
        let signer = signer_info(
            id,
            der::one(&content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![custom],
            vec![],
        );
        let mut parts: Vec<Vec<u8>> = der::one(&signer, 0x30)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|n| n.full.to_vec())
            .collect();
        parts[0] = tlv(2, &[si_version]);
        if null_signature {
            parts[4] = seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2]), tlv(5, &[])]);
        }
        let cms = signed_data(id, content, cms::INDIRECT, seq(&parts));
        let outer = der::one(&cms, 0x30).unwrap().children().unwrap();
        let mut fields: Vec<Vec<u8>> = der::one(outer[1].body, 0x30)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|n| n.full.to_vec())
            .collect();
        fields[0] = tlv(2, &[sd_version]);
        let cms = seq(&[outer[0].full.to_vec(), tlv(0xa0, &seq(&fields))]);
        out.put(name, attach(base, &cms, true));
    }
}
/// A token of `signature` whose signer signs no signing certificate (TSA-011).
pub(super) fn token_without_a_signing_certificate(signature: &[u8]) -> Vec<u8> {
    rfc3161_token_signer(signature, |tsa, info| {
        signer_info(tsa, info, Some(cms::TST_INFO), vec![], vec![])
    })
}
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
const MESSAGE_DIGEST: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 4];
const UNKNOWN: &[u8] = &[42, 3, 4];

/// A signed PE whose SignerInfo carries the given extra signed and unsigned
/// attributes. The signed set is sorted and signed, so each fixture is correctly
/// signed and differs from `good-cms-structure.exe` only by its attributes.
fn signed_pe(extra: Vec<Vec<u8>>, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let signer = signer_info(
        id,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        extra,
        unsigned,
    );
    attach(base, &signed_data(id, content, cms::INDIRECT, signer), true)
}

/// CMS-009 attribute multiplicity: RFC 5652 limits contentType, messageDigest
/// and signingTime to one instance; repeats of other attributes pass that
/// rule, except the nested-signature attribute, which stays rejected.
pub(super) fn write_attribute_multiplicity(out: &mut Generated) {
    let id = identity();
    let time = |text: &[u8]| attr(SIGNING_TIME, tlv(0x17, text));
    out.put(
        "bad-cms-duplicate-content-type.exe",
        signed_pe(
            vec![attr(
                &[42, 134, 72, 134, 247, 13, 1, 9, 3],
                oid(cms::INDIRECT),
            )],
            vec![],
        ),
    );
    out.put(
        "bad-cms-duplicate-message-digest.exe",
        signed_pe(
            vec![attr(
                &[42, 134, 72, 134, 247, 13, 1, 9, 4],
                tlv(4, &crypto::Hash::Sha256.digest(b"other")),
            )],
            vec![],
        ),
    );
    out.put(
        "bad-cms-duplicate-signing-time.exe",
        signed_pe(vec![time(b"260101000000Z"), time(b"260101000001Z")], vec![]),
    );
    out.put(
        "bad-cms-empty-attribute-value.exe",
        signed_pe(vec![seq(&[oid(UNKNOWN), tlv(0x31, &[])])], vec![]),
    );
    out.put(
        "good-cms-duplicate-unknown-signed.exe",
        signed_pe(
            vec![attr(UNKNOWN, tlv(2, &[1])), attr(UNKNOWN, tlv(2, &[2]))],
            vec![],
        ),
    );
    out.put(
        "good-cms-duplicate-unknown-unsigned.exe",
        signed_pe(
            vec![],
            vec![attr(UNKNOWN, tlv(2, &[1])), attr(UNKNOWN, tlv(2, &[2]))],
        ),
    );
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let inner = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let nested = signed_data(id, content.clone(), cms::INDIRECT, inner);
    out.put(
        "bad-cms-duplicate-nested.exe",
        signed_pe(
            vec![],
            vec![attr(cms::NESTED, nested.clone()), attr(cms::NESTED, nested)],
        ),
    );
}

/// CMS-019 attribute placement: RFC 5652 sections 11.1 to 11.4 allow
/// contentType, messageDigest and signingTime only among the signed attributes
/// and a countersignature only among the unsigned ones. Each fixture is
/// correctly signed and differs from its good fixture only by the one
/// misplaced attribute: the primary signer's from `good-pe64.exe`, the
/// nested signer's from `good-nested.exe`, the RDP signers' from `good.rdp`
/// (no signed attributes) and `good-rdp-attributes.rdp`,
/// the legacy countersigner's from `good-countersignature.exe` and the RFC
/// 3161 token signer's from `good-rfc3161.exe`.
/// `bad-cms-unsigned-content-type-beside-nested.exe` carries a valid nested
/// signature beside the misplaced attribute, so `--signatures any` still has
/// one signature that verifies.
fn attribute_placement_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let id = identity();
    let tsa = tsa_identity();
    let time = || attr(SIGNING_TIME, utc_time(NOW));
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    // A well-formed countersignature value; misplaced, it is never verified.
    let countersignature = || {
        attr(
            cms::COUNTERSIGN,
            signer_info(&tsa, b"countersigned", None, vec![time()], vec![]),
        )
    };
    let inner = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let nested = signed_data(id, content.clone(), cms::INDIRECT, inner);
    let misplaced = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![time()]);
    let misplaced_nested = signed_data(id, content.clone(), cms::INDIRECT, misplaced);
    vec![
        (
            "bad-cms-nested-unsigned-signing-time.exe",
            signed_pe(vec![], vec![attr(cms::NESTED, misplaced_nested)]),
        ),
        (
            "bad-rdp-bare-unsigned-signing-time.rdp",
            rdp_unsigned(false, vec![time()]),
        ),
        (
            "bad-rdp-attributes-unsigned-signing-time.rdp",
            rdp_unsigned(true, vec![time()]),
        ),
        (
            "bad-cms-unsigned-content-type.exe",
            signed_pe(vec![], vec![attr(CONTENT_TYPE, oid(cms::INDIRECT))]),
        ),
        (
            "bad-cms-unsigned-message-digest.exe",
            signed_pe(
                vec![],
                vec![attr(
                    MESSAGE_DIGEST,
                    tlv(4, &crypto::Hash::Sha256.digest(body)),
                )],
            ),
        ),
        (
            "bad-cms-unsigned-signing-time.exe",
            signed_pe(vec![], vec![time()]),
        ),
        (
            "bad-cms-signed-countersignature.exe",
            signed_pe(vec![countersignature()], vec![]),
        ),
        (
            "bad-countersignature-unsigned-signing-time.exe",
            countersigned_pe_attributes(vec![time()], vec![time()]),
        ),
        (
            "bad-rfc3161-token-signed-countersignature.exe",
            rfc3161_pe_signed(cms::TST_INFO, vec![countersignature()]),
        ),
        (
            "bad-rfc3161-token-unsigned-signing-time.exe",
            rfc3161_pe_attributes(cms::TST_INFO, vec![], vec![time()]),
        ),
        (
            "bad-cms-unsigned-content-type-beside-nested.exe",
            signed_pe(
                vec![],
                vec![
                    attr(CONTENT_TYPE, oid(cms::INDIRECT)),
                    attr(cms::NESTED, nested),
                ],
            ),
        ),
    ]
}

/// `good.rdp` (a bare signer) or, with `attributes`,
/// `good-rdp-attributes.rdp`, whose signer carries the given unsigned
/// attributes.
fn rdp_unsigned(attributes: bool, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    use super::rdp_fixtures::{ec_signer, envelope, fields, frame};
    let id = identity();
    let mut parts = fields(&ec_signer(&id.cert, attributes));
    if !unsigned.is_empty() {
        parts.push(tlv(0xa1, &unsigned.concat()));
    }
    frame(&envelope(&id.cert, crypto::Hash::Sha256, &seq(&parts), &[])).into_bytes()
}

pub(super) fn write_attribute_placement(out: &mut Generated) {
    for (name, bytes) in attribute_placement_fixtures() {
        out.put(name, bytes);
    }
}

#[test]
fn attribute_placement_fixtures_differ_only_by_the_attribute() {
    // The pairing the CMS-019 cases rest on: without the misplaced attribute
    // the builders make exactly the committed good fixtures, and every
    // committed fixture of this generator is what its builder makes.
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    assert_eq!(signed_pe(vec![], vec![]), committed("good-pe64.exe"));
    assert_eq!(
        countersigned_pe_attributes(vec![attr(SIGNING_TIME, utc_time(NOW))], vec![]),
        committed("good-countersignature.exe")
    );
    assert_eq!(
        rfc3161_pe_signed(cms::TST_INFO, vec![]),
        committed("good-rfc3161.exe")
    );
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let inner = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let nested = signed_data(id, content.clone(), cms::INDIRECT, inner);
    assert_eq!(
        signed_pe(vec![], vec![attr(cms::NESTED, nested)]),
        committed("good-nested.exe")
    );
    assert_eq!(rdp_unsigned(false, vec![]), committed("good.rdp"));
    assert_eq!(
        rdp_unsigned(true, vec![]),
        committed("good-rdp-attributes.rdp")
    );
    for (name, bytes) in attribute_placement_fixtures() {
        assert!(
            bytes == committed(name),
            "{name} is not what its builder makes"
        );
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_attribute_placement_fixtures() {
    regenerate("cms_audit::write_attribute_placement");
}

const RECEIPT_REQUEST: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, 1];
const ALGORITHM_PROTECT: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 52];
/// ecdsa-with-SHA256 and ecdsa-with-SHA384.
const ECDSA_SHA256: &[u8] = &[42, 134, 72, 206, 61, 4, 3, 2];
const ECDSA_SHA384: &[u8] = &[42, 134, 72, 206, 61, 4, 3, 3];
/// SHA-384.
const SHA384: &[u8] = &[96, 134, 72, 1, 101, 3, 4, 2, 2];

/// A CMSAlgorithmProtection (RFC 6211 section 2) of a digest algorithm and
/// of the fields of another algorithm under the implicit tag `tag`: 0xa1 for a
/// signature algorithm, 0xa2 for a MAC one.
fn algorithm_protection(digest: Vec<u8>, tag: u8, algorithm: &[u8]) -> Vec<u8> {
    seq(&[digest, tlv(tag, algorithm)])
}

/// The one that names what `signer_info` signs with.
fn right_protection() -> Vec<u8> {
    algorithm_protection(sha256_alg(), 0xa1, &oid(ECDSA_SHA256))
}

/// A SigningCertificate or SigningCertificateV2 whose one ESSCertID holds
/// `hash`, which names no certificate: nothing reads it.
fn ess_certificate(hash: &[u8]) -> Vec<u8> {
    seq(&[seq(&[seq(&[tlv(4, hash)])])])
}

/// The four attributes of CMS-023 with a value each may have.
fn guarded_attributes() -> [(&'static str, &'static [u8], Vec<u8>); 4] {
    [
        (
            "signingCertificate",
            SIGNING_CERTIFICATE,
            ess_certificate(&[1; 20]),
        ),
        (
            "signingCertificateV2",
            SIGNING_CERTIFICATE_V2,
            ess_certificate(&[2; 32]),
        ),
        // A ReceiptRequest: a content identifier, allReceipts and no name.
        (
            "receiptRequest",
            RECEIPT_REQUEST,
            seq(&[tlv(4, &[3]), tlv(0x80, &[0]), seq(&[])]),
        ),
        ("cmsAlgorithmProtect", ALGORITHM_PROTECT, right_protection()),
    ]
}

/// CMS-023: the four attributes, well-formed in the good fixtures and each
/// rule broken once in the bad ones. Each is correctly signed and differs only
/// by those attributes from the good fixture its builder makes without them.
fn guarded_attribute_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let [certificate, certificate_v2, receipt, protection] =
        guarded_attributes().map(|(_, id, value)| attr(id, value));
    let protect = |value| attr(ALGORITHM_PROTECT, value);
    let other_digest = || {
        protect(algorithm_protection(
            seq(&[oid(SHA384)]),
            0xa1,
            &oid(ECDSA_SHA256),
        ))
    };
    let mut requests = [&[3u8], &[4u8]].map(|id| seq(&[tlv(4, id), tlv(0x80, &[0]), seq(&[])]));
    requests.sort();
    vec![
        (
            "good-cms-ess-attributes.exe",
            signed_pe(
                vec![
                    certificate.clone(),
                    certificate_v2.clone(),
                    receipt,
                    protection,
                ],
                vec![],
            ),
        ),
        (
            "good-cms-algorithm-protect-parameters.exe",
            signed_pe(
                vec![protect(algorithm_protection(
                    seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 1])]),
                    0xa1,
                    &[oid(ECDSA_SHA256), vec![5, 0]].concat(),
                ))],
                vec![],
            ),
        ),
        (
            "bad-cms-unsigned-signing-certificate.exe",
            signed_pe(vec![], vec![certificate.clone()]),
        ),
        (
            "bad-cms-duplicate-signing-certificate-v2.exe",
            signed_pe(
                vec![
                    certificate_v2,
                    attr(SIGNING_CERTIFICATE_V2, ess_certificate(&[4; 32])),
                ],
                vec![],
            ),
        ),
        (
            "bad-cms-receipt-request-two-values.exe",
            signed_pe(vec![attr(RECEIPT_REQUEST, requests.concat())], vec![]),
        ),
        (
            "bad-cms-algorithm-protect-digest.exe",
            signed_pe(vec![other_digest()], vec![]),
        ),
        (
            "bad-cms-algorithm-protect-signature.exe",
            signed_pe(
                vec![protect(algorithm_protection(
                    sha256_alg(),
                    0xa1,
                    &oid(ECDSA_SHA384),
                ))],
                vec![],
            ),
        ),
        (
            "bad-cms-algorithm-protect-mac.exe",
            signed_pe(
                vec![protect(algorithm_protection(
                    sha256_alg(),
                    0xa2,
                    &oid(ECDSA_SHA256),
                ))],
                vec![],
            ),
        ),
        (
            "bad-cms-algorithm-protect-digest-beside-nested.exe",
            signed_pe(vec![other_digest()], vec![nested_signature(vec![])]),
        ),
        (
            "bad-cms-nested-algorithm-protect-digest.exe",
            signed_pe(vec![], vec![nested_signature(vec![other_digest()])]),
        ),
        (
            "bad-rfc3161-token-algorithm-protect-digest.exe",
            rfc3161_pe_signed(cms::TST_INFO, vec![other_digest()]),
        ),
        (
            "bad-countersignature-unsigned-signing-certificate.exe",
            countersigned_pe_attributes(
                vec![attr(SIGNING_TIME, utc_time(NOW))],
                vec![certificate.clone()],
            ),
        ),
        (
            "bad-rdp-unsigned-signing-certificate.rdp",
            rdp_unsigned(false, vec![certificate]),
        ),
        (
            "bad-rdp-countersignature-algorithm-protect-digest.rdp",
            rdp_countersigned(vec![other_digest()]),
        ),
    ]
}

pub(super) fn write_guarded_attributes(out: &mut Generated) {
    for (name, bytes) in guarded_attribute_fixtures() {
        out.put(name, bytes);
    }
}

#[test]
fn guarded_attribute_fixtures_are_what_their_builders_make() {
    // `attribute_placement_fixtures_differ_only_by_the_attribute` holds the
    // same builders to the good fixtures they make without an attribute.
    for (name, bytes) in guarded_attribute_fixtures() {
        let committed = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        assert!(bytes == committed, "{name} is not what its builder makes");
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_guarded_attribute_fixtures() {
    regenerate("cms_audit::write_guarded_attributes");
}

#[test]
fn each_guarded_attribute_is_signed_once_with_one_value() {
    // CMS-023, for each of the four attributes; an attribute of another OID
    // is held to none of it (CMS-011).
    let verify = |signed, unsigned| {
        verify_pe(&signed_pe(signed, unsigned), &opts(None, false))
            .map(|_| ())
            .map_err(|error| (error.error().code, error.error().message.clone()))
    };
    let refused = |result: Result<(), (crate::domain::ErrorCode, String)>, wanted: String| {
        let (code, message) = result.expect_err(&wanted);
        assert_eq!(code, crate::domain::ErrorCode::InvalidSignature, "{wanted}");
        assert!(message.contains(&wanted), "{wanted}: {message}");
    };
    for (name, id, value) in guarded_attributes() {
        let one = || attr(id, value.clone());
        // Two values in DER order: the second differs in its last octet.
        let mut other = value.clone();
        *other.last_mut().unwrap() ^= 1;
        let mut values = [value.clone(), other];
        values.sort();
        let two = attr(id, values.concat());
        assert_eq!(verify(vec![one()], vec![]), Ok(()), "{name}");
        refused(
            verify(vec![], vec![one()]),
            format!("{name} must be a signed attribute"),
        );
        refused(
            verify(vec![one()], vec![one()]),
            format!("{name} must be a signed attribute"),
        );
        refused(
            verify(vec![one(), one()], vec![]),
            format!("{name} must occur once"),
        );
        refused(
            verify(vec![two], vec![]),
            format!("{name} must have one value"),
        );
    }
    let unknown = || attr(UNKNOWN, tlv(2, &[1]));
    assert_eq!(
        verify(vec![unknown(), unknown()], vec![unknown(), unknown()]),
        Ok(())
    );
}

#[test]
fn an_algorithm_protection_names_the_signers_algorithms() {
    // CMS-023: `signer_info` writes SHA-256 with NULL parameters and
    // ecdsa-with-SHA256 with none.
    let digest =
        |parameters: &[u8]| seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 1]), parameters.to_vec()]);
    let signature = |parameters: &[u8]| [oid(ECDSA_SHA256), parameters.to_vec()].concat();
    let (null, octets): (&[u8], &[u8]) = (&[5, 0], &[4, 0]);
    let verify = |value| {
        verify_pe(
            &signed_pe(vec![attr(ALGORITHM_PROTECT, value)], vec![]),
            &opts(None, false),
        )
        .map(|_| ())
        .map_err(|error| error.error().message.clone())
    };
    for digest_parameters in [&[], null] {
        for signature_parameters in [&[], null] {
            let value = algorithm_protection(
                digest(digest_parameters),
                0xa1,
                &signature(signature_parameters),
            );
            assert_eq!(verify(value), Ok(()));
        }
    }
    let other_digest = "cmsAlgorithmProtect names another digest algorithm";
    let other_signature = "cmsAlgorithmProtect names another signature algorithm";
    let malformed = "cmsAlgorithmProtect is malformed";
    for (value, wanted) in [
        (
            algorithm_protection(seq(&[oid(SHA384)]), 0xa1, &signature(&[])),
            other_digest,
        ),
        (
            algorithm_protection(digest(octets), 0xa1, &signature(&[])),
            other_digest,
        ),
        (
            algorithm_protection(digest(null), 0xa1, &oid(ECDSA_SHA384)),
            other_signature,
        ),
        (
            algorithm_protection(digest(null), 0xa1, &signature(octets)),
            other_signature,
        ),
        // A MAC algorithm in place of the signature's, or after it; no second
        // algorithm; an explicit tag; an empty identifier; no SEQUENCE.
        (
            algorithm_protection(digest(null), 0xa2, &signature(&[])),
            malformed,
        ),
        (
            seq(&[
                digest(null),
                tlv(0xa1, &signature(&[])),
                tlv(0xa2, &signature(&[])),
            ]),
            malformed,
        ),
        (seq(&[digest(null)]), malformed),
        (
            algorithm_protection(digest(null), 0xa1, &seq(&[signature(&[])])),
            malformed,
        ),
        (algorithm_protection(digest(null), 0xa1, &[]), malformed),
        (tlv(4, &right_protection()), malformed),
    ] {
        let message = verify(value).expect_err(wanted);
        assert!(message.contains(wanted), "{wanted}: {message}");
    }
}

#[test]
fn the_fuzz_input_of_an_algorithm_protection_reaches_the_comparison() {
    // What the `match_algorithm_protect` target runs: two algorithms, then the
    // value.
    let run = |digest: Vec<u8>, value: Vec<u8>| {
        let signature = seq(&[oid(ECDSA_SHA256)]);
        cms::fuzz_algorithm_protection(&[digest, signature, value].concat())
    };
    assert_eq!(run(sha256_alg(), right_protection()), Some(true));
    assert_eq!(run(seq(&[oid(SHA384)]), right_protection()), Some(false));
    assert_eq!(run(sha256_alg(), vec![]), None);
    assert_eq!(run(tlv(4, &[]), right_protection()), None);
}

#[test]
fn a_guarded_attribute_spares_none_of_a_signatures_work() {
    // CMS-023 is judged after the timestamp and both certificate paths: under
    // `any` a file it refuses a signature of still takes as many reports
    // (LIMIT-003) and searches as many paths, each with limits of its own
    // (LIMIT-011, LIMIT-012), as with the attribute in order.
    use crate::verify::budget::Budget;
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::trusted_with_revocation(
            &store,
            NOW,
            crate::verify::RevocationPolicy::Disabled,
        )
    };
    let run = |file: &[u8], budget: &Budget| {
        crate::verify::verify_inner_budget(file, &options, crate::format::Format::Pe, budget)
    };
    let work = |file: &[u8]| {
        let budget = Budget::default();
        run(file, &budget).unwrap();
        (
            budget.signatures_and_timestamps.used(),
            budget.tally.searches.get(),
        )
    };
    let tsa = tsa_identity();
    let right = || attr(ALGORITHM_PROTECT, right_protection());
    let wrong = || {
        attr(
            ALGORITHM_PROTECT,
            algorithm_protection(seq(&[oid(SHA384)]), 0xa1, &oid(ECDSA_SHA256)),
        )
    };
    let token = |publisher: Vec<u8>, timestamp: Vec<u8>| {
        primary_beside_a_nested_signature(&tsa, vec![publisher], |signature| {
            let token = rfc3161_token(signature, cms::TST_INFO, vec![timestamp], vec![]);
            vec![attr(cms::RFC3161, token)]
        })
    };
    let counter = |publisher: Vec<u8>, timestamp: Vec<u8>| {
        primary_beside_a_nested_signature(&tsa, vec![publisher], |signature| {
            let time = attr(SIGNING_TIME, utc_time(NOW));
            let counter = signer_info(&tsa, signature, None, vec![time, timestamp], vec![]);
            vec![attr(cms::COUNTERSIGN, counter)]
        })
    };
    // TSA-011 is judged there too.
    let refused = primary_beside_a_nested_signature(&tsa, vec![], |signature| {
        let token = token_without_a_signing_certificate(signature);
        vec![attr(cms::RFC3161, token)]
    });
    let signatures = run(&refused, &Budget::default()).unwrap().signatures;
    let error = signatures[0].result().unwrap_err();
    assert_eq!(error.code, crate::domain::ErrorCode::InvalidTimestamp);
    assert!(signatures[1].is_verified());
    assert_eq!(work(&refused), (3, 3));
    for (kind, file) in [
        ("token", &token as &dyn Fn(Vec<u8>, Vec<u8>) -> Vec<u8>),
        ("countersignature", &counter),
    ] {
        let good = file(right(), right());
        let whole = run(&good, &Budget::default()).unwrap();
        assert!(whole.signatures.iter().all(crate::Signature::is_verified));
        assert_eq!(work(&good), (3, 3), "{kind}");
        for (refused, code) in [
            (
                file(wrong(), right()),
                crate::domain::ErrorCode::InvalidSignature,
            ),
            // The signature's own signer is reported first.
            (
                file(wrong(), wrong()),
                crate::domain::ErrorCode::InvalidSignature,
            ),
            (
                file(right(), wrong()),
                crate::domain::ErrorCode::InvalidTimestamp,
            ),
        ] {
            let signatures = run(&refused, &Budget::default()).unwrap().signatures;
            let error = signatures[0].result().unwrap_err();
            assert_eq!(error.code, code, "{kind}");
            assert!(signatures[1].is_verified(), "{kind}");
            assert_eq!(work(&refused), work(&good), "{kind}, {code:?}");
        }
    }
}

#[test]
fn a_guarded_attribute_hides_no_other_error() {
    // CMS-023 is judged last: an untrusted signer, and an untrusted TSA,
    // keep their own error.
    let store = TrustStore::default();
    let options = VerifyOptions::trusted_with_revocation(
        &store,
        NOW,
        crate::verify::RevocationPolicy::Disabled,
    );
    let wrong = || {
        attr(
            ALGORITHM_PROTECT,
            algorithm_protection(seq(&[oid(SHA384)]), 0xa1, &oid(ECDSA_SHA256)),
        )
    };
    for (refused, good) in [
        (signed_pe(vec![wrong()], vec![]), signed_pe(vec![], vec![])),
        (
            rfc3161_pe_signed(cms::TST_INFO, vec![wrong()]),
            rfc3161_pe_signed(cms::TST_INFO, vec![]),
        ),
        // TSA-011 is judged there too.
        (
            rfc3161_pe_token(vec![], token_without_a_signing_certificate),
            rfc3161_pe_signed(cms::TST_INFO, vec![]),
        ),
        (
            rdp_unsigned(false, vec![wrong()]),
            rdp_unsigned(false, vec![]),
        ),
    ] {
        let error = |file: &[u8]| {
            let rejection = crate::verify::verify(file, &options).unwrap_err();
            let error = rejection.error();
            (error.code, error.stage, error.message.clone())
        };
        assert_eq!(error(&refused), error(&good));
    }
}

/// CMS-023 is judged before a CRL source is asked (CRL-011), so a refused file
/// no longer closes a source that keeps its state from file to file, as a hanging
/// DNS lookup closes a reused built-in one (CRL-039), and a later file can pass.
#[cfg(feature = "retrieval")]
#[test]
fn a_guarded_attribute_leaves_the_crl_source_open_for_a_later_file() {
    use crate::domain::ErrorCode;
    use crate::retrieval::*;
    #[derive(Default)]
    struct Closes {
        hangs: bool,
        closed: bool,
    }
    impl CrlSource for Closes {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.closed |= self.hangs;
            if self.closed {
                return Err(CrlSourceError::new(CrlSourceErrorKind::Abort, "closed"));
            }
            Ok(CrlResponse::new().with_crl(SourcedCrl::new(crl(false, false))))
        }
    }
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let value = || attr(ALGORITHM_PROTECT, seq(&[]));
    for policy in [
        crate::verify::SignaturePolicy::All,
        crate::verify::SignaturePolicy::Any,
    ] {
        let options = VerifyOptions {
            signatures: policy,
            ..VerifyOptions::trusted(&store, NOW)
        };
        for (good, refused, code) in [
            (
                signed_pe(vec![], vec![]),
                signed_pe(vec![], vec![value()]),
                ErrorCode::InvalidSignature,
            ),
            (
                rfc3161_pe_signed(cms::TST_INFO, vec![]),
                rfc3161_pe_signed(cms::TST_INFO, vec![value(), value()]),
                ErrorCode::InvalidTimestamp,
            ),
            // TSA-011.
            (
                rfc3161_pe_signed(cms::TST_INFO, vec![]),
                rfc3161_pe_token(vec![], token_without_a_signing_certificate),
                ErrorCode::InvalidTimestamp,
            ),
            (
                rdp_unsigned(false, vec![]),
                rdp_unsigned(false, vec![value(), value()]),
                ErrorCode::InvalidSignature,
            ),
        ] {
            // The codes of a file whose lookup hangs and of the file after it.
            let run = |first: &[u8]| {
                let mut source = Closes {
                    hangs: true,
                    ..Closes::default()
                };
                let mut verify = |file: &[u8], hangs| {
                    source.hangs = hangs;
                    verify_with_crl_source(file, None, &options, &mut source)
                        .map(|_| ())
                        .map_err(|error| error.error().code)
                };
                (
                    verify(first, true),
                    verify(&signed_pe(vec![], vec![]), false),
                )
            };
            let aborted = Err(ErrorCode::CrlFetchAborted);
            assert_eq!(run(&good), (aborted, aborted), "{policy:?}");
            assert_eq!(run(&refused), (Err(code), Ok(())), "{policy:?}");
        }
    }
}

/// The values CMS-020's fixtures put among signed attributes.
struct SignedSetValues {
    /// A nested signature that would verify.
    nested: Vec<u8>,
    /// A nested signature whose messageDigest is not of its content, so a
    /// reader that took it for a nested signature would fail it.
    failing_nested: Vec<u8>,
    /// A token that timestamps another signature, so a reader that took it for
    /// a timestamp would fail its imprint.
    token: Vec<u8>,
}

fn signed_set_values() -> SignedSetValues {
    let id = identity();
    let content = image_content(&base_pe(true), true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let nested = |digested: &[u8]| {
        let inner = signer_info(id, digested, Some(cms::INDIRECT), vec![], vec![]);
        signed_data(id, content.clone(), cms::INDIRECT, inner)
    };
    SignedSetValues {
        nested: nested(body),
        failing_nested: nested(b"other"),
        token: rfc3161_token(b"another signature", cms::TST_INFO, vec![], vec![]),
    }
}

/// The nested-signature attribute and both RFC 3161 timestamp attributes.
fn every_unsigned_only_attribute(values: &SignedSetValues) -> Vec<Vec<u8>> {
    vec![
        attr(cms::NESTED, values.failing_nested.clone()),
        attr(cms::RFC3161, values.token.clone()),
        attr(cms::CMS_TIMESTAMP, values.token.clone()),
    ]
}

/// CMS-020: rssig reads a nested-signature or timestamp attribute only among
/// the unsigned attributes. Each fixture is correctly signed, and but for the
/// attributes among its signed ones, and the unknown unsigned attribute of the
/// files named `-unsigned`, is `good-pe64.exe`, `good-rfc3161.exe`,
/// `good-countersignature.exe` or `good-rdp-attributes.rdp`. The
/// `bad-cms-signed-nested-beside-failure` files also fail on their own
/// (messageDigest), so only a nested signature could pass them under `any`.
fn signed_set_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let values = signed_set_values();
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    // An attribute rssig does not know. A reader of the unsigned attributes
    // takes another path for a signer that has none, so the readers of a
    // nested signature are given a signer of each shape.
    let unknown = || vec![attr(UNKNOWN, tlv(2, &[1]))];
    let failing = |unsigned: Vec<Vec<u8>>| {
        let si = signer_info(
            id,
            b"other",
            Some(cms::INDIRECT),
            vec![attr(cms::NESTED, values.nested.clone())],
            unsigned,
        );
        let data = signed_data(id, content.clone(), cms::INDIRECT, si);
        attach(base.clone(), &data, true)
    };
    let signed_nested = |unsigned: Vec<Vec<u8>>| {
        // Two of them: CMS-009 limits only the unsigned attribute to one.
        signed_pe(
            vec![
                attr(cms::NESTED, values.failing_nested.clone()),
                attr(cms::NESTED, values.nested.clone()),
            ],
            unsigned,
        )
    };
    let mut countersigned = every_unsigned_only_attribute(&values);
    countersigned.push(attr(SIGNING_TIME, utc_time(NOW)));
    vec![
        ("good-cms-signed-nested.exe", signed_nested(vec![])),
        (
            "good-cms-signed-nested-beside-unsigned.exe",
            signed_nested(unknown()),
        ),
        ("bad-cms-signed-nested-beside-failure.exe", failing(vec![])),
        (
            "bad-cms-signed-nested-beside-failure-and-unsigned.exe",
            failing(unknown()),
        ),
        (
            "good-cms-signed-timestamps.exe",
            signed_pe(
                vec![
                    attr(cms::RFC3161, values.token.clone()),
                    attr(cms::RFC3161, values.token.clone()),
                    attr(cms::CMS_TIMESTAMP, values.token.clone()),
                    attr(cms::CMS_TIMESTAMP, values.token.clone()),
                ],
                vec![],
            ),
        ),
        (
            "good-rfc3161-signed-timestamp.exe",
            rfc3161_pe_with_parent(
                vec![attr(cms::RFC3161, values.token.clone())],
                cms::TST_INFO,
                vec![],
                vec![],
            ),
        ),
        (
            "good-countersignature-signed-attributes.exe",
            countersigned_pe_signed(countersigned),
        ),
        (
            "good-rfc3161-token-signed-attributes.exe",
            rfc3161_pe_signed(cms::TST_INFO, every_unsigned_only_attribute(&values)),
        ),
        (
            "good-rdp-attributes-signed-nested.rdp",
            rdp_signed(
                vec![attr(cms::NESTED, values.failing_nested.clone())],
                vec![],
            ),
        ),
        (
            "good-rdp-attributes-signed-nested-beside-unsigned.rdp",
            rdp_signed(
                vec![attr(cms::NESTED, values.failing_nested.clone())],
                unknown(),
            ),
        ),
    ]
}

/// `good-rdp-attributes.rdp` whose signer also carries the given signed
/// attributes, signed over them, and the given unsigned ones.
fn rdp_signed(extra: Vec<Vec<u8>>, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    use super::rdp_fixtures::{ec_signer, envelope, fields, frame};
    let id = identity();
    let mut parts = fields(&ec_signer(&id.cert, true));
    let mut attrs: Vec<Vec<u8>> = der::one(&parts[3], 0xa0)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|a| a.full.to_vec())
        .chain(extra)
        .collect();
    attrs.sort();
    let attrs = attrs.concat();
    let signature: Signature = id.key.sign(&tlv(0x31, &attrs));
    parts[3] = tlv(0xa0, &attrs);
    parts[5] = tlv(4, signature.to_der().as_bytes());
    if !unsigned.is_empty() {
        parts.push(tlv(0xa1, &unsigned.concat()));
    }
    frame(&envelope(&id.cert, crypto::Hash::Sha256, &seq(&parts), &[])).into_bytes()
}

pub(super) fn write_signed_set(out: &mut Generated) {
    for (name, bytes) in signed_set_fixtures() {
        out.put(name, bytes);
    }
}

#[test]
fn signed_set_fixtures_differ_only_by_the_signed_attributes() {
    // The pairing the CMS-020 cases rest on: without the added attributes the
    // builders make exactly the committed good fixtures, and every committed
    // fixture of this generator is what its builder makes.
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    assert_eq!(signed_pe(vec![], vec![]), committed("good-pe64.exe"));
    assert_eq!(
        rfc3161_pe_with_parent(vec![], cms::TST_INFO, vec![], vec![]),
        committed("good-rfc3161.exe")
    );
    assert_eq!(
        countersigned_pe_signed(vec![attr(SIGNING_TIME, utc_time(NOW))]),
        committed("good-countersignature.exe")
    );
    assert_eq!(
        rdp_signed(vec![], vec![]),
        committed("good-rdp-attributes.rdp")
    );
    for (name, bytes) in signed_set_fixtures() {
        assert!(
            bytes == committed(name),
            "{name} is not what its builder makes"
        );
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_signed_set_fixtures() {
    regenerate("cms_audit::write_signed_set");
}

/// A PE whose publisher signature carries a legacy (PKCS#9) countersignature
/// with the given extra signed attributes beside signingTime and
/// messageDigest. It is `good-countersignature.exe` but for those attributes,
/// and the countersignature is correctly signed over them.
fn countersigned_pe(extra: Vec<Vec<u8>>) -> Vec<u8> {
    let mut signed = extra;
    signed.push(attr(SIGNING_TIME, utc_time(NOW)));
    countersigned_pe_signed(signed)
}

/// `countersigned_pe` with exactly the given signed attributes, signingTime
/// included or not, and messageDigest added.
fn countersigned_pe_signed(signed: Vec<Vec<u8>>) -> Vec<u8> {
    countersigned_pe_attributes(signed, vec![])
}

/// `countersigned_pe_signed` whose countersignature also carries the given
/// unsigned attributes.
fn countersigned_pe_attributes(signed: Vec<Vec<u8>>, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    countersigned_pe_signer(|tsa, parent| signer_info(tsa, parent, None, signed, unsigned))
}

/// A PE whose publisher signature carries a PKCS#9 countersignature whose
/// SignerInfo `signer` makes of the TSA and the publisher's signature value.
fn countersigned_pe_signer(signer: impl FnOnce(&Identity, &[u8]) -> Vec<u8>) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&si, 0x30).unwrap().children().unwrap()[5].body;
    let counter = attr(cms::COUNTERSIGN, signer(&tsa, parent));
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![counter]);
    attach(
        base,
        &signed_data_extra(
            id,
            content,
            cms::INDIRECT,
            si,
            vec![tsa.cert.to_der().unwrap()],
        ),
        true,
    )
}

/// A PE whose publisher signature carries an RFC 3161 token whose signer
/// names the given contentType; it is `good-rfc3161.exe` when that is TSTInfo.
fn rfc3161_pe(content_type: &[u8]) -> Vec<u8> {
    rfc3161_pe_signed(content_type, vec![])
}

/// `rfc3161_pe` whose token signer also carries the given signed attributes.
fn rfc3161_pe_signed(content_type: &[u8], extra: Vec<Vec<u8>>) -> Vec<u8> {
    rfc3161_pe_attributes(content_type, extra, vec![])
}

/// `rfc3161_pe_signed` whose token signer also carries the given unsigned
/// attributes.
fn rfc3161_pe_attributes(
    content_type: &[u8],
    extra: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    rfc3161_pe_with_parent(vec![], content_type, extra, unsigned)
}

/// `rfc3161_pe_attributes` whose token's SignerInfo `signer` makes of the TSA
/// and the TSTInfo.
fn rfc3161_pe_signer(signer: impl FnOnce(&Identity, &[u8]) -> Vec<u8>) -> Vec<u8> {
    rfc3161_pe_token(vec![], |signature| rfc3161_token_signer(signature, signer))
}

/// An RFC 3161 token that timestamps the signature `signature`, its signer
/// naming `content_type` and carrying the given extra signed and unsigned
/// attributes.
fn rfc3161_token(
    signature: &[u8],
    content_type: &[u8],
    extra: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    rfc3161_token_signer(signature, |tsa, info| {
        let signed = [extra, vec![signing_certificate_v2(&tsa.cert)]].concat();
        signer_info(tsa, info, Some(content_type), signed, unsigned)
    })
}

/// `rfc3161_token` whose SignerInfo `signer` makes of the TSA and the TSTInfo.
pub(super) fn rfc3161_token_signer(
    signature: &[u8],
    signer: impl FnOnce(&Identity, &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    token_holding(signature, vec![], signer)
}

/// A sound `rfc3161_token` that also holds the certificate `held`.
pub(super) fn rfc3161_token_beside(signature: &[u8], held: &[u8]) -> Vec<u8> {
    token_holding(signature, vec![held.to_vec()], |tsa, info| {
        let signed = vec![signing_certificate_v2(&tsa.cert)];
        signer_info(tsa, info, Some(cms::TST_INFO), signed, vec![])
    })
}

/// `rfc3161_token_signer` that also holds the certificates `held`.
fn token_holding(
    signature: &[u8],
    held: Vec<Vec<u8>>,
    signer: impl FnOnce(&Identity, &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let tsa = tsa_identity();
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[
            sha256_alg(),
            tlv(4, &crypto::Hash::Sha256.digest(signature)),
        ]),
        vec![2, 1, 1],
        tm(NOW).to_der().unwrap(),
    ]);
    let ts = signer(&tsa, &info);
    signed_data_extra(&tsa, tlv(4, &info), cms::TST_INFO, ts, held)
}

/// `rfc3161_pe_attributes` whose publisher signer also carries the given
/// signed attributes; the token timestamps the signature made over them.
fn rfc3161_pe_with_parent(
    parent_extra: Vec<Vec<u8>>,
    content_type: &[u8],
    extra: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    rfc3161_pe_token(parent_extra, |signature| {
        rfc3161_token(signature, content_type, extra, unsigned)
    })
}

/// A PE whose publisher signer carries the given extra signed attributes and
/// the RFC 3161 token `token` makes of its signature.
pub(super) fn rfc3161_pe_token(
    parent_extra: Vec<Vec<u8>>,
    token: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(cms::INDIRECT), parent_extra.clone(), vec![]);
    let parent = der::one(&si, 0x30).unwrap().children().unwrap()[5].body;
    let token = attr(cms::RFC3161, token(parent));
    let si = signer_info(id, body, Some(cms::INDIRECT), parent_extra, vec![token]);
    attach(
        base,
        &signed_data_extra(
            id,
            content,
            cms::INDIRECT,
            si,
            vec![tsa.cert.to_der().unwrap()],
        ),
        true,
    )
}

/// An RDP signature whose legacy (PKCS#9) countersignature carries the given
/// extra signed attributes; it is `good-rdp-countersignature.rdp` without them.
fn rdp_countersigned(extra: Vec<Vec<u8>>) -> Vec<u8> {
    use super::rdp_fixtures::{ec_signer, envelope, fields, frame};
    let id = identity();
    let tsa = tsa_identity();
    let si = ec_signer(&id.cert, false);
    let mut parts = fields(&si);
    let signature = der::one(parts.last().unwrap(), 4).unwrap().body;
    let mut signed = extra;
    signed.push(attr(SIGNING_TIME, utc_time(NOW)));
    let counter = attr(
        cms::COUNTERSIGN,
        signer_info(&tsa, signature, None, signed, vec![]),
    );
    parts.push(tlv(0xa1, &counter));
    let cms = envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &seq(&parts),
        &[tsa.cert.to_der().unwrap()],
    );
    frame(&cms).into_bytes()
}

/// CMS-006 and CMS-009 for a legacy countersignature's contentType: id-data
/// alone is allowed (Microsoft's legacy timestamps carry it); any other value,
/// a value that is not an OID, two values or two attributes fail. Each `.exe`
/// countersignature fixture is `good-countersignature.exe` but for the listed
/// signed attributes. The exception is the legacy Authenticode
/// countersignature's: an RFC 3161 token signer naming id-data (from
/// `good-rfc3161.exe`) and an RDP countersignature carrying it (from
/// `good-rdp-countersignature.rdp`) still fail.
fn countersignature_content_type_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let content_type = |value: Vec<u8>| attr(CONTENT_TYPE, value);
    vec![
        (
            "good-countersignature-content-type-data.exe",
            countersigned_pe(vec![content_type(oid(cms::DATA))]),
        ),
        (
            "bad-countersignature-content-type-signed-data.exe",
            countersigned_pe(vec![content_type(oid(cms::SIGNED_DATA))]),
        ),
        (
            "bad-countersignature-content-type-not-oid.exe",
            countersigned_pe(vec![content_type(tlv(4, cms::DATA))]),
        ),
        (
            "bad-countersignature-content-type-two-values.exe",
            countersigned_pe(vec![content_type(
                [oid(cms::DATA), oid(cms::DATA)].concat(),
            )]),
        ),
        (
            "bad-countersignature-content-type-repeated.exe",
            countersigned_pe(vec![
                content_type(oid(cms::DATA)),
                content_type(oid(cms::DATA)),
            ]),
        ),
        (
            "bad-rfc3161-token-content-type-data.exe",
            rfc3161_pe(cms::DATA),
        ),
        (
            "bad-rdp-countersignature-content-type-data.rdp",
            rdp_countersigned(vec![content_type(oid(cms::DATA))]),
        ),
    ]
}

pub(super) fn write_countersignature_content_type(out: &mut Generated) {
    for (name, bytes) in countersignature_content_type_fixtures() {
        out.put(name, bytes);
    }
}

/// TSA-010, TSA-005 and CMS-009 for a legacy countersignature's signingTime:
/// the countersignature must carry one signingTime (TSA-010) that is a Time
/// in the form RFC 5652 section 11.3 gives its year (TSA-005), once with one
/// value (CMS-009). Each fixture is `good-countersignature.exe` but for its
/// signed attributes, and
/// its countersignature is correctly signed over them, so the signature,
/// messageDigest and TSA certificate all verify and only signingTime differs.
/// Those after them are `good-pe64.exe`, `good-nested.exe`,
/// `good-rfc3161.exe` and `good-rdp-attributes.rdp` but for a signingTime of
/// the publisher, the nested signer, the token's signer and the RDP signer.
fn countersignature_signing_time_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let good = || utc_time(NOW);
    let unread = || attr(SIGNING_TIME, tlv(0x18, b"20270115080000.5Z"));
    let written =
        |tag: u8, text: &[u8]| countersigned_pe_signed(vec![attr(SIGNING_TIME, tlv(tag, text))]);
    vec![
        (
            "bad-countersignature-signing-time-missing.exe",
            countersigned_pe_signed(vec![]),
        ),
        (
            "bad-countersignature-signing-time-missing-content-type-data.exe",
            countersigned_pe_signed(vec![attr(CONTENT_TYPE, oid(cms::DATA))]),
        ),
        (
            "bad-countersignature-signing-time-not-time.exe",
            countersigned_pe_signed(vec![attr(SIGNING_TIME, tlv(4, b"260101000000Z"))]),
        ),
        ("bad-countersignature-signing-time-two-values.exe", {
            // A SET OF in DER order, so only the count is wrong (CMS-008
            // would reject the order first).
            let mut values = [good(), utc_time(NOW - 1)];
            values.sort();
            countersigned_pe_signed(vec![attr(SIGNING_TIME, values.concat())])
        }),
        (
            "bad-countersignature-signing-time-repeated.exe",
            countersigned_pe_signed(vec![
                attr(SIGNING_TIME, good()),
                attr(SIGNING_TIME, utc_time(NOW - 1)),
            ]),
        ),
        // The time of `good-countersignature.exe`, with a four-digit year.
        (
            "bad-countersignature-signing-time-generalizedtime.exe",
            written(0x18, b"20270115080000Z"),
        ),
        // The last second a UTCTime writes and the first it does not. The TSA
        // certificate is not valid then, so only integrity-only verification
        // reaches a verdict on the encoding alone.
        (
            "good-countersignature-signing-time-2049-utctime.exe",
            written(0x17, b"491231235959Z"),
        ),
        (
            "bad-countersignature-signing-time-2049-generalizedtime.exe",
            written(0x18, b"20491231235959Z"),
        ),
        (
            "good-countersignature-signing-time-2050-generalizedtime.exe",
            written(0x18, b"20500101000000Z"),
        ),
        (
            "bad-countersignature-signing-time-2050-fraction.exe",
            written(0x18, b"20500101000000.5Z"),
        ),
        // The same encodings in the signingTime of another signer, which
        // rssig does not read.
        (
            "good-cms-signing-time-generalizedtime-fraction.exe",
            signed_pe(vec![unread()], vec![]),
        ),
        (
            "good-rfc3161-token-signing-time-generalizedtime-fraction.exe",
            rfc3161_pe_signed(cms::TST_INFO, vec![unread()]),
        ),
        // Two values, in DER order, in the signingTime of each other signer
        // (CMS-022).
        (
            "bad-cms-signing-time-two-values.exe",
            signed_pe(vec![two_signing_times()], vec![]),
        ),
        (
            "bad-cms-nested-signing-time-two-values.exe",
            signed_pe(vec![], vec![nested_signature(vec![two_signing_times()])]),
        ),
        (
            "bad-rfc3161-token-signing-time-two-values.exe",
            rfc3161_pe_signed(cms::TST_INFO, vec![two_signing_times()]),
        ),
        (
            "bad-rdp-signing-time-two-values.rdp",
            rdp_signed(vec![two_signing_times()], vec![]),
        ),
    ]
}

/// One signingTime attribute with two values, a SET OF in DER order.
fn two_signing_times() -> Vec<u8> {
    let mut values = [utc_time(NOW), utc_time(NOW - 1)];
    values.sort();
    attr(SIGNING_TIME, values.concat())
}

/// The nested signature of `good-nested.exe` whose signer also carries the
/// given signed attributes.
fn nested_signature(extra: Vec<Vec<u8>>) -> Vec<u8> {
    let id = identity();
    let content = image_content(&base_pe(true), true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let inner = signer_info(id, body, Some(cms::INDIRECT), extra, vec![]);
    attr(
        cms::NESTED,
        signed_data(id, content.clone(), cms::INDIRECT, inner),
    )
}

pub(super) fn write_countersignature_signing_time(out: &mut Generated) {
    for (name, bytes) in countersignature_signing_time_fixtures() {
        out.put(name, bytes);
    }
}

#[test]
fn countersignature_content_type_fixtures_differ_only_by_the_attribute() {
    // The pairing the cases rest on: without the extra attributes the
    // builders make exactly the committed good-countersignature.exe,
    // good-rfc3161.exe and good-rdp-countersignature.rdp, and every committed
    // fixture of this generator is what its builder makes, so each differs
    // from them only by its contentType.
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    assert_eq!(
        countersigned_pe(vec![]),
        committed("good-countersignature.exe")
    );
    assert_eq!(rfc3161_pe(cms::TST_INFO), committed("good-rfc3161.exe"));
    assert_eq!(
        rdp_countersigned(vec![]),
        committed("good-rdp-countersignature.rdp")
    );
    for (name, bytes) in countersignature_content_type_fixtures() {
        assert!(
            bytes == committed(name),
            "{name} is not what its builder makes"
        );
    }
}

#[test]
fn countersignature_signing_time_fixtures_differ_only_by_the_attribute() {
    // The pairing the TSA-010, TSA-005, CMS-009 and CMS-022 cases rest on: every committed
    // fixture of this generator is what its builder makes, and giving the
    // missing-signingTime fixtures the one signingTime the good ones carry
    // makes exactly the committed good fixture, so each differs from it only
    // by that attribute and fails for it alone.
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let time = || attr(SIGNING_TIME, utc_time(NOW));
    assert_eq!(
        countersigned_pe_signed(vec![time()]),
        committed("good-countersignature.exe")
    );
    assert_eq!(
        countersigned_pe_signed(vec![attr(CONTENT_TYPE, oid(cms::DATA)), time()]),
        committed("good-countersignature-content-type-data.exe")
    );
    assert_eq!(signed_pe(vec![], vec![]), committed("good-pe64.exe"));
    assert_eq!(
        signed_pe(vec![], vec![nested_signature(vec![])]),
        committed("good-nested.exe")
    );
    assert_eq!(rfc3161_pe(cms::TST_INFO), committed("good-rfc3161.exe"));
    assert_eq!(
        rdp_signed(vec![], vec![]),
        committed("good-rdp-attributes.rdp")
    );
    for (name, bytes) in countersignature_signing_time_fixtures() {
        assert!(
            bytes == committed(name),
            "{name} is not what its builder makes"
        );
    }
}

#[test]
fn only_the_legacy_timestamp_path_verifies_a_countersigner() {
    // CMS-006's id-data exception is `Expected::Countersignature { id_data:
    // true }`: it must be built only in `verify_countersigner`, whose only
    // production caller is the PKCS#9 countersignature path, which Authenticode
    // reaches with `authenticode` true and RDP with it false. Code after
    // `mod tests {` and the files under src/tests are not production.
    let mut built = Vec::new();
    let mut callers = Vec::new();
    let mut timestamps = Vec::new();
    for (path, text) in generated_fixtures::rust_sources() {
        if !path.starts_with("src/") || path.starts_with("src/tests") {
            continue;
        }
        let production = text.split("\nmod tests {").next().unwrap();
        for (at, _) in production.match_indices("Expected::Countersignature {") {
            let after = &production[at..];
            if !after
                .split('}')
                .nth(1)
                .unwrap()
                .trim_start()
                .starts_with("=>")
            {
                let function = production[..at].rsplit("fn ").next().unwrap();
                built.push(format!("{path}:{}", function.split('<').next().unwrap()));
            }
        }
        if production.contains("verify_countersigner(") {
            callers.push(path.clone());
        }
        for (at, _) in production.match_indices("verify_timestamp(") {
            if production[..at].ends_with("fn ") {
                continue;
            }
            let call = &production[at..];
            let args = &call[..call.find(')').unwrap()];
            timestamps.push(format!("{path}:{}", args.rsplit(", ").next().unwrap()));
        }
    }
    assert_eq!(built, ["src/cms.rs:verify_countersigner"]);
    assert_eq!(callers, ["src/verify/timestamp.rs"]);
    assert_eq!(
        timestamps,
        ["src/rdp.rs:false", "src/verify/authenticode.rs:true"]
    );
}

#[test]
fn only_a_countersignature_may_carry_content_type_id_data() {
    // CMS-006's exception is the Authenticode countersignature's alone:
    // verify_countersigner accepts contentType id-data only when
    // `allow_id_data` is true, and an RFC 3161 token whose signer names id-data
    // instead of TSTInfo still fails.
    let id = identity();
    let counter = |extra: Vec<Vec<u8>>| signer_info(id, b"parent", None, extra, vec![]);
    let verify = |si: &[u8], allow_id_data: bool| {
        cms::verify_countersigner(
            core::slice::from_ref(&report::DecodedCertificate::from_certificate(
                id.cert.clone(),
            )),
            der::one(si, 0x30).unwrap(),
            b"parent",
            false,
            allow_id_data,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    let data = counter(vec![attr(CONTENT_TYPE, oid(cms::DATA))]);
    for (allow_id_data, message) in [
        (true, "countersignature contentType must be id-data"),
        (false, "countersignature must omit contentType"),
    ] {
        assert_eq!(verify(&counter(vec![]), allow_id_data), Ok(()));
        for value in [oid(cms::TST_INFO), oid(cms::INDIRECT), tlv(4, cms::DATA)] {
            assert_eq!(
                verify(&counter(vec![attr(CONTENT_TYPE, value)]), allow_id_data),
                Err(message.into())
            );
        }
        // Only an Authenticode countersignature may carry id-data; an RDP one
        // may not.
        let expected = if allow_id_data {
            Ok(())
        } else {
            Err(message.into())
        };
        assert_eq!(verify(&data, allow_id_data), expected);
    }
    let info = b"\x30\x00";
    let token = |content_type: &[u8]| {
        let signed = vec![signing_certificate_v2(&id.cert)];
        let si = signer_info(id, info, Some(content_type), signed, vec![]);
        signed_data(id, tlv(4, info), cms::TST_INFO, si)
    };
    for (content_type, ok) in [(cms::TST_INFO, true), (cms::DATA, false)] {
        let bytes = token(content_type);
        let sd = cms::SignedData::parse_timestamp_token(&bytes).unwrap();
        let result = sd.verify(sd.signers[0], false).map(|_| ());
        assert_eq!(result.is_ok(), ok, "{result:?}");
        if !ok {
            assert_eq!(
                result.unwrap_err().to_string(),
                "signed contentType mismatch"
            );
        }
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_countersignature_content_type_fixtures() {
    regenerate("cms_audit::write_countersignature_content_type");
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_countersignature_signing_time_fixtures() {
    regenerate("cms_audit::write_countersignature_signing_time");
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_cms_attribute_multiplicity_fixtures() {
    regenerate("cms_audit::write_attribute_multiplicity");
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_cms_structure_fixtures() {
    regenerate("cms_audit::write");
}

/// `signer`, a SignerInfo whose signed attributes are in DER order, with them
/// put in another by `order`: signed again as written with `key`, or, without
/// one, with the signature it had over the sorted list.
fn reordered(signer: &[u8], order: fn(&mut [&[u8]]), key: Option<&SigningKey>) -> Vec<u8> {
    let parts = der::one(signer, 0x30).unwrap().children().unwrap();
    let mut attrs: Vec<&[u8]> = parts[3]
        .children()
        .unwrap()
        .iter()
        .map(|a| a.full)
        .collect();
    assert!(attrs.windows(2).all(|pair| pair[0] < pair[1]));
    order(&mut attrs);
    assert!(!attrs.is_sorted());
    let attrs = attrs.concat();
    let mut parts: Vec<Vec<u8>> = parts.iter().map(|part| part.full.to_vec()).collect();
    parts[3] = tlv(0xa0, &attrs);
    if let Some(key) = key {
        let signature: Signature = key.sign(&tlv(0x31, &attrs));
        parts[5] = tlv(4, signature.to_der().as_bytes());
    }
    seq(&parts)
}

/// A PE whose publisher SignerInfo is `change` of the one `good-pe64.exe` has.
fn pe_signer(change: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let id = identity();
    signature_policy::pe_signed_by(&|content| {
        let body = der::one(content, 0x30).unwrap().body;
        let signer = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
        signed_data(id, content.to_vec(), cms::INDIRECT, change(&signer))
    })
}

/// `good-rdp-attributes.rdp` whose SignerInfo is `change` of its own.
fn rdp_signer(change: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    use super::rdp_fixtures::{ec_signer, envelope, frame};
    let id = identity();
    let signer = change(&ec_signer(&id.cert, true));
    frame(&envelope(&id.cert, crypto::Hash::Sha256, &signer, &[])).into_bytes()
}

/// `signer` without its signed attribute `oid`, signed again with `key`.
fn without(signer: &[u8], oid: &[u8], key: &SigningKey) -> Vec<u8> {
    let nodes = der::one(signer, 0x30).unwrap().children().unwrap();
    let attrs = nodes[3].children().unwrap();
    let kept: Vec<&[u8]> = attrs
        .iter()
        .filter(|a| !der::oid(a.children().unwrap()[0], oid))
        .map(|a| a.full)
        .collect();
    assert_eq!(kept.len() + 1, attrs.len());
    let kept = kept.concat();
    let signature: Signature = key.sign(&tlv(0x31, &kept));
    let mut parts: Vec<Vec<u8>> = nodes.iter().map(|n| n.full.to_vec()).collect();
    parts[3] = tlv(0xa0, &kept);
    parts[5] = tlv(4, signature.to_der().as_bytes());
    seq(&parts)
}

/// CMS-006 and CMS-005: signed attributes hold a contentType and a
/// messageDigest (RFC 5652 section 5.3). Each signer is one that verifies but
/// for the attribute left out, and its signature is over what is left.
#[test]
fn signed_attributes_without_content_type_or_message_digest_are_refused() {
    use crate::domain::{ErrorCode, Stage};
    let id = identity();
    for (oid, message) in [
        (CONTENT_TYPE, "signed contentType mismatch"),
        (MESSAGE_DIGEST, "missing signed messageDigest"),
    ] {
        let publisher = |oid: Option<&[u8]>| {
            pe_signer(|signer| match oid {
                Some(oid) => without(signer, oid, &id.key),
                None => signer.to_vec(),
            })
        };
        let token = |oid: Option<&[u8]>| {
            rfc3161_pe_signer(|tsa, info| {
                let signer = token_signer_info(tsa, info, vec![], vec![]);
                match oid {
                    Some(oid) => without(&signer, oid, &tsa.key),
                    None => signer,
                }
            })
        };
        let rdp = |oid: Option<&[u8]>| {
            rdp_signer(|signer| match oid {
                Some(oid) => without(signer, oid, &id.key),
                None => signer.to_vec(),
            })
        };
        let options = opts(None, false);
        let pe = |bytes: Vec<u8>| crate::verify::verify_pe(&bytes, &options).map(|_| ());
        let settings = |bytes: Vec<u8>| crate::verify::verify_rdp(&bytes, &options).map(|_| ());
        for (whole, cut, code, stage) in [
            (
                pe(publisher(None)),
                pe(publisher(Some(oid))),
                ErrorCode::InvalidSignature,
                Stage::Cms,
            ),
            (
                pe(token(None)),
                pe(token(Some(oid))),
                ErrorCode::InvalidTimestamp,
                Stage::Timestamp,
            ),
            (
                settings(rdp(None)),
                settings(rdp(Some(oid))),
                ErrorCode::InvalidSignature,
                Stage::Cms,
            ),
        ] {
            whole.unwrap();
            let rejection = cut.unwrap_err();
            let error = rejection.error();
            assert_eq!((error.code, error.stage), (code, stage), "{error:?}");
            assert!(error.message.ends_with(message), "{error:?}");
        }
    }
}

/// How a CMS-008 fixture's signed list is made of the sorted one: reversed
/// or, for the file each is paired with, unchanged.
type Change = fn(&[u8], &SigningKey) -> Vec<u8>;
const UNCHANGED: Change = |signer, _| signer.to_vec();
const AS_WRITTEN: Change = |signer, key| reordered(signer, |list| list.reverse(), Some(key));
const AFTER_SIGNING: Change = |signer, _| reordered(signer, |list| list.reverse(), None);

fn publisher_order(change: Change) -> Vec<u8> {
    pe_signer(|signer| change(signer, &identity().key))
}
fn token_order(change: Change) -> Vec<u8> {
    rfc3161_pe_signer(|tsa, info| {
        let signer = token_signer_info(tsa, info, vec![], vec![]);
        change(&signer, &tsa.key)
    })
}
fn countersigner_order(change: Change) -> Vec<u8> {
    countersigned_pe_signer(|tsa, parent| {
        let time = attr(SIGNING_TIME, utc_time(NOW));
        change(
            &signer_info(tsa, parent, None, vec![time], vec![]),
            &tsa.key,
        )
    })
}
fn rdp_order(change: Change) -> Vec<u8> {
    rdp_signer(|signer| change(signer, &identity().key))
}

/// CMS-008: the order of the signed list. Each fixture's name, its builder,
/// what is done to the sorted list, and the committed file the builder makes
/// of the list unchanged.
type OrderFixture = (&'static str, fn(Change) -> Vec<u8>, Change, &'static str);
const ORDER_FIXTURES: [OrderFixture; 8] = [
    (
        "good-cms-attribute-order.exe",
        publisher_order,
        AS_WRITTEN,
        "good-pe64.exe",
    ),
    (
        "bad-cms-attribute-order-changed.exe",
        publisher_order,
        AFTER_SIGNING,
        "good-pe64.exe",
    ),
    (
        "good-rfc3161-token-attribute-order.exe",
        token_order,
        AS_WRITTEN,
        "good-rfc3161.exe",
    ),
    (
        "bad-rfc3161-token-attribute-order-changed.exe",
        token_order,
        AFTER_SIGNING,
        "good-rfc3161.exe",
    ),
    (
        "good-countersignature-attribute-order.exe",
        countersigner_order,
        AS_WRITTEN,
        "good-countersignature.exe",
    ),
    (
        "bad-countersignature-attribute-order-changed.exe",
        countersigner_order,
        AFTER_SIGNING,
        "good-countersignature.exe",
    ),
    (
        "good-rdp-attribute-order.rdp",
        rdp_order,
        AS_WRITTEN,
        "good-rdp-attributes.rdp",
    ),
    (
        "bad-rdp-attribute-order-changed.rdp",
        rdp_order,
        AFTER_SIGNING,
        "good-rdp-attributes.rdp",
    ),
];

pub(super) fn write_attribute_order(out: &mut Generated) {
    for (name, build, change, _) in ORDER_FIXTURES {
        out.put(name, build(change));
    }
}

/// The pairing the CMS-008 cases rest on.
#[test]
fn attribute_order_fixtures_differ_only_by_the_order_of_the_list() {
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    for (name, build, change, sorted) in ORDER_FIXTURES {
        assert!(build(UNCHANGED) == committed(sorted), "{name}: {sorted}");
        assert!(build(change) == committed(name), "{name}");
    }
}

/// CMS-009 and CMS-019 hold in a list out of DER order (CMS-008), which can
/// put another attribute between two of one OID.
#[test]
fn a_list_out_of_order_hides_no_repeated_or_misplaced_attribute() {
    let id = identity();
    let verify = |extra: Vec<Vec<u8>>, order: fn(&mut [&[u8]])| {
        let bytes = signature_policy::pe_signed_by(&|content| {
            let body = der::one(content, 0x30).unwrap().body;
            let signer = signer_info(id, body, Some(cms::INDIRECT), extra.clone(), vec![]);
            let signer = reordered(&signer, order, Some(&id.key));
            signed_data(id, content.to_vec(), cms::INDIRECT, signer)
        });
        verify_pe(&bytes, &opts(None, false)).map(|_| ())
    };
    // The unknown attribute sorts first: contentType, messageDigest, unknown.
    verify(vec![attr(UNKNOWN, tlv(2, &[1]))], |list| {
        list.rotate_left(1)
    })
    .unwrap();
    for (extra, order, message) in [
        // The right contentType, messageDigest, the wrong contentType, which
        // DER order puts first: read past, it would leave a file that verifies.
        (
            attr(CONTENT_TYPE, oid(cms::DATA)),
            (|list| list.rotate_left(1)) as fn(&mut [&[u8]]),
            "duplicate CMS attribute",
        ),
        // The countersignature last, where DER order puts it first.
        (
            attr(cms::COUNTERSIGN, seq(&[])),
            |list| list.reverse(),
            "countersignature must be an unsigned attribute",
        ),
    ] {
        let error = verify(vec![extra], order).unwrap_err();
        assert!(format!("{error:#}").contains(message), "{error:#}");
    }
}

/// CMS-008: OpenSSL and Bouncy Castle sort an attribute's values again before
/// they check the signature, so they accept this file; rssig does not.
#[test]
fn values_put_out_of_order_after_signing_are_refused() {
    let mut bytes =
        std::fs::read(generated_fixtures::fixtures_dir().join("good-cms-structure.exe")).unwrap();
    verify_pe(&bytes, &opts(None, false)).unwrap();
    let values = tlv(0x31, &[2, 1, 1, 2, 1, 2]);
    let found: Vec<usize> = (0..bytes.len() - values.len())
        .filter(|&at| bytes[at..].starts_with(&values))
        .collect();
    let [at] = found[..] else {
        panic!("the values are not in the file once: {found:?}")
    };
    bytes[at..at + values.len()].copy_from_slice(&tlv(0x31, &[2, 1, 2, 2, 1, 1]));
    let error = verify_pe(&bytes, &opts(None, false))
        .unwrap_err()
        .into_error();
    assert_eq!(
        (error.code, error.stage),
        (
            crate::domain::ErrorCode::InvalidSignature,
            crate::domain::Stage::Cms
        )
    );
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_attribute_order_fixtures() {
    regenerate("cms_audit::write_attribute_order");
}

#[test]
fn cms_structure_fixtures_preserve_signature_math() {
    for name in [
        "good-cms-structure.exe",
        "bad-cms-signeddata-version.exe",
        "bad-cms-signer-version.exe",
        "bad-cms-value-order.exe",
        "bad-cms-ecdsa-parameters.exe",
    ] {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        let pe = pe::Pe::parse(&bytes).unwrap();
        let sd = crate::parse::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let si = der::one(sd.signer_infos()[0], 0x30)
            .unwrap()
            .children()
            .unwrap();
        let mut attrs = si[3].full.to_vec();
        attrs[0] = 0x31;
        crypto::verify_spki(
            &identity()
                .cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            cms::algorithm(si[2]).unwrap(),
            si[4].children().unwrap()[0].body,
            &attrs,
            si[5].body,
        )
        .unwrap();
    }
}

/// Checks that `signer`, a SignerInfo of `sd`, is correctly signed by `id`
/// over its signed attributes, and that its messageDigest is the digest of
/// `sd`'s content, so only a rule other than CMS-001 and CMS-005 can reject it.
fn assert_signer_math(sd: &crate::parse::SignedData<'_>, signer: &[u8], id: &Identity) {
    let si = der::one(signer, 0x30).unwrap().children().unwrap();
    let mut attrs = si[3].full.to_vec();
    attrs[0] = 0x31;
    crypto::verify_spki(
        &id.cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap(),
        cms::algorithm(si[2]).unwrap(),
        si[4].children().unwrap()[0].body,
        &attrs,
        si[5].body,
    )
    .unwrap();
    let content = der::take(&mut sd.content_der().unwrap()).unwrap().body;
    let digest = crypto::Hash::Sha256.digest(content);
    let set = si[3].children().unwrap();
    let md = set
        .iter()
        .map(|a| a.children().unwrap())
        .find(|a| der::oid(a[0], MESSAGE_DIGEST))
        .unwrap();
    assert_eq!(md[1].children().unwrap()[0].body, digest.as_slice());
}

#[test]
fn signed_attribute_placement_fixtures_preserve_signature_math() {
    // CMS-019 checks the signed set before messageDigest (CMS-005)
    // and the signature (CMS-001), so a fixture whose misplaced attribute is
    // signed would still fail for it if its signing were broken. Each such
    // signer must verify and digest its content correctly.
    let read = |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let bytes = read("bad-cms-signed-countersignature.exe");
    let pe = pe::Pe::parse(&bytes).unwrap();
    let sd = crate::parse::SignedData::parse(pe.certificate().unwrap()).unwrap();
    assert_signer_math(&sd, sd.signer_infos()[0], identity());

    let bytes = read("bad-rfc3161-token-signed-countersignature.exe");
    let pe = pe::Pe::parse(&bytes).unwrap();
    let sd = crate::parse::SignedData::parse(pe.certificate().unwrap()).unwrap();
    let si = der::one(sd.signer_infos()[0], 0x30)
        .unwrap()
        .children()
        .unwrap();
    let unsigned = si.last().unwrap().children().unwrap();
    let token = unsigned
        .iter()
        .map(|a| a.children().unwrap())
        .find(|a| der::oid(a[0], cms::RFC3161))
        .unwrap();
    let token = token[1].children().unwrap()[0].full;
    let token = crate::parse::SignedData::parse(token).unwrap();
    assert_signer_math(&token, token.signer_infos()[0], &tsa_identity());
}

#[test]
fn inspection_rejects_a_countersigner_with_two_signing_times() {
    // The parser keeps repeated attributes (CMS-009), so inspection must not pick
    // one signingTime silently.
    let id = identity();
    let time = |text: &[u8]| attr(SIGNING_TIME, tlv(0x17, text));
    let counter = signer_info(
        id,
        b"content",
        None,
        vec![time(b"260101000000Z"), time(b"260101000001Z")],
        vec![],
    );
    let content = image_content(&base_pe(true), true, None);
    let outer = signer_info(
        id,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![attr(cms::COUNTERSIGN, counter)],
    );
    let cms = signed_data(id, content, cms::INDIRECT, outer);
    assert!(crate::parse::SignedData::inspect(&cms, &mut Default::default()).is_err());
}

/// CMS-010: an RFC 3161 token holds exactly one SignerInfo, and an RDP file's
/// SignedData, which may hold several, at least one.
#[test]
fn a_token_holds_one_signer_and_an_rdp_file_at_least_one() {
    use super::rdp_fixtures::{ec_signer, envelope, frame};
    use crate::domain::{ErrorCode, Stage};
    let id = identity();
    let options = opts(None, false);
    let token = |signers: usize| {
        let file = rfc3161_pe_signer(|tsa, info| {
            token_signer_info(tsa, info, vec![], vec![]).repeat(signers)
        });
        crate::verify::verify_pe(&file, &options).map(|_| ())
    };
    let rdp = |signers: usize| {
        let signers = ec_signer(&id.cert, true).repeat(signers);
        let file = frame(&envelope(&id.cert, crypto::Hash::Sha256, &signers, &[]));
        crate::verify::verify_rdp(file.as_bytes(), &options).map(|_| ())
    };
    token(1).unwrap();
    rdp(1).unwrap();
    rdp(2).unwrap();
    for (error, expected) in [
        (token(0), (ErrorCode::InvalidTimestamp, Stage::Timestamp)),
        (token(2), (ErrorCode::InvalidTimestamp, Stage::Timestamp)),
        (rdp(0), (ErrorCode::MalformedCms, Stage::Cms)),
    ] {
        let rejection = error.unwrap_err();
        let error = rejection.error();
        assert_eq!((error.code, error.stage), expected, "{error:?}");
    }
}

/// CMS-009: an attribute with an empty value set in a timestamp's signer
/// fails as the timestamp does.
#[test]
fn an_empty_attribute_of_a_timestamp_signer_fails_the_timestamp() {
    use crate::domain::{ErrorCode, Stage};
    let empty = || vec![seq(&[oid(&[42, 3, 4]), tlv(0x31, &[])])];
    for file in [
        rfc3161_pe_signer(|tsa, info| token_signer_info(tsa, info, empty(), vec![])),
        countersigned_pe_signer(|tsa, parent| signer_info(tsa, parent, None, empty(), vec![])),
    ] {
        let rejection = crate::verify::verify_pe(&file, &opts(None, false)).unwrap_err();
        let error = rejection.error();
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::InvalidTimestamp, Stage::Timestamp),
            "{error:?}"
        );
        assert!(error.message.ends_with("empty CMS attribute"), "{error:?}");
    }
}

/// CMS-009: the parser keeps a repeated OID and refuses an empty value set,
/// signed or unsigned.
/// CMS-010: a SignerInfo version of 1 with a padding octet is refused.
#[test]
fn cms_attribute_and_integer_boundaries() {
    let attribute = attr(&[42, 3, 4], tlv(2, &[1]));
    // The parser accepts a repeated OID; the verifier limits which ones (CMS-009).
    let repeated = tlv(0xa0, &[attribute.clone(), attribute].concat());
    assert_eq!(
        crate::parse::Attributes::parse(&repeated)
            .unwrap()
            .attributes()
            .len(),
        2
    );
    let empty = seq(&[oid(&[42, 3, 4]), tlv(0x31, &[])]);
    for set in [0xa0, 0xa1] {
        assert!(crate::parse::Attributes::parse(&tlv(set, &empty)).is_err());
    }
    let id = identity();
    let signer = signer_info(id, b"content", None, vec![], vec![]);
    let nodes = der::one(&signer, 0x30).unwrap().children().unwrap();
    let mut parts: Vec<_> = nodes.iter().map(|n| n.full.to_vec()).collect();
    parts[0] = tlv(2, &[0, 1]);
    assert!(
        cms::verify_countersigner(
            core::slice::from_ref(&report::DecodedCertificate::from_certificate(
                id.cert.clone()
            )),
            der::one(&seq(&parts), 0x30).unwrap(),
            b"content",
            false,
            true,
        )
        .is_err()
    );
    parts[0] = tlv(2, &[1]);
    parts.remove(3);
    assert!(
        cms::verify_countersigner(
            core::slice::from_ref(&report::DecodedCertificate::from_certificate(
                id.cert.clone()
            )),
            der::one(&seq(&parts), 0x30).unwrap(),
            b"content",
            false,
            true,
        )
        .is_err()
    );
}

/// Where `a_misplaced_attribute_sets_a_signature_aside_before_the_work_that_follows`
/// puts the misplaced attribute: none (main's verdict, as main ignored it),
/// among the primary's unsigned attributes, or among those of its RFC 3161
/// token's signer.
#[derive(Clone, Copy, PartialEq)]
enum Misplaced {
    Nowhere,
    Primary,
    TokenSigner,
}

/// A PE whose primary carries an RFC 3161 token and a valid nested
/// signature, with an unsigned contentType or signingTime where `misplaced`
/// says.
fn timestamped_primary_beside_a_nested_signature(misplaced: Misplaced) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let parent_signer = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&parent_signer, 0x30).unwrap().children().unwrap()[5].body;
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(parent))]),
        vec![2, 1, 1],
        tm(NOW).to_der().unwrap(),
    ]);
    let token_unsigned = if misplaced == Misplaced::TokenSigner {
        vec![attr(SIGNING_TIME, utc_time(NOW))]
    } else {
        vec![]
    };
    let ts = token_signer_info(&tsa, &info, vec![], token_unsigned);
    let token = attr(
        cms::RFC3161,
        signed_data(&tsa, tlv(4, &info), cms::TST_INFO, ts),
    );
    let inner = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let nested = attr(
        cms::NESTED,
        signed_data(id, content.clone(), cms::INDIRECT, inner),
    );
    let mut unsigned = vec![token, nested];
    if misplaced == Misplaced::Primary {
        unsigned.insert(0, attr(CONTENT_TYPE, oid(cms::INDIRECT)));
    }
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
    attach(
        base,
        &signed_data_extra(
            id,
            content,
            cms::INDIRECT,
            si,
            vec![tsa.cert.to_der().unwrap()],
        ),
        true,
    )
}

#[test]
fn a_misplaced_attribute_sets_a_signature_aside_before_the_work_that_follows() {
    // CMS-019, the owner's answer in PR #302 (2026-12-16, option A): under
    // `any` a signature rejected for a misplaced attribute is set aside
    // before the work that follows the check, as any signature that fails on
    // its own is: its timestamp takes no report and no path is searched for
    // it, which the same file without the misplaced attribute asks.
    use crate::domain::{ErrorCode, Stage, VerificationError};
    use crate::verify::budget::{Budget, Counter};
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let integrity = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let trusted = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::trusted_with_revocation(
            &store,
            NOW,
            crate::verify::RevocationPolicy::Disabled,
        )
    };
    let run = |misplaced, options: &VerifyOptions, budget: &Budget| {
        let file = timestamped_primary_beside_a_nested_signature(misplaced);
        crate::verify::verify_inner_budget(&file, options, crate::format::Format::Pe, budget)
    };
    let exhausted = |result: Result<_, _>| {
        let error = VerificationError::from_internal(
            result.unwrap_err(),
            ErrorCode::InvalidCertificate,
            Stage::Certificate,
        );
        error.code == ErrorCode::ResourceLimitExceeded
    };
    let set_aside = |result: anyhow::Result<crate::Verification>, code, detail: &str| {
        let report = result.unwrap();
        let outcomes = &report.signatures;
        assert_eq!(outcomes.len(), 2);
        let error = outcomes[0].result().unwrap_err();
        assert!(!outcomes[0].is_verified());
        assert_eq!(error.code, code);
        assert!(error.message.contains(detail), "{}", error.message);
        assert!(outcomes[1].is_verified());
        assert_eq!(outcomes[1].nested_depth(), 1);
    };
    // In the primary's own SignerInfo: set aside before its timestamp, so
    // two reports are enough (primary, token, nested).
    let reports = || Budget {
        signatures_and_timestamps: Counter::new("signatures_and_timestamps", 2),
        ..Budget::default()
    };
    assert!(exhausted(run(Misplaced::Nowhere, &integrity, &reports())));
    set_aside(
        run(Misplaced::Primary, &integrity, &reports()),
        ErrorCode::InvalidSignature,
        "contentType must be a signed attribute",
    );
    // In its timestamp's signer: set aside once the token's signer is read,
    // before the TSA's and its own certificate paths.
    let budget = Budget::default();
    let whole = run(Misplaced::Nowhere, &trusted, &budget).unwrap();
    assert!(whole.signatures.iter().all(crate::Signature::is_verified));
    assert_eq!(budget.tally.searches.get(), 3);
    let budget = Budget::default();
    set_aside(
        run(Misplaced::TokenSigner, &trusted, &budget),
        ErrorCode::InvalidTimestamp,
        "signingTime must be a signed attribute",
    );
    assert_eq!(budget.tally.searches.get(), 1);
}

/// A PE whose primary carries a legacy countersignature with the signingTime
/// value `time`, or none, and a valid nested signature.
fn countersigned_primary_beside_a_nested_signature(time: Option<Vec<u8>>) -> Vec<u8> {
    countersigned_by_beside_a_nested_signature(&tsa_identity(), time)
}

/// The same, countersigned by `tsa`.
fn countersigned_by_beside_a_nested_signature(tsa: &Identity, time: Option<Vec<u8>>) -> Vec<u8> {
    let time = time.map(|time| attr(SIGNING_TIME, time));
    primary_beside_a_nested_signature(tsa, vec![], |signature| {
        let counter = signer_info(tsa, signature, None, time.into_iter().collect(), vec![]);
        vec![attr(cms::COUNTERSIGN, counter)]
    })
}

/// A PE whose primary carries the given extra signed attributes, the
/// timestamp of `tsa` that `timestamp` makes of its signature, and a valid
/// nested signature.
pub(super) fn primary_beside_a_nested_signature(
    tsa: &Identity,
    extra: Vec<Vec<u8>>,
    timestamp: impl FnOnce(&[u8]) -> Vec<Vec<u8>>,
) -> Vec<u8> {
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let plain = signer_info(id, body, Some(cms::INDIRECT), extra.clone(), vec![]);
    let parent = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let mut unsigned = timestamp(parent);
    unsigned.push(nested_signature(vec![]));
    unsigned.sort();
    let si = signer_info(id, body, Some(cms::INDIRECT), extra, unsigned);
    attach(
        base,
        &signed_data_extra(
            id,
            content,
            cms::INDIRECT,
            si,
            vec![tsa.cert.to_der().unwrap()],
        ),
        true,
    )
}

#[test]
fn a_forbidden_signing_time_sets_a_signature_aside_before_its_paths() {
    // TSA-005: under `any` a signature whose countersignature writes its time
    // in a form RFC 5652 forbids is set aside before the TSA's and its own
    // certificate paths, as any signature that fails on its own is.
    use crate::domain::ErrorCode;
    use crate::verify::budget::Budget;
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::trusted_with_revocation(
            &store,
            NOW,
            crate::verify::RevocationPolicy::Disabled,
        )
    };
    let run = |time: Vec<u8>| {
        let file = countersigned_primary_beside_a_nested_signature(Some(time));
        let budget = Budget::default();
        let format = crate::format::Format::Pe;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
        (result.unwrap().signatures, budget.tally.searches.get())
    };
    let (outcomes, searches) = run(tm(NOW).to_der().unwrap());
    assert_eq!((outcomes.len(), searches), (2, 1));
    let error = outcomes[0].result().unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidTimestamp);
    assert!(outcomes[1].is_verified());
    // The same time written as a UTCTime: both signatures verify.
    let (outcomes, searches) = run(utc_time(NOW));
    assert_eq!((outcomes.len(), searches), (2, 3));
    assert!(outcomes.iter().all(crate::Signature::is_verified));
}

#[test]
fn a_second_signing_time_is_judged_after_the_signers_own_checks() {
    // CMS-022: a signer that also has a misplaced attribute keeps that error
    // (CMS-019, the last of its own checks), and one with two timestamps,
    // which its caller refuses (TSA-004), fails for the second value first.
    let error = |unsigned| {
        verify_pe(
            &signed_pe(vec![two_signing_times()], unsigned),
            &opts(None, false),
        )
        .unwrap_err()
    };
    let misplaced = error(vec![attr(SIGNING_TIME, utc_time(NOW))]);
    assert!(
        format!("{misplaced:#}").contains("signingTime must be a signed attribute"),
        "{misplaced:#}"
    );
    let counter = || attr(cms::COUNTERSIGN, seq(&[]));
    let one_time = signed_pe(vec![], vec![counter(), counter()]);
    let timestamps = verify_pe(&one_time, &opts(None, false)).unwrap_err();
    assert_eq!(
        timestamps.error().code,
        crate::domain::ErrorCode::InvalidTimestamp
    );
    let second_value = error(vec![counter(), counter()]);
    assert_eq!(
        second_value.error().code,
        crate::domain::ErrorCode::InvalidSignature
    );
    assert!(
        format!("{second_value:#}").contains("expected single CMS attribute value"),
        "{second_value:#}"
    );
}

#[test]
fn a_second_signing_time_sets_a_signature_aside_before_its_paths() {
    // CMS-022 for the publisher's signer and CMS-009 for its RFC 3161 token's:
    // under `any` a signature with two signingTime values in either is set
    // aside before the certificate paths that would follow.
    use crate::domain::ErrorCode;
    use crate::verify::budget::Budget;
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::trusted_with_revocation(
            &store,
            NOW,
            crate::verify::RevocationPolicy::Disabled,
        )
    };
    let tsa = tsa_identity();
    let run = |publisher: Vec<u8>, token: Vec<u8>| {
        let file = primary_beside_a_nested_signature(&tsa, vec![publisher], |signature| {
            let token = rfc3161_token(signature, cms::TST_INFO, vec![token], vec![]);
            vec![attr(cms::RFC3161, token)]
        });
        let budget = Budget::default();
        let format = crate::format::Format::Pe;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
        (result.unwrap().signatures, budget.tally.searches.get())
    };
    let one = || attr(SIGNING_TIME, utc_time(NOW));
    let (outcomes, searches) = run(one(), one());
    assert_eq!((outcomes.len(), searches), (2, 3));
    assert!(outcomes.iter().all(crate::Signature::is_verified));
    for (publisher, token, code) in [
        (two_signing_times(), one(), ErrorCode::InvalidSignature),
        (one(), two_signing_times(), ErrorCode::InvalidTimestamp),
    ] {
        let (outcomes, searches) = run(publisher, token);
        assert_eq!((outcomes.len(), searches), (2, 1), "{code:?}");
        assert_eq!(outcomes[0].result().unwrap_err().code, code);
        assert!(outcomes[1].is_verified(), "{code:?}");
    }
}

#[test]
fn a_damaged_tsa_root_sets_a_signature_aside_before_its_path() {
    // PATH-013: under `any` a signature whose timestamp's path ends at a root
    // with an extension that does not decode, or with such a copy beside it,
    // is set aside before its own certificate path, as any signature that
    // fails on its own is.
    use crate::domain::{ErrorCode, Stage, VerificationError};
    use crate::verify::budget::Budget;
    // A TSA under a root of its own, so the signer's root stays clean.
    let root_key = SigningKey::from_bytes((&[21u8; 32]).into()).unwrap();
    let mut clean = identity().root.clone();
    clean.tbs_certificate.subject = Name::from_str("CN=root of the tsa alone").unwrap();
    clean.tbs_certificate.issuer = clean.tbs_certificate.subject.clone();
    clean.tbs_certificate.subject_public_key_info =
        SubjectPublicKeyInfoOwned::from_key(*root_key.verifying_key()).unwrap();
    let mut tsa = tsa_identity();
    tsa.cert.tbs_certificate.issuer = clean.tbs_certificate.subject.clone();
    let signature: p256::ecdsa::Signature =
        root_key.sign(&tsa.cert.tbs_certificate.to_der().unwrap());
    tsa.cert.signature = ::der::asn1::BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    // A subjectKeyIdentifier that is a SEQUENCE.
    let mut damaged = clean.clone();
    damaged
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
        .unwrap()
        .extn_value = ::der::asn1::OctetString::new(&[0x30, 2, 5, 0][..]).unwrap();
    let file = countersigned_by_beside_a_nested_signature(&tsa, Some(utc_time(NOW)));
    let run = |tsa_roots: &[&Certificate], signatures, budget: &Budget| {
        let mut store = TrustStore::default();
        for root in [&identity().root].iter().chain(tsa_roots) {
            store.add_roots(&root.to_der().unwrap()).unwrap();
        }
        let options = VerifyOptions {
            signatures,
            ..VerifyOptions::trusted_with_revocation(
                &store,
                NOW,
                crate::verify::RevocationPolicy::Disabled,
            )
        };
        crate::verify::verify_inner_budget(&file, &options, crate::format::Format::Pe, budget)
            .map_err(|error| {
                VerificationError::from_internal(
                    error,
                    ErrorCode::InvalidCertificate,
                    Stage::Certificate,
                )
            })
    };
    use crate::verify::SignaturePolicy::{All, Any};
    for roots in [&[&damaged][..], &[&clean, &damaged]] {
        let budget = Budget::default();
        let outcomes = run(roots, Any, &budget).unwrap().signatures;
        // The TSA's and the nested signature's.
        assert_eq!(budget.tally.searches.get(), 2);
        assert_eq!(outcomes.len(), 2);
        let error = outcomes[0].result().unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(error.details()["reason"], "malformed_extension");
        assert!(outcomes[1].is_verified());
        // The other signature serves under `any` alone.
        let error = run(roots, All, &Budget::default()).unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    }
    // Both signatures verify under the clean root alone.
    let budget = Budget::default();
    let both = run(&[&clean], Any, &budget).unwrap();
    assert_eq!(budget.tally.searches.get(), 3);
    assert_eq!(both.signatures.len(), 2);
    assert!(both.signatures.iter().all(crate::Signature::is_verified));
}

/// CMS-005: a messageDigest attribute with a second value, correctly signed, is
/// a SignerInfo defect and not a digest mismatch, though one value matches.
#[test]
fn a_second_message_digest_value_is_an_invalid_signature() {
    use crate::domain::{ErrorCode, Stage};
    let id = identity();
    let two_values = |signer: &[u8]| {
        let nodes = der::one(signer, 0x30).unwrap().children().unwrap();
        let mut attrs: Vec<Vec<u8>> = Vec::new();
        for attribute in nodes[3].children().unwrap() {
            let fields = attribute.children().unwrap();
            if der::oid(fields[0], MESSAGE_DIGEST) {
                let mut values = [fields[1].body.to_vec(), tlv(4, &[0; 32])];
                values.sort();
                attrs.push(attr(MESSAGE_DIGEST, values.concat()));
            } else {
                attrs.push(attribute.full.to_vec());
            }
        }
        attrs.sort();
        let signature: Signature = id.key.sign(&tlv(0x31, &attrs.concat()));
        let mut parts: Vec<Vec<u8>> = nodes.iter().map(|n| n.full.to_vec()).collect();
        parts[3] = tlv(0xa0, &attrs.concat());
        parts[5] = tlv(4, signature.to_der().as_bytes());
        seq(&parts)
    };
    let options = opts(None, false);
    assert!(crate::verify::verify_pe(&pe_signer(<[u8]>::to_vec), &options).is_ok());
    let rejection = crate::verify::verify_pe(&pe_signer(two_values), &options).unwrap_err();
    let error = rejection.error();
    assert_eq!(
        (error.code, error.stage),
        (ErrorCode::InvalidSignature, Stage::Cms)
    );
}

/// CMS-024: each format's reader refuses a content that is an
/// SpcIndirectDataContent by its shape and not by its type. The control has
/// the type and gets past that check, though it is a PE file's.
#[test]
fn only_an_indirect_data_content_is_an_authenticode_signature() {
    use crate::wsh::Kind;
    let content = image_content(&base_pe(true), true, None);
    let der = signed_with(crypto::Hash::Sha256, content);
    let mut signed = cms::SignedData::parse(&der).unwrap();
    let errors = |signed: &cms::SignedData<'_>| {
        let mut results = vec![
            ("not an Authenticode signature", signed.image_digest().err()),
            (
                "not a CAB Authenticode signature",
                signed.cab_digest().err(),
            ),
            (
                "not a PowerShell Authenticode signature",
                signed.script_digest().err(),
            ),
            (
                "not a NAVX Authenticode signature",
                signed.navx_digest().err(),
            ),
            (
                "not a WSH Authenticode signature",
                signed.wsh_digest(Kind::JScript).err(),
            ),
            (
                "not an MSI Authenticode signature",
                signed.package_digest().err(),
            ),
        ];
        #[cfg(feature = "appx")]
        results.push((
            "not an MSIX/AppX Authenticode signature",
            signed.appx_digest().err(),
        ));
        results
            .into_iter()
            .map(|(message, error)| (message, error.map(|error| error.to_string())))
            .collect::<Vec<_>>()
    };
    for (message, error) in errors(&signed) {
        assert_ne!(error.as_deref(), Some(message));
    }
    signed.content_type = cms::DATA;
    for (message, error) in errors(&signed) {
        assert_eq!(error.as_deref(), Some(message));
    }
}

/// CMS-025: the test publisher signs no SpcSpOpusInfo, and its signature
/// verifies with a timestamp, a nested signature and an unknown attribute
/// beside each other.
#[test]
fn an_authenticode_signer_needs_no_opus_info_and_may_hold_several_unsigned_attributes() {
    let opus_info = oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 12]);
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let plain = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let time = attr(SIGNING_TIME, utc_time(NOW));
    let counter = signer_info(&tsa, parent, None, vec![time], vec![]);
    let unsigned = vec![
        attr(cms::COUNTERSIGN, counter),
        nested_signature(vec![]),
        attr(UNKNOWN, vec![5, 0]),
    ];
    let signer = signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
    let certificates = vec![tsa.cert.to_der().unwrap()];
    let signature = signed_data_extra(id, content.clone(), cms::INDIRECT, signer, certificates);
    let bytes = attach(base, &signature, true);
    assert!(!bytes.windows(opus_info.len()).any(|part| part == opus_info));
    let trust = trust();
    let report = crate::verify::verify_pe(&bytes, &opts(Some(&trust), false)).unwrap();
    let timestamped: Vec<_> = report.verified().map(|s| s.timestamp().is_some()).collect();
    assert_eq!(timestamped, [true, false]);
}
