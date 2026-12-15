use super::*;
use crate::cms::CONTENT_TYPE;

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
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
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
/// and signingTime to one instance; repeats of other attributes pass the CMS
/// layer, except the nested-signature attribute, which stays rejected.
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

/// A PE whose publisher signature carries a legacy (PKCS#9) countersignature
/// with the given extra signed attributes beside signingTime and
/// messageDigest. It is `good-countersignature.exe` but for those attributes,
/// and the countersignature is correctly signed over them.
fn countersigned_pe(extra: Vec<Vec<u8>>) -> Vec<u8> {
    let mut signed = extra;
    signed.push(attr(SIGNING_TIME, tm(NOW).to_der().unwrap()));
    countersigned_pe_signed(signed)
}

/// `countersigned_pe` with exactly the given signed attributes, signingTime
/// included or not, and messageDigest added.
fn countersigned_pe_signed(signed: Vec<Vec<u8>>) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&si, 0x30).unwrap().children().unwrap()[5].body;
    let counter = attr(
        cms::COUNTERSIGN,
        signer_info(&tsa, parent, None, signed, vec![]),
    );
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
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&si, 0x30).unwrap().children().unwrap()[5].body;
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(parent))]),
        vec![2, 1, 1],
        tm(NOW).to_der().unwrap(),
    ]);
    let ts = signer_info(&tsa, &info, Some(content_type), vec![], vec![]);
    let token = attr(
        cms::RFC3161,
        signed_data(&tsa, tlv(4, &info), cms::TST_INFO, ts),
    );
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![token]);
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
    signed.push(attr(SIGNING_TIME, tm(NOW).to_der().unwrap()));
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
/// (TSA-005), once with one value (CMS-009). Each
/// fixture is `good-countersignature.exe` but for its signed attributes, and
/// its countersignature is correctly signed over them, so the signature,
/// messageDigest and TSA certificate all verify and only signingTime differs.
fn countersignature_signing_time_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let good = || tm(NOW).to_der().unwrap();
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
            let mut values = [good(), tm(NOW - 1).to_der().unwrap()];
            values.sort();
            countersigned_pe_signed(vec![attr(SIGNING_TIME, values.concat())])
        }),
        (
            "bad-countersignature-signing-time-repeated.exe",
            countersigned_pe_signed(vec![
                attr(SIGNING_TIME, good()),
                attr(SIGNING_TIME, tm(NOW - 1).to_der().unwrap()),
            ]),
        ),
    ]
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
    // The pairing the TSA-010, TSA-005 and CMS-009 cases rest on: every committed
    // fixture of this generator is what its builder makes, and giving the
    // missing-signingTime fixtures the one signingTime the good ones carry
    // makes exactly the committed good fixture, so each differs from it only
    // by that attribute and fails for it alone.
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let time = || attr(SIGNING_TIME, tm(NOW).to_der().unwrap());
    assert_eq!(
        countersigned_pe_signed(vec![time()]),
        committed("good-countersignature.exe")
    );
    assert_eq!(
        countersigned_pe_signed(vec![attr(CONTENT_TYPE, oid(cms::DATA)), time()]),
        committed("good-countersignature-content-type-data.exe")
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
        let si = signer_info(id, info, Some(content_type), vec![], vec![]);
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
        let envelopes = pe.certificates().unwrap();
        let sd = crate::parse::SignedData::parse(envelopes[0]).unwrap();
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
    assert!(crate::parse::Attributes::parse(&tlv(0xa0, &empty)).is_err());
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
