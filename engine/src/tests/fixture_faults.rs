//! Deterministic, isolated negative fixtures. Only the ignored maintenance
//! command writes artifacts; ordinary tests inspect the committed bytes.
use super::*;
use ::der::{Decode, asn1::OctetString};
use x509_cert::ext::pkix::{KeyUsage, KeyUsages};

#[derive(Clone, Copy)]
enum CmsFault {
    /// No fault: the good CMS, for an edit of the envelope.
    Good,
    ContentDigest,
    ContentType,
    SignerIssuer,
    SignerSerial,
    DigestSet,
    DigestAlgorithmOid,
    DigestAlgorithmOidNonMinimal,
    DigestAlgorithmOidWideArc,
    DigestAlgorithmOidShort,
    AlgorithmDigest,
    AlgorithmKey,
    Signature,
}

fn parts(bytes: &[u8]) -> Vec<Vec<u8>> {
    der::one(bytes, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect()
}

fn edit_cms(bytes: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut outer = parts(bytes);
    let mut sd = parts(der::one(&outer[1], 0xa0).unwrap().body);
    edit(&mut sd);
    outer[1] = tlv(0xa0, &seq(&sd));
    seq(&outer)
}

fn corrupt_signature(si: &[u8]) -> Vec<u8> {
    let mut fields = parts(si);
    let mut signature = der::one(&fields[5], 4).unwrap().body.to_vec();
    // Change the last scalar byte, retaining a well-formed ECDSA DER encoding.
    *signature.last_mut().unwrap() ^= 1;
    fields[5] = tlv(4, &signature);
    seq(&fields)
}

fn faulty_cms(fault: CmsFault) -> Vec<u8> {
    let id = identity();
    let content = image_content(&base_pe(true), true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let wrong_content = [body, &[0]].concat();
    // For attribute faults, sign the deliberately wrong attributes correctly.
    // This isolates the binding check from mathematical signature validity.
    let si = signer_info(
        id,
        if matches!(fault, CmsFault::ContentDigest) {
            &wrong_content
        } else {
            body
        },
        Some(if matches!(fault, CmsFault::ContentType) {
            cms::TST_INFO
        } else {
            cms::INDIRECT
        }),
        vec![],
        vec![],
    );
    let mut fields = parts(&si);
    match fault {
        CmsFault::SignerIssuer | CmsFault::SignerSerial => {
            let mut sid = parts(&fields[1]);
            if matches!(fault, CmsFault::SignerIssuer) {
                sid[0] = Name::from_str("CN=missing test issuer")
                    .unwrap()
                    .to_der()
                    .unwrap();
            } else {
                sid[1] = SerialNumber::from(99u32).to_der().unwrap();
            }
            fields[1] = seq(&sid);
        }
        CmsFault::DigestAlgorithmOid => {
            // The SHA-256 OID with its last content byte 0x01 changed to 0x81,
            // which leaves a continuation bit set: the OID does not decode.
            fields[2] = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 0x81]), vec![5, 0]]);
        }
        CmsFault::DigestAlgorithmOidNonMinimal => {
            // `2a 80 01`: the arc 1 written with a leading 0x80 octet. It
            // does not re-encode to these bytes (ALG-T007).
            fields[2] = seq(&[oid(&[42, 0x80, 1]), vec![5, 0]]);
        }
        CmsFault::DigestAlgorithmOidWideArc => {
            // `2a ff ff ff ff 0f`: the arc 2^35 - 113, past u32::MAX, which
            // is a valid minimal arc (ALG-T007).
            fields[2] = seq(&[oid(&[42, 0xff, 0xff, 0xff, 0xff, 0x0f]), vec![5, 0]]);
        }
        CmsFault::DigestAlgorithmOidShort => {
            // `2a 03`, two content octets: the OID 1.2.3 (ALG-T007).
            fields[2] = seq(&[oid(&[42, 3]), vec![5, 0]]);
        }
        CmsFault::AlgorithmDigest => {
            // ECDSA-with-SHA384 conflicts with SignerInfo's SHA256 digest.
            fields[4] = seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 3])]);
        }
        CmsFault::AlgorithmKey => {
            // rsaEncryption cannot be verified using the signer's EC key.
            fields[4] = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]), vec![5, 0]]);
        }
        CmsFault::Signature => {
            return signed_data(id, content, cms::INDIRECT, corrupt_signature(&si));
        }
        _ => {}
    }
    let cms = signed_data(id, content, cms::INDIRECT, seq(&fields));
    if matches!(fault, CmsFault::DigestSet) {
        edit_cms(&cms, |sd| {
            sd[1] = tlv(
                0x31,
                &seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), vec![5, 0]]),
            );
        })
    } else {
        cms
    }
}

fn pe_with_identity(id: &Identity) -> Vec<u8> {
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let si = signer_info(
        id,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    attach(base, &signed_data(id, content, cms::INDIRECT, si), true)
}

fn changed_certificate(change: impl FnOnce(&mut Certificate), resign: bool) -> Vec<u8> {
    let original = identity();
    let mut id = Identity {
        key: original.key.clone(),
        cert: original.cert.clone(),
        root: original.root.clone(),
        root_key: original.root_key.clone(),
    };
    change(&mut id.cert);
    if resign {
        let signature: Signature = id.root_key.sign(&id.cert.tbs_certificate.to_der().unwrap());
        id.cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    }
    pe_with_identity(&id)
}

fn set_extension(cert: &mut Certificate, oid: &str, value: Vec<u8>) {
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|ext| ext.extn_id.to_string() == oid)
        .unwrap()
        .extn_value = OctetString::new(value).unwrap();
}

fn bad_timestamp_signature(legacy: bool) -> Vec<u8> {
    with_timestamp_signer(legacy, corrupt_signature)
}

/// A timestamped PE whose timestamp's SignerInfo is what `edit` makes of it.
pub(super) fn with_timestamp_signer(legacy: bool, edit: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let good = timestamped_pe(legacy, false, false, NOW);
    let pe = pe::Pe::parse(&good).unwrap();
    let cms = pe.certificate().unwrap();
    let cms = edit_cms(cms, |sd| {
        let index = sd.len() - 1;
        let si = der::one(&sd[index], 0x31).unwrap().body;
        let mut fields = parts(si);
        let unsigned = der::one(&fields[6], 0xa1).unwrap().children().unwrap();
        let values = parts(unsigned[0].full);
        let token = der::one(&values[1], 0x31).unwrap().body;
        let token = if legacy {
            edit(token)
        } else {
            edit_cms(token, |token_sd| {
                let index = token_sd.len() - 1;
                token_sd[index] = tlv(0x31, &edit(der::one(&token_sd[index], 0x31).unwrap().body));
            })
        };
        fields[6] = tlv(
            0xa1,
            &attr(
                if legacy {
                    cms::COUNTERSIGN
                } else {
                    cms::RFC3161
                },
                token,
            ),
        );
        sd[index] = tlv(0x31, &seq(&fields));
    });
    attach(base_pe(true), &cms, true)
}

fn bad_nested_signature() -> Vec<u8> {
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let si = signer_info(
        id,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![attr(cms::NESTED, faulty_cms(CmsFault::Signature))],
    );
    attach(base, &signed_data(id, content, cms::INDIRECT, si), true)
}

/// The good CMS of `faulty_cms` with one OID of the envelope rewritten: the
/// content octets of the OID are `oid_octets` (INSPECT-T004).
fn oid_in_envelope(place: &str, oid_octets: &[u8]) -> Vec<u8> {
    let cms = faulty_cms(CmsFault::Good);
    let odd = oid(oid_octets);
    let cms = edit_cms(&cms, |sd| match place {
        // One more digestAlgorithms entry beside SHA-256, first as DER sorts
        // a SET OF by encoding.
        "digest-set" => {
            sd[1] = tlv(0x31, &[seq(&[odd, vec![5, 0]]), sha256_alg()].concat());
        }
        // The encapsulated content type; the signer's signed contentType
        // stays SpcIndirectDataContent.
        "content-type" => {
            let mut info = parts(&sd[2]);
            info[0] = odd;
            sd[2] = seq(&info);
        }
        // An OtherCertificateFormat choice after the certificates, its
        // otherCertFormat the odd OID.
        "other-choice" => {
            let choice = tlv(0xa3, &[odd, tlv(4, b"opaque")].concat());
            let certificates = der::one(&sd[3], 0xa0).unwrap().body;
            sd[3] = tlv(0xa0, &[certificates, &choice].concat());
        }
        // A v2 attribute certificate choice (an opaque envelope of three
        // fields), its signatureAlgorithm the odd OID.
        "opaque-choice" => {
            let choice = tlv(
                0xa2,
                &[seq(&[]), seq(&[odd, vec![5, 0]]), tlv(3, &[0])].concat(),
            );
            let certificates = der::one(&sd[3], 0xa0).unwrap().body;
            sd[3] = tlv(0xa0, &[certificates, &choice].concat());
        }
        other => panic!("no place {other}"),
    });
    attach(base_pe(true), &cms, true)
}

/// INSPECT-T004: an OID of the envelope that is a valid DER OID const-oid
/// refuses (`short`, `2a 03`; `wide-arc`, an arc past `u32::MAX`) or one that
/// is not DER (`non-minimal`, `2a 80 01`, which const-oid read as 1.2.1).
const ENVELOPE_OIDS: &[(&str, &[u8])] = &[
    ("short", &[42, 3]),
    ("non-minimal", &[42, 0x80, 1]),
    ("wide-arc", &[42, 0xff, 0xff, 0xff, 0xff, 0x0f]),
];

/// The places of `oid_in_envelope` and the kinds of OID each has a fixture for.
const ENVELOPE_PLACES: &[(&str, &[&str])] = &[
    ("digest-set", &["short", "non-minimal", "wide-arc"]),
    ("content-type", &["short", "non-minimal"]),
    ("other-choice", &["short", "non-minimal"]),
    ("opaque-choice", &["short", "non-minimal"]),
];

pub(super) fn write(out: &mut Generated) {
    for (place, kinds) in ENVELOPE_PLACES {
        for kind in *kinds {
            let octets = ENVELOPE_OIDS.iter().find(|(k, _)| k == kind).unwrap().1;
            out.put(
                format!("oid-{place}-{kind}.exe"),
                oid_in_envelope(place, octets),
            );
        }
    }
    for (name, fault) in [
        ("bad-cms-content-digest.exe", CmsFault::ContentDigest),
        ("bad-cms-content-type.exe", CmsFault::ContentType),
        ("bad-signer-issuer.exe", CmsFault::SignerIssuer),
        ("bad-signer-serial.exe", CmsFault::SignerSerial),
        ("bad-cms-digest-set.exe", CmsFault::DigestSet),
        (
            "bad-signature-digest-algorithm.exe",
            CmsFault::AlgorithmDigest,
        ),
        ("bad-signature-key-algorithm.exe", CmsFault::AlgorithmKey),
        (
            "bad-signer-digest-algorithm-oid.exe",
            CmsFault::DigestAlgorithmOid,
        ),
        (
            "bad-signer-digest-algorithm-oid-non-minimal.exe",
            CmsFault::DigestAlgorithmOidNonMinimal,
        ),
        (
            "bad-signer-digest-algorithm-oid-wide-arc.exe",
            CmsFault::DigestAlgorithmOidWideArc,
        ),
        (
            "bad-signer-digest-algorithm-oid-short.exe",
            CmsFault::DigestAlgorithmOidShort,
        ),
    ] {
        out.put(name, attach(base_pe(true), &faulty_cms(fault), true));
    }
    out.put(
        "bad-countersignature-digest.exe",
        timestamped_pe(true, true, false, NOW),
    );
    out.put(
        "bad-timestamp-signature.exe",
        bad_timestamp_signature(false),
    );
    out.put(
        "bad-countersignature-signature.exe",
        bad_timestamp_signature(true),
    );
    out.put("bad-nested-signature.exe", bad_nested_signature());
    out.put(
        "bad-certificate-not-yet-valid.exe",
        changed_certificate(
            |cert| {
                cert.tbs_certificate.validity.not_before = tm(NOW + 1);
            },
            true,
        ),
    );
    out.put(
        "bad-certificate-expired.exe",
        changed_certificate(
            |cert| {
                cert.tbs_certificate.validity.not_after = tm(NOW - 1);
            },
            true,
        ),
    );
    out.put(
        "bad-signer-eku.exe",
        changed_certificate(
            |cert| {
                set_extension(
                    cert,
                    "2.5.29.37",
                    ExtendedKeyUsage(vec![::der::asn1::ObjectIdentifier::new_unwrap(
                        "1.3.6.1.5.5.7.3.1",
                    )])
                    .to_der()
                    .unwrap(),
                );
            },
            true,
        ),
    );
    out.put(
        "bad-signer-key-usage.exe",
        changed_certificate(
            |cert| {
                set_extension(
                    cert,
                    "2.5.29.15",
                    KeyUsage(KeyUsages::KeyEncipherment.into())
                        .to_der()
                        .unwrap(),
                );
            },
            true,
        ),
    );
    out.put(
        "bad-certificate-signature.exe",
        changed_certificate(
            |cert| {
                let mut sig = cert.signature.as_bytes().unwrap().to_vec();
                *sig.last_mut().unwrap() ^= 1;
                cert.signature = BitString::from_bytes(&sig).unwrap();
            },
            false,
        ),
    );
    out.put(
        "bad-signer-public-key.exe",
        changed_certificate(
            |cert| {
                let wrong_key = SigningKey::from_bytes((&[17u8; 32]).into()).unwrap();
                cert.tbs_certificate.subject_public_key_info =
                    SubjectPublicKeyInfo::from_key(*wrong_key.verifying_key()).unwrap();
            },
            true,
        ),
    );
    let good = intermediate_pe(false);
    let pe = pe::Pe::parse(&good).unwrap();
    let good_cms = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    let mut intermediate_crl =
        crate::x509_model::CertificateList::from_der(&crl(false, false)).unwrap();
    intermediate_crl.tbs_cert_list.issuer = good_cms.certs[1].tbs_certificate.subject.clone();
    let ca_key = SigningKey::from_bytes((&[15u8; 32]).into()).unwrap();
    let sig: Signature = ca_key.sign(&intermediate_crl.tbs_cert_list.to_der().unwrap());
    intermediate_crl.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    out.put("good-intermediate.crl", intermediate_crl.to_der().unwrap());
    // The same CRL listing the leaf's serial number: the leaf of
    // good-intermediate.exe is revoked (CRL-T109 reaches the error it
    // reports).
    let mut revoked_leaf = crate::x509_model::CertificateList::from_der(&crl(true, false)).unwrap();
    revoked_leaf.tbs_cert_list.issuer = good_cms.certs[1].tbs_certificate.subject.clone();
    revoked_leaf
        .tbs_cert_list
        .revoked_certificates
        .as_mut()
        .unwrap()[0]
        .serial_number =
        crate::x509_model::tests::listed(good_cms.certs[0].tbs_certificate.serial_number.clone());
    let sig: Signature = ca_key.sign(&revoked_leaf.tbs_cert_list.to_der().unwrap());
    revoked_leaf.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    out.put(
        "good-intermediate-revoked-leaf.crl",
        revoked_leaf.to_der().unwrap(),
    );
    let cms = edit_cms(pe.certificate().unwrap(), |sd| {
        let mut certs = der::one(&sd[3], 0xa0)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|n| Certificate::from_der(n.full).unwrap())
            .collect::<Vec<_>>();
        let mut sig = certs[1].signature.as_bytes().unwrap().to_vec();
        *sig.last_mut().unwrap() ^= 1;
        certs[1].signature = BitString::from_bytes(&sig).unwrap();
        sd[3] = tlv(
            0xa0,
            &certs
                .iter()
                .flat_map(|c| c.to_der().unwrap())
                .collect::<Vec<_>>(),
        );
    });
    out.put(
        "bad-intermediate-signature.exe",
        attach(base_pe(true), &cms, true),
    );
    let mut future = crate::x509_model::CertificateList::from_der(&crl(false, false)).unwrap();
    future.tbs_cert_list.this_update = tm(NOW + 1);
    let sig: Signature = identity()
        .root_key
        .sign(&future.tbs_cert_list.to_der().unwrap());
    future.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    out.put("bad-crl-not-yet-valid.crl", future.to_der().unwrap());
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_fault_fixtures() {
    regenerate("fixture_faults::write");
}

fn committed(name: &str) -> Vec<u8> {
    std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap()
}

#[test]
fn committed_binding_and_trust_faults_preserve_pe_image_hashes() {
    let manifest: serde_json::Value = serde_json::from_slice(&committed("manifest.json")).unwrap();
    for artifact in manifest["artifacts"].as_array().unwrap() {
        if !artifact["paired_good"]
            .as_str()
            .is_some_and(|s| s.ends_with(".exe"))
        {
            continue;
        }
        let name = artifact["file"].as_str().unwrap();
        let bytes = committed(name);
        let pe = pe::Pe::parse(&bytes).unwrap();
        // The reader that takes any version RFC 5652 derives: the CMS-010
        // fixtures pair a version 3 SignedData with a good PE.
        let sd = cms::SignedData::parse_timestamp_token(pe.certificate().unwrap()).unwrap();
        let (hash, expected) = sd.image_digest().unwrap();
        assert_eq!(
            pe.digest(hash).unwrap(),
            expected,
            "{name}: earlier PE hash check must pass"
        );
    }
}

#[test]
fn committed_attribute_faults_have_mathematically_valid_signatures() {
    for name in [
        "bad-cms-content-digest.exe",
        "bad-cms-content-type.exe",
        "bad-signer-issuer.exe",
        "bad-signer-serial.exe",
        "bad-cms-digest-set.exe",
    ] {
        let bytes = committed(name);
        let pe = pe::Pe::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let fields = sd.signers[0].children().unwrap();
        let mut attrs = fields[3].full.to_vec();
        attrs[0] = 0x31;
        let algorithm = fields[4].children().unwrap()[0].body;
        // Verify the math independently of the deliberately broken binding.
        crypto::verify_spki(
            &sd.certs[0]
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            cms::algorithm(fields[2]).unwrap(),
            algorithm,
            &attrs,
            fields[5].body,
        )
        .unwrap_or_else(|error| panic!("{name}: signature math must pass: {error}"));
        assert!(
            sd.verify(sd.signers[0], false).is_err(),
            "{name}: binding must fail"
        );
    }
}

#[test]
fn committed_signature_faults_change_only_one_byte() {
    for (bad, good) in [
        ("bad-timestamp-signature.exe", "good-rfc3161.exe"),
        (
            "bad-countersignature-signature.exe",
            "good-countersignature.exe",
        ),
        ("bad-nested-signature.exe", "good-nested.exe"),
        ("bad-certificate-signature.exe", "good-pe64.exe"),
        ("bad-intermediate-signature.exe", "good-intermediate.exe"),
    ] {
        let original = committed(good);
        let changed = committed(bad);
        assert_eq!(original.len(), changed.len(), "{bad}");
        let differences: Vec<_> = original
            .iter()
            .zip(&changed)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .collect();
        assert_eq!(differences.len(), 1, "{bad}");
        let (offset, (before, after)) = differences[0];
        assert!(offset >= 1032, "{bad}: only CMS bytes may change");
        assert_eq!(before ^ after, 1, "{bad}");
        let pe = pe::Pe::parse(&changed).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        sd.verify(sd.signers[0], false).unwrap_or_else(|error| {
            panic!("{bad}: outer CMS signature must remain valid: {error}")
        });
    }
}

#[test]
fn committed_certificate_policy_faults_are_correctly_signed() {
    for name in [
        "bad-certificate-not-yet-valid.exe",
        "bad-certificate-expired.exe",
        "bad-signer-eku.exe",
        "bad-signer-key-usage.exe",
        "bad-signer-public-key.exe",
    ] {
        let bytes = committed(name);
        let pe = pe::Pe::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let cert = &sd.certs[0];
        crypto::verify_spki(
            &sd.certs[1]
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            crypto::Hash::Sha256,
            cert.signature_algorithm.oid.as_bytes(),
            &cert.tbs_certificate.to_der().unwrap(),
            cert.signature.as_bytes().unwrap(),
        )
        .unwrap_or_else(|error| panic!("{name}: issuer signature must pass: {error}"));
        if name != "bad-signer-public-key.exe" {
            sd.verify(sd.signers[0], false)
                .unwrap_or_else(|error| panic!("{name}: CMS signature must pass: {error}"));
        }
    }
    let future =
        crate::x509_model::CertificateList::from_der(&committed("bad-crl-not-yet-valid.crl"))
            .unwrap();
    let root = Certificate::from_der(&committed("root.der")).unwrap();
    crypto::verify_spki(
        &root
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap(),
        crypto::Hash::Sha256,
        future.signature_algorithm.oid.as_bytes(),
        &future.tbs_cert_list.to_der().unwrap(),
        future.signature.as_bytes().unwrap(),
    )
    .unwrap();
}
