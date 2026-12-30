use super::*;

fn conflict(same_key: bool) -> Certificate {
    let id = identity();
    let mut cert = id.cert.clone();
    if same_key {
        cert.tbs_certificate.subject = Name::from_str("CN=conflicting publisher").unwrap();
    } else {
        cert.tbs_certificate.subject_public_key_info = tsa_identity()
            .cert
            .tbs_certificate
            .subject_public_key_info
            .clone();
    }
    let signature: Signature = id.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}

pub(super) fn write(out: &mut Generated) {
    let id = identity();
    for (name, certs) in [
        (
            "good-cms-signer-duplicate.exe",
            vec![id.cert.clone(), id.cert.clone(), id.root.clone()],
        ),
        (
            "good-cms-signer-reordered.exe",
            vec![id.root.clone(), id.cert.clone(), id.cert.clone()],
        ),
        (
            "bad-cms-signer-key-first.exe",
            vec![conflict(false), id.cert.clone(), id.root.clone()],
        ),
        (
            "bad-cms-signer-key-last.exe",
            vec![id.cert.clone(), conflict(false), id.root.clone()],
        ),
        (
            "bad-cms-signer-policy-first.exe",
            vec![conflict(true), id.cert.clone(), id.root.clone()],
        ),
        (
            "bad-cms-signer-policy-last.exe",
            vec![id.cert.clone(), conflict(true), id.root.clone()],
        ),
        ("bad-cms-signer-missing.exe", vec![id.root.clone()]),
    ] {
        let base = base_pe(true);
        let content = image_content(&base, true, None);
        let signer = signer_info(
            id,
            der::one(&content, 0x30).unwrap().body,
            Some(cms::INDIRECT),
            vec![],
            vec![],
        );
        let cms = signed_data(id, content, cms::INDIRECT, signer);
        let outer = der::one(&cms, 0x30).unwrap().children().unwrap();
        let mut fields: Vec<Vec<u8>> = der::one(outer[1].body, 0x30)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|n| n.full.to_vec())
            .collect();
        fields[3] = tlv(
            0xa0,
            &certs
                .iter()
                .flat_map(|c| c.to_der().unwrap())
                .collect::<Vec<_>>(),
        );
        let cms = seq(&[outer[0].full.to_vec(), tlv(0xa0, &seq(&fields))]);
        out.put(name, attach(base, &cms, true));
    }
}
#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_cms_signer_fixtures() {
    regenerate("signer_selection::write");
}

#[test]
fn cms_signer_selection_shared_timestamp_and_detached() {
    let id = identity();
    for name in [
        "good-cms-signer-duplicate.exe",
        "bad-cms-signer-key-first.exe",
        "bad-cms-signer-key-last.exe",
        "bad-cms-signer-policy-first.exe",
        "bad-cms-signer-policy-last.exe",
    ] {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        let pe = pe::Pe::parse(&bytes).unwrap();
        let original = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let content = seq(&[tlv(2, &[1])]);
        let counter = signer_info(id, &content, None, vec![], vec![]);
        let counter_result = cms::verify_countersigner(
            &original.certs,
            der::one(&counter, 0x30).unwrap(),
            &content,
            false,
            true,
        );
        let certs = original
            .certs
            .iter()
            .flat_map(|c| c.to_der().unwrap())
            .collect::<Vec<_>>();
        let ts_signer = token_signer_info(id, &content, vec![], vec![]);
        let token_bytes = seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    tlv(2, &[3]),
                    tlv(0x31, &sha256_alg()),
                    seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &content))]),
                    tlv(0xa0, &certs),
                    tlv(0x31, &ts_signer),
                ]),
            ),
        ]);
        let token = cms::SignedData::parse_timestamp_token(&token_bytes).unwrap();
        let timestamp_result = token.verify(token.signers[0], false);
        // A direct detached signature exercises RDP's attribute-free path.
        let signature: Signature = id.key.sign(&content);
        let direct = seq(&[
            tlv(2, &[1]),
            seq(&[
                id.cert.tbs_certificate.issuer.to_der().unwrap(),
                id.cert.tbs_certificate.serial_number.to_der().unwrap(),
            ]),
            sha256_alg(),
            seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]),
            tlv(4, signature.to_der().as_bytes()),
        ]);
        let detached_bytes = seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    tlv(2, &[1]),
                    tlv(0x31, &sha256_alg()),
                    seq(&[oid(cms::DATA)]),
                    tlv(0xa0, &certs),
                    tlv(0x31, &direct),
                ]),
            ),
        ]);
        let detached = cms::DetachedData::parse(&detached_bytes).unwrap();
        let detached_result =
            detached.verify(detached.signers[0], &cms::Content::new(&content), false);
        for result in [counter_result, timestamp_result, detached_result] {
            if name.starts_with("good") {
                assert!(result.is_ok());
            } else {
                let error = result.err().unwrap();
                let typed = error.downcast_ref::<domain::VerificationError>().unwrap();
                assert_eq!(typed.code, domain::ErrorCode::AmbiguousSignerCertificate);
            }
        }
    }
}

/// CMS-004, PATH-020: two certificates of the signer's issuer and serial that
/// x509-cert decodes alike, for one is dated before 1970 and the other with
/// the year that stands in for it, are two, in either order.
#[test]
fn a_signer_dated_before_1970_and_its_stand_in_are_ambiguous() {
    use ::der::Decode;
    let good = include_bytes!("../../../tests/fixtures/good-pe64.exe");
    let dated = |certificate: &[u8], year: &[u8]| {
        let decoded = Certificate::from_der(certificate).unwrap();
        let not_before = decoded.tbs_certificate.validity.not_before.to_der();
        let not_before = not_before.unwrap();
        assert_eq!(not_before[0], 0x17);
        let at = certificate
            .windows(not_before.len())
            .position(|octets| octets == not_before)
            .unwrap();
        let mut certificate = certificate.to_vec();
        certificate[at + 2..at + 4].copy_from_slice(year);
        certificate
    };
    for years in [[b"50", b"30"], [b"30", b"50"]] {
        let bytes = noncanonical_certificates::rewrite_certificates(good, true, |certificate| {
            years.map(|year| dated(certificate, year)).concat()
        });
        let error =
            verify::verify_pe(&bytes, &verify::VerifyOptions::integrity_only(NOW)).unwrap_err();
        let error = error.error();
        assert_eq!(error.code, domain::ErrorCode::AmbiguousSignerCertificate);
        assert_eq!(error.details()["matching_certificates"], 2);
    }
}

#[test]
fn cms_signer_embedded_duplicates_do_not_supply_trust() {
    let bytes = include_bytes!("../../../tests/fixtures/good-cms-signer-duplicate.exe");
    let empty = trust::TrustStore::default();
    let error = verify::verify_pe(bytes, &verify::VerifyOptions::trusted(&empty, NOW)).unwrap_err();
    assert_eq!(error.error().code, domain::ErrorCode::UntrustedRoot);
}
