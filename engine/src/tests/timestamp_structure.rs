//! TSA-T001 deterministic fixtures. Only explicit maintenance writes files.
use super::*;

pub(super) const FAULTS: &[&str] = &[
    "version",
    "policy",
    // TSA-005 (TSA-T011): a policy OID that is not DER, `2a 80 01`.
    "policy-nonminimal",
    // TSA-005 (TSA-T011): a valid DER OID with an arc of 2^128, which no
    // report can write exactly and rssig rejects (const-oid did too).
    "policy-arc-too-wide",
    // INSPECT-T004: a messageImprint hashAlgorithm OID that is a valid DER
    // OID const-oid refused (`2a 03`) and one that is not DER (`2a 80 01`).
    "imprint-oid-short",
    "imprint-oid-non-minimal",
    "serial-negative",
    "serial-nonminimal",
    "time-tag",
    "unknown",
    "order",
    "duplicate-optional",
    "ordering-false",
    "nonce-negative",
    "accuracy-range",
    "accuracy-order",
    "accuracy-unknown",
    "tsa",
    // TSA-006: a directoryName that is not the TSA certificate's subject, and
    // a dNSName that is not in its subjectAltName.
    "name-mismatch",
    "san-mismatch",
    // LIMIT-007: name-mismatch with a directoryName of 32 KiB of text, whose
    // hex in the failure's `tsa_name` is over the 64 KiB failure reserve.
    "name-mismatch-oversized",
    // TSA-006 after TSA-002: name-mismatch whose TSA signature covers another
    // TSTInfo, so the token fails before its name is matched.
    "name-mismatch-bad-signature",
    // PATH-034: a directoryName written as a UniversalString of other text.
    "name-universal-mismatch",
    // TSA-006 (CRL-T127): the subject's text with a no-break space (U+00A0)
    // for its first space, which OpenSSL keeps as it is.
    "name-non-ascii-space",
    // PATH-040 (PATH-T057): a directoryName whose UTF8String is not UTF-8,
    // which OpenSSL refuses to read.
    "name-utf8-not-utf8",
    "extensions",
    "duplicate-rfc",
    "duplicate-counter",
    "duplicate-eku-rfc",
    "duplicate-eku-counter",
    "mixed",
    "mixed-reverse",
    "aliases",
    "multi-value",
    // TSA-003: not a fault by default since TSA-T008; verifies, and fails
    // only under the critical-TSA-EKU policy (`--require-critical-tsa-eku`).
    "eku-noncritical",
    "eku-mixed",
    // TSA-003: exclusivity is judged whatever the critical flag, so a
    // non-critical timeStamping beside codeSigning still fails by default.
    "eku-mixed-noncritical",
    "eku-missing",
    "key-usage",
    "substitution",
    "counter-substitution",
    "signing-time",
    // TSA-003: like `eku-noncritical`, verifies by default and fails only
    // under the critical-TSA-EKU policy (`--require-critical-tsa-eku`).
    "counter-eku-noncritical",
    "counter-eku-mixed",
    "counter-eku-mixed-noncritical",
    "counter-eku-missing",
    "counter-key-usage",
    // PATH-013: a TSA certificate whose subjectKeyIdentifier does not decode.
    "malformed-ski",
    // PATH-013: a TSA certificate whose basicConstraints, keyUsage or
    // extKeyUsage does not decode, the last also in a countersignature.
    "malformed-bc",
    "malformed-ku",
    "malformed-eku",
    "counter-malformed-eku",
    // PATH-014: a TSA certificate that repeats its subjectKeyIdentifier.
    "repeated-ski",
    // PATH-006: a TSA certificate with a critical SCT list, which rssig does
    // not process, in a token and in a countersignature.
    "critical-sct",
    "counter-critical-sct",
    // PATH-006 before TSA-003: the same, without an extKeyUsage.
    "critical-sct-eku-missing",
    // PATH-039: a TSA certificate without its authorityKeyIdentifier.
    "no-aki",
];

/// The one extension with `oid` in a TSA certificate's extensions; panics
/// unless exactly one has it.
fn extension<'a>(
    exts: &'a mut [x509_cert::ext::Extension],
    oid: &str,
) -> &'a mut x509_cert::ext::Extension {
    let mut found = exts.iter_mut().filter(|e| e.extn_id.to_string() == oid);
    let ext = found.next().unwrap();
    assert!(found.next().is_none(), "{oid} repeated");
    ext
}

/// SEQUENCE { NULL }: decodes as none of basicConstraints, keyUsage,
/// extKeyUsage or subjectKeyIdentifier (an OCTET STRING), so each
/// `malformed-` fault, `malformed-ski` included, relies on it.
const MALFORMED_VALUE: [u8; 4] = [0x30, 0x02, 0x05, 0x00];

/// Replaces only the value of the one extension with `oid`, keeping its place
/// and critical flag.
fn malform(exts: &mut [x509_cert::ext::Extension], oid: &str) {
    extension(exts, oid).extn_value =
        ::der::asn1::OctetString::new(MALFORMED_VALUE.to_vec()).unwrap();
}

/// The faults (after `counter-` is stripped) that leave the TSA certificate
/// as it is in `tsa-good.exe`.
const UNCHANGED_TSA_CERTIFICATE: &[&str] = &[
    "version",
    "policy",
    "policy-nonminimal",
    "policy-arc-too-wide",
    "imprint-oid-short",
    "imprint-oid-non-minimal",
    "serial-negative",
    "serial-nonminimal",
    "time-tag",
    "unknown",
    "order",
    "duplicate-optional",
    "ordering-false",
    "nonce-negative",
    "accuracy-range",
    "accuracy-order",
    "accuracy-unknown",
    "tsa",
    "name-mismatch",
    "name-mismatch-oversized",
    "name-mismatch-bad-signature",
    "name-universal-mismatch",
    "name-non-ascii-space",
    "name-utf8-not-utf8",
    "extensions",
    "duplicate-rfc",
    "duplicate-counter",
    "mixed",
    "mixed-reverse",
    "aliases",
    "multi-value",
    "substitution",
    "signing-time",
    "good",
    "good-optional",
    "good-counter",
    "good-name",
    "good-name-case",
    "good-name-universal",
    "good-policy-short",
    "good-policy-long",
    "good-policy-wide-arc",
    "good-policy-root-2",
];

fn artifact(fault: &str) -> Vec<u8> {
    let id = identity();
    let mut tsa = tsa_identity();
    // The duplicate-eku fixtures carry two timestamps whose TSA certificate has no
    // EKU, so a verifier that checks the first token before counting them reports
    // invalid_eku instead of the multiplicity rule (TSA-004).
    let policy_fault = match fault {
        "duplicate-eku-rfc" | "duplicate-eku-counter" => "eku-missing",
        other => other.strip_prefix("counter-").unwrap_or(other),
    };
    // Each fault that edits the TSA certificate has its own arm, and the
    // default arm takes only the faults listed as editing nothing, so a new
    // fault with neither fails here instead of copying tsa-good.exe's
    // certificate.
    let edit: Option<fn(&mut Vec<x509_cert::ext::Extension>)> = match policy_fault {
        "repeated-ski" => Some(|exts| {
            let ski = exts
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.14")
                .unwrap()
                .clone();
            exts.push(ski);
        }),
        "malformed-ski" => Some(|exts| {
            exts.retain(|e| e.extn_id.to_string() != "2.5.29.14");
            exts.push(x509_cert::ext::Extension {
                extn_id: "2.5.29.14".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(MALFORMED_VALUE.to_vec()).unwrap(),
            });
        }),
        // Only the value changes: the extension keeps its place and its
        // critical flag, and SEQUENCE { NULL } does not decode as one.
        "malformed-bc" => Some(|exts| malform(exts, "2.5.29.19")),
        "malformed-ku" => Some(|exts| malform(exts, "2.5.29.15")),
        "malformed-eku" => Some(|exts| malform(exts, "2.5.29.37")),
        "critical-sct" => Some(|exts| {
            exts.push(x509_cert::ext::Extension {
                extn_id: certificate_paths::SCT_LIST_OID.parse().unwrap(),
                critical: true,
                extn_value: ::der::asn1::OctetString::new(certificate_paths::sct_list()).unwrap(),
            });
        }),
        "critical-sct-eku-missing" => Some(|exts| {
            exts.retain(|e| e.extn_id.to_string() != "2.5.29.37");
            exts.push(x509_cert::ext::Extension {
                extn_id: certificate_paths::SCT_LIST_OID.parse().unwrap(),
                critical: true,
                extn_value: ::der::asn1::OctetString::new(certificate_paths::sct_list()).unwrap(),
            });
        }),
        "eku-missing" => Some(|exts| exts.retain(|e| e.extn_id.to_string() != "2.5.29.37")),
        "no-aki" => Some(|exts| exts.retain(|e| e.extn_id.to_string() != "2.5.29.35")),
        "key-usage" => Some(|exts| {
            extension(exts, "2.5.29.15").extn_value = ::der::asn1::OctetString::new(
                x509_cert::ext::pkix::KeyUsage(
                    x509_cert::ext::pkix::KeyUsages::KeyEncipherment.into(),
                )
                .to_der()
                .unwrap(),
            )
            .unwrap();
        }),
        "eku-noncritical" => Some(|exts| extension(exts, "2.5.29.37").critical = false),
        // TSA-006: a subjectAltName with the one dNSName the `tsa` field of
        // these tokens names or misses.
        "good-san" | "san-mismatch" => Some(|exts| {
            exts.push(x509_cert::ext::Extension {
                extn_id: "2.5.29.17".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0x82, TSA_DNS_NAME)])).unwrap(),
            });
        }),
        "eku-mixed" => Some(|exts| {
            extension(exts, "2.5.29.37").extn_value = ::der::asn1::OctetString::new(seq(&[
                oid(trust::TIME_STAMPING),
                oid(trust::CODE_SIGNING),
            ]))
            .unwrap();
        }),
        "eku-mixed-noncritical" => Some(|exts| {
            let eku = extension(exts, "2.5.29.37");
            eku.critical = false;
            eku.extn_value = ::der::asn1::OctetString::new(seq(&[
                oid(trust::TIME_STAMPING),
                oid(trust::CODE_SIGNING),
            ]))
            .unwrap();
        }),
        other => {
            assert!(
                UNCHANGED_TSA_CERTIFICATE.contains(&other),
                "no certificate edit for {fault}"
            );
            None
        }
    };
    if let Some(edit) = edit {
        edit(tsa.cert.tbs_certificate.extensions.as_mut().unwrap());
        let sig: Signature = tsa
            .root_key
            .sign(&tsa.cert.tbs_certificate.to_der().unwrap());
        tsa.cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    }
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let parent_si = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&parent_si, 0x30).unwrap().children().unwrap()[5].body;
    let bound = if fault.ends_with("substitution") {
        b"different parent".as_slice()
    } else {
        parent
    };
    let mut info = vec![
        tlv(2, &[1]),
        oid(&[42, 3, 4]),
        seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(bound))]),
        tlv(2, &[1]),
        tlv(0x18, b"20270115080000Z"),
    ];
    match fault {
        "version" => info[0] = tlv(2, &[2]),
        "policy" => info[1] = tlv(4, &[42, 3, 4]),
        // The policy 1.2.1 with a padded arc: `2a 80 01`, not DER (X.690
        // 8.19.2), though const-oid reads it as 1.2.1.
        "policy-nonminimal" => info[1] = tlv(6, &[42, 0x80, 1]),
        // The policy 1.2.3 in its two DER octets, `2a 03`: a valid OID that
        // const-oid refuses for being under three octets.
        "good-policy-short" => info[1] = tlv(6, &[42, 3]),
        // 1.2 and then 40 arcs of 1: 41 content octets, where const-oid
        // refuses more than 39.
        "good-policy-long" => info[1] = tlv(6, &[&[42][..], &[1; 40]].concat()),
        // 1.2.4294967312.1: the arc `90 80 80 80 10` is 2^32 + 16, past
        // `u32::MAX`, which const-oid refuses.
        "good-policy-wide-arc" => info[1] = tlv(6, &[42, 0x90, 0x80, 0x80, 0x80, 0x10, 1]),
        // 2.999.1: a first sub-identifier of two octets (`88 37`, 1079), which
        // const-oid refuses, as it does every first one of 120 or more.
        "good-policy-root-2" => info[1] = tlv(6, &[0x88, 0x37, 1]),
        // 1.2 and an arc of exactly 2^128 (`84`, seventeen `80`, `00`).
        "policy-arc-too-wide" => {
            info[1] = tlv(6, &[&[42, 0x84][..], &[0x80; 17], &[0]].concat());
        }
        // The messageImprint's hashAlgorithm OID, the digest unchanged.
        "imprint-oid-short" | "imprint-oid-non-minimal" => {
            let octets: &[u8] = if fault == "imprint-oid-short" {
                &[42, 3]
            } else {
                &[42, 0x80, 1]
            };
            info[2] = seq(&[
                seq(&[oid(octets), vec![5, 0]]),
                tlv(4, &crypto::Hash::Sha256.digest(bound)),
            ]);
        }
        "serial-negative" => info[3] = tlv(2, &[255]),
        "serial-nonminimal" => info[3] = tlv(2, &[0, 1]),
        "time-tag" => info[4] = tlv(0x17, b"270115080000Z"),
        "unknown" => info.push(tlv(5, &[])),
        "order" => info.extend([tlv(2, &[1]), tlv(1, &[255])]),
        "duplicate-optional" => info.extend([tlv(2, &[1]), tlv(2, &[1])]),
        "ordering-false" => info.push(tlv(1, &[0])),
        "nonce-negative" => info.push(tlv(2, &[255])),
        "accuracy-range" => info.push(seq(&[tlv(0x80, &[0])])),
        "accuracy-order" => info.push(seq(&[tlv(0x81, &[1]), tlv(0x80, &[1])])),
        "accuracy-unknown" => info.push(seq(&[tlv(5, &[])])),
        // TSA-006: the `tsa` field is [0] EXPLICIT GeneralName; a
        // directoryName is [4] EXPLICIT Name.
        "tsa" => info.push(tlv(0xa0, &tlv(0x82, TSA_DNS_NAME))),
        "good-name" => info.push(tlv(
            0xa0,
            &tlv(0xa4, &tsa.cert.tbs_certificate.subject.to_der().unwrap()),
        )),
        // The subject's CN in another ASCII case and string type
        // (PrintableString, where the certificate has UTF8String): equal by
        // OpenSSL's name comparison (CRL-041's), not by bytes.
        "good-name-case" => {
            let name = seq(&[tlv(
                0x31,
                &seq(&[oid(&[85, 4, 3]), tlv(0x13, b"RSSIG TEST TSA")]),
            )]);
            // The case tests name comparison (CRL-041's) only while the bytes
            // differ from the subject's.
            assert_ne!(
                name,
                tsa.cert.tbs_certificate.subject.to_der().unwrap(),
                "good-name-case must not equal the TSA subject byte for byte"
            );
            info.push(tlv(0xa0, &tlv(0xa4, &name)))
        }
        // PATH-034: the subject's text as a UniversalString (UCS-4), which
        // matches by name comparison as OpenSSL canonicalises it, and the
        // same with another text, which does not.
        "good-name-universal" | "name-universal-mismatch" => info.push(tlv(
            0xa0,
            &tlv(
                0xa4,
                &super::universal_names::common_name(
                    0x1c,
                    &super::universal_names::ucs4(if fault == "good-name-universal" {
                        "rssig test TSA"
                    } else {
                        "rssig other TSA"
                    }),
                ),
            ),
        )),
        // PATH-040 (PATH-T057): the subject's CN as a UTF8String with a byte
        // that is no UTF-8, which OpenSSL refuses to read.
        "name-utf8-not-utf8" => info.push(tlv(
            0xa0,
            &tlv(
                0xa4,
                &seq(&[tlv(
                    0x31,
                    &seq(&[oid(&[85, 4, 3]), tlv(0x0c, b"rssig test TSA\xff")]),
                )]),
            ),
        )),
        // CRL-T127: the subject's CN as a UTF8String with U+00A0 for its
        // first space, which OpenSSL keeps as it is (TSA-006).
        "name-non-ascii-space" => info.push(tlv(
            0xa0,
            &tlv(
                0xa4,
                &seq(&[tlv(
                    0x31,
                    &seq(&[
                        oid(&[85, 4, 3]),
                        tlv(0x0c, "rssig\u{a0}test TSA".as_bytes()),
                    ]),
                )]),
            ),
        )),
        "name-mismatch" | "name-mismatch-bad-signature" => info.push(tlv(
            0xa0,
            &tlv(
                0xa4,
                &Name::from_str("CN=rssig other TSA")
                    .unwrap()
                    .to_der()
                    .unwrap(),
            ),
        )),
        "name-mismatch-oversized" => info.push(tlv(
            0xa0,
            &tlv(
                0xa4,
                &seq(&[tlv(
                    0x31,
                    &seq(&[oid(&[85, 4, 3]), tlv(0x0c, &[b'x'; 32 * 1024])]),
                )]),
            ),
        )),
        "good-san" => info.push(tlv(0xa0, &tlv(0x82, TSA_DNS_NAME))),
        "san-mismatch" => info.push(tlv(0xa0, &tlv(0x82, b"other.example.invalid"))),
        "extensions" => info.push(tlv(0xa1, &seq(&[oid(&[42, 3, 4]), tlv(4, &[])]))),
        "good-optional" => info.extend([
            seq(&[tlv(2, &[1]), tlv(0x80, &[3]), tlv(0x81, &[1])]),
            tlv(1, &[255]),
            tlv(2, &[7]),
        ]),
        _ => {}
    }
    // The TSTInfo the TSA signs: the embedded one, except that
    // name-mismatch-bad-signature signs it without its tsa field.
    let signed = if fault == "name-mismatch-bad-signature" {
        seq(&info[..info.len() - 1])
    } else {
        seq(&info)
    };
    let info = seq(&info);
    let token = signed_data(
        &tsa,
        tlv(4, &info),
        cms::TST_INFO,
        signer_info(&tsa, &signed, Some(cms::TST_INFO), vec![], vec![]),
    );
    let rfc = attr(cms::RFC3161, token.clone());
    let counter = attr(
        cms::COUNTERSIGN,
        signer_info(
            &tsa,
            bound,
            None,
            vec![attr(
                &[42, 134, 72, 134, 247, 13, 1, 9, 5],
                if fault == "signing-time" {
                    tlv(0x17, b"270230080000Z")
                } else {
                    utc_time(NOW)
                },
            )],
            vec![],
        ),
    );
    let unsigned = match fault {
        "duplicate-rfc" => vec![rfc.clone(), rfc],
        "duplicate-counter" => vec![counter.clone(), counter],
        "duplicate-eku-rfc" => vec![rfc.clone(), rfc],
        "duplicate-eku-counter" => vec![counter.clone(), counter],
        "mixed" => vec![rfc, counter],
        "mixed-reverse" => vec![counter, rfc],
        "aliases" => vec![rfc, attr(cms::CMS_TIMESTAMP, token)],
        "multi-value" => vec![seq(&[
            oid(cms::RFC3161),
            tlv(0x31, &[token.clone(), token].concat()),
        ])],
        // Every counter- fault is carried by a countersignature.
        "signing-time" | "good-counter" => vec![counter],
        other if other.starts_with("counter-") => vec![counter],
        _ => vec![rfc],
    };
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

/// The dNSName of the `tsa` field in `tsa-tsa.exe` and `tsa-good-san.exe`,
/// and of the subjectAltName of the latter's TSA certificate.
const TSA_DNS_NAME: &[u8] = b"tsa.example.invalid";

/// The good fixtures `write` adds to `FAULTS`.
const GOOD: [&str; 11] = [
    "good",
    "good-optional",
    "good-counter",
    "good-name",
    "good-name-case",
    "good-name-universal",
    "good-san",
    "good-policy-short",
    "good-policy-long",
    "good-policy-wide-arc",
    "good-policy-root-2",
];

/// Builds every TSA fixture.
pub(super) fn write(out: &mut Generated) {
    out.extend(files().clone());
}

/// Every TSA fixture, generated in memory once per test run:
/// `tsa-<fault>.exe` for each fault and good fixture.
fn files() -> &'static Files {
    static FILES: OnceLock<Files> = OnceLock::new();
    FILES.get_or_init(|| {
        let mut out = Files::new();
        for fault in FAULTS.iter().copied().chain(GOOD) {
            put(&mut out, format!("tsa-{fault}.exe"), artifact(fault));
        }
        out
    })
}

/// Builds every TSA fixture in memory, so the generator's own checks (each
/// fault edits the TSA certificate or is listed as leaving it unchanged) run
/// in `cargo test`, not only when fixtures are regenerated.
#[test]
fn every_tsa_fault_builds() {
    let tsa = |bytes: &[u8]| {
        certificate_sets(bytes)
            .into_iter()
            .flatten()
            .filter(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test TSA")
            .collect::<Vec<_>>()
    };
    let built = |fault: &str| &files()[&format!("tsa-{fault}.exe")];
    let good = tsa(built("good"));
    assert_eq!(good.len(), 2);
    let mut listed = Vec::new();
    for fault in FAULTS.iter().copied().chain(GOOD) {
        let tsa = tsa(built(fault));
        assert!(!tsa.is_empty(), "{fault}");
        let stripped = fault.strip_prefix("counter-").unwrap_or(fault);
        // A fault listed as leaving the certificate unchanged does so
        // wherever the certificate is embedded.
        if UNCHANGED_TSA_CERTIFICATE.contains(&stripped) {
            assert!(tsa.iter().all(|c| *c == good[0]), "{fault}");
            listed.push(stripped);
        }
    }
    // Every name in the list is a fault the generator writes.
    for name in UNCHANGED_TSA_CERTIFICATE {
        assert!(listed.contains(name), "{name} is not a TSA fault");
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_tsa_fixtures() {
    regenerate("timestamp_structure::write");
}

/// Every certificate set of a committed TSA fixture: the signature's, then each
/// timestamp token's.
fn tsa_certificate_sets(name: &str) -> Vec<Vec<Certificate>> {
    certificate_sets(&std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap())
}

/// Every certificate set of a TSA artifact: the signature's, then each RFC
/// 3161 token's (a countersignature has no set of its own).
fn certificate_sets(bytes: &[u8]) -> Vec<Vec<Certificate>> {
    let pe = pe::Pe::parse(bytes).unwrap();
    let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
    let mut sets = vec![plain(&sd.certs)];
    let fields = sd.signers[0].children().unwrap();
    for attr in fields[6].children().unwrap() {
        let attr = attr.children().unwrap();
        if attr[0].body != cms::COUNTERSIGN {
            for value in attr[1].children().unwrap() {
                sets.push(plain(
                    &cms::SignedData::parse_timestamp_token(value.full)
                        .unwrap()
                        .certs,
                ));
            }
        }
    }
    sets
}

/// The good fixture a committed TSA fixture pairs with: its `paired_good` in
/// `tests/fixtures/manifest.json`, so the manifest is the one record of it.
fn good_pair(name: &str) -> String {
    let manifest = generated_fixtures::manifest();
    let mut found = manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["file"] == name);
    let artifact = found
        .next()
        .unwrap_or_else(|| panic!("{name} not in the manifest"));
    assert!(found.next().is_none(), "{name} listed twice");
    artifact["paired_good"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} has no paired_good"))
        .to_owned()
}

/// Asserts that `name` embeds the certificates of its good pair
/// (`good_pair`) in each of its certificate sets, except that in every set the
/// TSA certificate's TBSCertificate is the one `undo` turns back into the
/// pair's.
fn only_the_tsa_certificate_differs(name: &str, undo: impl Fn(&mut x509_cert::TbsCertificate)) {
    let pair = good_pair(name);
    let (good, bad) = (tsa_certificate_sets(&pair), tsa_certificate_sets(name));
    // The good RFC 3161 fixture has the signature's set and its token's; the
    // good countersignature has the signature's only. The fixture has the
    // same sets as its pair, so for an RFC 3161 pair the comparison covers the
    // token's set too.
    let sets = match pair.as_str() {
        "tsa-good.exe" => 2,
        "tsa-good-counter.exe" => 1,
        other => panic!("{name}: unexpected pair {other}"),
    };
    assert_eq!(good.len(), sets, "{pair}");
    assert_eq!(bad.len(), good.len(), "{name} against {pair}");
    for (good, bad) in good.iter().zip(&bad) {
        assert_eq!(bad.len(), good.len());
        let mut changed = Vec::new();
        for (good, bad) in good.iter().zip(bad).filter(|(good, bad)| good != bad) {
            let mut bad = bad.tbs_certificate.clone();
            undo(&mut bad);
            assert_eq!(bad, good.tbs_certificate, "{name}");
            changed.push(good.tbs_certificate.subject.to_string());
        }
        // Each set changes exactly its TSA certificate.
        assert_eq!(changed, ["CN=rssig test TSA"], "{name}");
    }
}

/// PATH-014's TSA case rests on the TSA certificate of `tsa-repeated-ski.exe`
/// being that of `tsa-good.exe` with one copy of its subjectKeyIdentifier
/// appended, and every other certificate unchanged.
#[test]
fn the_repeated_ski_tsa_certificate_differs_only_by_the_appended_copy() {
    only_the_tsa_certificate_differs("tsa-repeated-ski.exe", |tbs| {
        let extensions = tbs.extensions.as_mut().unwrap();
        let copy = extensions.pop().unwrap();
        assert_eq!(copy.extn_id.to_string(), "2.5.29.14");
        assert!(extensions.contains(&copy));
    });
}

/// PATH-013's TSA cases for an extension the report decodes rest on the TSA
/// certificate of each fixture being that of its good pair with only that
/// extension's value replaced by SEQUENCE { NULL } (critical flag and place
/// kept), a value that does not decode as that extension, and every other
/// certificate unchanged.
#[test]
fn each_malformed_tsa_certificate_differs_only_by_the_extension_value() {
    use ::der::Decode;
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
    // Whether a value decodes as the extension.
    type Decodes = fn(&[u8]) -> bool;
    // The extension each `malformed-` suffix edits in place.
    let edited: [(&str, &str, Decodes); 3] = [
        ("bc", "2.5.29.19", |v| BasicConstraints::from_der(v).is_ok()),
        ("ku", "2.5.29.15", |v| KeyUsage::from_der(v).is_ok()),
        ("eku", "2.5.29.37", |v| {
            ExtendedKeyUsage::from_der(v).is_ok()
        }),
    ];
    // Every `malformed-` fault but `malformed-ski`, which replaces its
    // extension instead (PATH-013's case rests on it not decoding, below), in
    // either form, so a new one is checked without being listed here.
    let decodes: Vec<(String, &str, Decodes)> = FAULTS
        .iter()
        .filter_map(|fault| {
            let suffix = fault
                .strip_prefix("counter-")
                .unwrap_or(fault)
                .strip_prefix("malformed-")?;
            if suffix == "ski" {
                return None;
            }
            let (_, oid, decodes) = edited
                .iter()
                .find(|(s, _, _)| *s == suffix)
                .unwrap_or_else(|| panic!("no extension for {fault}"));
            Some((format!("tsa-{fault}.exe"), *oid, *decodes))
        })
        .collect();
    // The filter finds at least the faults PATH-013's TSA cases pin.
    for pinned in [
        "tsa-malformed-bc.exe",
        "tsa-malformed-ku.exe",
        "tsa-malformed-eku.exe",
        "tsa-counter-malformed-eku.exe",
    ] {
        assert!(
            decodes.iter().any(|(name, _, _)| name == pinned),
            "{pinned}"
        );
    }
    // `malformed-ski` rests on the same value, which is no OCTET STRING.
    assert!(x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(&MALFORMED_VALUE).is_err());
    for (name, oid, decodes) in decodes {
        let name = name.as_str();
        // The value to restore comes from the pair
        // `only_the_tsa_certificate_differs` compares with.
        let good_ext = tsa_certificate_sets(&good_pair(name))[0]
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test TSA")
            .unwrap()
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == oid)
            .unwrap()
            .clone();
        // The good value decodes, so the check below is not vacuous.
        assert!(decodes(good_ext.extn_value.as_bytes()), "{name}");
        assert!(good_ext.critical, "{name}");
        only_the_tsa_certificate_differs(name, |tbs| {
            let extensions = tbs.extensions.as_mut().unwrap();
            let mut found = extensions
                .iter_mut()
                .filter(|e| e.extn_id.to_string() == oid);
            let ext = found.next().unwrap();
            assert!(found.next().is_none(), "{name}");
            assert!(ext.critical, "{name}");
            assert_eq!(ext.extn_value.as_bytes(), MALFORMED_VALUE, "{name}");
            assert!(!decodes(ext.extn_value.as_bytes()), "{name}");
            ext.extn_value = good_ext.extn_value.clone();
        });
    }
}

/// TSA-003's criticality and exclusivity cases rest on each fixture's TSA
/// certificate being that of its good pair, whose extKeyUsage is critical and
/// holds only timeStamping, with only that extension's critical flag cleared
/// and, for the `mixed` ones, codeSigning added after timeStamping: a
/// `noncritical` fixture that verifies by default (and fails under
/// `--require-critical-tsa-eku`) differs from a good one by the flag alone.
#[test]
fn each_noncritical_tsa_eku_fixture_differs_only_by_the_flag_and_listed_usages() {
    use ::der::Decode;
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    let usages = |ext: &x509_cert::ext::Extension| {
        ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
            .unwrap()
            .0
            .iter()
            .map(|id| id.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    let exclusive = vec![trust::TIME_STAMPING.to_vec()];
    let mixed = vec![trust::TIME_STAMPING.to_vec(), trust::CODE_SIGNING.to_vec()];
    for (name, expected) in [
        ("tsa-eku-noncritical.exe", &exclusive),
        ("tsa-counter-eku-noncritical.exe", &exclusive),
        ("tsa-eku-mixed-noncritical.exe", &mixed),
        ("tsa-counter-eku-mixed-noncritical.exe", &mixed),
    ] {
        let good_ext = tsa_certificate_sets(&good_pair(name))[0]
            .iter()
            .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test TSA")
            .unwrap()
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == "2.5.29.37")
            .unwrap()
            .clone();
        assert!(good_ext.critical, "{name}");
        assert_eq!(usages(&good_ext), exclusive, "{name}");
        only_the_tsa_certificate_differs(name, |tbs| {
            let ext = extension(tbs.extensions.as_mut().unwrap(), "2.5.29.37");
            assert!(!ext.critical, "{name}");
            assert_eq!(&usages(ext), expected, "{name}");
            *ext = good_ext.clone();
        });
    }
}

#[test]
fn tsa_committed_faults_preserve_image_and_signature_math() {
    fn math(si: der::Node<'_>, cert: &Certificate) {
        let f = si.children().unwrap();
        let mut signed = f[3].full.to_vec();
        signed[0] = 0x31;
        crypto::verify_spki(
            &cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            crypto::Hash::Sha256,
            f[4].children().unwrap()[0].body,
            &signed,
            f[5].body,
        )
        .unwrap();
    }
    for fault in FAULTS {
        let bytes =
            std::fs::read(generated_fixtures::fixtures_dir().join(format!("tsa-{fault}.exe")))
                .unwrap();
        let pe = pe::Pe::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let (hash, expected) = sd.image_digest().unwrap();
        assert_eq!(pe.digest(hash).unwrap(), expected, "{fault}");
        math(sd.signers[0], &sd.certs[0]);
        let fields = sd.signers[0].children().unwrap();
        for attr in fields[6].children().unwrap() {
            let attr = attr.children().unwrap();
            for value in attr[1].children().unwrap() {
                if attr[0].body == cms::COUNTERSIGN {
                    math(value, &sd.certs[2]);
                } else {
                    let token = cms::SignedData::parse_timestamp_token(value.full).unwrap();
                    // Includes the TSTInfo messageDigest binding; malformed fields
                    // are deliberately signed, rather than signature corruptions,
                    // except in the one fault whose token must fail its own
                    // verification (TSA-006 after TSA-002).
                    let verified = token.verify(token.signers[0], false);
                    if *fault == "name-mismatch-bad-signature" {
                        assert!(verified.is_err(), "{fault}");
                    } else {
                        verified.unwrap();
                    }
                }
            }
        }
        for cert in &sd.certs {
            crypto::verify_spki(
                &identity()
                    .root
                    .tbs_certificate
                    .subject_public_key_info
                    .to_der()
                    .unwrap(),
                crypto::Hash::Sha256,
                cert.signature_algorithm.oid.as_bytes(),
                &cert.tbs_certificate.to_der().unwrap(),
                cert.signature.as_bytes().unwrap(),
            )
            .unwrap();
        }
    }
}

/// TSA-006 at the matcher: what a `tsa` GeneralName must equal in the TSA
/// certificate, for the GeneralNames the fixtures do not cover.
mod tsa_name {
    use super::*;
    use crate::domain::{ErrorCode, Stage};
    use crate::report::DecodedCertificate;
    use crate::verify::budget::{Budget, Counter};
    use crate::verify::timestamp::check_tsa_name;

    /// `tsa_identity()`'s certificate, with a subjectAltName holding `names`
    /// when given. The signature is left as it is: the matcher reads names
    /// only.
    fn certificate(names: Option<&[Vec<u8>]>) -> x509_cert::Certificate {
        let mut cert = tsa_identity().cert;
        if let Some(names) = names {
            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .push(x509_cert::ext::Extension {
                    extn_id: "2.5.29.17".parse().unwrap(),
                    critical: false,
                    extn_value: ::der::asn1::OctetString::new(seq(names)).unwrap(),
                });
        }
        cert
    }

    /// Adds a subjectAltName extension whose value is `value`, decodable or
    /// not.
    fn with_alt_name_value(
        mut cert: x509_cert::Certificate,
        value: Vec<u8>,
    ) -> x509_cert::Certificate {
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: "2.5.29.17".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
        cert
    }

    fn directory_name(name: &str) -> Vec<u8> {
        tlv(0xa4, &Name::from_str(name).unwrap().to_der().unwrap())
    }

    fn check(general_names: &[u8], cert: &x509_cert::Certificate) -> anyhow::Result<()> {
        check_tsa_name(
            &tlv(0xa0, general_names),
            &DecodedCertificate::from_certificate(cert.clone()),
            &Budget::default(),
        )
    }

    /// A directoryName with one commonName of string type `tag`.
    fn common_name(tag: u8, value: &str) -> Vec<u8> {
        tlv(
            0xa4,
            &seq(&[tlv(
                0x31,
                &seq(&[oid(&[85, 4, 3]), tlv(tag, value.as_bytes())]),
            )]),
        )
    }

    /// The `details.reason` of a rejection, if it is a TSA-006 mismatch.
    fn reason(result: anyhow::Result<()>) -> Option<String> {
        let error = result.unwrap_err();
        let error = error.downcast_ref::<VerificationError>()?;
        assert_eq!(error.code, ErrorCode::InvalidTimestamp);
        assert_eq!(error.stage, Stage::Timestamp);
        error.details["reason"].as_str().map(Into::into)
    }

    const MISMATCH: Option<&str> = Some("tsa_name_mismatch");

    #[test]
    fn a_directory_name_matches_the_subject() {
        check(&directory_name("CN=rssig test TSA"), &certificate(None)).unwrap();
        // By OpenSSL's name comparison: ASCII case does not count, nor does
        // the string type (the subject's CN is a UTF8String).
        check(&directory_name("CN=RSSIG Test tsa"), &certificate(None)).unwrap();
        check(&common_name(0x13, "RSSIG TEST TSA"), &certificate(None)).unwrap();
        check(&common_name(0x0c, "rssig test TSA"), &certificate(None)).unwrap();
        // Not beyond it (CRL-T127): a non-ASCII letter's case and a
        // non-ASCII space count, in the subject and in a subjectAltName.
        let cert = with_alt_name_value(
            certificate(None),
            seq(&[common_name(0x0c, "rssig\u{a0}TSA \u{c9}"), tlv(0x82, b"x")]),
        );
        check(&common_name(0x0c, "RSSIG\u{a0}tsa \u{c9}"), &cert).unwrap();
        for other in ["rssig TSA \u{c9}", "rssig\u{a0}TSA \u{e9}"] {
            assert_eq!(
                reason(check(&common_name(0x0c, other), &cert)).as_deref(),
                MISMATCH,
                "{other}"
            );
        }
        assert_eq!(
            reason(check(
                &common_name(0x0c, "rssig\u{a0}test TSA"),
                &certificate(None)
            ))
            .as_deref(),
            MISMATCH
        );
        assert_eq!(
            reason(check(
                &directory_name("CN=rssig other TSA"),
                &certificate(None)
            ))
            .as_deref(),
            MISMATCH
        );
    }

    #[test]
    fn a_directory_name_also_matches_one_in_the_subject_alt_name() {
        let cert = certificate(Some(&[
            tlv(0x82, b"tsa.example.invalid"),
            directory_name("CN=rssig alternative TSA"),
        ]));
        check(&directory_name("CN=rssig alternative TSA"), &cert).unwrap();
        check(&directory_name("CN=RSSIG ALTERNATIVE TSA"), &cert).unwrap();
        check(&directory_name("CN=rssig test TSA"), &cert).unwrap();
        assert_eq!(
            reason(check(&directory_name("CN=rssig other TSA"), &cert)).as_deref(),
            MISMATCH
        );
    }

    #[test]
    fn any_other_general_name_matches_a_subject_alt_name_entry_by_its_der() {
        let cert = certificate(Some(&[tlv(0x82, b"tsa.example.invalid")]));
        check(&tlv(0x82, b"tsa.example.invalid"), &cert).unwrap();
        // Exact bytes, as OpenSSL's GENERAL_NAME_cmp compares a dNSName:
        // another case is another name.
        assert_eq!(
            reason(check(&tlv(0x82, b"TSA.example.invalid"), &cert)).as_deref(),
            MISMATCH
        );
        // The same bytes as another kind of name do not match.
        assert_eq!(
            reason(check(&tlv(0x81, b"tsa.example.invalid"), &cert)).as_deref(),
            MISMATCH
        );
        // The subject is not a dNSName, and a certificate without a
        // subjectAltName has nothing else to match.
        assert_eq!(
            reason(check(&tlv(0x82, b"rssig test TSA"), &certificate(None))).as_deref(),
            MISMATCH
        );
    }

    /// The names PATH-013 finds malformed in a path certificate's
    /// subjectAltName (an x400Address, which x509-cert does not decode, and a
    /// dNSName that is not IA5) are malformed here too, in the `tsa` field and
    /// in the subjectAltName, so integrity-only verification does not accept
    /// what trusted verification rejects; OpenSSL would compare them by bytes.
    #[test]
    fn names_path_013_finds_malformed_are_rejected() {
        let x400 = tlv(0xa3, &seq(&[tlv(0x61, &[])]));
        let latin = tlv(0x82, b"t\xe9sa.example.invalid");
        let dns = tlv(0x82, b"tsa.example.invalid");
        for name in [x400, latin] {
            let cert = certificate(Some(&[name.clone(), dns.clone()]));
            assert!(
                !crate::trust::subject_alt_name_decodes(&seq(&[name.clone(), dns.clone()])),
                "{name:02x?}"
            );
            assert_eq!(reason(check(&name, &cert)), None, "{name:02x?}");
            assert_eq!(reason(check(&dns, &cert)), None, "{name:02x?}");
            assert_eq!(
                reason(check(&name, &certificate(None))),
                None,
                "{name:02x?}"
            );
        }
    }

    #[test]
    fn a_tsa_field_that_is_not_one_general_name_is_rejected_before_matching() {
        let cert = certificate(None);
        let name = directory_name("CN=rssig test TSA");
        // Two GeneralNames, a SEQUENCE, a tag outside GeneralName, a
        // directoryName holding no Name and nothing at all are malformed, not
        // mismatches.
        assert_eq!(reason(check(&[name.clone(), name].concat(), &cert)), None);
        assert_eq!(reason(check(&seq(&[]), &cert)), None);
        assert_eq!(reason(check(&tlv(0x89, &[]), &cert)), None);
        assert_eq!(reason(check(&tlv(0xa4, &[]), &cert)), None);
        assert_eq!(reason(check(&tlv(0xa4, &tlv(4, &[])), &cert)), None);
        // A SEQUENCE that is not a Name is malformed, not compared by bytes,
        // even against a subjectAltName entry with the same bytes.
        let not_a_name = tlv(0xa4, &seq(&[tlv(2, &[0])]));
        assert_eq!(reason(check(&not_a_name, &cert)), None);
        assert_eq!(
            reason(check(
                &not_a_name,
                &with_alt_name_value(certificate(None), seq(std::slice::from_ref(&not_a_name)))
            )),
            None
        );
        assert_eq!(reason(check(&[], &cert)), None);
    }

    /// The alternatives OpenSSL decodes by structure (otherName,
    /// ediPartyName, registeredID) must decode, in the `tsa` field and in the
    /// subjectAltName, even when the bytes are equal; well-formed ones compare
    /// by DER.
    #[test]
    fn structured_general_names_must_decode() {
        let other_name = tlv(
            0xa0,
            &[oid(&[42, 3, 4]), tlv(0xa0, &tlv(0x0c, b"tsa"))].concat(),
        );
        let registered_id = tlv(0x88, &[42, 3, 4]);
        let cert = certificate(Some(&[other_name.clone(), registered_id.clone()]));
        check(&other_name, &cert).unwrap();
        check(&registered_id, &cert).unwrap();
        // An otherName without its value, a registeredID that is not an OID
        // and an ediPartyName without its partyName.
        for malformed in [
            tlv(0xa0, &oid(&[42, 3, 4])),
            tlv(0x88, &[0x80]),
            tlv(0xa5, &tlv(0xa0, &tlv(0x0c, b"x"))),
        ] {
            let cert = certificate(Some(std::slice::from_ref(&malformed)));
            assert_eq!(reason(check(&malformed, &cert)), None, "{malformed:02x?}");
            // In the subjectAltName only, too, before or after the entry
            // that matches: the whole extension decodes first.
            let dns = tlv(0x82, b"tsa.example.invalid");
            for names in [
                [malformed.clone(), dns.clone()],
                [dns.clone(), malformed.clone()],
            ] {
                let cert = certificate(Some(&names));
                assert_eq!(reason(check(&dns, &cert)), None, "{malformed:02x?}");
            }
        }
    }

    /// x509-cert decodes these alternatives more strictly than OpenSSL, so
    /// rssig rejects well-formed values OpenSSL would compare: an
    /// ediPartyName whose partyName is a BMPString, a registeredID longer
    /// than 39 bytes, an OID with an arc above 2^32-1 (registeredID and
    /// otherName type-id) and an RDN that repeats an attribute. TSA-006
    /// records the departure; a change that accepts them fails here. A multi-valued RDN out of DER order is not one of
    /// them: it decodes, as in OpenSSL.
    #[test]
    fn stricter_than_openssl_decoding_rejects() {
        let dns = tlv(0x82, b"tsa.example.invalid");
        let long_oid: Vec<u8> = [42].into_iter().chain([1; 40]).collect();
        let attribute =
            |oid_bytes: &[u8], value: &str| seq(&[oid(oid_bytes), tlv(0x0c, value.as_bytes())]);
        // DER sorts a SET OF by encoding; the longer O attribute first is out
        // of order.
        let unsorted = tlv(
            0xa4,
            &seq(&[tlv(
                0x31,
                &[
                    attribute(&[85, 4, 10], "rssig organization"),
                    attribute(&[85, 4, 3], "x"),
                ]
                .concat(),
            )]),
        );
        let cert = certificate(Some(&[unsorted.clone(), dns.clone()]));
        check(&unsorted, &cert).unwrap();
        check(&dns, &cert).unwrap();
        // 2.25.<a 128-bit UUID>: one arc above 2^32-1.
        let uuid_oid: Vec<u8> = [0x69].into_iter().chain([0xff; 18]).chain([0x7f]).collect();
        let repeated = tlv(
            0xa4,
            &seq(&[tlv(
                0x31,
                &[attribute(&[85, 4, 3], "x"), attribute(&[85, 4, 3], "x")].concat(),
            )]),
        );
        for name in [
            tlv(0xa5, &tlv(0xa1, &tlv(0x1e, &[0, b't', 0, b's', 0, b'a']))),
            tlv(0x88, &long_oid),
            tlv(0x88, &uuid_oid),
            tlv(
                0xa0,
                &[tlv(6, &uuid_oid), tlv(0xa0, &tlv(0x0c, b"x"))].concat(),
            ),
            repeated,
        ] {
            let cert = certificate(Some(&[name.clone(), dns.clone()]));
            assert_eq!(reason(check(&name, &cert)), None, "{name:02x?}");
            assert_eq!(reason(check(&dns, &cert)), None, "{name:02x?}");
        }
    }

    /// Every subjectAltName is searched, as OpenSSL does: a name the second
    /// one holds matches.
    #[test]
    fn every_subject_alt_name_is_searched() {
        let dns = tlv(0x82, b"tsa.example.invalid");
        let cert = with_alt_name_value(
            certificate(Some(&[tlv(0x82, b"other.example.invalid")])),
            seq(std::slice::from_ref(&dns)),
        );
        check(&dns, &cert).unwrap();
    }

    /// A subjectAltName that has to be searched and does not decode fails
    /// the token, as OpenSSL's `X509_get_ext_d2i` does, even when a later
    /// one would match; a subject that matches first needs no search.
    #[test]
    fn a_subject_alt_name_that_does_not_decode_fails_closed() {
        let dns = tlv(0x82, b"tsa.example.invalid");
        for garbage in [
            vec![0x05, 0x00],
            seq(&[tlv(0x89, &[])]),
            seq(&[tlv(0xa4, &seq(&[tlv(2, &[0])]))]),
        ] {
            let cert = with_alt_name_value(
                with_alt_name_value(certificate(None), garbage.clone()),
                seq(std::slice::from_ref(&dns)),
            );
            assert_eq!(reason(check(&dns, &cert)), None, "{garbage:02x?}");
            check(&directory_name("CN=rssig test TSA"), &cert).unwrap();
        }
    }

    /// TSA-006 by reading each subjectAltName and comparing each name as it comes,
    /// decoded whole: what `check_tsa_name` did before LIMIT-T068, but for the
    /// mismatch report. Its failure's text and what it charges.
    fn reading_each(field: &[u8], cert: &DecodedCertificate, charged: &mut usize) -> Judged {
        use crate::trust::{CanonicalName, subject_alt_name_decodes};
        use x509_cert::ext::pkix::name::GeneralName;
        let directory = |node: der::Node<'_>| {
            let name = der::one(node.body, 0x30).ok()?.full.to_vec();
            (node.tag == 0xa4).then(|| CanonicalName::new(name))
        };
        let mut body = der::one(field, 0xa0).unwrap().body;
        let name = der::take(&mut body).unwrap();
        assert!(body.is_empty());
        let readable = crate::universal_string::readable(
            name.full,
            crate::universal_string::Kind::GeneralName,
        );
        let decoded = readable.and_then(|der| <GeneralName as ::der::Decode>::from_der(&der));
        if decoded.is_err() {
            return Err(Some("TSTInfo tsa is not a GeneralName".into()));
        }
        let wanted = directory(name);
        let mut same = |wanted: &CanonicalName, other: &CanonicalName| {
            *charged += wanted.der().len() + other.der().len();
            wanted.matches(other)
        };
        if let Some(wanted) = &wanted {
            let subject = crate::universal_string::name_der(&cert.tbs_certificate.subject);
            if same(wanted, &CanonicalName::new(subject.unwrap())) {
                return Ok(());
            }
        }
        for extension in cert.tbs_certificate.extensions.iter().flatten() {
            if extension.extn_id.to_string() != "2.5.29.17" {
                continue;
            }
            let value = extension.extn_value.as_bytes();
            if !subject_alt_name_decodes(value) {
                let text = "TSA certificate subjectAltName does not decode";
                return Err(Some(text.into()));
            }
            let entries = der::one(value, 0x30).unwrap().children();
            for entry in entries.map_err(|error| Some(error.to_string()))? {
                if match (&wanted, directory(entry)) {
                    (Some(wanted), Some(entry)) => same(wanted, &entry),
                    _ => entry.full == name.full,
                } {
                    return Ok(());
                }
            }
        }
        Err(None)
    }

    /// Whether a name matched, or its failure's text, `None` for a mismatch.
    type Judged = Result<(), Option<String>>;

    /// LIMIT-T068: what is kept of a certificate's names answers as reading each of
    /// them for the token does (`reading_each`): the match, the failure, what is
    /// charged, and from what limit of `decoded_bytes` on it is refused.
    #[test]
    fn the_kept_names_answer_as_reading_each_does() {
        let rdn = |attributes: &[Vec<u8>]| tlv(0x31, &attributes.concat());
        let attribute = |tag: u8, value: &[u8]| seq(&[oid(&[85, 4, 3]), tlv(tag, value)]);
        let other = |value: &[u8]| seq(&[oid(&[85, 4, 10]), tlv(0x0c, value)]);
        let name = |rdns: &[Vec<u8>]| tlv(0xa4, &seq(rdns));
        let text = |text: &str| name(&[rdn(&[attribute(0x0c, text.as_bytes())])]);
        let ucs4 = |tag| attribute(tag, &[0, 0, 0, b'a']);
        let dns = |name: &[u8]| tlv(0x82, name);
        // One that does not read: a BMPString that is no text.
        let no_text = name(&[rdn(&[attribute(0x1e, &[0xd8, 0])])]);
        let placeholder = name(&[rdn(&[ucs4(0xdc)])]);
        // A bad RDN after good ones: the whole is compared by its octets.
        let bad_last = name(&[rdn(&[other(b"o")]), rdn(&[attribute(0x1e, &[0])])]);
        let good: Vec<Vec<u8>> = vec![
            text("a"),
            text("A "),
            text("b"),
            // As the subject.
            text("RSSIG test TSA"),
            name(&[]),
            name(&[rdn(&[])]),
            name(&[rdn(&[]), rdn(&[])]),
            name(&[rdn(&[attribute(0x0c, b"a"), other(b"b")])]),
            name(&[rdn(&[other(b"B"), attribute(0x13, b"A")])]),
            name(&[rdn(&[attribute(0x0c, b"a")]), rdn(&[other(b"b")])]),
            placeholder.clone(),
            dns(b"a"),
            dns(b"A"),
            dns(b""),
            tlv(0x86, b"a"),
        ];
        // Read in the field, or in an extension, alone.
        let mut fields = good.clone();
        fields.extend([
            name(&[rdn(&[ucs4(0x1c)])]),
            name(&[rdn(&[ucs4(0x1c), other(b"b")])]),
            no_text.clone(),
            bad_last.clone(),
        ]);
        let lone_universal = name(&[rdn(&[ucs4(0x1c)])]);
        let paired_universal = name(&[rdn(&[ucs4(0x1c), other(b"b")])]);
        let compared_by_octets = vec![no_text, placeholder, bad_last];
        let malformed = vec![text("before"), tlv(0x89, &[])];
        let many = |count| vec![dns(b"many"); count];
        let one = |at: usize| vec![good[at].clone()];
        let repeated = |at: usize| vec![good[at].clone(); 300];
        let repeats = [&good[..3], &good[..5], &good[..]].concat();
        let certificates: Vec<Vec<Vec<Vec<u8>>>> = vec![
            vec![],
            vec![vec![]],
            vec![vec![], one(0)],
            vec![good.clone()],
            vec![good.iter().rev().cloned().collect()],
            vec![repeats.clone()],
            vec![repeated(4), repeated(5), repeats],
            vec![compared_by_octets.clone()],
            vec![one(2), compared_by_octets, one(0)],
            vec![one(0), malformed.clone(), one(2)],
            vec![malformed, one(0)],
            vec![one(0), vec![lone_universal], one(2)],
            vec![one(0), vec![paired_universal], one(2)],
            vec![many(16_385), one(0)],
            vec![one(0), many(16_385), one(2)],
            vec![[many(16_383), one(0)].concat(), one(2)],
        ];
        for (at, extensions) in certificates.iter().enumerate() {
            let cert = extensions.iter().fold(certificate(None), |cert, names| {
                with_alt_name_value(cert, seq(names))
            });
            let shared = DecodedCertificate::from_certificate(cert);
            for wanted in &fields {
                let field = tlv(0xa0, wanted);
                let what = format!("{wanted:02x?} of {at}");
                let mut charged = 0;
                let expected = reading_each(&field, &shared, &mut charged);
                // What a mismatch charges for its report.
                let report = match expected {
                    Err(None) => 2 * wanted.len() + 8 * shared.der().len(),
                    _ => 0,
                };
                let judged = |limit| {
                    let budget = Budget {
                        decoded_bytes: Counter::new("decoded_bytes", limit),
                        ..Budget::default()
                    };
                    let result = check_tsa_name(&field, &shared, &budget);
                    (result, budget.decoded_bytes.used())
                };
                let (result, used) = judged(1 << 30);
                assert_eq!(used, charged + report, "{what}");
                match (&expected, result) {
                    (Ok(()), result) => result.unwrap_or_else(|error| panic!("{what}: {error}")),
                    (Err(None), result) => {
                        assert_eq!(reason(result).as_deref(), MISMATCH, "{what}")
                    }
                    (Err(Some(text)), result) => {
                        let error = result.unwrap_err();
                        assert_eq!(error.to_string(), *text, "{what}");
                        assert!(error.downcast_ref::<VerificationError>().is_none());
                        let causes = if text.contains("not a GeneralName") {
                            2
                        } else {
                            1
                        };
                        assert_eq!(error.chain().count(), causes, "{what}");
                    }
                }
                let refused = |limit| {
                    let error = judged(limit).0.err()?;
                    let error = error.downcast_ref::<VerificationError>()?;
                    Some(error.code == ErrorCode::ResourceLimitExceeded)
                };
                assert_ne!(refused(charged + report), Some(true), "{what}");
                if charged + report > 0 {
                    assert_eq!(refused(charged + report - 1), Some(true), "{what}");
                }
            }
        }
    }

    /// LIMIT-T068: tokens that ask one certificate for a name of their own read
    /// its subjectAltNames once between them.
    #[test]
    fn a_tsa_certificates_names_are_read_once() {
        use crate::set_order::elements;
        let names: Vec<_> = (0..8)
            .map(|n| directory_name(&format!("CN=rssig TSA {n}")))
            .chain([tlv(0x82, b"tsa.example.invalid")])
            .collect();
        let cert = DecodedCertificate::from_certificate(certificate(Some(&names)));
        // Of each directoryName, the field's too: itself and its one RDN, then
        // that RDN again as its digest is made.
        let field = |name: &[u8]| {
            elements::take();
            check_tsa_name(&tlv(0xa0, name), &cert.clone(), &Budget::default()).unwrap();
            elements::take().1
        };
        let first = field(&names[7]);
        let later: Vec<_> = names.iter().map(|name| field(name)).collect();
        assert_eq!(later, [&[2; 8][..], &[0]].concat());
        assert_eq!(first, 2 + 8 * 3 + 1);
    }

    /// Every name comparison is charged to the budget, so many directoryNames
    /// in the subjectAltName cannot make a large `tsa` Name cost unbounded
    /// work.
    #[test]
    fn name_comparisons_are_charged_to_the_budget() {
        let wanted = directory_name("CN=rssig alternative TSA");
        let others: Vec<Vec<u8>> = (0..64)
            .map(|i| directory_name(&format!("CN=rssig TSA {i}")))
            .chain([wanted.clone()])
            .collect();
        let cert = certificate(Some(&others));
        check(&wanted, &cert).unwrap();
        let budget = Budget {
            decoded_bytes: Counter::new("decoded_bytes", 64 * wanted.len()),
            ..Budget::default()
        };
        let error = check_tsa_name(
            &tlv(0xa0, &wanted),
            &DecodedCertificate::from_certificate(cert),
            &budget,
        )
        .unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    }

    /// The mismatch report's hex `tsa_name` is charged too: a budget that
    /// covers the certificate's report but not the hex is exceeded.
    #[test]
    fn a_mismatch_charges_the_reported_name_to_the_budget() {
        use ::der::Encode;
        let cert = certificate(None);
        let name = tlv(0x82, &[b'a'; 100]);
        let certificate_charge = 8 * cert.to_der().unwrap().len();
        let run = |limit| {
            let budget = Budget {
                decoded_bytes: Counter::new("decoded_bytes", limit),
                ..Budget::default()
            };
            let error = check_tsa_name(
                &tlv(0xa0, &name),
                &DecodedCertificate::from_certificate(cert.clone()),
                &budget,
            )
            .unwrap_err();
            error.downcast_ref::<VerificationError>().unwrap().code
        };
        assert_eq!(
            run(certificate_charge + 2 * name.len()),
            ErrorCode::InvalidTimestamp
        );
        assert_eq!(
            run(certificate_charge + 2 * name.len() - 1),
            ErrorCode::ResourceLimitExceeded
        );
    }

    /// The mismatch error reports the TSA certificate, so it charges the
    /// certificate's bytes as the success path does; a match reports nothing
    /// and a dNSName compares nothing it charges.
    #[test]
    fn a_mismatch_charges_the_reported_certificate_to_the_budget() {
        let dns = tlv(0x82, b"tsa.example.invalid");
        let cert = certificate(Some(std::slice::from_ref(&dns)));
        let budget = |limit| Budget {
            decoded_bytes: Counter::new("decoded_bytes", limit),
            ..Budget::default()
        };
        let cert = DecodedCertificate::from_certificate(cert);
        check_tsa_name(&tlv(0xa0, &dns), &cert, &budget(0)).unwrap();
        // Enough for the hex name, not for the certificate.
        let other = tlv(0x82, b"other.example.invalid");
        let error =
            check_tsa_name(&tlv(0xa0, &other), &cert, &budget(2 * other.len())).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    }
}

/// PATH-039 (PATH-T032): `tsa-no-aki.exe`'s TSA certificate is
/// `tsa-good.exe`'s without its authorityKeyIdentifier and nothing else.
#[test]
fn the_tsa_certificate_without_an_authority_key_identifier_differs_only_by_it() {
    let good = tsa_certificate_sets("tsa-good.exe")[0]
        .iter()
        .find(|c| c.tbs_certificate.subject.to_string() == "CN=rssig test TSA")
        .unwrap()
        .clone();
    let extensions = good.tbs_certificate.extensions.unwrap();
    let at = extensions
        .iter()
        .position(|e| e.extn_id.to_string() == "2.5.29.35")
        .expect("tsa-good.exe's TSA certificate carries an authorityKeyIdentifier");
    let aki = extensions[at].clone();
    only_the_tsa_certificate_differs("tsa-no-aki.exe", move |tbs| {
        tbs.extensions.as_mut().unwrap().insert(at, aki.clone())
    });
}
