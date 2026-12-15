//! POLICY-001 to POLICY-004 fixtures: files with a primary and nested
//! signatures that pass or fail on their own, so `--signatures all` and
//! `--signatures any` can be told apart. Public deterministic test-only keys;
//! never execute or install these files.
use super::*;
use crate::domain::{ErrorCode, Stage};

/// How one signature of a fixture is made. Every signature signs its own
/// SpcIndirectDataContent for the same file.
#[derive(Clone, Copy)]
pub(super) enum Sig {
    /// The test publisher, SHA-256: verifies under the test root.
    Good,
    /// The test publisher, SHA-256, with its signature value changed:
    /// `invalid_signature` at `cms`.
    BadSignature,
    /// A SignedData envelope that does not parse: `malformed_cms` at `cms`.
    Malformed,
    /// The test publisher with a SHA-1 image digest: `weak_algorithm` unless
    /// SHA-1 is allowed. PE only.
    Sha1Content,
    /// A second certificate with the test publisher's subject and another key,
    /// issued by the test root: verifies, but is not the test publisher's
    /// certificate.
    OtherSigner,
    /// A publisher certificate issued by a root the cases do not trust:
    /// `untrusted_root` under trusted verification.
    Untrusted,
}

/// A leaf code-signing certificate for `subject` with `seed`'s key, issued by
/// `issuer` with `issuer_key`.
fn leaf(
    issuer: &Name,
    issuer_key: &SigningKey,
    seed: u8,
    serial: u32,
) -> (SigningKey, Certificate) {
    let key = SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: issuer.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str("CN=rssig test publisher").unwrap(),
        SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap(),
        issuer_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
        ]))
        .unwrap();
    (key, builder.build::<p256::ecdsa::DerSignature>().unwrap())
}

/// The second test-publisher certificate (`Sig::OtherSigner`).
fn other_signer() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| {
        let id = identity();
        let (key, cert) = leaf(&id.root.tbs_certificate.subject, &id.root_key, 21, 3);
        Identity {
            key,
            cert,
            root_key: id.root_key.clone(),
            root: id.root.clone(),
        }
    })
}

/// A publisher under a root no case configures (`Sig::Untrusted`).
fn untrusted() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| {
        let root_key = SigningKey::from_bytes((&[25u8; 32]).into()).unwrap();
        let name = Name::from_str("CN=rssig policy untrusted root").unwrap();
        let root = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            Validity {
                not_before: tm(NOW - 10000),
                not_after: tm(NOW + 10000),
            },
            name.clone(),
            SubjectPublicKeyInfoOwned::from_key(*root_key.verifying_key()).unwrap(),
            &root_key,
        )
        .unwrap()
        .build::<p256::ecdsa::DerSignature>()
        .unwrap();
        let (key, cert) = leaf(&name, &root_key, 27, 2);
        Identity {
            key,
            cert,
            root_key,
            root,
        }
    })
}

/// A SignedData for `sig` over `content(hash)`, carrying `unsigned` in its
/// SignerInfo (the nested signatures).
fn signature(
    content: &dyn Fn(crypto::Hash) -> Vec<u8>,
    sig: Sig,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    let id = match sig {
        Sig::Malformed => {
            // The SignedData holds a version and nothing else.
            return seq(&[oid(cms::SIGNED_DATA), tlv(0xa0, &seq(&[vec![2, 1, 1]]))]);
        }
        Sig::OtherSigner => other_signer(),
        Sig::Untrusted => untrusted(),
        Sig::Good | Sig::BadSignature | Sig::Sha1Content => identity(),
    };
    let hash = if matches!(sig, Sig::Sha1Content) {
        crypto::Hash::Sha1
    } else {
        crypto::Hash::Sha256
    };
    let content = content(hash);
    let body = der::one(&content, 0x30).unwrap().body;
    let mut si = signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
    if matches!(sig, Sig::BadSignature) {
        // RFC 6979 signing is deterministic, so the SignerInfo without
        // unsigned attributes ends with the same signature OCTET STRING.
        let plain = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
        let fields = der::one(&plain, 0x30).unwrap().children().unwrap();
        let value = fields.last().unwrap().full;
        let at = si.windows(value.len()).position(|w| w == value).unwrap();
        si[at + value.len() - 1] ^= 1;
    }
    signed_data(id, content, cms::INDIRECT, si)
}

/// A primary signature with `nested` in one nested-signature attribute, in
/// that order.
pub(super) fn cms(
    content: &dyn Fn(crypto::Hash) -> Vec<u8>,
    primary: Sig,
    nested: &[Sig],
) -> Vec<u8> {
    let unsigned = if nested.is_empty() {
        vec![]
    } else {
        let values: Vec<u8> = nested
            .iter()
            .flat_map(|sig| signature(content, *sig, vec![]))
            .collect();
        vec![attr(cms::NESTED, values)]
    };
    signature(content, primary, unsigned)
}

/// The CMS an AppX fixture fault starting with `policy-` signs `content`
/// with, or `None` for any other fault.
pub(super) fn appx_cms(fault: &str, content: &[u8]) -> Option<Vec<u8>> {
    if fault == "policy-embeds-other" {
        // The test publisher signs; the second certificate is only embedded.
        let body = der::one(content, 0x30).unwrap().body;
        let si = signer_info(identity(), body, Some(cms::INDIRECT), vec![], vec![]);
        return Some(signed_data_extra(
            identity(),
            content.to_vec(),
            cms::INDIRECT,
            si,
            vec![other_signer().cert.to_der().unwrap()],
        ));
    }
    // POLICY-002 (POLICY-T007): one SignedData with two SignerInfos, the
    // test publisher's (A) then the second certificate's (B), each of which
    // would verify on its own: an MSIX/AppX SignedData holds one. As the
    // primary signature (`policy-two-signers`, `policy-bundle-two-signers`)
    // or as the nested signature of A's primary (`policy-nested-two-signers`).
    let two_signers = || {
        let infos: Vec<u8> = [Sig::Good, Sig::OtherSigner]
            .iter()
            .flat_map(|sig| {
                let signed = cms(&|_| content.to_vec(), *sig, &[]);
                let envelope = der::one(&signed, 0x30).unwrap().children().unwrap();
                let fields = der::one(envelope[1].body, 0x30)
                    .unwrap()
                    .children()
                    .unwrap();
                fields.last().unwrap().body.to_vec()
            })
            .collect();
        signed_data_extra(
            identity(),
            content.to_vec(),
            cms::INDIRECT,
            infos,
            vec![other_signer().cert.to_der().unwrap()],
        )
    };
    match fault {
        "policy-two-signers" | "policy-bundle-two-signers" => return Some(two_signers()),
        "policy-nested-two-signers" => {
            return Some(signature(
                &|_| content.to_vec(),
                Sig::Good,
                vec![attr(cms::NESTED, two_signers())],
            ));
        }
        _ => {}
    }
    let (primary, nested): (Sig, &[Sig]) = match fault {
        "policy-bad-primary" => (Sig::BadSignature, &[Sig::Good]),
        "policy-both-bad" => (Sig::BadSignature, &[Sig::Malformed]),
        "policy-other-signer" | "policy-shared-nested" => (Sig::BadSignature, &[Sig::OtherSigner]),
        "policy-good-other-nested" | "policy-nested-beside-primary" => {
            (Sig::Good, &[Sig::OtherSigner])
        }
        "policy-other-alone" => (Sig::OtherSigner, &[]),
        _ => return None,
    };
    Some(cms(&|_| content.to_vec(), primary, nested))
}

/// The SpcIndirectDataContent of `base_pe(true)` with a `hash` image digest.
fn pe_content(hash: crypto::Hash) -> Vec<u8> {
    let base = base_pe(true);
    match hash {
        crypto::Hash::Sha256 => image_content(&base, true, None),
        crypto::Hash::Sha1 => {
            let d = 152 + 144;
            let digest = hash.digest(&[&base[..216], &base[220..d], &base[d + 8..1024]].concat());
            seq(&[
                seq(&[
                    oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15]),
                    seq(&[vec![3, 1, 0], tlv(0xa0, &tlv(0xa2, &tlv(0x80, &[])))]),
                ]),
                seq(&[
                    seq(&[oid(&[43, 14, 3, 2, 26]), vec![5, 0]]),
                    tlv(4, &digest),
                ]),
            ])
        }
        _ => unreachable!(),
    }
}

fn pe(primary: Sig, nested: &[Sig]) -> Vec<u8> {
    attach(base_pe(true), &cms(&pe_content, primary, nested), true)
}

/// A PE32+ whose certificate table holds one WIN_CERTIFICATE per payload, in
/// order, each padded to 8 bytes as `attach` pads one.
fn pe_entries(payloads: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = base_pe(true);
    let directory = 152 + 144;
    let start = bytes.len();
    for payload in payloads {
        let entry = bytes.len();
        let len = 8 + payload.len();
        bytes.extend((len as u32).to_le_bytes());
        bytes.extend([0, 2, 2, 0]);
        bytes.extend(payload);
        bytes.resize(entry + ((len + 7) & !7), 0);
    }
    let size = bytes.len() - start;
    bytes[directory..directory + 4].copy_from_slice(&(start as u32).to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes
}

/// Every policy fixture, generated in memory once per test run.
fn files() -> &'static Files {
    static FILES: OnceLock<Files> = OnceLock::new();
    FILES.get_or_init(|| {
        let mut out = Files::new();
        for (name, primary, nested) in [
            (
                "policy-bad-primary-good-nested.exe",
                Sig::BadSignature,
                &[Sig::Good][..],
            ),
            (
                "policy-bad-primary-untrusted-nested.exe",
                Sig::BadSignature,
                &[Sig::Untrusted],
            ),
            (
                "policy-bad-primary-malformed-nested.exe",
                Sig::BadSignature,
                &[Sig::Malformed],
            ),
            (
                "policy-good-primary-malformed-nested.exe",
                Sig::Good,
                &[Sig::Malformed],
            ),
            (
                "policy-sha1-primary-sha256-nested.exe",
                Sig::Sha1Content,
                &[Sig::Good],
            ),
            (
                "policy-good-primary-untrusted-then-bad-nested.exe",
                Sig::Good,
                &[Sig::Untrusted, Sig::BadSignature],
            ),
        ] {
            put(&mut out, name, pe(primary, nested));
        }
        // One SignedData with two SignerInfos: a valid one, then one whose
        // signature value is changed.
        let signers: Vec<u8> = [Sig::Good, Sig::BadSignature]
            .iter()
            .flat_map(|sig| {
                let signed = cms(&pe_content, *sig, &[]);
                let envelope = der::one(&signed, 0x30).unwrap().children().unwrap();
                let fields = der::one(envelope[1].body, 0x30)
                    .unwrap()
                    .children()
                    .unwrap();
                fields.last().unwrap().body.to_vec()
            })
            .collect();
        let content = pe_content(crypto::Hash::Sha256);
        put(
            &mut out,
            "policy-good-then-bad-signers.exe",
            attach(
                base_pe(true),
                &signed_data(identity(), content, cms::INDIRECT, signers),
                true,
            ),
        );
        let entry = |sig: Sig| cms(&pe_content, sig, &[]);
        let trailing = [entry(Sig::Good), vec![1]].concat();
        for (name, entries) in [
            (
                "policy-good-then-malformed-entries.exe",
                [entry(Sig::Good), entry(Sig::Malformed)],
            ),
            (
                "policy-bad-then-good-entries.exe",
                [entry(Sig::BadSignature), entry(Sig::Good)],
            ),
            (
                "policy-good-then-trailing-entries.exe",
                [entry(Sig::Good), trailing],
            ),
        ] {
            put(&mut out, name, pe_entries(&entries));
        }
        // The bundles read no other generator's files.
        let inputs = Files::new();
        let inputs = Generated::new(&inputs);
        for (name, fault) in [
            (
                "policy-appxbundle-child-bad-primary.msixbundle",
                "policy-child-bad-primary",
            ),
            (
                "policy-appxbundle-child-both-bad.msixbundle",
                "policy-child-both-bad",
            ),
            (
                "policy-appxbundle-bad-primary.msixbundle",
                "policy-bad-primary",
            ),
            (
                "policy-appxbundle-other-signer.msixbundle",
                "policy-other-signer",
            ),
            (
                "policy-appxbundle-shared-nested-signer.msixbundle",
                "policy-shared-nested",
            ),
            (
                "policy-appxbundle-member-signed-by-nested-signer.msixbundle",
                "policy-good-other-nested",
            ),
            (
                "policy-appxbundle-child-other-signer.msixbundle",
                "policy-child-other-signer",
            ),
            (
                "policy-appxbundle-member-signed-by-embedded-certificate.msixbundle",
                "policy-embeds-other",
            ),
            (
                "policy-appxbundle-member-two-signers.msixbundle",
                "policy-child-two-signers",
            ),
            (
                "policy-appxbundle-bundle-two-signers.msixbundle",
                "policy-bundle-two-signers",
            ),
            // Under `all` only primaries bind: a nested signature by B on
            // either side, beside A's primary, binds nothing and stops nothing.
            (
                "policy-appxbundle-nested-signer-beside-primary.msixbundle",
                "policy-nested-beside-primary",
            ),
            (
                "policy-appxbundle-member-nested-signer-beside-primary.msixbundle",
                "policy-child-good-other-nested",
            ),
        ] {
            put(
                &mut out,
                name,
                appx_fixtures::bundle(&inputs, fault, crypto::Hash::Sha256),
            );
        }
        // POLICY-002 (POLICY-T007): a package whose signature, or whose
        // primary's nested signature, holds two SignerInfos.
        for (name, fault) in [
            ("policy-appx-two-signers.msix", "policy-two-signers"),
            (
                "policy-appx-nested-two-signers.msix",
                "policy-nested-two-signers",
            ),
        ] {
            put(
                &mut out,
                name,
                appx_fixtures::package(&inputs, fault, crypto::Hash::Sha256),
            );
        }
        // Nor any committed fixture, which `generate_each` could not check.
        assert_eq!(
            inputs.into_parts(),
            (Files::new(), Default::default(), Default::default())
        );
        out
    })
}

/// Builds every policy fixture.
pub(super) fn write(out: &mut Generated) {
    out.extend(files().clone());
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_policy_fixtures() {
    regenerate("signature_policy::write");
}

/// Each policy fixture pins something no other fixture does: none repeats
/// the bytes of another committed fixture, which could then drift apart from
/// it. `committed_fixtures_match_their_generators` compares their bytes.
#[test]
fn no_policy_fixture_repeats_another() {
    let manifest = generated_fixtures::manifest();
    for (name, bytes) in files() {
        let digest = crate::domain::hex(&crypto::Hash::Sha256.digest(bytes));
        let twins: Vec<&str> = manifest["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["sha256"] == digest.as_str() && a["file"] != name.as_str())
            .map(|a| a["file"].as_str().unwrap())
            .collect();
        assert!(twins.is_empty(), "{name} repeats {twins:?}");
    }
}

/// POLICY-004: a fatal error after a nested signature has verified is the
/// file's error, though the primary failed: the primary's failure no longer
/// decides the file. Room for two CMS objects stops the second nested
/// signature.
#[test]
fn a_fatal_error_after_a_verified_nested_signature_is_the_files_error() {
    use crate::verify::budget::{Budget, Counter};
    let bytes = pe(Sig::BadSignature, &[Sig::Good, Sig::Good]);
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let run = |limit| {
        let budget = Budget {
            cms_objects: Counter::new("cms_objects", limit),
            ..Budget::default()
        };
        crate::verify::verify_inner_budget(&bytes, &options, crate::format::Format::Pe, &budget)
            .map_err(|e| {
                crate::domain::VerificationError::from_internal(
                    e,
                    ErrorCode::InvalidCertificate,
                    Stage::Certificate,
                )
            })
    };
    let error = run(2).unwrap_err();
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert!(error.signature_outcomes.is_none());
    // With room for all three, the nested signatures verify.
    assert_eq!(run(3).unwrap().signatures.len(), 2);
}

/// POLICY-001: signers that `any` sets aside for a shared integrity failure
/// are charged to the signer budget like those it checks. The nested
/// SignedData holds two SignerInfos over a SHA-1 image digest, so its
/// integrity check fails for both; room for two signers stops the second.
#[test]
fn set_aside_signers_are_charged_to_the_signer_budget() {
    use crate::verify::budget::{Budget, Counter};
    let sha1 = pe_content(crypto::Hash::Sha1);
    let body = der::one(&sha1, 0x30).unwrap().body;
    let signers = [0, 1]
        .iter()
        .flat_map(|_| signer_info(identity(), body, Some(cms::INDIRECT), vec![], vec![]))
        .collect();
    let nested = signed_data(identity(), sha1, cms::INDIRECT, signers);
    let primary = signature(&pe_content, Sig::Good, vec![attr(cms::NESTED, nested)]);
    let file = attach(base_pe(true), &primary, true);
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let run = |limit| {
        let budget = Budget {
            signers: Counter::new("signers", limit),
            ..Budget::default()
        };
        crate::verify::verify_inner_budget(&file, &options, crate::format::Format::Pe, &budget)
    };
    let report = run(3).unwrap();
    assert_eq!(report.signature_outcomes.len(), 3);
    let error = crate::domain::VerificationError::from_internal(
        run(2).unwrap_err(),
        ErrorCode::InvalidCertificate,
        Stage::Certificate,
    );
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
}

/// Each fixture's faults are where its name says: a signature built as
/// `Good` passes on its own and one built as `BadSignature` fails only its
/// signature check, so a case that changes with the policy changes for the
/// reason it names.
#[test]
fn each_policy_signature_fails_only_by_its_own_fault() {
    let mut store = TrustStore::default();
    store.add_roots(&identity().root.to_der().unwrap()).unwrap();
    let options = VerifyOptions::trusted_with_revocation(
        &store,
        NOW,
        crate::verify::RevocationPolicy::Disabled,
    );
    let alone = |sig: Sig| {
        let bytes = attach(base_pe(true), &cms(&pe_content, sig, &[]), true);
        crate::verify::verify_pe(&bytes, &options)
            .map(|_| ())
            .map_err(|e| (e.code, e.stage))
    };
    assert_eq!(alone(Sig::Good), Ok(()));
    assert_eq!(alone(Sig::OtherSigner), Ok(()));
    assert_eq!(
        alone(Sig::BadSignature),
        Err((ErrorCode::InvalidSignature, Stage::Cms))
    );
    assert_eq!(
        alone(Sig::Sha1Content).unwrap_err().0,
        ErrorCode::WeakAlgorithm
    );
    assert_eq!(
        alone(Sig::Untrusted).unwrap_err().0,
        ErrorCode::UntrustedRoot
    );
    let sha1 = VerifyOptions {
        allow_sha1: true,
        ..options
    };
    let bytes = attach(
        base_pe(true),
        &cms(&pe_content, Sig::Sha1Content, &[]),
        true,
    );
    crate::verify::verify_pe(&bytes, &sha1).unwrap();
    let two = pe_entries(&[
        cms(&pe_content, Sig::Good, &[]),
        cms(&pe_content, Sig::Good, &[]),
    ]);
    assert_eq!(
        crate::verify::verify_pe(&two, &options)
            .unwrap()
            .signatures
            .len(),
        2
    );
    assert_eq!(
        pe_entries(&[cms(&pe_content, Sig::Good, &[])]),
        attach(base_pe(true), &cms(&pe_content, Sig::Good, &[]), true)
    );
    assert_ne!(
        other_signer().cert.to_der().unwrap(),
        identity().cert.to_der().unwrap()
    );
    assert_eq!(
        other_signer().cert.tbs_certificate.subject,
        identity().cert.tbs_certificate.subject
    );
}

/// POLICY-002 through `verify_signature`: an untyped integrity error fails
/// the file under `any` too. The PE's headers (4608 bytes) exceed the 4096-byte
/// page, so the primary's page hashes fail with an untyped error, while its
/// nested signature, which has no page hashes, would verify.
#[test]
fn an_untyped_integrity_error_fails_the_file_under_any() {
    let mut base = vec![0u8; 4608 + 512];
    base[..2].copy_from_slice(b"MZ");
    base[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
    base[128..132].copy_from_slice(b"PE\0\0");
    base[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    base[134..136].copy_from_slice(&1u16.to_le_bytes());
    let opt = 152;
    base[148..150].copy_from_slice(&240u16.to_le_bytes());
    base[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    base[opt + 36..opt + 40].copy_from_slice(&512u32.to_le_bytes());
    base[opt + 60..opt + 64].copy_from_slice(&4608u32.to_le_bytes());
    base[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let section = opt + 240;
    base[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
    base[section + 20..section + 24].copy_from_slice(&4608u32.to_le_bytes());
    base[4608..].fill(0xab);
    // `image_content` hashes the first 1024 bytes; put this image's digest in.
    let d = opt + 144;
    let digest =
        crypto::Hash::Sha256.digest(&[&base[..216], &base[220..d], &base[d + 8..]].concat());
    let content = |pages: Option<Vec<u8>>| {
        let mut content = image_content(&base, true, pages);
        let at = content.len() - digest.len();
        content[at..].copy_from_slice(&digest);
        content
    };
    let nested = signature(&|_| content(None), Sig::Good, vec![]);
    let primary = signature(
        &|_| content(Some(vec![0; 72])),
        Sig::Good,
        vec![attr(cms::NESTED, nested.clone())],
    );
    let options = |policy| VerifyOptions {
        signatures: policy,
        ..VerifyOptions::integrity_only(NOW)
    };
    use crate::verify::SignaturePolicy::{All, Any};
    // The nested signature alone verifies, so `any` could only pass through it.
    crate::verify::verify_pe(&attach(base.clone(), &nested, true), &options(All)).unwrap();
    let file = attach(base, &primary, true);
    for policy in [All, Any] {
        let error = crate::verify::verify_pe(&file, &options(policy)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCertificate, "{policy:?}");
        assert!(error.signature_outcomes.is_none(), "{policy:?}");
    }
}

/// CRL-011 under either signature policy: before the first request every
/// signature is verified without revocation, so a nested signature that
/// fails ends the run with no request, even under `any`, where it would
/// otherwise be set aside; its failure is the result, with the policy and
/// outcomes (the owner kept this in PR #143, POLICY-T005).
#[cfg(feature = "retrieval")]
#[test]
fn crl_retrieval_asks_nothing_while_a_signature_fails_under_either_policy() {
    use crate::retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, SourcedCrl, fetch_each,
        verify_with_crl_source,
    };
    struct Counting(usize);
    impl CrlSource for Counting {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.0 += 1;
            Ok(fetch_each(request, |_url, _max| {
                Ok(SourcedCrl::new(crl(false, false)))
            }))
        }
    }
    // The test publisher with a cRLDistributionPoints URL, as
    // `good-crl-discovery.exe` is signed.
    let original = identity();
    let mut cert = original.cert.clone();
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(x509_cert::ext::Extension {
            extn_id: "2.5.29.31".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(seq(&[seq(&[single_uri_point(
                "http://crl.example.invalid/test.crl",
            )])]))
            .unwrap(),
        });
    let reissued: Signature = original
        .root_key
        .sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(reissued.to_der().as_bytes()).unwrap();
    let id = Identity {
        key: original.key.clone(),
        cert,
        root: original.root.clone(),
        root_key: original.root_key.clone(),
    };
    let content = pe_content(crypto::Hash::Sha256);
    let nested = signature(&|_| content.clone(), Sig::BadSignature, vec![]);
    let si = signer_info(
        &id,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![attr(cms::NESTED, nested)],
    );
    let file = attach(
        base_pe(true),
        &signed_data(&id, content, cms::INDIRECT, si),
        true,
    );
    let mut store = TrustStore::default();
    store.add_roots(&original.root.to_der().unwrap()).unwrap();
    let run = |policy| {
        let options = VerifyOptions {
            signatures: policy,
            ..VerifyOptions::trusted(&store, NOW)
        };
        let mut source = Counting(0);
        let result = verify_with_crl_source(&file, None, &options, &mut source);
        (result, source.0)
    };
    for policy in [
        crate::verify::SignaturePolicy::All,
        crate::verify::SignaturePolicy::Any,
    ] {
        let (result, asked) = run(policy);
        let error = result.unwrap_err();
        assert_eq!(
            (error.code, asked),
            (ErrorCode::InvalidSignature, 0),
            "{policy:?}"
        );
        assert_eq!(error.signature_policy, Some(policy));
        let outcomes = error.signature_outcomes.unwrap();
        assert_eq!(outcomes.last().unwrap().nested_depth, 1, "{policy:?}");
    }
    // With the CRL supplied, `any` sets the nested failure aside.
    let mut supplied = store.clone();
    supplied.add_crl(&crl(false, false)).unwrap();
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::trusted(&supplied, NOW)
    };
    assert_eq!(
        crate::verify::verify_pe(&file, &options)
            .unwrap()
            .signatures
            .len(),
        1
    );
}
