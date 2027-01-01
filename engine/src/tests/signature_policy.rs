//! POLICY-001 to POLICY-004 and POLICY-013 fixtures: files with a primary and nested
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
    /// A SHA-1 image digest, signed with SHA-1 by the RSA test publisher
    /// (CMS-018): `weak_algorithm` unless SHA-1 is allowed. PE only.
    Sha1Content,
    /// A second certificate with the test publisher's subject and another key,
    /// issued by the test root: verifies, but is not the test publisher's
    /// certificate.
    OtherSigner,
    /// A publisher certificate issued by a root the cases do not trust:
    /// `untrusted_root` under trusted verification.
    Untrusted,
    /// The test publisher, SHA-256, with a messageDigest of 1,024 octets, which
    /// no digest has: `content_digest_mismatch` at `cms`.
    LongDigest,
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
pub(super) fn other_signer() -> &'static Identity {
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
pub(super) fn signature(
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
        Sig::Good | Sig::BadSignature | Sig::Sha1Content | Sig::LongDigest => identity(),
    };
    let hash = if matches!(sig, Sig::Sha1Content) {
        crypto::Hash::Sha1
    } else {
        crypto::Hash::Sha256
    };
    let content = content(hash);
    if hash != crypto::Hash::Sha256 {
        // CMS-018: the signer digests with the content's algorithm.
        return signed_with_unsigned(hash, content, unsigned);
    }
    let body = der::one(&content, 0x30).unwrap().body;
    let mut si = if matches!(sig, Sig::LongDigest) {
        signer_info_of(id, &[7; 1024], Some(cms::INDIRECT), vec![], unsigned)
    } else {
        signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned)
    };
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

/// CMS-017: one SignedData over `content`, an SpcIndirectDataContent, with a
/// SignerInfo for each of `sigs`, in order, embedding the second
/// certificate (B) beside the test publisher's (A).
pub(super) fn signers(content: &[u8], sigs: &[Sig]) -> Vec<u8> {
    let infos: Vec<u8> = sigs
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
}

/// CMS-017: one SignedData with two SignerInfos, A's then B's, each of which
/// verifies alone (`each_signer_info_of_a_two_signer_fixture_verifies_alone`):
/// an Authenticode SignedData holds one. Every format's two-signer fixture is
/// made with it.
pub(super) fn two_signers(content: &[u8]) -> Vec<u8> {
    signers(content, &[Sig::Good, Sig::OtherSigner])
}

/// CMS-017: A's signature over `content`, which verifies, carrying
/// `two_signers(content)` as its one nested signature.
pub(super) fn nested_two_signers(content: &[u8]) -> Vec<u8> {
    signature(
        &|_| content.to_vec(),
        Sig::Good,
        vec![attr(cms::NESTED, two_signers(content))],
    )
}

/// The CMS an AppX fixture fault starting with `policy-` (or, through
/// `digest_algorithms::appx_cms`, `cms-018-`) signs `content` with, or `None`
/// for any other fault.
pub(super) fn appx_cms(fault: &str, content: &[u8]) -> Option<Vec<u8>> {
    if let Some(cms) = digest_algorithms::appx_cms(fault, content) {
        return Some(cms);
    }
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
    match fault {
        "policy-two-signers" | "policy-bundle-two-signers" => return Some(two_signers(content)),
        "policy-nested-two-signers" => return Some(nested_two_signers(content)),
        // A's or B's SignerInfo of `policy-two-signers`, alone; for a
        // bundle's own signature, A's or B's of `policy-bundle-two-signers`
        // alone, over a bundle whose member is A's (`-beside-a`, the
        // fixture's content) or, for B to bind, B's.
        "policy-alone-good" | "policy-bundle-alone-good" => {
            return Some(signers(content, &[Sig::Good]));
        }
        "policy-alone-other"
        | "policy-bundle-alone-other"
        | "policy-bundle-alone-other-beside-a" => {
            return Some(signers(content, &[Sig::OtherSigner]));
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
pub(super) fn pe_content(hash: crypto::Hash) -> Vec<u8> {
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

/// `base_pe(true)` signed by one SignedData with a SignerInfo for each of
/// `sigs`, in order, embedding the test publisher's certificate alone.
fn plain_signers_pe(sigs: &[Sig]) -> Vec<u8> {
    let infos: Vec<u8> = sigs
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
    attach(
        base_pe(true),
        &signed_data(identity(), content, cms::INDIRECT, infos),
        true,
    )
}

/// `base_pe(true)` signed by the SignedData `cms` builds over its content.
pub(super) fn pe_signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    attach(base_pe(true), &cms(&pe_content(crypto::Hash::Sha256)), true)
}

fn pe(primary: Sig, nested: &[Sig]) -> Vec<u8> {
    attach(base_pe(true), &cms(&pe_content, primary, nested), true)
}

/// A PE32+ whose certificate table holds one WIN_CERTIFICATE per payload, in
/// order, each padded to 8 bytes as `attach` pads one.
pub(super) fn pe_entries(payloads: &[Vec<u8>]) -> Vec<u8> {
    pe_entries_on(base_pe(true), payloads)
}

/// `pe_entries` on another PE32+ base, such as `efi_pe`.
fn pe_entries_on(mut bytes: Vec<u8>, payloads: &[Vec<u8>]) -> Vec<u8> {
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

/// `base_pe(true)` with the optional header's Subsystem (offset 68) set to
/// IMAGE_SUBSYSTEM_EFI_APPLICATION (10), which the image digest covers, and
/// the SHA-256 SpcIndirectDataContent over it (PE-008: EFI images included).
fn efi_pe() -> Vec<u8> {
    let mut bytes = base_pe(true);
    bytes[152 + 68..152 + 70].copy_from_slice(&10u16.to_le_bytes());
    bytes
}
fn efi_content(hash: crypto::Hash) -> Vec<u8> {
    assert_eq!(
        hash,
        crypto::Hash::Sha256,
        "efi_content builds SHA-256 only"
    );
    image_content(&efi_pe(), true, None)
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
                "policy-good-primary-long-digest-nested.exe",
                Sig::Good,
                &[Sig::LongDigest],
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
        put(
            &mut out,
            "policy-good-then-bad-signers.exe",
            plain_signers_pe(&[Sig::Good, Sig::BadSignature]),
        );
        // CMS-017: a PE signature, or its primary's nested signature, whose
        // SignedData holds two SignerInfos that would each verify.
        put(
            &mut out,
            "cms-017-two-signers.exe",
            pe_signed_by(&two_signers),
        );
        put(
            &mut out,
            "cms-017-nested-two-signers.exe",
            pe_signed_by(&nested_two_signers),
        );
        // PE-008: a second WIN_CERTIFICATE repeats the first's revision and
        // type, whatever either entry holds. A second entry whose table
        // framing fails (here its dwLength runs past the table) is PE-004's
        // first; a payload defect (a nonzero byte after the DER object of
        // the first entry, or of the second) is read only after the
        // comparison.
        let good = || cms(&pe_content, Sig::Good, &[]);
        let two = pe_entries(&[good(), good()]);
        put(&mut out, "pe-008-two-good-entries.exe", two.clone());
        // The same two entries in an EFI image: jsign and EDK2 read several
        // entries there, but the owner kept PE-008 for every subsystem.
        let efi = || cms(&efi_content, Sig::Good, &[]);
        put(
            &mut out,
            "pe-008-efi-two-good-entries.exe",
            pe_entries_on(efi_pe(), &[efi(), efi()]),
        );
        put(
            &mut out,
            "pe-008-trailing-then-good-entries.exe",
            pe_entries(&[[good(), vec![1]].concat(), good()]),
        );
        put(
            &mut out,
            "pe-008-good-then-trailing-entries.exe",
            pe_entries(&[good(), [good(), vec![1]].concat()]),
        );
        let mut overlong = two;
        let second = base_pe(true).len() + ((8 + good().len() + 7) & !7);
        let past = (overlong.len() - second + 8) as u32;
        overlong[second..second + 4].copy_from_slice(&past.to_le_bytes());
        put(&mut out, "pe-008-good-then-overlong-entries.exe", overlong);
        // POLICY-001: the one entry holds a SignedData that does not parse.
        put(
            &mut out,
            "policy-malformed-primary-envelope.exe",
            attach(base_pe(true), &cms(&pe_content, Sig::Malformed, &[]), true),
        );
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
        // CMS-017 (first POLICY-T007's): a package whose signature, or whose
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
/// decides the file. Room for two reports stops the second nested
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
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", limit),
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
    assert!(error.signatures.is_none());
    // With room for all three, the nested signatures verify.
    assert_eq!(run(3).unwrap().verified().count(), 2);
}

/// POLICY-001, POLICY-013: signers that `any` sets aside for an integrity
/// failure take a report each like those it checks. Two nested
/// SignedData, each holding its one SignerInfo (CMS-017) over a SHA-1 image
/// digest, fail their integrity check; room for two reports stops the
/// second.
#[test]
fn set_aside_signers_are_charged_to_the_reports_budget() {
    use crate::verify::budget::{Budget, Counter};
    let sha1 = pe_content(crypto::Hash::Sha1);
    let body = der::one(&sha1, 0x30).unwrap().body;
    let nested: Vec<u8> = [0, 1]
        .iter()
        .flat_map(|_| {
            let signer = signer_info(identity(), body, Some(cms::INDIRECT), vec![], vec![]);
            signed_data(identity(), sha1.clone(), cms::INDIRECT, signer)
        })
        .collect();
    let primary = signature(&pe_content, Sig::Good, vec![attr(cms::NESTED, nested)]);
    let file = attach(base_pe(true), &primary, true);
    let options = VerifyOptions {
        signatures: crate::verify::SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    let run = |limit| {
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", limit),
            ..Budget::default()
        };
        crate::verify::verify_inner_budget(&file, &options, crate::format::Format::Pe, &budget)
    };
    let report = run(3).unwrap();
    assert_eq!(report.signatures.len(), 3);
    let error = crate::domain::VerificationError::from_internal(
        run(2).unwrap_err(),
        ErrorCode::InvalidCertificate,
        Stage::Certificate,
    );
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    // `all` ends at the failure and takes no report for it, so with none left
    // the error is the signature's own.
    let error = counted(&file, crate::domain::SignaturePolicy::All, 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::WeakAlgorithm);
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
            .map_err(|e| (e.error().code, e.error().stage))
    };
    assert_eq!(alone(Sig::Good), Ok(()));
    assert_eq!(alone(Sig::OtherSigner), Ok(()));
    assert_eq!(
        alone(Sig::BadSignature),
        Err((ErrorCode::InvalidSignature, Stage::Cms))
    );
    assert_eq!(
        alone(Sig::LongDigest),
        Err((ErrorCode::ContentDigestMismatch, Stage::Cms))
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
    // PE-008: an EFI image's one entry verifies, and two entries that would
    // each verify fail the file, in an EFI image too.
    let efi = attach(efi_pe(), &cms(&efi_content, Sig::Good, &[]), true);
    crate::verify::verify_pe(&efi, &options).unwrap();
    let efi_two = pe_entries_on(
        efi_pe(),
        &[
            cms(&efi_content, Sig::Good, &[]),
            cms(&efi_content, Sig::Good, &[]),
        ],
    );
    let error = crate::verify::verify_pe(&efi_two, &options)
        .unwrap_err()
        .into_error();
    assert_eq!(
        (error.code, error.stage),
        (
            ErrorCode::DuplicateCertificateEntry,
            Stage::CertificateTable
        )
    );
    let two = pe_entries(&[
        cms(&pe_content, Sig::Good, &[]),
        cms(&pe_content, Sig::Good, &[]),
    ]);
    let error = crate::verify::verify_pe(&two, &options)
        .unwrap_err()
        .into_error();
    assert_eq!(
        (error.code, error.stage),
        (
            ErrorCode::DuplicateCertificateEntry,
            Stage::CertificateTable
        )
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

/// PE-002, POLICY-013: page hashes of headers (4608 bytes) over the 4096-byte
/// page are the container's failure, which fails the file under `any` too,
/// though the nested signature, which has no page hashes, would verify.
#[test]
fn page_hashes_of_headers_over_a_page_fail_the_file_under_any() {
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
    // PATH-051 (owner, CRL-T163): a nested signature that holds a certificate
    // with a VisibleString in its name is set aside before its page hashes are
    // read, and nothing inside it is read or counted.
    let content = &content;
    let nested = |all: Vec<Vec<u8>>| match all.is_empty() {
        true => vec![],
        false => vec![attr(cms::NESTED, all.concat())],
    };
    let beside = |root: &[u8], pages, children, siblings: Vec<Vec<u8>>, policy| {
        let refused = content(pages);
        let body = der::one(&refused, 0x30).unwrap().body;
        let signer = signer_info(
            identity(),
            body,
            Some(cms::INDIRECT),
            vec![],
            nested(children),
        );
        let root = vec![root.to_vec()];
        let refused = signed_data_extra(identity(), refused, cms::INDIRECT, signer, root);
        let primary = signature(
            &|_| content(None),
            Sig::Good,
            nested([vec![refused], siblings].concat()),
        );
        let file = attach(base.clone(), &primary, true);
        let verified = crate::verify::verify_pe(&file, &options(policy));
        verified.map(|_| ()).map_err(|error| error.error().code)
    };
    let root = include_bytes!("../../../tests/fixtures/root.der");
    let visible = include_bytes!("../../../tests/fixtures/root-name-visible-string.der");
    let pages = || Some(vec![0; 72]);
    let bad = signature(&|_| content(pages()), Sig::Good, vec![]);
    let good = signature(&|_| content(None), Sig::Good, vec![]);
    for (pages, children, siblings, code) in [
        (pages(), vec![], vec![], ErrorCode::InvalidPe),
        (None, vec![bad], vec![], ErrorCode::InvalidPe),
        (
            None,
            vec![good.clone(); 40],
            vec![good.clone(); 30],
            ErrorCode::ResourceLimitExceeded,
        ),
    ] {
        let run = |root: &[u8], policy| {
            beside(
                root,
                pages.clone(),
                children.clone(),
                siblings.clone(),
                policy,
            )
        };
        assert_eq!(run(root, Any), Err(code));
        assert_eq!(run(visible, Any), Ok(()), "{code:?}");
        assert_eq!(run(visible, All), Err(ErrorCode::MalformedCms));
    }
    let file = attach(base, &primary, true);
    for policy in [All, Any] {
        let error = crate::verify::verify_pe(&file, &options(policy)).unwrap_err();
        assert_eq!(
            (error.error().code, error.error().stage),
            (ErrorCode::InvalidPe, crate::domain::Stage::PageHashes),
            "{policy:?}"
        );
        assert!(error.signatures().is_empty(), "{policy:?}");
    }
}

/// PATH-051, LIMIT-003 (owner, CRL-T163): a timestamp token refused for a
/// VisibleString in a certificate's name is not counted, so under `any` a file
/// that the 65th report failed passes by a nested signature.
#[test]
fn a_token_refused_for_a_visible_string_is_not_counted_under_any() {
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let signer = |unsigned| signer_info(identity(), body, Some(cms::INDIRECT), vec![], unsigned);
    let plain = signer(vec![]);
    let value = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let good = signature(&|_| content.clone(), Sig::Good, vec![]);
    let run = |held: &[u8], nested: usize, signatures| {
        let token = cms_audit::rfc3161_token_beside(value, held);
        let mut unsigned = vec![
            attr(cms::RFC3161, token),
            attr(cms::NESTED, good.repeat(nested)),
        ];
        unsigned.sort();
        let primary = signed_data(identity(), content.clone(), cms::INDIRECT, signer(unsigned));
        let options = VerifyOptions {
            signatures,
            ..VerifyOptions::integrity_only(NOW)
        };
        let file = attach(base.clone(), &primary, true);
        let verified = crate::verify::verify_pe(&file, &options);
        verified.map(|_| ()).map_err(|error| error.error().code)
    };
    use crate::verify::SignaturePolicy::{All, Any};
    let root = include_bytes!("../../../tests/fixtures/root.der");
    let visible = include_bytes!("../../../tests/fixtures/root-name-visible-string.der");
    let limit = Err(ErrorCode::ResourceLimitExceeded);
    // The primary, its token and the nested signatures: 64 reports, then 65.
    assert_eq!(run(root, 62, Any), Ok(()));
    assert_eq!(run(root, 63, Any), limit);
    assert_eq!(run(visible, 63, Any), Ok(()));
    assert_eq!(run(visible, 64, Any), limit);
    assert_eq!(run(visible, 1, All), Err(ErrorCode::InvalidTimestamp));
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
            (error.error().code, asked),
            (ErrorCode::InvalidSignature, 0),
            "{policy:?}"
        );
        assert_eq!(error.policy().signatures, policy);
        let outcomes = error.signatures();
        assert_eq!(outcomes.last().unwrap().nested_depth(), 1, "{policy:?}");
        // The first verified in the check without revocation, and the
        // rejection says so (POLICY-011).
        let path = outcomes[0].result().unwrap().path().unwrap();
        assert_eq!(
            path.revocation().status,
            crate::domain::RevocationStatus::NotChecked
        );
        assert_eq!(
            error.policy().revocation,
            crate::domain::PolicyRevocation::None,
            "{policy:?}"
        );
        assert_eq!(
            error.warnings(),
            [crate::domain::Warning::RevocationNotChecked],
            "{policy:?}"
        );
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
            .verified()
            .count(),
        1
    );
}

/// CMS-017: every two-signer fixture is its format's file signed by one
/// SignedData holding A's SignerInfo then B's (`signers`, which concatenates
/// the SignerInfo each would carry alone), and each of the two, alone in a
/// SignedData of its own over the same content, verifies under the test
/// root, so the count alone is what rejects the fixtures. Each builder here
/// is the one its generator writes the fixture with, and the fixture is
/// compared with its output. A bundle signed by B alone binds only a member
/// signed by B, so B is also checked over the fixture's own content (A's
/// member), where it verifies and the file fails only at the binding.
#[test]
fn each_signer_info_of_a_two_signer_fixture_verifies_alone() {
    use crate::format::Format;
    let store = trust();
    let options = opts(Some(&store), false);
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let cab = committed("unsigned.cab");
    let inputs = Files::new();
    let inputs = Generated::new(&inputs);
    let with = |sigs: &[Sig]| {
        let sigs = sigs.to_vec();
        move |content: &[u8]| signers(content, &sigs)
    };
    type Build<'a> = Box<dyn Fn(&[Sig]) -> Vec<u8> + 'a>;
    let formats: Vec<(&str, Format, Build)> = vec![
        (
            "cms-017-two-signers.exe",
            Format::Pe,
            Box::new(|s| pe_signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.msi",
            Format::Msi,
            Box::new(|s| msi_fixtures::signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.msp",
            Format::Msi,
            Box::new(|s| msp_fixtures::signed_by(&cab, &with(s))),
        ),
        (
            "cms-017-two-signers.cab",
            Format::Cab,
            Box::new(|s| cab_fixtures::signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.ps1",
            Format::Powershell,
            Box::new(|s| powershell_fixtures::signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.ps1xml",
            Format::PowershellXml,
            Box::new(|s| psxml_fixtures::signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.vbs",
            Format::Wsh(crate::wsh::Kind::VbScript),
            Box::new(|s| wsh_fixtures::signed_by(&with(s))),
        ),
        (
            "cms-017-two-signers.navx",
            Format::Navx,
            Box::new(|s| navx_fixtures::signed_by(&with(s))),
        ),
        (
            "policy-appx-two-signers.msix",
            Format::Appx,
            // The AppX recipe takes its signature by fault (`appx_cms`).
            Box::new(|s| {
                let fault = match s {
                    [Sig::Good, Sig::OtherSigner] => "policy-two-signers",
                    [Sig::Good] => "policy-alone-good",
                    _ => "policy-alone-other",
                };
                appx_fixtures::package(&inputs, fault, crypto::Hash::Sha256)
            }),
        ),
        (
            "policy-appxbundle-bundle-two-signers.msixbundle",
            Format::Appx,
            Box::new(|s| {
                let fault = match s {
                    [Sig::Good, Sig::OtherSigner] => "policy-bundle-two-signers",
                    [Sig::Good] => "policy-bundle-alone-good",
                    _ => "policy-bundle-alone-other",
                };
                appx_fixtures::bundle(&inputs, fault, crypto::Hash::Sha256)
            }),
        ),
    ];
    for (name, format, build) in &formats {
        assert_eq!(
            build(&[Sig::Good, Sig::OtherSigner]),
            committed(name),
            "{name}"
        );
        for sig in [Sig::Good, Sig::OtherSigner] {
            let report = crate::verify::verify_inner_budget(
                &build(&[sig]),
                &options,
                *format,
                &crate::verify::budget::Budget::default(),
            )
            .unwrap_or_else(|error| panic!("{name}: one SignerInfo alone: {error:#}"));
            assert_eq!(report.verified().count(), 1, "{name}");
        }
    }
    let bundle = appx_fixtures::bundle(
        &inputs,
        "policy-bundle-alone-other-beside-a",
        crypto::Hash::Sha256,
    );
    let error = crate::domain::VerificationError::from_internal(
        crate::verify::verify_inner_budget(
            &bundle,
            &options,
            Format::Appx,
            &crate::verify::budget::Budget::default(),
        )
        .unwrap_err(),
        ErrorCode::InvalidCertificate,
        Stage::Certificate,
    );
    assert_eq!(error.code, ErrorCode::AppxPublisherMismatch);
    // Named only by the binding, which runs after the bundle's signatures
    // verified: B's certificate, so B's SignerInfo verified.
    let b =
        crate::domain::hex(&crypto::Hash::Sha256.digest(&other_signer().cert.to_der().unwrap()));
    assert_eq!(error.details()["bundle_certificate_sha256"], b.as_str());
    // CMS-017 finds the count before either SignerInfo is checked: in
    // `policy-good-then-bad-signers.exe` the first verifies alone and the
    // second alone is `invalid_signature`, yet the file is `malformed_cms`.
    assert_eq!(
        plain_signers_pe(&[Sig::Good, Sig::BadSignature]),
        committed("policy-good-then-bad-signers.exe")
    );
    let alone = |sig| crate::verify::verify_pe(&plain_signers_pe(&[sig]), &options);
    assert_eq!(alone(Sig::Good).unwrap().verified().count(), 1);
    let error = alone(Sig::BadSignature).unwrap_err().into_error();
    assert_eq!(
        (error.code, error.stage),
        (ErrorCode::InvalidSignature, Stage::Cms)
    );
    // The other two-signer fixtures carry one of those SignedData as it is:
    // nested in A's signature, or as a bundle's member.
    let appx_signature = |bytes: &[u8]| {
        let appx = crate::parse::Appx::parse(bytes).unwrap();
        let signature = appx.signature();
        signature
            .strip_prefix(b"PKCX")
            .unwrap_or(signature)
            .to_vec()
    };
    let contains = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    };
    let pe = two_signers(&pe_content(crypto::Hash::Sha256));
    assert!(contains(&committed("cms-017-nested-two-signers.exe"), &pe));
    let msix = committed("policy-appx-two-signers.msix");
    let nested = appx_signature(&committed("policy-appx-nested-two-signers.msix"));
    assert!(contains(&nested, &appx_signature(&msix)));
    let member = committed("policy-appxbundle-member-two-signers.msixbundle");
    let member = crate::parse::Appx::parse(&member).unwrap();
    assert_eq!(member.bundle_packages().unwrap()[0].bytes, &msix[..]);
}

/// `file` under `policy` with room for `reports` reports.
fn counted(
    file: &[u8],
    policy: crate::domain::SignaturePolicy,
    reports: usize,
) -> Result<crate::Verification, crate::domain::VerificationError> {
    use crate::verify::budget::{Budget, Counter};
    let budget = Budget {
        signatures_and_timestamps: Counter::new("signatures_and_timestamps", reports),
        ..Budget::default()
    };
    let options = VerifyOptions {
        signatures: policy,
        ..VerifyOptions::integrity_only(NOW)
    };
    let format = crate::format::Format::Pe;
    crate::verify::verify_inner_budget(file, &options, format, &budget).map_err(|error| {
        crate::domain::VerificationError::from_internal(
            error,
            ErrorCode::InvalidCertificate,
            Stage::Certificate,
        )
    })
}

/// LIMIT-003: a nested signature that `any` sets aside whole, one that does
/// not parse or one of several SignerInfos (CMS-017), takes one of the
/// `signatures_and_timestamps`, as a signature whose signer is checked does: two of either beside the primary need three, and
/// room for two stops the second.
#[test]
fn signatures_set_aside_whole_are_charged_to_the_reports_budget() {
    use crate::domain::SignaturePolicy::{All, Any};
    use set_aside_figures::{Kind, carrying, failed};
    let two_signers = two_signers(&pe_content(crypto::Hash::Sha256));
    for nested in [Kind::Empty.der(), Kind::TwoSigners.der(), two_signers] {
        let file = carrying(nested.repeat(2));
        let outcomes = counted(&file, Any, 3).unwrap().signatures;
        assert_eq!((outcomes.len(), failed(&outcomes)), (3, 2));
        let error = counted(&file, Any, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details()["resource"], "signatures_and_timestamps");
        assert!(error.signatures.is_none());
        // `all` ends at the failure and takes no report for it.
        let error = counted(&file, All, 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedCms);
    }
}

/// POLICY-004: when the refused signature set aside whole follows a failed
/// primary and none has verified, the file's error is the primary's failure,
/// with the refusal as the last outcome, though a later nested signature would
/// have verified; when one has verified, the refusal is the file's error.
#[test]
fn a_refusal_of_a_signature_set_aside_whole_does_not_mask_a_failed_primary() {
    use crate::domain::SignaturePolicy::Any;
    for whole in [
        set_aside_figures::Kind::Empty,
        set_aside_figures::Kind::TwoSigners,
    ] {
        let file = |values: Vec<u8>| {
            let nested = vec![attr(cms::NESTED, values)];
            let primary = signature(&pe_content, Sig::BadSignature, nested);
            attach(base_pe(true), &primary, true)
        };
        let error = counted(&file(whole.der().repeat(2)), Any, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSignature);
        let codes: Vec<_> = error.signatures.unwrap();
        let codes: Vec<_> = codes
            .iter()
            .map(|outcome| outcome.result().unwrap_err().code)
            .collect();
        assert_eq!(
            codes,
            [
                ErrorCode::InvalidSignature,
                ErrorCode::MalformedCms,
                ErrorCode::ResourceLimitExceeded
            ]
        );
        let good = signature(&pe_content, Sig::Good, vec![]);
        let later = file([whole.der().repeat(2), good.clone()].concat());
        assert_eq!(counted(&later, Any, 4).unwrap().verified().count(), 1);
        let error = counted(&later, Any, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidSignature);
        let file = file([good, whole.der()].concat());
        assert_eq!(counted(&file, Any, 3).unwrap().verified().count(), 1);
        let error = counted(&file, Any, 2).unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert!(error.signatures.is_none());
    }
}

/// CMS-017 and POLICY-003: under `all` a nested signature that does not parse
/// or holds several SignerInfos is the file's own `malformed_cms`, and takes
/// no report: none is left for it here.
#[test]
fn under_all_a_nested_signature_that_fails_whole_is_charged_nothing() {
    use crate::domain::SignaturePolicy::All;
    for whole in [
        set_aside_figures::Kind::Empty,
        set_aside_figures::Kind::TwoSigners,
    ] {
        let file = set_aside_figures::carrying(whole.der());
        let error = counted(&file, All, 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedCms);
        assert_eq!(error.signatures.unwrap().len(), 2);
    }
}

/// POLICY-001: a primary that does not parse or holds several SignerInfos
/// fails the file with its own error under both policies, and takes no
/// report: none is left for it here.
#[test]
fn a_primary_that_fails_whole_is_charged_nothing() {
    use crate::domain::SignaturePolicy::{All, Any};
    use set_aside_figures::Kind;
    for (whole, code) in [
        (Kind::Empty, ErrorCode::MalformedCms),
        (Kind::Algorithm, ErrorCode::UnsupportedAlgorithm),
        (Kind::TwoSigners, ErrorCode::MalformedCms),
    ] {
        let file = attach(base_pe(true), &whole.der(), true);
        for policy in [All, Any] {
            let error = counted(&file, policy, 0).unwrap_err();
            assert_eq!(error.code, code, "{whole:?} {policy:?}");
            assert!(error.signatures.is_none());
        }
    }
}

/// CMS-017: the count is found once the envelope parses, before the
/// signed content is bound to the file and before any SignerInfo is
/// checked. Over a changed image, one SignerInfo fails the image digest, yet
/// two are `malformed_cms`; and two whose first is the bad one are
/// `malformed_cms`, not its `invalid_signature`, under both policies.
#[test]
fn the_signer_count_is_found_before_integrity_or_any_signer_info() {
    let tamper = |mut file: Vec<u8>| {
        // A byte of the hashed image, past the PE headers and before the
        // certificate table.
        file[600] ^= 1;
        file
    };
    let store = trust();
    for signatures in [
        crate::verify::SignaturePolicy::All,
        crate::verify::SignaturePolicy::Any,
    ] {
        let options = VerifyOptions {
            signatures,
            ..opts(Some(&store), false)
        };
        let one = crate::verify::verify_pe(&tamper(plain_signers_pe(&[Sig::Good])), &options)
            .unwrap_err();
        assert_eq!(one.error().code, ErrorCode::ImageDigestMismatch);
        for file in [
            tamper(plain_signers_pe(&[Sig::Good, Sig::Good])),
            plain_signers_pe(&[Sig::BadSignature, Sig::Good]),
        ] {
            let rejection = crate::verify::verify_pe(&file, &options).unwrap_err();
            let error = rejection.error();
            assert_eq!(
                (error.code, error.stage),
                (ErrorCode::MalformedCms, Stage::Cms)
            );
            assert_eq!(error.details()["signer_infos"], 2);
            assert!(rejection.signatures().is_empty());
        }
    }
}
