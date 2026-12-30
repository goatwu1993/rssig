//! CMS-010 fixtures. The version is outside what a signer signs, so each is
//! a good file with one SignedData's version changed:
//! - in every Authenticode format, the primary signature at version 3 (what
//!   RFC 5652 derives for SpcIndirectDataContent), and in a PE also at 4 and
//!   5 beside the certificate choices RFC 5652 derives them from;
//! - a PE and an MSIX package whose primary is version 1 and whose nested
//!   signature is version 3;
//! - `good-rfc3161.exe` with its RFC 3161 token, not its Authenticode
//!   SignedData, at version 3 (which a token keeps) and 9.
//!
//! Public deterministic test-only keys; never execute, open in a client or
//! install these files.
use super::signature_policy::Sig;
use super::*;
use crate::domain::{ErrorCode, Stage};
use crate::format::Format;

/// The DER fields of the SEQUENCE `bytes`.
fn fields(bytes: &[u8]) -> Vec<Vec<u8>> {
    der::one(bytes, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect()
}

/// `cms`, a ContentInfo holding a SignedData, with `edit` applied to the
/// SignedData's fields.
fn change_signed_data(cms: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut outer = fields(cms);
    let mut sd = fields(der::one(&outer[1], 0xa0).unwrap().body);
    edit(&mut sd);
    outer[1] = tlv(0xa0, &seq(&sd));
    seq(&outer)
}

/// `cms` with its SignedData version set to `version`, and `choice`, if
/// any, added after its certificates.
fn with_version(cms: &[u8], version: u8, choice: Option<&[u8]>) -> Vec<u8> {
    change_signed_data(cms, |sd| {
        sd[0] = tlv(2, &[version]);
        if let Some(choice) = choice {
            let mut certificates = der::one(&sd[3], 0xa0).unwrap().body.to_vec();
            certificates.extend(choice);
            sd[3] = tlv(0xa0, &certificates);
        }
    })
}

/// The test publisher's SignedData over `content`, an SpcIndirectDataContent,
/// at `version`.
fn signature_at(content: &[u8], version: u8) -> Vec<u8> {
    with_version(
        &signature_policy::cms(&|_| content.to_vec(), Sig::Good, &[]),
        version,
        None,
    )
}

/// CMS-010: the test publisher's version 3 SignedData over `content`.
pub(super) fn version_3(content: &[u8]) -> Vec<u8> {
    signature_at(content, 3)
}

/// CMS-010: the test publisher's version 1 SignedData over `content`, which
/// verifies, carrying `version_3(content)` as its one nested signature.
fn nested_version_3(content: &[u8]) -> Vec<u8> {
    let body = der::one(content, 0x30).unwrap().body;
    let si = signer_info(
        identity(),
        body,
        Some(cms::INDIRECT),
        vec![],
        vec![attr(cms::NESTED, version_3(content))],
    );
    signed_data(identity(), content.to_vec(), cms::INDIRECT, si)
}

/// The CMS an AppX fixture fault starting with `cms-010-` signs `content`
/// with, or `None` for any other fault. A package's or a bundle's own
/// signature (`cms-010-signeddata-` and `cms-010-bundle-signeddata-`) is
/// version 3 for the fixture's fault and version 1, never written, for
/// `-v1`; `cms-010-nested-signeddata-v3` is a version 1 signature carrying a
/// version 3 nested one. A bundle member's fault is `cms-010-child-`
/// (`appx_fixtures::bundle`).
pub(super) fn appx_cms(out: &Generated, fault: &str, content: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = fault.strip_prefix("cms-010-signeddata-v1-beside-v") {
        // Never written: version 1 beside version 4's or 5's choice.
        let (_, choice) = derived_choices(out)
            .into_iter()
            .find(|(version, _)| rest == version.to_string())?;
        return Some(signature_beside(content, 1, &choice));
    }
    match fault {
        "cms-010-signeddata-v1" | "cms-010-bundle-signeddata-v1" => Some(signature_at(content, 1)),
        "cms-010-signeddata-v3" | "cms-010-bundle-signeddata-v3" => Some(version_3(content)),
        "cms-010-nested-signeddata-v3" => Some(nested_version_3(content)),
        // Never written: the engine test's versions 4 and 5 beside their
        // choices, and two SignerInfos at version 3.
        "cms-010-signeddata-v4" | "cms-010-signeddata-v5" => {
            let (version, choice) = derived_choices(out)
                .into_iter()
                .find(|(version, _)| fault.ends_with(&version.to_string()))?;
            Some(signature_beside(content, version, &choice))
        }
        "cms-010-two-signers-v3" => Some(with_version(
            &signature_policy::two_signers(content),
            3,
            None,
        )),
        _ => None,
    }
}

/// The MSIX/AppX fixtures: each name, whether it is a bundle, and its fault.
const APPX: &[(&str, bool, &str)] = &[
    ("cms-010-signeddata-v3.msix", false, "cms-010-signeddata-v3"),
    (
        "cms-010-nested-signeddata-v3.msix",
        false,
        "cms-010-nested-signeddata-v3",
    ),
    (
        "cms-010-bundle-signeddata-v3.msixbundle",
        true,
        "cms-010-bundle-signeddata-v3",
    ),
    (
        "cms-010-bundle-member-signeddata-v3.msixbundle",
        true,
        "cms-010-child-signeddata-v3",
    ),
];

/// The MSIX/AppX fixture of `fault`, a bundle when `bundle` is set.
fn appx(out: &Generated, bundle: bool, fault: &str) -> Vec<u8> {
    if bundle {
        appx_fixtures::bundle(out, fault, crypto::Hash::Sha256)
    } else {
        appx_fixtures::package(out, fault, crypto::Hash::Sha256)
    }
}

/// An RFC 5652 "other" certificate choice (`[3]`): RFC 5652 derives version
/// 5 from it.
fn other_certificate() -> Vec<u8> {
    tlv(
        0xa3,
        &[oid(&[42, 3, 4]), tlv(0x0c, b"test-only other certificate")].concat(),
    )
}

/// A PE signed by the SignedData `cms` builds over its SHA-256 content.
fn pe_signed_by(cms: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    attach(
        base_pe(true),
        &cms(&image_content(&base_pe(true), true, None)),
        true,
    )
}

/// How each format's fixture is built from the SignedData its content is
/// signed with.
type Build<'a> = Box<dyn Fn(&dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> + 'a>;

/// Every format's version 3 fixture but MSIX/AppX's (`APPX`), whose recipe
/// takes a fault rather than a SignedData: its name, the committed good
/// fixture it is at version 1 (its `paired_good`), its format and how it is
/// built. `out` holds the file the MSP recipe reads.
fn formats<'a>(out: &Generated<'_>) -> Vec<(&'static str, &'static str, Format, Build<'a>)> {
    let cab = out.read("unsigned.cab");
    vec![
        (
            "cms-010-signeddata-v3.exe",
            "good-pe64.exe",
            Format::Pe,
            Box::new(|cms| pe_signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.msi",
            "msi-good-pe64.msi",
            Format::Msi,
            Box::new(|cms| msi_fixtures::signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.msp",
            "msp-good.msp",
            Format::Msi,
            Box::new(move |cms| msp_fixtures::signed_by(&cab, cms)),
        ),
        (
            "cms-010-signeddata-v3.cab",
            "good.cab",
            Format::Cab,
            Box::new(|cms| cab_fixtures::signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.ps1",
            "good-powershell.ps1",
            Format::Powershell,
            Box::new(|cms| powershell_fixtures::signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.ps1xml",
            "good-psxml.ps1xml",
            Format::PowershellXml,
            Box::new(|cms| psxml_fixtures::signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.vbs",
            "good-wsh.vbs",
            Format::Wsh(crate::wsh::Kind::VbScript),
            Box::new(|cms| wsh_fixtures::signed_by(cms)),
        ),
        (
            "cms-010-signeddata-v3.navx",
            "good.navx",
            Format::Navx,
            Box::new(|cms| navx_fixtures::signed_by(cms)),
        ),
    ]
}

/// Versions 4 and 5, each with the choice RFC 5652 derives it from: a
/// version 2 attribute certificate (`[2]`, the committed version 1 attribute
/// certificate retagged) and an other certificate (`[3]`). Without its choice
/// a SignedData of either version is refused even by
/// `SignedData::parse_timestamp_token`, which takes 1 or the derived version.
fn derived_choices(out: &Generated) -> [(u8, Vec<u8>); 2] {
    let mut v2_attribute = out.read("attribute-certificate-v1.der");
    assert_eq!(v2_attribute[0], 0xa1);
    v2_attribute[0] = 0xa2;
    [(4, v2_attribute), (5, other_certificate())]
}

/// The test publisher's SignedData over `content` at `version`, with
/// `choice` after its certificates.
fn signature_beside(content: &[u8], version: u8, choice: &[u8]) -> Vec<u8> {
    with_version(&signature_at(content, 1), version, Some(choice))
}

/// `good-rfc3161.exe` with its RFC 3161 token's SignedData at `version`: 3
/// is the version RFC 5652 derives for TSTInfo, and a token keeps it
/// (CMS-010), though the Authenticode SignedData carrying it may not. The
/// token's version is outside what the TSA and the publisher sign.
fn timestamp_token_at(out: &Generated, version: u8) -> Vec<u8> {
    let pe = out.read("good-rfc3161.exe");
    let parsed = pe::Pe::parse(&pe).unwrap();
    let cms = change_signed_data(parsed.certificate().unwrap(), |sd| {
        let mut signer = fields(der::one(&sd[4], 0x31).unwrap().body);
        let unsigned = signer.len() - 1;
        let mut attribute = fields(der::one(&signer[unsigned], 0xa1).unwrap().body);
        assert_eq!(attribute[0], oid(cms::RFC3161));
        let token = der::one(&attribute[1], 0x31).unwrap().body;
        attribute[1] = tlv(0x31, &with_version(token, version, None));
        signer[unsigned] = tlv(0xa1, &seq(&attribute));
        sd[4] = tlv(0x31, &seq(&signer));
    });
    attach(base_pe(true), &cms, true)
}

/// The PE fixture at `version` beside `choice`: `cms-010-signeddata-v4.exe`
/// and `-v5.exe`. Each with version 1 is the same file at version 1.
fn pe_at(version: u8, choice: &[u8]) -> Vec<u8> {
    pe_signed_by(&|content| signature_beside(content, version, choice))
}

pub(super) fn write(out: &mut Generated) {
    let mut files = Files::new();
    for (name, _, _, build) in formats(out) {
        generated_fixtures::put(&mut files, name, build(&version_3));
    }
    for (version, choice) in derived_choices(out) {
        generated_fixtures::put(
            &mut files,
            format!("cms-010-signeddata-v{version}.exe"),
            pe_at(version, &choice),
        );
    }
    generated_fixtures::put(
        &mut files,
        "cms-010-nested-signeddata-v3.exe",
        pe_signed_by(&nested_version_3),
    );
    for (name, bundle, fault) in APPX {
        generated_fixtures::put(&mut files, *name, appx(out, *bundle, fault));
    }
    for version in [3, 9] {
        generated_fixtures::put(
            &mut files,
            format!("cms-010-timestamp-token-v{version}.exe"),
            timestamp_token_at(out, version),
        );
    }
    out.extend(files);
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_signed_data_version_fixtures() {
    regenerate("signed_data_version::write");
}

/// The CMS-010 fixtures defend the case: each is its generator's output, and each
/// differs from a signature that verifies only by its SignedData version.
/// With version 1 the same signature (and, at 4 and 5, the same
/// CertificateChoices) verifies trusted, so a fixture fails only for its
/// version, never because it was built wrong.
#[test]
fn each_signed_data_version_fixture_verifies_at_version_1() {
    let store = trust();
    let options = opts(Some(&store), false);
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let files = Files::from_iter(
        [
            "unsigned.cab",
            "attribute-certificate-v1.der",
            "good-rfc3161.exe",
        ]
        .map(|n| (n.to_string(), committed(n))),
    );
    let inputs = Generated::new(&files);
    let run = |bytes: &[u8], format| {
        crate::verify::verify_inner_budget(
            bytes,
            &options,
            format,
            &crate::verify::budget::Budget::default(),
        )
    };
    for (name, good, format, build) in formats(&inputs) {
        assert_eq!(build(&version_3), committed(name), "{name}");
        let at_1 = build(&|c| signature_at(c, 1));
        assert_eq!(at_1, committed(good), "{name}");
        let report =
            run(&at_1, format).unwrap_or_else(|error| panic!("{name} at version 1: {error:#}"));
        assert_eq!(report.verified().count(), 1, "{name}");
    }
    for (version, choice) in derived_choices(&inputs) {
        let name = format!("cms-010-signeddata-v{version}.exe");
        assert_eq!(pe_at(version, &choice), committed(&name), "{name}");
        let report = run(&pe_at(1, &choice), Format::Pe)
            .unwrap_or_else(|error| panic!("{name} at version 1: {error:#}"));
        assert_eq!(report.verified().count(), 1, "{name}");
        let signature = report.signatures[0].result().unwrap();
        assert_eq!(signature.other_certificate_choices().len(), 1);
    }
    // The nested fixture's primary is version 1 and verifies; its nested
    // signature is `cms-010-signeddata-v3.exe`'s SignedData as it is.
    let nested = committed("cms-010-nested-signeddata-v3.exe");
    assert_eq!(pe_signed_by(&nested_version_3), nested);
    let v3 = version_3(&image_content(&base_pe(true), true, None));
    assert!(nested.windows(v3.len()).any(|w| w == v3.as_slice()));
    for (name, bundle, fault) in APPX {
        assert_eq!(appx(&inputs, *bundle, fault), committed(name), "{name}");
    }
    // At version 1 the package, the bundle and the bundle member are the
    // good package and bundle, which verify.
    for (bundle, fault, good) in [
        (false, "cms-010-signeddata-v1", "good.msix"),
        (true, "cms-010-bundle-signeddata-v1", "good.msixbundle"),
        (true, "cms-010-child-signeddata-v1", "good.msixbundle"),
    ] {
        let at_1 = appx(&inputs, bundle, fault);
        assert_eq!(at_1, committed(good), "{fault}");
        assert!(run(&at_1, Format::Appx).unwrap().verified().count() > 0);
    }
    // The token fixture is `good-rfc3161.exe` with its token at version 3.
    assert_eq!(
        timestamp_token_at(&inputs, 1),
        committed("good-rfc3161.exe")
    );
    for version in [3, 9] {
        let name = format!("cms-010-timestamp-token-v{version}.exe");
        assert_eq!(timestamp_token_at(&inputs, version), committed(&name));
    }
    // The nested package's nested signature is `cms-010-signeddata-v3.msix`'s
    // SignedData as it is, which at version 1 is `good.msix`'s.
    let p7x = |name: &str| {
        let bytes = committed(name);
        let appx = crate::parse::Appx::parse(&bytes).unwrap();
        let signature = appx.signature();
        signature
            .strip_prefix(b"PKCX")
            .unwrap_or(signature)
            .to_vec()
    };
    let v3 = p7x("cms-010-signeddata-v3.msix");
    let nested = p7x("cms-010-nested-signeddata-v3.msix");
    assert!(nested.windows(v3.len()).any(|w| w == v3.as_slice()));
    // The nested package's primary is the good package's signature with the
    // version 3 nested one beside it.
    let nested = committed("cms-010-nested-signeddata-v3.msix");
    let report = crate::verify::verify_inner_budget(
        &nested,
        &VerifyOptions {
            signatures: crate::verify::SignaturePolicy::Any,
            ..opts(Some(&store), false)
        },
        Format::Appx,
        &crate::verify::budget::Budget::default(),
    )
    .unwrap();
    assert_eq!(report.verified().count(), 1);
    assert_eq!(report.signatures.len(), 2);
}

/// CMS-010 (owner, CMS-T010): an Authenticode SignedData of version 3, or of
/// 4 or 5 beside the choice RFC 5652 derives it from, which
/// `SignedData::parse_timestamp_token` takes for a token, is `malformed_cms`
/// at `cms` in each Authenticode format, found before CMS-017's signer
/// count, whose detail it does not carry: it has no details of its own. Any
/// other version is refused by both readers: the Authenticode one by
/// `cms-010-bad-signeddata-version`, a token's by
/// `a_timestamp_token_takes_only_1_or_the_version_rfc_5652_derives`.
#[test]
fn an_authenticode_signed_data_version_other_than_1_is_malformed() {
    let store = trust();
    let options = opts(Some(&store), false);
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let files = Files::from_iter(
        [
            "unsigned.cab",
            "attribute-certificate-v1.der",
            "good-rfc3161.exe",
        ]
        .map(|n| (n.to_string(), committed(n))),
    );
    let inputs = Generated::new(&files);
    let run = |bytes: &[u8], format| {
        crate::verify::verify_inner_budget(
            bytes,
            &options,
            format,
            &crate::verify::budget::Budget::default(),
        )
    };
    let check = |name: &str, bytes: &[u8], format| {
        let error = crate::domain::VerificationError::from_internal(
            run(bytes, format).unwrap_err(),
            ErrorCode::InvalidCertificate,
            Stage::Certificate,
        );
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::MalformedCms, Stage::Cms),
            "{name}"
        );
        // No details of its own: only a bundle member's `bundle_package`.
        assert!(
            error.details().keys().all(|key| key == "bundle_package"),
            "{name}: {:?}",
            error.details()
        );
    };
    for (name, _, format, build) in formats(&inputs) {
        check(name, &build(&version_3), format);
        // Versions 4 and 5 reach the rule only beside their choice, with which
        // version 1 verifies.
        for (version, choice) in derived_choices(&inputs) {
            check(
                name,
                &build(&|c| signature_beside(c, version, &choice)),
                format,
            );
            let at_1 = build(&|c| signature_beside(c, 1, &choice));
            assert!(
                run(&at_1, format).is_ok(),
                "{name} beside {version}'s choice"
            );
        }
        // Two SignerInfos at version 3: the version is found first.
        let two = |c: &[u8]| with_version(&signature_policy::two_signers(c), 3, None);
        check(name, &build(&two), format);
    }
    for version in [4, 5] {
        let name = format!("cms-010-signeddata-v{version}.exe");
        check(&name, &committed(&name), Format::Pe);
    }
    // The package, the bundle's own signature and the bundle member's.
    for (name, _, _) in APPX.iter().filter(|(n, _, _)| !n.contains("nested")) {
        check(name, &committed(name), Format::Appx);
    }
    // MSIX/AppX at versions 4 and 5 beside their choices, with which
    // version 1 verifies, and with two SignerInfos at version 3.
    let package = |fault| appx_fixtures::package(&inputs, fault, crypto::Hash::Sha256);
    for fault in [
        "cms-010-signeddata-v4",
        "cms-010-signeddata-v5",
        "cms-010-two-signers-v3",
    ] {
        check(fault, &package(fault), Format::Appx);
    }
    for fault in [
        "cms-010-signeddata-v1-beside-v4",
        "cms-010-signeddata-v1-beside-v5",
    ] {
        assert!(run(&package(fault), Format::Appx).is_ok(), "{fault}");
    }
}

/// CMS-010: an Authenticode SignedData's version is checked once the envelope
/// is framed, before its digest algorithms are interpreted, so one of
/// version 3 whose digestAlgorithms names an
/// algorithm rssig does not know is `malformed_cms`, as one of version 9
/// is, and only at version 1 is the algorithm what fails.
#[test]
fn the_version_is_checked_before_the_digest_algorithms() {
    let unknown = |version: u8| {
        pe_signed_by(&|content| {
            change_signed_data(&signature_at(content, version), |sd| {
                sd[1] = tlv(0x31, &seq(&[oid(&[42, 3, 4])]));
            })
        })
    };
    let code = |version| {
        let error =
            crate::verify::verify_pe(&unknown(version), &VerifyOptions::integrity_only(NOW))
                .unwrap_err()
                .into_error();
        (error.code, error.stage)
    };
    for version in [3, 9] {
        assert_eq!(code(version), (ErrorCode::MalformedCms, Stage::Cms));
    }
    assert_eq!(code(1), (ErrorCode::UnsupportedAlgorithm, Stage::Cms));
}

/// CMS-010: an RDP file's detached SignedData has version 1. The version is
/// outside what its signer signs, so the file differs from one that verifies
/// by that octet alone.
#[test]
fn a_detached_rdp_signed_data_has_version_1() {
    use super::rdp_fixtures::{ec_signer, envelope, frame};
    let id = identity();
    let good = envelope(
        &id.cert,
        crypto::Hash::Sha256,
        &ec_signer(&id.cert, true),
        &[],
    );
    let verify = |version| {
        let file = frame(&with_version(&good, version, None));
        crate::verify::verify_rdp(file.as_bytes(), &opts(None, false)).map(|_| ())
    };
    verify(1).unwrap();
    for version in [0, 2, 3, 4, 5] {
        let rejection = verify(version).unwrap_err();
        let error = rejection.error();
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::MalformedCms, Stage::Cms),
            "{version}: {error:?}"
        );
    }
}

/// CMS-010: a timestamp token's SignedData takes version 1 or the version
/// RFC 5652 derives, and no other: `parse_timestamp_token` reads `good-rfc3161.exe`'s
/// token at 1 and 3, and at 4 and 5 beside their choices, and refuses it at
/// 0, 2, 6 and 9, and at 4 and 5 without their choices.
/// `cms-010-timestamp-token-v9.exe`, the file at 9, fails at its timestamp.
#[test]
fn a_timestamp_token_takes_only_1_or_the_version_rfc_5652_derives() {
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let files =
        Files::from_iter(["attribute-certificate-v1.der"].map(|n| (n.to_string(), committed(n))));
    let inputs = Generated::new(&files);
    let pe = committed("good-rfc3161.exe");
    let parsed = pe::Pe::parse(&pe).unwrap();
    let signer = fields(
        der::one(
            &fields(
                der::one(&fields(parsed.certificate().unwrap())[1], 0xa0)
                    .unwrap()
                    .body,
            )[4],
            0x31,
        )
        .unwrap()
        .body,
    );
    let attribute = fields(der::one(signer.last().unwrap(), 0xa1).unwrap().body);
    let token = der::one(&attribute[1], 0x31).unwrap().body.to_vec();
    let read = |version, choice: Option<&[u8]>| {
        cms::SignedData::parse_timestamp_token(&with_version(&token, version, choice)).is_ok()
    };
    for version in [1, 3] {
        assert!(read(version, None), "{version}");
    }
    for version in [0, 2, 4, 5, 6, 9] {
        assert!(!read(version, None), "{version}");
    }
    for (version, choice) in derived_choices(&inputs) {
        assert!(read(version, Some(&choice)), "{version} beside its choice");
        assert!(read(1, Some(&choice)), "1 beside {version}'s choice");
    }
    // Version 5 is also derived from an other revocation choice (`[1]` in
    // the crls field, RFC 5652 section 10.2.1), beside no certificate
    // choice: 5 and 1 are taken, 3 and 4 refused.
    let other_revocation = tlv(
        0xa1,
        &[oid(&[42, 3, 4]), tlv(0x0c, b"test-only other revocation")].concat(),
    );
    let beside_revocation = |version| {
        let mut sd = fields(der::one(&fields(&token)[1], 0xa0).unwrap().body);
        sd[0] = tlv(2, &[version]);
        // version, digestAlgorithms, content, certificates, signerInfos: the
        // crls field goes after the certificates.
        assert_eq!((sd.len(), sd[3][0]), (5, 0xa0));
        sd.insert(4, tlv(0xa1, &other_revocation));
        let outer = fields(&token);
        let token = seq(&[outer[0].clone(), tlv(0xa0, &seq(&sd))]);
        cms::SignedData::parse_timestamp_token(&token).is_ok()
    };
    for version in [1, 5] {
        assert!(
            beside_revocation(version),
            "{version} beside a revocation choice"
        );
    }
    for version in [3, 4] {
        assert!(
            !beside_revocation(version),
            "{version} beside a revocation choice"
        );
    }
    let store = trust();
    let error = crate::verify::verify_pe(
        &committed("cms-010-timestamp-token-v9.exe"),
        &opts(Some(&store), false),
    )
    .unwrap_err()
    .into_error();
    assert_eq!(
        (error.code, error.stage),
        (ErrorCode::InvalidTimestamp, Stage::Timestamp)
    );
}

/// CMS-010: an RFC 3161 timestamp token keeps the version RFC 5652 derives
/// for TSTInfo, 3, which real TSAs issue, though the Authenticode SignedData
/// that carries it takes only 1: `cms-010-timestamp-token-v3.exe` verifies
/// trusted with its timestamp.
#[test]
fn a_timestamp_token_keeps_the_version_rfc_5652_derives() {
    let store = trust();
    let bytes =
        std::fs::read(generated_fixtures::fixtures_dir().join("cms-010-timestamp-token-v3.exe"))
            .unwrap();
    let report = crate::verify::verify_pe(&bytes, &opts(Some(&store), false)).unwrap();
    assert_eq!(report.verified().count(), 1);
    assert!(report.signatures[0].result().unwrap().timestamp().is_some());
}
