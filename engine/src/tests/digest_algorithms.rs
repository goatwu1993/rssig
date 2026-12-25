//! CMS-018 fixtures: Authenticode signatures whose SignedData.digestAlgorithms
//! names more than the signer's digest algorithm, or whose signer digests with
//! another algorithm than the one its SpcIndirectDataContent's DigestInfo
//! names. Each fails by that alone: built with the fault removed, it verifies
//! (`each_cms_018_fixture_breaks_only_its_digest_algorithms`), all but the
//! RSA-signed bundle, whose signer cannot bind its P-256 member. One more,
//! `cms-018-digest-algorithm-without-parameters.exe`, has no fault and
//! verifies: absent and NULL parameters are one algorithm. Public
//! deterministic test-only keys; never execute, open in a client or install
//! these files.
use super::*;
use crate::domain::{ErrorCode, Stage};
use crate::format::Format;

/// The test publisher's SHA-256 SignerInfo over `content`, an
/// SpcIndirectDataContent, carrying `unsigned`.
fn signer(content: &[u8], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    signer_info(
        identity(),
        der::one(content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        unsigned,
    )
}

fn content_info(content: &[u8]) -> Vec<u8> {
    seq(&[oid(cms::INDIRECT), tlv(0xa0, content)])
}

/// The test publisher's SHA-256 signature over `content`, whose
/// digestAlgorithms lists `algorithms`, in that order.
fn listing(algorithms: &[crypto::Hash], content: &[u8]) -> Vec<u8> {
    carrying(algorithms, content, vec![])
}

/// `listing`, its SignerInfo carrying `unsigned`.
fn carrying(algorithms: &[crypto::Hash], content: &[u8], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let algorithms: Vec<Vec<u8>> = algorithms.iter().map(|h| hash_alg(*h)).collect();
    encoded(&algorithms, content, unsigned)
}

/// `carrying`, with digestAlgorithms holding the AlgorithmIdentifiers
/// `algorithms` as encoded.
fn encoded(algorithms: &[Vec<u8>], content: &[u8], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    signed_data_parts(
        algorithms,
        content_info(content),
        [
            identity().cert.to_der().unwrap(),
            identity().root.to_der().unwrap(),
        ]
        .concat(),
        signer(content, unsigned),
    )
}

/// The test publisher's signature over `content`, whose digestAlgorithms
/// writes SHA-256 with its parameters absent while the SignerInfo writes
/// them NULL: one algorithm, which CMS-018 accepts.
fn absent_parameters(content: &[u8]) -> Vec<u8> {
    encoded(
        &[seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 1])])],
        content,
        vec![],
    )
}

/// The fixtures' digestAlgorithms: SHA-384 after SHA-256 (DER order).
const TWO: &[crypto::Hash] = &[crypto::Hash::Sha256, crypto::Hash::Sha384];
/// SHA-256 twice.
const REPEATED: &[crypto::Hash] = &[crypto::Hash::Sha256, crypto::Hash::Sha256];
/// The signer's alone: the fault removed.
const ONE: &[crypto::Hash] = &[crypto::Hash::Sha256];

/// A signature by the RSA test publisher over `content`, digesting with
/// `hash`, the algorithm digestAlgorithms lists alone. The fixtures' content
/// names SHA-256 and the signer SHA-384.
pub(super) fn rsa_signed(hash: crypto::Hash, content: &[u8]) -> Vec<u8> {
    signed_data_parts(
        &[hash_alg(hash)],
        content_info(content),
        [
            rsa_publisher().cert.to_der().unwrap(),
            identity().root.to_der().unwrap(),
        ]
        .concat(),
        rsa_signer_info(hash, der::one(content, 0x30).unwrap().body, vec![]),
    )
}

/// The test publisher's signature over `content`, which verifies, carrying
/// `listing(algorithms, content)` as its one nested signature.
fn nested(algorithms: &[crypto::Hash], content: &[u8]) -> Vec<u8> {
    signed_data(
        identity(),
        content.to_vec(),
        cms::INDIRECT,
        signer(
            content,
            vec![attr(cms::NESTED, listing(algorithms, content))],
        ),
    )
}

/// `listing(algorithms, content)` carrying the test publisher's good
/// signature over `content` as its one nested signature: under `any` the
/// primary's CMS-018 failure is its own, and the nested signature carries the
/// file.
fn beside_good_nested(algorithms: &[crypto::Hash], content: &[u8]) -> Vec<u8> {
    carrying(
        algorithms,
        content,
        vec![attr(cms::NESTED, listing(ONE, content))],
    )
}

/// The CMS an AppX fixture fault starting with `cms-018-` signs `content`
/// with, or `None` for any other fault. The `-control` faults are the
/// fixtures' with the fault removed, built only by the test.
pub(super) fn appx_cms(fault: &str, content: &[u8]) -> Option<Vec<u8>> {
    match fault {
        "cms-018-two-digest-algorithms" => Some(listing(TWO, content)),
        "cms-018-two-digest-algorithms-control" => Some(listing(ONE, content)),
        "cms-018-signer-digest-differs" => Some(rsa_signed(crypto::Hash::Sha384, content)),
        "cms-018-signer-digest-differs-control" => Some(rsa_signed(crypto::Hash::Sha256, content)),
        _ => None,
    }
}

/// A file of one format signed by the SignedData a builder makes over the
/// format's SHA-256 content.
type SignedBy<'a> = Box<dyn Fn(&dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> + 'a>;

/// Each Authenticode format but MSIX/AppX: the fixture extension, the format
/// and its `signed_by`.
fn formats(cab: &[u8]) -> Vec<(&'static str, Format, SignedBy<'_>)> {
    vec![
        (
            "exe",
            Format::Pe,
            Box::new(|cms| signature_policy::pe_signed_by(cms)),
        ),
        (
            "msi",
            Format::Msi,
            Box::new(|cms| msi_fixtures::signed_by(cms)),
        ),
        (
            "msp",
            Format::Msi,
            Box::new(move |cms| msp_fixtures::signed_by(cab, cms)),
        ),
        (
            "cab",
            Format::Cab,
            Box::new(|cms| cab_fixtures::signed_by(cms)),
        ),
        (
            "ps1",
            Format::Powershell,
            Box::new(|cms| powershell_fixtures::signed_by(cms)),
        ),
        (
            "ps1xml",
            Format::PowershellXml,
            Box::new(|cms| psxml_fixtures::signed_by(cms)),
        ),
        (
            "vbs",
            Format::Wsh(crate::wsh::Kind::VbScript),
            Box::new(|cms| wsh_fixtures::signed_by(cms)),
        ),
        (
            "navx",
            Format::Navx,
            Box::new(|cms| navx_fixtures::signed_by(cms)),
        ),
    ]
}

/// The PE whose SHA-1 image digest the P-256 publisher signs with SHA-256
/// (`Some(Sha256)`, the fixture: the shape every non-SHA-256 generated
/// fixture had before CMS-018) or, the fault removed, the RSA publisher with
/// SHA-1 (`None`).
fn sha1_content(signer_hash: Option<crypto::Hash>) -> Vec<u8> {
    let content = signature_policy::pe_content(crypto::Hash::Sha1);
    let cms = match signer_hash {
        Some(_) => signed_data(
            identity(),
            content.clone(),
            cms::INDIRECT,
            signer(&content, vec![]),
        ),
        None => signed_with(crypto::Hash::Sha1, content),
    };
    attach(base_pe(true), &cms, true)
}

/// Each CMS-018 fixture of every Authenticode format, and the PE-only ones.
fn files(cab: &[u8]) -> Files {
    let mut out = Files::new();
    for (ext, _, signed_by) in formats(cab) {
        put(
            &mut out,
            format!("cms-018-two-digest-algorithms.{ext}"),
            signed_by(&|content| listing(TWO, content)),
        );
        put(
            &mut out,
            format!("cms-018-signer-digest-differs.{ext}"),
            signed_by(&|content| rsa_signed(crypto::Hash::Sha384, content)),
        );
    }
    put(
        &mut out,
        "cms-018-digest-algorithm-without-parameters.exe",
        signature_policy::pe_signed_by(&absent_parameters),
    );
    put(
        &mut out,
        "cms-018-repeated-digest-algorithm.exe",
        signature_policy::pe_signed_by(&|content| listing(REPEATED, content)),
    );
    put(
        &mut out,
        "cms-018-two-digest-algorithms-beside-good-nested.exe",
        signature_policy::pe_signed_by(&|content| beside_good_nested(TWO, content)),
    );
    put(
        &mut out,
        "cms-018-nested-two-digest-algorithms.exe",
        signature_policy::pe_signed_by(&|content| nested(TWO, content)),
    );
    put(
        &mut out,
        "cms-018-sha1-content-sha256-signer.exe",
        sha1_content(Some(crypto::Hash::Sha256)),
    );
    // The packages read no other generator's files.
    let inputs = Files::new();
    let inputs = Generated::new(&inputs);
    for fault in [
        "cms-018-two-digest-algorithms",
        "cms-018-signer-digest-differs",
    ] {
        put(
            &mut out,
            format!("{fault}.msix"),
            appx_fixtures::package(&inputs, fault, crypto::Hash::Sha256),
        );
    }
    // A bundle whose own signature lists two algorithms; its member is the
    // test publisher's good package.
    put(
        &mut out,
        "cms-018-two-digest-algorithms.msixbundle",
        appx_fixtures::bundle(
            &inputs,
            "cms-018-two-digest-algorithms",
            crypto::Hash::Sha256,
        ),
    );
    // A bundle whose own signature's RSA signer digests with SHA-384 over its
    // SHA-256 content.
    put(
        &mut out,
        "cms-018-signer-digest-differs.msixbundle",
        appx_fixtures::bundle(
            &inputs,
            "cms-018-signer-digest-differs",
            crypto::Hash::Sha256,
        ),
    );
    assert_eq!(
        inputs.into_parts(),
        (Files::new(), Default::default(), Default::default())
    );
    out
}

/// Builds every CMS-018 fixture.
pub(super) fn write(out: &mut Generated) {
    let cab = out.read("unsigned.cab");
    out.extend(files(&cab));
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_digest_algorithm_fixtures() {
    regenerate("digest_algorithms::write");
}

/// The digestAlgorithms message of CMS-018.
const LISTED: &str =
    "Authenticode SignedData digestAlgorithms must hold the signer's digest algorithm alone";
/// The content-digest message of CMS-018.
const CONTENT: &str = "Authenticode signed content digest algorithm must be the signer's";

/// Each CMS-018 fixture is its builder's output. Each but
/// `cms-018-digest-algorithm-without-parameters.exe`, which verifies (absent
/// and NULL parameters are one algorithm), fails at CMS-018 and nowhere
/// earlier (its message is CMS-018's, which runs once the signer's signature
/// has verified), and, built again with the fault removed (the signer's
/// algorithm alone in digestAlgorithms; the RSA signer digesting with the
/// content's SHA-256; the SHA-1 image digest signed with SHA-1), verifies
/// under the test root, so the digest algorithms alone reject it; all but the
/// RSA-signed bundle, which has no such control (its RSA signer cannot bind
/// the P-256 member) and is checked only to fail with CMS-018's message.
#[test]
fn each_cms_018_fixture_breaks_only_its_digest_algorithms() {
    let store = trust();
    let options = opts(Some(&store), false);
    let mut sha1 = opts(Some(&store), false);
    sha1.allow_sha1 = true;
    let committed =
        |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let cab = committed("unsigned.cab");
    let verify = |bytes: &[u8], format: Format, options: &VerifyOptions<'_>| {
        crate::verify::verify_inner_budget(
            bytes,
            options,
            format,
            &crate::verify::budget::Budget::default(),
        )
        .map_err(|error| {
            crate::domain::VerificationError::from_internal(
                error,
                ErrorCode::InvalidCertificate,
                Stage::Certificate,
            )
        })
    };
    let rejects = |name: &str, bytes: &[u8], format: Format, message: &str, options| {
        let error = verify(bytes, format, options).expect_err(name);
        assert_eq!(
            (error.code, error.stage, error.message.as_str()),
            (ErrorCode::InvalidSignature, Stage::Cms, message),
            "{name}"
        );
    };
    let accepts = |name: &str, bytes: &[u8], format: Format, options| {
        let report = verify(bytes, format, options)
            .unwrap_or_else(|error| panic!("{name} without its fault: {error:?}"));
        report.verified().count()
    };
    type Cms = fn(&[u8]) -> Vec<u8>;
    let cases: [(&str, Cms, Cms, &str); 2] = [
        (
            "cms-018-two-digest-algorithms",
            |content| listing(TWO, content),
            |content| listing(ONE, content),
            LISTED,
        ),
        (
            "cms-018-signer-digest-differs",
            |content| rsa_signed(crypto::Hash::Sha384, content),
            |content| rsa_signed(crypto::Hash::Sha256, content),
            CONTENT,
        ),
    ];
    for (ext, format, signed_by) in formats(&cab) {
        for (stem, fault, control, message) in cases {
            let name = format!("{stem}.{ext}");
            let bytes = signed_by(&fault);
            assert_eq!(bytes, committed(&name), "{name}");
            rejects(&name, &bytes, format, message, &options);
            assert_eq!(accepts(&name, &signed_by(&control), format, &options), 1);
        }
    }
    let inputs = Files::new();
    let inputs = Generated::new(&inputs);
    for (stem, message) in [
        ("cms-018-two-digest-algorithms", LISTED),
        ("cms-018-signer-digest-differs", CONTENT),
    ] {
        let name = format!("{stem}.msix");
        let bytes = appx_fixtures::package(&inputs, stem, crypto::Hash::Sha256);
        assert_eq!(bytes, committed(&name), "{name}");
        rejects(&name, &bytes, Format::Appx, message, &options);
        let control =
            appx_fixtures::package(&inputs, &format!("{stem}-control"), crypto::Hash::Sha256);
        assert_eq!(accepts(&name, &control, Format::Appx, &options), 1);
    }
    let name = "cms-018-two-digest-algorithms.msixbundle";
    let fault = "cms-018-two-digest-algorithms";
    let bytes = appx_fixtures::bundle(&inputs, fault, crypto::Hash::Sha256);
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Appx, LISTED, &options);
    let control = appx_fixtures::bundle(&inputs, &format!("{fault}-control"), crypto::Hash::Sha256);
    assert_eq!(accepts(name, &control, Format::Appx, &options), 1);
    let pe = |cms: &dyn Fn(&[u8]) -> Vec<u8>| signature_policy::pe_signed_by(cms);
    let name = "cms-018-repeated-digest-algorithm.exe";
    let bytes = pe(&|content| listing(REPEATED, content));
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Pe, LISTED, &options);
    // Absent and NULL parameters are one algorithm: the signature verifies.
    let name = "cms-018-digest-algorithm-without-parameters.exe";
    let bytes = pe(&absent_parameters);
    assert_eq!(bytes, committed(name));
    assert_eq!(accepts(name, &bytes, Format::Pe, &options), 1);
    // Under `all` a primary that breaks the rule fails the file even beside a
    // good nested signature; without the fault both verify.
    let name = "cms-018-two-digest-algorithms-beside-good-nested.exe";
    let bytes = pe(&|content| beside_good_nested(TWO, content));
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Pe, LISTED, &options);
    let control = pe(&|content| beside_good_nested(ONE, content));
    assert_eq!(accepts(name, &control, Format::Pe, &options), 2);
    // The bundle's own RSA signer digests with SHA-384 over SHA-256 content;
    // no control, as an RSA bundle signer does not bind the P-256 member.
    let name = "cms-018-signer-digest-differs.msixbundle";
    let bytes = appx_fixtures::bundle(
        &inputs,
        "cms-018-signer-digest-differs",
        crypto::Hash::Sha256,
    );
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Appx, CONTENT, &options);
    // A nested signature that breaks the rule fails on its own under `all`;
    // without the fault, the primary and the nested signature both verify.
    let name = "cms-018-nested-two-digest-algorithms.exe";
    let bytes = pe(&|content| nested(TWO, content));
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Pe, LISTED, &options);
    let control = pe(&|content| nested(ONE, content));
    assert_eq!(accepts(name, &control, Format::Pe, &options), 2);
    let name = "cms-018-sha1-content-sha256-signer.exe";
    let bytes = sha1_content(Some(crypto::Hash::Sha256));
    assert_eq!(bytes, committed(name));
    rejects(name, &bytes, Format::Pe, CONTENT, &sha1);
    assert_eq!(accepts(name, &sha1_content(None), Format::Pe, &sha1), 1);
    assert_eq!(
        inputs.into_parts(),
        (Files::new(), Default::default(), Default::default())
    );
}
