//! TRUST-T001 fixture generator: PEM wrapping and narrow loading mutations.
use super::{generated_fixtures::Generated, regenerate};

pub(super) fn write(out: &mut Generated) {
    let root = out.read("root.der");
    let crl = out.read("good.crl");
    let forged = out.read("forged.crl");
    let pem = |label, bytes: &[u8]| {
        ::der::pem::encode_string(label, ::der::pem::LineEnding::LF, bytes)
            .unwrap()
            .into_bytes()
    };
    let root_pem = pem("CERTIFICATE", &root);
    let crl_pem = pem("X509 CRL", &crl);
    let mut unsupported = root.clone();
    let at = unsupported
        .windows(5)
        .position(|w| w == [0xa0, 3, 2, 1, 2])
        .unwrap();
    unsupported[at + 4] = 1;
    let bad_root = pem("CERTIFICATE", &[0x30, 0]);
    let bad_crl = pem("X509 CRL", &[0x30, 0]);
    out.put("root-unsupported.der", unsupported.clone());
    out.put("root-bundle-good.pem", root_pem.clone());
    out.put(
        "root-bundle-duplicate.pem",
        [root_pem.as_slice(), &root_pem].concat(),
    );
    out.put(
        "root-bundle-unsupported.pem",
        [root_pem.as_slice(), &pem("CERTIFICATE", &unsupported)].concat(),
    );
    out.put(
        "root-bundle-invalid.pem",
        [root_pem.as_slice(), &bad_root].concat(),
    );
    out.put(
        "root-bundle-invalid-first.pem",
        [bad_root.as_slice(), &root_pem].concat(),
    );
    out.put(
        "root-bundle-trailing.pem",
        [root_pem.as_slice(), b"!"].concat(),
    );
    out.put(
        "root-bundle-truncated.pem",
        [root_pem.as_slice(), &root_pem[..root_pem.len() - 28]].concat(),
    );
    out.put(
        "root-bundle-whitespace.pem",
        [b" \t\r\n".as_slice(), &root_pem, b" \t\r\n"].concat(),
    );
    out.put("crl-bundle-good.pem", crl_pem.clone());
    out.put(
        "crl-bundle-duplicate.pem",
        [crl_pem.as_slice(), &crl_pem].concat(),
    );
    out.put(
        "crl-bundle-invalid.pem",
        [crl_pem.as_slice(), &bad_crl].concat(),
    );
    out.put(
        "crl-bundle-invalid-first.pem",
        [bad_crl.as_slice(), &crl_pem].concat(),
    );
    out.put(
        "crl-bundle-trailing.pem",
        [crl_pem.as_slice(), b"!"].concat(),
    );
    out.put("crl-bundle-forged.pem", pem("X509 CRL", &forged));
    out.put("trust-empty.pem", Vec::new());
    unread(out, &root, &crl, &root_pem, &crl_pem);
    anchors(out, &root);
}

/// TRUST-T004: inputs the loader refuses or reads that no case pinned before,
/// each one narrow change of `root.der`, `good.crl` or their PEM encoding.
fn unread(out: &mut Generated, root: &[u8], crl: &[u8], root_pem: &[u8], crl_pem: &[u8]) {
    // TRUST-002: one Base64 character of the body's second line made `!`.
    let bad_base64 = |pem: &[u8]| {
        let mut pem = pem.to_vec();
        let second = pem.iter().position(|&b| b == b'\n').unwrap() + 1 + 65;
        assert_ne!(pem[second], b'-');
        pem[second] = b'!';
        pem
    };
    // TRUST-002: text before the first block, and between two blocks.
    let preamble = |pem: &[u8]| [b"preamble\n".as_slice(), pem].concat();
    let between = |pem: &[u8]| [pem, b"between\n", pem].concat();
    // TRUST-002 (TRUST-T005 decides it): the body wrapped at 76 columns.
    let wrapped = |label: &str, der: &[u8]| {
        let base64 = ::der::pem::encode_string(label, ::der::pem::LineEnding::LF, der)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let mut text = format!("-----BEGIN {label}-----\n");
        for line in base64.as_bytes().chunks(76) {
            text.push_str(core::str::from_utf8(line).unwrap());
            text.push('\n');
        }
        text.push_str(&format!("-----END {label}-----\n"));
        text.into_bytes()
    };
    out.put("root-bundle-bad-base64.pem", bad_base64(root_pem));
    out.put("crl-bundle-bad-base64.pem", bad_base64(crl_pem));
    out.put("root-bundle-preamble.pem", preamble(root_pem));
    out.put("crl-bundle-preamble.pem", preamble(crl_pem));
    out.put("root-bundle-between.pem", between(root_pem));
    out.put("crl-bundle-between.pem", between(crl_pem));
    out.put("root-bundle-76.pem", wrapped("CERTIFICATE", root));
    out.put("crl-bundle-76.pem", wrapped("X509 CRL", crl));
    // TRUST-002: a DER object with one byte, a newline, after it.
    out.put("root-trailing.der", [root, b"\n"].concat());
    out.put("crl-trailing.crl", [crl, b"\n"].concat());
    // TRUST-006 (TRUST-T005 decides them): whitespace on a marker's line
    // before `-----BEGIN` loads; after it, or on a body line, it does not.
    // The indented block is the root that anchors the chain, after one that
    // does not, so a reader that skipped it would leave the chain untrusted.
    let other = ::der::pem::encode_string(
        "CERTIFICATE",
        ::der::pem::LineEnding::LF,
        &out.read("path-other-root.der"),
    )
    .unwrap();
    out.put(
        "root-bundle-indented.pem",
        [other.as_bytes(), b" \t", root_pem].concat(),
    );
    // Each kind: a space after the BEGIN marker, before and after the first
    // Base64 line (refused), and after the END marker of the first of two
    // blocks (loads). The spaced block is the one the result needs: the
    // second is `path-other-root.der` or `path-issuer.crl`, which alone
    // leave the chain untrusted or its revocation unknown.
    let other_crl = ::der::pem::encode_string(
        "X509 CRL",
        ::der::pem::LineEnding::LF,
        &out.read("path-issuer.crl"),
    )
    .unwrap();
    for (kind, pem, second) in [
        ("root", root_pem, other.as_bytes()),
        ("crl", crl_pem, other_crl.as_bytes()),
    ] {
        let marker = pem.iter().position(|&b| b == b'\n').unwrap();
        let body_end = marker + 1 + 64;
        let spaced = |at: usize| [&pem[..at], b" ", &pem[at..]].concat();
        out.put(format!("{kind}-bundle-begin-space.pem"), spaced(marker));
        out.put(
            format!("{kind}-bundle-body-leading-space.pem"),
            spaced(marker + 1),
        );
        out.put(
            format!("{kind}-bundle-body-trailing-space.pem"),
            spaced(body_end),
        );
        out.put(
            format!("{kind}-bundle-end-space.pem"),
            [spaced(pem.len() - 1).as_slice(), second].concat(),
        );
    }
    // TRUST-004: whitespace alone.
    out.put("trust-whitespace.pem", b" \t\r\n \n");
    // TRUST-007: more repeats than the CLI's limits on loaded roots (4096,
    // over 63 files) and CRLs (64) allow, were each repeat counted.
    out.put("root-bundle-duplicate-66.pem", root_pem.repeat(66));
    out.put("crl-bundle-duplicate-65.pem", crl_pem.repeat(65));
}

/// TRUST-003: roots that decode as X.509 and are read, or refused, as
/// anchors by rssig's path builder, each `root.der` with one field changed.
/// The self-signature is not checked for a configured root, and is left as
/// it was.
fn anchors(out: &mut Generated, root: &[u8]) {
    use ::der::{Decode, Encode};
    use x509_cert::{Certificate, certificate::Version};
    let decoded = Certificate::from_der(root).unwrap();
    assert_eq!(decoded.to_der().unwrap(), root, "root.der is not DER");
    let encode = |change: &dyn Fn(&mut Certificate)| {
        let mut cert = decoded.clone();
        change(&mut cert);
        cert.to_der().unwrap()
    };
    // A version 1 root: no version field and nothing after its key.
    out.put(
        "root-v1.der",
        encode(&|c| {
            c.tbs_certificate.version = Version::V1;
            c.tbs_certificate.extensions = None;
        }),
    );
    // No version field, with the extensions after its key kept.
    out.put(
        "root-v1-extensions.der",
        encode(&|c| c.tbs_certificate.version = Version::V1),
    );
    // A version 3 root with an issuerUniqueID.
    out.put(
        "root-unique-id.der",
        encode(&|c| {
            c.tbs_certificate.issuer_unique_id =
                Some(::der::asn1::BitString::from_bytes(&[0x01]).unwrap());
        }),
    );
    // BasicConstraints, which the builder remembers (PATH-014), twice.
    out.put(
        "root-duplicate-extension.der",
        encode(&|c| {
            let extensions = c.tbs_certificate.extensions.as_mut().unwrap();
            let basic = extensions
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.19")
                .unwrap()
                .clone();
            extensions.push(basic);
        }),
    );
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_trust_loading_fixtures() {
    regenerate("trust_loading::write");
}
