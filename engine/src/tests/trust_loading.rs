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
}

#[test]
#[ignore = "explicit fixture maintenance; review binaries and update manifest"]
fn regenerate_trust_loading_fixtures() {
    regenerate("trust_loading::write");
}
