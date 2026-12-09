//! Certificates that decode but do not re-encode to the bytes they were
//! decoded from (LIB-T018, PATH-031): the same certificate with an explicit
//! `critical FALSE` written on its subjectKeyIdentifier extension, which DER
//! leaves out (X.690 section 11.5) and x509-cert's decoder accepts and its
//! encoder drops. The extension is not critical either way, so the issuer's
//! signature over the canonical tbsCertificate still verifies the re-encoded
//! form that the path builder reads (PATH-016, PATH-018), and only the bytes
//! the file holds differ.
use super::*;

const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];

/// `certificate` with `01 01 00` written after the OID of its
/// subjectKeyIdentifier extension, every length adjusted.
pub(super) fn with_explicit_false(certificate: &[u8]) -> Vec<u8> {
    let outer = der::one(certificate, 0x30).unwrap().children().unwrap();
    let mut tbs: Vec<Vec<u8>> = der::one(outer[0].full, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect();
    let extensions = tbs.iter().position(|f| f[0] == 0xa3).unwrap();
    let list = der::one(der::one(&tbs[extensions], 0xa3).unwrap().body, 0x30)
        .unwrap()
        .children()
        .unwrap();
    let mut changed = 0;
    let list: Vec<Vec<u8>> = list
        .iter()
        .map(|extension| {
            let parts = extension.children().unwrap();
            if parts[0].body != SUBJECT_KEY_IDENTIFIER {
                return extension.full.to_vec();
            }
            assert_eq!(parts.len(), 2, "the extension states no critical flag");
            changed += 1;
            seq(&[
                parts[0].full.to_vec(),
                vec![1, 1, 0],
                parts[1].full.to_vec(),
            ])
        })
        .collect();
    assert_eq!(changed, 1);
    tbs[extensions] = tlv(0xa3, &seq(&list));
    seq(&[seq(&tbs), outer[1].full.to_vec(), outer[2].full.to_vec()])
}

/// `pe`'s signature with every embedded certificate rewritten by `rewrite`.
fn rewrite_certificates(pe: &[u8], plus: bool, rewrite: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let parsed = pe::Pe::parse(pe).unwrap();
    let cms = parsed.certificates().unwrap()[0];
    // The certificate table follows the image and is left out of the
    // Authenticode digest, so only the table is rebuilt.
    let start = cms.as_ptr() as usize - pe.as_ptr() as usize - 8;
    let outer = der::one(cms, 0x30).unwrap().children().unwrap();
    let mut signed = der::one(outer[1].body, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|n| n.full.to_vec())
        .collect::<Vec<_>>();
    let certificates: Vec<u8> = der::one(&signed[3], 0xa0)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .flat_map(|certificate| rewrite(certificate.full))
        .collect();
    signed[3] = tlv(0xa0, &certificates);
    let cms = seq(&[outer[0].full.to_vec(), tlv(0xa0, &seq(&signed))]);
    attach(pe[..start].to_vec(), &cms, plus)
}

pub(super) fn write(out: &mut Generated) {
    out.put(
        "root-explicit-false.der",
        with_explicit_false(&out.read("root.der")),
    );
    out.put(
        "good-intermediate-explicit-false.exe",
        rewrite_certificates(&out.read("good-intermediate.exe"), true, |certificate| {
            with_explicit_false(certificate)
        }),
    );
}

/// CMS-004: a certificate and the same certificate written with
/// `critical FALSE` are one signer candidate, and the one reported is the
/// smaller encoding whichever comes first in the file (PATH-031).
#[test]
fn the_order_of_two_encodings_of_the_signer_does_not_change_the_reported_one() {
    let pe = std::fs::read(generated_fixtures::fixtures_dir().join("good-pe64.exe")).unwrap();
    let both = |written_first: bool| {
        rewrite_certificates(&pe, true, |certificate| {
            let written = with_explicit_false(certificate);
            let (first, second) = if written_first {
                (written, certificate.to_vec())
            } else {
                (certificate.to_vec(), written)
            };
            [first, second].concat()
        })
    };
    let reported = |bytes: Vec<u8>| {
        let result =
            verify::verify_pe(&bytes, &verify::VerifyOptions::integrity_only(NOW)).unwrap();
        result.signatures[0].certificate.clone()
    };
    let (written_first, plain_first) = (reported(both(true)), reported(both(false)));
    assert_eq!(written_first.der_hex, plain_first.der_hex);
    assert_eq!(written_first.sha256, plain_first.sha256);
    // The smaller of the two encodings, which is the one that is not written
    // out.
    let plain = {
        let parsed = pe::Pe::parse(&pe).unwrap();
        let sd = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
        sd.certs[0].der().to_vec()
    };
    let written = with_explicit_false(&plain);
    assert_eq!(
        written_first.der_hex,
        crate::domain::hex(core::cmp::min(&plain, &written))
    );
}

#[test]
#[ignore = "regenerates the explicit-FALSE certificate fixtures; review binaries and update manifest"]
fn regenerate_noncanonical_certificate_fixtures() {
    regenerate("noncanonical_certificates::write");
}
