//! Certificates that decode but do not re-encode to the bytes they were
//! decoded from (LIB-T018, PATH-031, PATH-032): the same certificate with an
//! explicit `critical FALSE` written on its subjectKeyIdentifier extension,
//! which DER leaves out (X.690 section 11.5) and x509-cert's decoder accepts
//! and its encoder drops. The extension is not critical either way, so the
//! certificate means the same, but its tbsCertificate bytes differ, and a
//! signature covers bytes: the path builder verifies each certificate over the
//! bytes the file holds (PATH-032). A written certificate is either left
//! signed by its issuer over the canonical bytes (it fails) or signed again
//! over the bytes written (it verifies).
use super::*;
use p256::ecdsa::signature::Signer;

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

/// `certificate` with its signature made again, by `issuer`, over the
/// tbsCertificate bytes it holds: ECDSA P-256 with SHA-256, as the fixtures'
/// issuers sign.
fn signed_as_written(certificate: &[u8], issuer: &SigningKey) -> Vec<u8> {
    let outer = der::one(certificate, 0x30).unwrap().children().unwrap();
    let signature: Signature = issuer.sign(outer[0].full);
    let mut bits = vec![0];
    bits.extend_from_slice(signature.to_der().as_bytes());
    seq(&[
        outer[0].full.to_vec(),
        outer[1].full.to_vec(),
        tlv(0x03, &bits),
    ])
}

/// `certificate` with the signatureValue of `other`.
fn with_signature_of(certificate: &[u8], other: &[u8]) -> Vec<u8> {
    let outer = der::one(certificate, 0x30).unwrap().children().unwrap();
    let signature = der::one(other, 0x30).unwrap().children().unwrap()[2]
        .full
        .to_vec();
    seq(&[outer[0].full.to_vec(), outer[1].full.to_vec(), signature])
}

/// The key of the intermediate CA of `good-intermediate.exe`, which signs the
/// signer (`intermediate_pe`).
fn intermediate_key() -> SigningKey {
    SigningKey::from_bytes((&[15u8; 32]).into()).unwrap()
}

/// How a certificate of `good-intermediate.exe` is rewritten.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rewrite {
    /// As it is.
    Plain,
    /// `critical FALSE` written out, the issuer's signature left over the
    /// canonical bytes: the certificate does not verify.
    Written,
    /// `critical FALSE` written out and signed again by its issuer over the
    /// bytes written: the certificate verifies.
    WrittenAndSigned,
    /// The certificate held twice, once canonical and once written, both
    /// carrying the one signature its issuer made over the bytes written: the
    /// two copies decode alike (they differ only in the bytes of an extension),
    /// and only the written copy verifies. The canonical copy is first.
    CanonicalThenWritten,
    /// The same two copies, the written one first.
    WrittenThenCanonical,
    /// The certificate held twice, canonical and written, both carrying the
    /// signature its issuer made over the canonical bytes: the copies decode
    /// alike and only the canonical copy verifies, which is also the smaller
    /// encoding. The canonical copy is first.
    SignedCanonicalThenWritten,
    /// The same two copies, the written one first.
    SignedWrittenThenCanonical,
}

/// `good-intermediate.exe` with its signer (the first embedded certificate)
/// and its intermediate (the second) rewritten as `signer` and `intermediate`
/// say.
fn rewritten_chain(out: &Generated, signer: Rewrite, intermediate: Rewrite) -> Vec<u8> {
    let issuer_of_signer = intermediate_key();
    let issuer_of_intermediate = &identity().root_key;
    let position = std::cell::Cell::new(0);
    rewrite_certificates(&out.read("good-intermediate.exe"), true, |certificate| {
        let index = position.replace(position.get() + 1);
        let (how, issuer) = match index {
            0 => (signer, &issuer_of_signer),
            1 => (intermediate, issuer_of_intermediate),
            _ => panic!("good-intermediate.exe embeds two certificates"),
        };
        match how {
            Rewrite::Plain => certificate.to_vec(),
            Rewrite::Written => with_explicit_false(certificate),
            Rewrite::WrittenAndSigned => {
                signed_as_written(&with_explicit_false(certificate), issuer)
            }
            Rewrite::SignedCanonicalThenWritten => {
                [certificate.to_vec(), with_explicit_false(certificate)].concat()
            }
            Rewrite::SignedWrittenThenCanonical => {
                [with_explicit_false(certificate), certificate.to_vec()].concat()
            }
            Rewrite::CanonicalThenWritten | Rewrite::WrittenThenCanonical => {
                let signed = signed_as_written(&with_explicit_false(certificate), issuer);
                let canonical = with_signature_of(certificate, &signed);
                if how == Rewrite::CanonicalThenWritten {
                    [canonical, signed].concat()
                } else {
                    [signed, canonical].concat()
                }
            }
        }
    })
}

/// `pe`'s signature with every embedded certificate rewritten by `rewrite`.
pub(super) fn rewrite_certificates(
    pe: &[u8],
    plus: bool,
    rewrite: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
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
    use Rewrite::*;
    for (name, signer, intermediate) in [
        // Both written and signed again over the bytes written: verifies.
        (
            "good-intermediate-explicit-false.exe",
            WrittenAndSigned,
            WrittenAndSigned,
        ),
        ("good-explicit-false-signer.exe", WrittenAndSigned, Plain),
        (
            "good-explicit-false-intermediate.exe",
            Plain,
            WrittenAndSigned,
        ),
        // The intermediate held twice, canonical and written, both with the
        // signature over the bytes written: the copies re-encode alike, so
        // they are one candidate, the first in the file, as OpenSSL takes the
        // first issuer it finds. The written copy first verifies; the
        // canonical copy first fails.
        (
            "bad-explicit-false-intermediate-twice-canonical-first.exe",
            Plain,
            CanonicalThenWritten,
        ),
        (
            "good-explicit-false-intermediate-twice-written-first.exe",
            Plain,
            WrittenThenCanonical,
        ),
        // CMS-004: the signer held twice, canonical and written, both with the
        // issuer's signature over the canonical bytes. The smaller encoding is
        // the canonical copy, whichever comes first, and it is the copy that
        // verifies, so the file verifies and reports it.
        (
            "good-explicit-false-signer-twice.exe",
            SignedCanonicalThenWritten,
            Plain,
        ),
        (
            "good-explicit-false-signer-twice-reversed.exe",
            SignedWrittenThenCanonical,
            Plain,
        ),
        // Written, and signed over the canonical bytes: does not verify.
        ("bad-explicit-false-signer.exe", Written, Plain),
        ("bad-explicit-false-intermediate.exe", Plain, Written),
    ] {
        let bytes = rewritten_chain(out, signer, intermediate);
        out.put(name, bytes);
    }
    // PATH-T030: a certificate that is not written as DER leaves it, and has
    // an extension defect that a path error names it for.
    out.put(
        "noncanonical-leaf-malformed-bc.exe",
        rewrite_certificates(
            &out.read("bad-path-leaf-malformed-bc.exe"),
            true,
            with_explicit_false,
        ),
    );
    out.put(
        "crl-root-malformed-key-usage-explicit-false.der",
        with_explicit_false(&out.read("crl-root-malformed-key-usage.der")),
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

/// PATH-032, PATH-T048: another difference that reaches the builder as bytes
/// other than the re-encoding: a multi-valued RDN whose SET OF is not in DER
/// order decodes (x509-cert's decoder does not refuse it) and encodes sorted.
/// The builder compares names octet for octet on the bytes the file holds, so
/// it does not match such a name to the same name sorted, as OpenSSL's
/// canonical name comparison does.
#[test]
fn a_name_whose_set_is_not_in_der_order_decodes_and_re_encodes_sorted() {
    use ::der::{Decode, Encode};
    let attribute = |value: &[u8]| seq(&[oid(&[0x55, 0x04, 0x03]), tlv(0x0c, value)]);
    let name = |first: &[u8], second: &[u8]| {
        seq(&[tlv(0x31, &[attribute(first), attribute(second)].concat())])
    };
    let sorted = name(b"a", b"b");
    let unsorted = name(b"b", b"a");
    let decoded = x509_cert::name::Name::from_der(&unsorted).unwrap();
    assert_eq!(decoded.to_der().unwrap(), sorted);
    assert_ne!(sorted, unsorted);
}
