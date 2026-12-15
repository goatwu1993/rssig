//! PATH-034 fixtures: certificates whose names carry a UniversalString (tag
//! 0x1C), which x509-cert cannot hold, so each is built from DER bytes.
//!
//! The chain of `good-intermediate.exe` (root, intermediate, signer) with the
//! root's, the intermediate's and the signer's issuer names written as UCS-4
//! UniversalStrings of the same text, each certificate and the SignerInfo's
//! issuerAndSerialNumber written again to match, and every certificate signed
//! again over the bytes written: the one change is how the names are encoded,
//! so a verdict that moves is the string type's. The chain's CRLs
//! (`good.crl`, `good-intermediate.crl`) spell the names as UTF8Strings, so
//! revocation also needs the text comparison (CRL-041).
use super::*;
use p256::ecdsa::signature::Signer;

/// The attribute type commonName.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// UCS-4, big endian, the content octets of a UniversalString.
pub(super) fn ucs4(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect()
}

/// `CN=<value>` with a value of identifier octet `tag`.
pub(super) fn common_name(tag: u8, content: &[u8]) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[oid(COMMON_NAME), tlv(tag, content)]))])
}

/// The text of a one-attribute commonName `name`.
pub(super) fn text_of(name: &[u8]) -> String {
    let rdn = der::one(name, 0x30).unwrap().children().unwrap();
    let attribute = der::one(rdn[0].body, 0x30).unwrap().children().unwrap();
    assert_eq!(attribute[0].body, COMMON_NAME);
    String::from_utf8(attribute[1].body.to_vec()).unwrap()
}

/// `certificate` with its issuer, subject or both replaced, signed again by
/// `key` over the bytes written.
pub(super) fn renamed(
    certificate: &[u8],
    issuer: Option<&[u8]>,
    subject: Option<&[u8]>,
    key: &SigningKey,
) -> Vec<u8> {
    let outer = der::one(certificate, 0x30).unwrap().children().unwrap();
    let mut tbs: Vec<Vec<u8>> = der::one(outer[0].full, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|field| field.full.to_vec())
        .collect();
    // [0] version, serial, signature, issuer, validity, subject.
    let first = usize::from(tbs[0][0] == 0xa0);
    if let Some(issuer) = issuer {
        tbs[first + 2] = issuer.to_vec();
    }
    if let Some(subject) = subject {
        tbs[first + 4] = subject.to_vec();
    }
    let tbs = seq(&tbs);
    let signature: Signature = key.sign(&tbs);
    let mut bits = vec![0];
    bits.extend_from_slice(signature.to_der().as_bytes());
    seq(&[tbs, outer[1].full.to_vec(), tlv(0x03, &bits)])
}

/// The issuer and subject of `certificate`, as written.
pub(super) fn names_of(certificate: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let outer = der::one(certificate, 0x30).unwrap().children().unwrap();
    let tbs = der::one(outer[0].full, 0x30).unwrap().children().unwrap();
    let first = usize::from(tbs[0].tag == 0xa0);
    (tbs[first + 2].full.to_vec(), tbs[first + 4].full.to_vec())
}

/// `pe` with its certificates and the issuer of each SignerInfo's
/// issuerAndSerialNumber replaced.
fn rewritten(
    pe: &[u8],
    certificate: impl Fn(usize, &[u8]) -> Vec<u8>,
    signer_issuer: &[u8],
) -> Vec<u8> {
    let parsed = pe::Pe::parse(pe).unwrap();
    let cms = parsed.certificates().unwrap()[0];
    // The certificate table follows the image and is outside the Authenticode
    // digest, so only the table is rebuilt.
    let start = cms.as_ptr() as usize - pe.as_ptr() as usize - 8;
    let outer = der::one(cms, 0x30).unwrap().children().unwrap();
    let mut signed = der::one(outer[1].body, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|field| field.full.to_vec())
        .collect::<Vec<_>>();
    let certificates: Vec<u8> = der::one(&signed[3], 0xa0)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .enumerate()
        .flat_map(|(index, node)| certificate(index, node.full))
        .collect();
    signed[3] = tlv(0xa0, &certificates);
    let signers: Vec<u8> = der::one(&signed[4], 0x31)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .flat_map(|signer| {
            let mut fields: Vec<Vec<u8>> = signer
                .children()
                .unwrap()
                .iter()
                .map(|field| field.full.to_vec())
                .collect();
            let sid = der::one(&fields[1], 0x30).unwrap().children().unwrap();
            fields[1] = seq(&[signer_issuer.to_vec(), sid[1].full.to_vec()]);
            seq(&fields)
        })
        .collect();
    signed[4] = tlv(0x31, &signers);
    let cms = seq(&[outer[0].full.to_vec(), tlv(0xa0, &seq(&signed))]);
    attach(pe[..start].to_vec(), &cms, true)
}

/// `good-intermediate.exe`'s chain with the issuer of the signer written as
/// `signer_issuer` (a DER Name), the intermediate's subject as `subject`
/// (written the same) and its issuer as `root`.
pub(super) fn chain(
    out: &Generated,
    root: &[u8],
    intermediate: &[u8],
    signer_issuer: &[u8],
) -> Vec<u8> {
    let intermediate_key = SigningKey::from_bytes((&[15u8; 32]).into()).unwrap();
    rewritten(
        &out.read("good-intermediate.exe"),
        |index, certificate| match index {
            0 => renamed(certificate, Some(signer_issuer), None, &intermediate_key),
            1 => renamed(
                certificate,
                Some(root),
                Some(intermediate),
                &identity().root_key,
            ),
            _ => panic!("good-intermediate.exe embeds two certificates"),
        },
        signer_issuer,
    )
}

pub(super) fn write(out: &mut Generated) {
    let root = out.read("root.der");
    let (_, root_subject) = names_of(&root);
    let embedded = {
        let pe = out.read("good-intermediate.exe");
        let parsed = pe::Pe::parse(&pe).unwrap();
        let sd = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
        sd.certs
            .iter()
            .map(|certificate| certificate.der().to_vec())
            .collect::<Vec<_>>()
    };
    let (_, intermediate_subject) = names_of(&embedded[1]);
    let universal_root = common_name(0x1c, &ucs4(&text_of(&root_subject)));
    let universal_intermediate = common_name(0x1c, &ucs4(&text_of(&intermediate_subject)));
    out.put(
        "universal-names-root.der",
        renamed(
            &root,
            Some(&universal_root),
            Some(&universal_root),
            &identity().root_key,
        ),
    );
    out.put(
        "good-universal-names.exe",
        chain(
            out,
            &universal_root,
            &universal_intermediate,
            &universal_intermediate,
        ),
    );
    // A UniversalString that is no whole number of characters, and one that
    // holds a surrogate: the signer's issuer, written so (the SignerInfo
    // agrees), and the whole file is refused as OpenSSL refuses the name.
    for (name, content) in [
        ("bad-universal-names-length.exe", vec![0, 0, 0]),
        ("bad-universal-names-scalar.exe", vec![0, 0, 0xd8, 0]),
    ] {
        out.put(
            name,
            chain(
                out,
                &universal_root,
                &universal_intermediate,
                &common_name(0x1c, &content),
            ),
        );
    }
}

#[test]
#[ignore = "regenerates the UniversalString name fixtures; review binaries and update manifest"]
fn regenerate_universal_names_fixtures() {
    regenerate("universal_names::write");
}

/// PATH-034: what is written back is what was read. `certificate_der` and
/// `crl_der` put the UniversalString tag back, so every certificate and CRL
/// fixture of this task re-encodes to its own bytes; the CRL without a
/// nextUpdate relies on it (CRL-056).
#[test]
fn a_certificate_or_crl_with_a_universal_string_is_written_back_as_it_was_read() {
    use crate::universal_string::{certificate_der, crl_der};
    let dir = generated_fixtures::fixtures_dir();
    let mut universal = 0;
    for name in [
        "crl-root-issuer-universal.crl",
        "crl-root-issuer-universal-no-next-update.crl",
        "crl-root-issuer-universal-other-text.crl",
    ] {
        let der = std::fs::read(dir.join(name)).unwrap();
        let crl = crate::oid::crl_from_der(&der).unwrap();
        assert_ne!(::der::Encode::to_der(&crl).unwrap(), der, "{name}");
        assert_eq!(crl_der(&crl).unwrap(), der, "{name}");
        universal += 1;
    }
    let mut certificates = vec![std::fs::read(dir.join("universal-names-root.der")).unwrap()];
    let pe = std::fs::read(dir.join("good-universal-names.exe")).unwrap();
    let parsed = pe::Pe::parse(&pe).unwrap();
    let signed = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
    certificates.extend(signed.certs.iter().map(|c| c.der().to_vec()));
    for der in certificates {
        let certificate = crate::oid::certificate_from_der(&der).unwrap();
        let written = ::der::Encode::to_der(&certificate).unwrap();
        // The signer's subject is a UTF8String: only the chain's other names
        // differ when written by x509-cert alone.
        universal += usize::from(written != der);
        assert_eq!(certificate_der(&certificate).unwrap(), der);
    }
    assert!(universal >= 5, "{universal} files with a UniversalString");
}
