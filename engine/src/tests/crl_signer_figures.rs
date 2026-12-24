//! What the signers of other keys' CRLs cost (CRL-007, LIMIT-011, CRL-T092):
//! the figures of LIMIT-011's Note, and the files that make them.
use super::held_memory::{Signs, authenticode, pe_of};
use super::*;
use crate::trust::path_forge::{self as forge, Cert};
use crate::verify::budget::Budget;
use ::der::{
    Decode,
    asn1::{BitString, ObjectIdentifier},
};
use p384::ecdsa::{Signature as Signature384, SigningKey as SigningKey384};
use x509_cert::crl::CertificateList;

/// The P-384 key of test key `key`: the costliest kind of check there is for
/// its certificate's size (`bundle_report_figures`).
fn key384(key: u8) -> SigningKey384 {
    SigningKey384::from_bytes((&[key; 48]).into()).unwrap()
}

/// What a CA of `subject` with key `key`, issued by `issuer`, is written as:
/// its key and its issuer's are P-384.
fn ca(serial: u8, subject: &str, key: u8, issuer: &str, issuer_key: u8) -> Cert {
    let mut cert = Cert::ca(subject, key, issuer, issuer_key);
    cert.serial = tlv(2, &[serial]);
    cert.spki = SubjectPublicKeyInfoOwned::from_key(*key384(key).verifying_key())
        .unwrap()
        .to_der()
        .unwrap();
    sha384(cert)
}

/// `cert`, whose signature is one of ecdsa-with-SHA384.
fn sha384(mut cert: Cert) -> Cert {
    let algorithm = seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3])]);
    cert.inner_algorithm = algorithm.clone();
    cert.outer_algorithm = algorithm;
    cert
}

/// `cert` signed by the P-384 key `signed_by` names. `Cert::der` signs with
/// the P-256 one, whose signature the P-384 key checks whole and refuses.
fn signed(cert: &Cert) -> Vec<u8> {
    let tbs = cert.tbs();
    let signature: Signature384 = key384(cert.signed_by).sign(&tbs);
    let bits = [&[0][..], signature.to_der().as_bytes()].concat();
    seq(&[tbs, cert.outer_algorithm.clone(), tlv(3, &bits)])
}

/// A CRL of `issuer` by the P-384 key `key`, which it names, told apart by
/// `mark`.
fn crl(issuer: &str, key: u8, mark: u8) -> Vec<u8> {
    let extension = |id: &str, value: Vec<u8>| x509_cert::ext::Extension {
        extn_id: ObjectIdentifier::new_unwrap(id),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let extensions = vec![
        extension("2.5.29.35", seq(&[tlv(0x80, &[key; 4])])),
        extension("1.2.3.4", vec![4, 1, mark]),
    ];
    let der = crate::trust::crl_under(&forge::name(issuer), key, extensions, |_| {});
    let mut crl = CertificateList::from_der(&der).unwrap();
    let sha384 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    crl.tbs_cert_list.signature.oid = sha384;
    crl.signature_algorithm.oid = sha384;
    let signature: Signature384 = key384(key).sign(&crl.tbs_cert_list.to_der().unwrap());
    crl.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    crl.to_der().unwrap()
}

/// The keys of the root `R`, of its CAs `X` and `P`, of the CAs that lead to
/// no root, and of the signer; and the first of `X`'s CRL signers'.
const ROOT: u8 = 1;
const X: u8 = 2;
const P: u8 = 3;
const DEAD: u8 = 4;
const LEAF: u8 = 5;
const SIGNERS: u8 = 20;

/// The CAs a search from a certificate `name` issued spends 100 signature
/// checks among: `tops` × `middles` × `firsts` paths whose top certificate the
/// root did not sign, and then the one whose it did.
fn issuers(name: &str, key: u8, firsts: u8) -> Vec<Vec<u8>> {
    let dead = |serial| ca(serial, name, key, "B", DEAD).der();
    let mut all: Vec<_> = (0..firsts).map(|n| dead(40 + n)).collect();
    all.push(signed(&ca(60, name, key, "R", ROOT)));
    all
}

/// The certificates above those of [`issuers`], for each path that fails.
fn dead_ends(middles: u8, tops: u8) -> Vec<Vec<u8>> {
    let middle = |n| ca(70 + n, "B", DEAD, "C", DEAD).der();
    let top = |n| ca(100 + n, "C", DEAD, "R", ROOT).der();
    (0..middles).map(middle).chain((0..tops).map(top)).collect()
}

fn root() -> Vec<u8> {
    signed(&ca(1, "R", ROOT, "R", ROOT))
}

/// A signature by a signer `X` issued, with `certificates` and `nested`.
fn signature(certificates: Vec<Vec<u8>>, nested: &[Vec<u8>]) -> Vec<u8> {
    let der = signed(&sha384(Cert::leaf("signer", LEAF, "X", X)));
    let certificates = [vec![der.clone()], certificates].concat();
    authenticode(&Signs { der, key: LEAF }, &certificates, nested)
}

/// A file of one signature, and its store's CRLs: 8 certificates of `X` that
/// `P` issued sign the CRLs of `X`, `crls` in all, and each path search, the
/// signer's and theirs, spends its 100 signature checks.
fn with_signers(crls: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
    let signer = |n| signed(&ca(n, "X", n, "P", P));
    let certificates = [
        issuers("X", X, 2),
        issuers("P", P, 2),
        dead_ends(7, 7),
        (SIGNERS..SIGNERS + 8).map(signer).collect(),
    ];
    let crls = (0..crls).map(|n| crl("X", SIGNERS + n % 8, n));
    (
        pe_of(&signature(certificates.concat(), &[])),
        crls.chain([crl("P", P, 0), crl("R", ROOT, 0)]).collect(),
    )
}

/// A file of 10 signatures, 9 of them nested in the first, whose searches
/// spend 100 signature checks each but for the last one's 94: with no signer
/// of another key's CRL, what main accepts too.
fn without_signers() -> (Vec<u8>, Vec<Vec<u8>>) {
    let certificates =
        |firsts, middles, tops| [issuers("X", X, firsts), dead_ends(middles, tops)].concat();
    let mut nested: Vec<_> = (0..8)
        .map(|_| signature(certificates(2, 7, 7), &[]))
        .collect();
    nested.push(signature(certificates(2, 2, 23), &[]));
    (
        pe_of(&signature(certificates(2, 7, 7), &nested)),
        vec![crl("X", X, 0), crl("R", ROOT, 0)],
    )
}

/// Verifies one of the two files and prints what it took: it must hold
/// `signatures` and spend `searches` path searches and `checks` signature
/// checks.
fn figures(
    what: &str,
    (file, crls): (Vec<u8>, Vec<Vec<u8>>),
    (signatures, searches, checks): (usize, usize, usize),
) {
    use bundle_report_figures::{peak, reset_peak};
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &crls {
        store.add_crl(crl).unwrap();
    }
    let (budget, options) = (Budget::default(), opts(Some(&store), true));
    reset_peak();
    let before = peak();
    #[cfg(feature = "path-differential")]
    crate::trust::time_compared();
    let start = std::time::Instant::now();
    let format = crate::format::Format::Pe;
    let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
    let took = start.elapsed();
    #[cfg(feature = "path-differential")]
    let took = took.saturating_sub(crate::trust::time_compared());
    std::println!(
        "{what} CRL signers: file {} KB, {} CRLs, {} path searches, {} signature checks, \
         {took:.2?}, peak {} KB ({before} before)",
        file.len() / 1024,
        crls.len(),
        budget.path_searches.used(),
        budget.crypto.used(),
        peak(),
    );
    assert_eq!(result.unwrap().signatures.len(), signatures);
    assert_eq!(budget.path_searches.used(), searches);
    assert_eq!(budget.crypto.used(), checks);
}

/// The file found that makes the most signature checks for CRLs other keys
/// signed, and the one without such a CRL: each verifies, and each spends all
/// of the 1,024 `crypto_operations` it can, which LIMIT-011 leaves as they were. In the
/// first one path search and the 8 it starts make 900 certificate signature
/// checks, all that LIMIT-011 lets one make: beside them it spends one on its
/// SignerInfo, one on each of 60 CRLs under each of two keys, and one on each
/// of the two CRLs that show the signers good. The time and memory of each are
/// printed. For figures, run it in a release build, which runs no
/// cross-check, one file to a process:
///
/// `RSSIG_FIGURE_ONLY=with cargo test --release --locked -p rssig-engine --lib the_costliest_crl_signers -- --nocapture`
///
/// and the same with `RSSIG_FIGURE_ONLY=without`.
#[test]
fn the_costliest_crl_signers_stay_within_the_totals() {
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    let runs = |what: &str| only.as_ref().is_none_or(|only| only == what);
    // Side by side, as each takes many seconds in a debug build.
    std::thread::scope(|scope| {
        if runs("with") {
            scope.spawn(|| figures("with", with_signers(60), (1, 9, 1 + 900 + 2 * 60 + 2)));
        }
        if runs("without") {
            scope.spawn(|| figures("without", without_signers(), (10, 10, 1_024)));
        }
    });
}
