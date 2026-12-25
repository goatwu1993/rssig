//! What the signers of other keys' CRLs cost (CRL-007, LIMIT-011, CRL-T092):
//! the figures of LIMIT-011's Note, and the files that make them.
use super::held_memory::{Signs, authenticode, pe_of, rdp_info, rdp_of};
use super::*;
use crate::trust::path_forge::{self as forge, Cert};
use crate::verify::budget::{Budget, Counter};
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
fn crl(issuer: &str, key: u8, mark: u16) -> Vec<u8> {
    let extension = |id: &str, value: Vec<u8>| x509_cert::ext::Extension {
        extn_id: ObjectIdentifier::new_unwrap(id),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let extensions = vec![
        extension("2.5.29.35", seq(&[tlv(0x80, &[key; 4])])),
        extension("1.2.3.4", tlv(4, &mark.to_be_bytes())),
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
fn with_signers(crls: u16) -> (Vec<u8>, Vec<Vec<u8>>) {
    let signer = |n| signed(&ca(n, "X", n, "P", P));
    let certificates = [
        issuers("X", X, 2),
        issuers("P", P, 2),
        dead_ends(7, 7),
        (SIGNERS..SIGNERS + 8).map(signer).collect(),
    ];
    let crls = (0..crls).map(|n| crl("X", SIGNERS + (n % 8) as u8, n));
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
    budget: Budget<'_>,
) {
    use bundle_report_figures::{peak, reset_peak};
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &crls {
        store.add_crl(crl).unwrap();
    }
    let options = opts(Some(&store), true);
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
            let spent = (1, 9, 1 + 900 + 2 * 60 + 2);
            scope.spawn(move || figures("with", with_signers(60), spent, Budget::default()));
        }
        if runs("without") {
            let spent = (10, 10, 1_024);
            scope.spawn(move || figures("without", without_signers(), spent, Budget::default()));
        }
    });
}

/// A budget no signature check exhausts, as LIMIT-T027 is to leave none.
fn roomy() -> Budget<'static> {
    Budget {
        crypto: Counter::new("crypto_operations", usize::MAX),
        ..Budget::default()
    }
}

/// LIMIT-012: a path search that spends every signature check, and verifies:
/// 900 of certificates, all LIMIT-011 leaves it, and 1,024 of CRLs, beside the
/// one of the SignerInfo. It is the costliest by signature checks; name
/// constraints can cost a search more (LIMIT-T027 measures it). It takes a library caller's store of 513 CRLs. For the figure, one file to a process:
///
/// `cargo test --release --locked -p rssig-engine --lib the_costliest_path_search -- --ignored --nocapture`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn the_costliest_path_search_makes_1024_crl_signature_checks() {
    let spent = (1, 9, 1 + 900 + 2 * 511 + 2);
    figures("511 CRLs of", with_signers(511), spent, roomy());
}

/// A CRL of `issuer` by the P-256 key `key`, which it names, told apart by its
/// age: the tests below count and measure nothing.
fn crl256(issuer: &str, key: u8, age: u16) -> Vec<u8> {
    let naming = x509_cert::ext::Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.35"),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0x80, &[key; 4])])).unwrap(),
    };
    crate::trust::crl_under(&forge::name(issuer), key, vec![naming], |tbs| {
        tbs.this_update = tm(NOW - 200 - u64::from(age));
    })
}

/// LIMIT-012: what the command line can load, 64 CRLs, reaches the count: a CA
/// under the root certified nine keys of one name on the paths of one search,
/// the most found, and eight certificates nobody issued name it too, so each
/// CRL is asked about under 17 keys. With seven, 1,024 pairs, the search ends at
/// its limit of certificate signature checks.
#[test]
fn sixty_four_crls_under_17_keys_are_refused() {
    let numbered = |cert: Cert, n: u8| {
        let serial = tlv(2, &[n]);
        Cert { serial, ..cert }.der()
    };
    // The signer's issuer has the keys 10, 11 and 12, one above the other; six
    // certificates of the last are issued by six keys the root certified.
    let mut held: Vec<_> = (10..12)
        .map(|n| numbered(Cert::ca("Y", n, "Y", n + 1), n))
        .collect();
    held.extend((30..36).map(|n| numbered(Cert::ca("Y", 12, "Y", n), 70 + n)));
    held.extend((30..36).map(|n| numbered(Cert::ca("Y", n, "R", ROOT), 80 + n)));
    // Issued by a name nobody has, so that no path is tried through one.
    let forged = |n: u8| {
        let mut cert = Cert::ca("Y", n, "nobody", 91);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(90);
        numbered(cert, n)
    };
    let der = Cert::leaf("signer", LEAF, "Y", 10).der();
    let mut store = TrustStore::default();
    store
        .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
        .unwrap();
    for n in 0..64 {
        store.add_crl(&crl256("Y", 90, n)).unwrap();
    }
    for forgeries in [7, 8] {
        let forged = (50..50 + forgeries).map(forged);
        let held = [der.clone()].into_iter().chain(held.clone()).chain(forged);
        let signs = Signs {
            der: der.clone(),
            key: LEAF,
        };
        let file = pe_of(&authenticode(&signs, &held.collect::<Vec<_>>(), &[]));
        let ends = |budget: &Budget<'_>| {
            let (options, format) = (opts(Some(&store), true), crate::format::Format::Pe);
            let result = crate::verify::verify_inner_budget(&file, &options, format, budget);
            let error = result.unwrap_err();
            error.downcast::<VerificationError>().unwrap().details
        };
        let budget = roomy();
        let details = ends(&budget);
        // The SignerInfo's check, those of certificates, and the pairs.
        if forgeries == 7 {
            assert_eq!(details["failure"], "signature_check_limit");
            assert_eq!(budget.crypto.used(), 1 + 100 + 64 * 16);
        } else {
            assert_eq!(details["resource"], "crl_signature_checks");
            // Until LIMIT-T027 the budget refuses it first.
            let details = ends(&Budget::default());
            assert_eq!(details["resource"], "crypto_operations");
        }
    }
}

/// LIMIT-012: a signature whose search passes the count fails the file under
/// `--signatures any` too, though the other signature verifies. One pair
/// short, both do.
#[test]
fn the_count_of_crl_signature_checks_is_fatal_under_any() {
    let signature = |issuer: &str, issuer_key: u8, certificates: &[Vec<u8>], nested: &[Vec<u8>]| {
        let der = Cert::leaf("signer", LEAF, issuer, issuer_key).der();
        let certificates = [std::slice::from_ref(&der), certificates].concat();
        authenticode(&Signs { der, key: LEAF }, &certificates, nested)
    };
    let nested = |crls: u16| {
        let second = signature("X", X, &[Cert::ca("X", X, "R", ROOT).der()], &[]);
        let file = pe_of(&signature("R", ROOT, &[], &[second]));
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        store.add_crl(&crl256("R", ROOT, 0)).unwrap();
        for n in 0..crls {
            store.add_crl(&crl256("X", X, n)).unwrap();
        }
        let options = VerifyOptions {
            signatures: crate::domain::SignaturePolicy::Any,
            ..opts(Some(&store), true)
        };
        let format = crate::format::Format::Pe;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &roomy());
        result
            .map(|bundle| bundle.signatures.len())
            .map_err(|error| error.downcast::<VerificationError>().unwrap())
    };
    assert_eq!(nested(1_023).unwrap(), 2);
    let error = nested(1_024).unwrap_err();
    assert_eq!(error.code, crate::domain::ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.details["resource"], "crl_signature_checks");
}

/// A serial number of its own for the certificate `n`.
fn serial(n: u16) -> Vec<u8> {
    [&[1][..], &n.to_be_bytes()].concat()
}

/// The certificates of [`own_keys`] that its CRLs name, and how many small
/// ones: with its own, close to the 16,384 a SignedData holds.
const NAMED: u16 = 15_000;
const NAMED_SMALL: u16 = 16_300;

/// The keys of the certificates [`own_keys`] has named.
#[derive(Clone, Copy, PartialEq)]
enum Keys {
    /// The signers' own.
    Own,
    /// One each.
    Each,
    /// The same, in small certificates: a compressed point and a short issuer
    /// name. Smaller ones may still be named, and what a CRL keeps does not
    /// depend on how many are (LIMIT-T077).
    EachSmall,
}

/// An RDP file of `signers` signers of one key, issued by `X`, and its store's
/// CRLs: certificates of `X`'s name and of `keys`, which nobody issued
/// and `naming` CRLs that list each signer name. The root revoked every
/// certificate of `X` but the last, so each search judges `paths` paths.
fn own_keys(paths: u16, signers: u16, naming: u16, keys: Keys) -> (Vec<u8>, Vec<Vec<u8>>) {
    // The key `rdp_info` signs with.
    const OWN: u8 = 1;
    const TOP: u8 = 3;
    const NOBODY: u8 = 90;
    let numbered = |mut cert: Cert, n: u16| {
        cert.serial = tlv(2, &serial(n));
        cert
    };
    let usages: [&[u8]; 3] = [
        &[43, 6, 1, 5, 5, 7, 3, 3],
        &[43, 6, 1, 5, 5, 7, 3, 1],
        &[43, 6, 1, 4, 1, 130, 55, 54, 1, 2],
    ];
    let leaf = |n| {
        let mut leaf = numbered(Cert::leaf("signer", OWN, "X", X), n);
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(&usages);
        leaf.der()
    };
    let named = |n: u16| {
        let mut cert = numbered(Cert::ca("X", OWN, "nobody", 91), 2_000 + n);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NOBODY);
        if keys != Keys::Own {
            // The last octets of the point's x coordinate.
            let at = Vec::len(&cert.spki) - 34;
            cert.spki[at..at + 2].copy_from_slice(&n.to_be_bytes());
        }
        if keys == Keys::EachSmall {
            cert.extensions = Some(vec![forge::subject_key_identifier(NOBODY)]);
            cert.issuer = forge::name("n");
            // id-ecPublicKey, prime256v1.
            let algorithm = seq(&[
                oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
                oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]),
            ]);
            let point = [&[0, 2][..], &n.to_be_bytes(), &[7; 30]].concat();
            cert.spki = seq(&[algorithm, tlv(3, &point)]);
            return seq(&[cert.tbs(), cert.outer_algorithm.clone(), tlv(3, &[0, 1])]);
        }
        cert.der()
    };
    let issuer = |n| numbered(Cert::ca("X", X, "R", TOP), 1_000 + n).der();
    let leaves: Vec<_> = (0..signers).map(leaf).collect();
    let infos = leaves.iter().flat_map(|der| rdp_info(der)).collect();
    let issuers = (0..paths).map(issuer);
    let count = match keys {
        Keys::EachSmall => NAMED_SMALL,
        Keys::Own | Keys::Each => NAMED,
    };
    let certificates: Vec<_> = leaves
        .into_iter()
        .chain(issuers)
        .chain((0..count).map(named))
        .collect();
    let listing = |issuer: &str, key: u8, age: u16, listed: core::ops::Range<u16>| {
        let naming = x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.35"),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0x80, &[key; 4])])).unwrap(),
        };
        let revoked = |n| x509_cert::crl::RevokedCert {
            serial_number: x509_cert::serial_number::SerialNumber::new(&serial(n)).unwrap(),
            revocation_date: tm(NOW - 500),
            crl_entry_extensions: None,
        };
        crate::trust::crl_under(&forge::name(issuer), key, vec![naming], |tbs| {
            tbs.this_update = tm(NOW - 50 - u64::from(age));
            tbs.revoked_certificates = (!listed.is_empty()).then(|| listed.map(revoked).collect());
        })
    };
    let crls = (0..naming).map(|n| listing("X", NOBODY, n, 0..signers));
    let own = [
        listing("X", X, 1_100, 0..0),
        listing("R", TOP, 400, 1_000..1_000 + paths - 1),
    ];
    (rdp_of(&certificates, infos), crls.chain(own).collect())
}

/// LIMIT-T072: what certificates of the signers' own key cost, which take no
/// try of LIMIT-011 and no check of LIMIT-012: only `certificates` refuses the
/// files today, so it is out of reach here, with the counters of octets and of
/// signature checks. A search makes 100 signature checks and a path of two
/// certificates takes two, so 50 paths are the most. Each file verifies, and reads
/// each key once in a search and one more for each CRL and path. Where each has
/// a key of its own the ninth try ends the verification. A library caller's store
/// may hold 1,000 CRLs, each of which keeps no more of them than its asks can
/// reach (LIMIT-T077). Each file holds what docs/verification-budgets.md allows. For the figures,
/// each a process of its own (26 or 50 paths, 1 or 4 signers; and
/// "50 paths, 1 signers, 1000 CRLs", which ", a key each" may follow, and
/// "50 paths, 1 signers, 1015 CRLs, a key each, small"):
///
/// `RSSIG_FIGURE_ONLY="26 paths, 1 signers" cargo test --release --locked -p rssig-engine --lib certificates_of_the_signers_own_key -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn certificates_of_the_signers_own_key_are_passed_over_together() {
    use bundle_report_figures::{peak, reset_peak};
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    let mut ran = false;
    for (paths, signers, naming, kind) in [
        (26, 1, 60, Keys::Own),
        (26, 4, 60, Keys::Own),
        (50, 1, 60, Keys::Own),
        (50, 4, 60, Keys::Own),
        (50, 1, 1_000, Keys::Own),
        (50, 1, 1_000, Keys::Each),
        (50, 1, 1_015, Keys::EachSmall),
    ] {
        let mut what = format!("{paths} paths, {signers} signers");
        what += match (naming, kind) {
            (60, _) => "",
            (_, Keys::Own) => ", 1000 CRLs",
            (_, Keys::Each) => ", 1000 CRLs, a key each",
            (_, Keys::EachSmall) => ", 1015 CRLs, a key each, small",
        };
        if only.as_ref().is_some_and(|only| *only != what) {
            continue;
        }
        ran = true;
        let (file, crls) = own_keys(paths, signers, naming, kind);
        let mut store = TrustStore::default();
        store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
        for crl in &crls {
            store.add_crl(crl).unwrap();
        }
        let out_of_reach = |name| Counter::new(name, usize::MAX);
        let budget = Budget {
            certificates: out_of_reach("certificates"),
            report_certificates: out_of_reach("report_certificates"),
            decoded_bytes: out_of_reach("decoded_bytes"),
            hash_bytes: out_of_reach("hash_bytes"),
            crypto: out_of_reach("crypto_operations"),
            ..Budget::default()
        };
        let options = opts(Some(&store), true);
        reset_peak();
        crate::trust::time_compared();
        crate::trust::crl_signer_keys_read();
        let start = std::time::Instant::now();
        let format = crate::format::Format::Rdp;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
        let took = start.elapsed();
        let compared = crate::trust::time_compared();
        let keys = crate::trust::crl_signer_keys_read();
        let lists: usize = crls.iter().map(Vec::len).sum();
        let bound = 40 * file.len() + 50 * lists + (24 << 20);
        std::println!(
            "{what}: file {} KB, {} CRLs, {keys} keys read, {:.2?} ({compared:.2?} of webpki's \
             comparison left out), peak {} of {} KB",
            file.len() / 1024,
            crls.len(),
            took.saturating_sub(compared),
            peak(),
            bound / 1024,
        );
        if kind == Keys::Own {
            let signers = usize::from(signers);
            assert_eq!(result.unwrap().signatures.len(), signers);
            let held = usize::from(NAMED) + usize::from(paths) + signers;
            let asks = usize::from(naming) * usize::from(paths);
            assert_eq!(keys, signers * (held + asks));
        } else {
            let error = result.unwrap_err();
            let error = error.downcast::<VerificationError>().unwrap();
            assert_eq!(error.details["resource"], "crl_signers");
        }
        assert!(peak() * 1024 <= bound, "{} KB of {bound}", peak());
    }
    assert!(ran, "RSSIG_FIGURE_ONLY={only:?} matches no file");
}

/// The certificates of [`beside`] that no path goes through.
#[derive(Clone, Copy)]
enum Beside {
    /// Of 7.9 KB each, full of extensions of 9 octets, the shortest there are:
    /// what takes the path builder longest to read for its octets.
    Long,
    /// Of 112 octets each, about the least the path builder reads with a name
    /// and a key of their own: what a search holds most of for its octets.
    Small,
}

/// How many certificates [`beside`] adds: with its own, close to the 16,384 a
/// SignedData holds.
const BESIDE: u16 = 16_370;

/// The certificate `n` of `kind`.
fn unused(n: u16, kind: Beside) -> Vec<u8> {
    let mut cert = Cert::ca(&format!("{n:05}"), 90, "nobody", 91);
    cert.serial = tlv(2, &[&[1][..], &n.to_be_bytes()].concat());
    match kind {
        Beside::Long => {
            let extension = [0x30, 7, 6, 3, 0x2a, 3, 4, 4, 0];
            cert.with(extension.repeat(844)).der()
        }
        Beside::Small => {
            let digit = |shift: u16| b'0' + ((n >> shift) & 31) as u8;
            let name = |kind| {
                forge::name(std::str::from_utf8(&[kind, digit(10), digit(5), digit(0)]).unwrap())
            };
            let algorithm = seq(&[oid(&[42, 3, 4])]);
            cert.subject = name(b's');
            cert.issuer = name(b'i');
            cert.validity = seq(&[forge::utc(NOW - 9), forge::utc(NOW + 9)]);
            cert.spki = seq(&[
                algorithm.clone(),
                tlv(3, &[&[0][..], &n.to_be_bytes()].concat()),
            ]);
            cert.inner_algorithm = algorithm.clone();
            cert.extensions = None;
            seq(&[cert.tbs(), algorithm, tlv(3, &[0, 1])])
        }
    }
}

/// A file of one signature with [`BESIDE`] certificates of `kind`, and its
/// store's CRLs: `signers` more certificates of the signer's issuer `X` sign a
/// CRL of `X` each, or, with none, its own key does. All are issued below the
/// root, so that the search for each one's path needs the file's certificates.
/// With it, how many certificates the file holds.
fn beside(kind: Beside, signers: u8) -> (Vec<u8>, Vec<Vec<u8>>, usize) {
    let der = Cert::leaf("signer", LEAF, "X", X).der();
    let mut certificates = vec![
        der.clone(),
        Cert::ca("X", X, "P", P).der(),
        Cert::ca("P", P, "R", ROOT).der(),
    ];
    let keys = SIGNERS..SIGNERS + signers;
    certificates.extend(keys.clone().map(|key| Cert::ca("X", key, "P", P).der()));
    certificates.extend((0..BESIDE).map(|n| unused(n, kind)));
    let mut crls = vec![crl256("R", ROOT, 0), crl256("P", P, 0)];
    if signers == 0 {
        crls.push(crl256("X", X, 0));
    }
    crls.extend(keys.map(|key| crl256("X", key, 0)));
    let file = pe_of(&authenticode(&Signs { der, key: LEAF }, &certificates, &[]));
    (file, crls, certificates.len())
}

/// LIMIT-T074: what the certificates of a file cost beside eight CRL signers.
/// `certificates`, `report_certificates` and the counters of octets refuse the
/// files today, so they are out of reach here, with the counter of signature
/// checks. Each file verifies, reads each certificate once for all of its path
/// searches, and holds what docs/verification-budgets.md allows. For the figures, each a process of its own (`long, 8 signers`,
/// `long, 0 signers` or `small, 8 signers`):
///
/// `RSSIG_FIGURE_ONLY="long, 8 signers" cargo test --release --locked -p rssig-engine --lib certificates_beside_eight_crl_signers -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn certificates_beside_eight_crl_signers_are_read_once() {
    use bundle_report_figures::{peak, reset_peak};
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    let mut ran = false;
    for (name, kind, signers) in [
        ("long", Beside::Long, 8),
        ("long", Beside::Long, 0),
        ("small", Beside::Small, 8),
    ] {
        let what = format!("{name}, {signers} signers");
        if only.as_ref().is_some_and(|only| *only != what) {
            continue;
        }
        ran = true;
        let (file, crls, certificates) = beside(kind, signers);
        let mut store = TrustStore::default();
        store
            .add_roots(&Cert::ca("R", ROOT, "R", ROOT).der())
            .unwrap();
        for crl in &crls {
            store.add_crl(crl).unwrap();
        }
        let out_of_reach = |name| Counter::new(name, usize::MAX);
        let budget = Budget {
            certificates: out_of_reach("certificates"),
            report_certificates: out_of_reach("report_certificates"),
            cms_bytes: out_of_reach("cms_bytes"),
            decoded_bytes: out_of_reach("decoded_bytes"),
            hash_bytes: out_of_reach("hash_bytes"),
            crypto: out_of_reach("crypto_operations"),
            ..Budget::default()
        };
        let options = opts(Some(&store), true);
        reset_peak();
        crate::trust::time_compared();
        crate::trust::candidates_read();
        let start = std::time::Instant::now();
        let format = crate::format::Format::Pe;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
        let took = start.elapsed();
        let compared = crate::trust::time_compared();
        let read = crate::trust::candidates_read();
        let lists: usize = crls.iter().map(Vec::len).sum();
        let bound = 40 * file.len() + 50 * lists + (24 << 20);
        std::println!(
            "{what}: file {} KB, {certificates} certificates, {read} read, {:.2?} ({compared:.2?} \
             of webpki's comparison left out), peak {} of {} KB",
            file.len() / 1024,
            took.saturating_sub(compared),
            peak(),
            bound / 1024,
        );
        assert_eq!(result.unwrap().signatures.len(), 1);
        assert_eq!(budget.path_searches.used(), 1 + usize::from(signers));
        assert_eq!(read, certificates);
        assert!(peak() * 1024 <= bound, "{} KB of {bound}", peak());
    }
    assert!(ran, "RSSIG_FIGURE_ONLY={only:?} matches no file");
}
