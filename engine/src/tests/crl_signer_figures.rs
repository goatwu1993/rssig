//! What the signers of other keys' CRLs cost (CRL-007, LIMIT-011, CRL-T092):
//! the figures of LIMIT-011's Note, and the files that make them.
use super::held_memory::{Signs, authenticode, pe_of, rdp_info, rdp_of};
use super::*;
use crate::domain::SignaturePolicy;
use crate::format::Format;
use crate::trust::path_forge::{self as forge, Cert};
use crate::verify::budget::Budget;
use crate::x509_model::CertificateList;
use ::der::{
    Decode,
    asn1::{BitString, ObjectIdentifier},
};
use p384::ecdsa::{Signature as Signature384, SigningKey as SigningKey384};

/// The P-384 key of test key `key`: the costliest kind of check there is for
/// its certificate's size (`bundle_report_figures`), but for [`large_rsa`]'s.
fn key384(key: u8) -> SigningKey384 {
    SigningKey384::from_bytes((&[key; 48]).into()).unwrap()
}

std::thread_local! {
    /// Whether the CAs of this thread's files have RSA keys of 16,384 bits, the
    /// most ALG-009 reads, in place of P-384 ones.
    static LARGE_RSA: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The RSA key of test key `key`, at most 29.
fn large_rsa(key: u8) -> rsa_key_sizes::Factored {
    rsa_key_sizes::Factored::of(key.into(), 16, u64::MAX.into())
}

/// The SubjectPublicKeyInfo of test key `key`, P-384 or as [`LARGE_RSA`] says.
fn public_key(key: u8) -> Vec<u8> {
    if LARGE_RSA.get() {
        let key = large_rsa(key);
        return reference_differences::rsa_public_key(&key.modulus(), &key.exponent);
    }
    SubjectPublicKeyInfo::from_key(*key384(key).verifying_key())
        .unwrap()
        .to_der()
        .unwrap()
}

/// What the key `key` signs `message` with.
fn sign(key: u8, message: &[u8]) -> Vec<u8> {
    if LARGE_RSA.get() {
        return large_rsa(key).sign(message);
    }
    let signature: Signature384 = key384(key).sign(message);
    signature.to_der().as_bytes().to_vec()
}

/// What a CA of `subject` with key `key`, issued by `issuer`, is written as:
/// its key and its issuer's are [`public_key`]'s.
fn ca(serial: u8, subject: &str, key: u8, issuer: &str, issuer_key: u8) -> Cert {
    let mut cert = Cert::ca(subject, key, issuer, issuer_key);
    cert.serial = tlv(2, &[serial]);
    cert.spki = public_key(key);
    of_algorithm(cert)
}

/// `cert`, whose signature algorithm is that of [`sign`]: ecdsa-with-SHA384, or
/// sha256WithRSAEncryption as [`LARGE_RSA`] says.
fn of_algorithm(mut cert: Cert) -> Cert {
    let algorithm = match LARGE_RSA.get() {
        true => seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 11]), vec![5, 0]]),
        false => seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3])]),
    };
    cert.inner_algorithm = algorithm.clone();
    cert.outer_algorithm = algorithm;
    cert
}

/// `cert` signed by the key `signed_by` names.
fn signed(cert: &Cert) -> Vec<u8> {
    let tbs = cert.tbs();
    signed_as(cert, tbs.clone(), &sign(cert.signed_by, &tbs))
}

/// `cert` with a signature its issuer's key checks whole and refuses: a P-256
/// one under a P-384 key, and under an RSA one as many octets as its modulus.
fn refused(cert: &Cert) -> Vec<u8> {
    if LARGE_RSA.get() {
        return signed_as(cert, cert.tbs(), &[0x5a; crypto::MAX_RSA_MODULUS_BITS / 8]);
    }
    cert.der()
}

fn signed_as(cert: &Cert, tbs: Vec<u8>, signature: &[u8]) -> Vec<u8> {
    let bits = [&[0][..], signature].concat();
    seq(&[tbs, cert.outer_algorithm.clone(), tlv(3, &bits)])
}

/// A CRL of `issuer` by the key `key`, which it names, told apart by
/// `mark`.
fn crl(issuer: &str, key: u8, mark: u16) -> Vec<u8> {
    crl_naming(issuer, key, mark, key)
}

/// [`crl`] whose key identifier is the one of `named`.
fn crl_naming(issuer: &str, key: u8, mark: u16, named: u8) -> Vec<u8> {
    let extension = |id: &str, value: Vec<u8>| crate::x509_model::Extension {
        extn_id: ObjectIdentifier::new_unwrap(id).into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let extensions = vec![
        extension("2.5.29.35", seq(&[tlv(0x80, &[named; 4])])),
        extension("1.2.3.4", tlv(4, &mark.to_be_bytes())),
    ];
    let der = crate::trust::crl_under(&forge::name(issuer), key, extensions, |_| {});
    let mut crl = CertificateList::from_der(&der).unwrap();
    let algorithm = of_algorithm(Cert::leaf("", key, "", key)).outer_algorithm;
    let algorithm = crate::x509_model::AlgorithmIdentifier::from_der(&algorithm).unwrap();
    crl.tbs_cert_list.signature = algorithm.clone();
    crl.signature_algorithm = algorithm;
    let signature = sign(key, &crl.tbs_cert_list.to_der().unwrap());
    crl.signature = BitString::from_bytes(&signature).unwrap();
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
    let dead = |serial| refused(&ca(serial, name, key, "B", DEAD));
    let mut all: Vec<_> = (0..firsts).map(|n| dead(40 + n)).collect();
    all.push(signed(&ca(60, name, key, "R", ROOT)));
    all
}

/// The certificates above those of [`issuers`], for each path that fails.
fn dead_ends(middles: u8, tops: u8) -> Vec<Vec<u8>> {
    let middle = |n| refused(&ca(70 + n, "B", DEAD, "C", DEAD));
    let top = |n| refused(&ca(100 + n, "C", DEAD, "R", ROOT));
    (0..middles).map(middle).chain((0..tops).map(top)).collect()
}

fn root() -> Vec<u8> {
    signed(&ca(1, "R", ROOT, "R", ROOT))
}

/// A signature by a signer `X` issued, with `certificates` and `nested`.
fn signature(certificates: Vec<Vec<u8>>, nested: &[Vec<u8>]) -> Vec<u8> {
    let der = signed(&of_algorithm(Cert::leaf("signer", LEAF, "X", X)));
    let certificates = [vec![der.clone()], certificates].concat();
    authenticode(&Signs { der, key: LEAF }, &certificates, nested)
}

/// The certificates of [`with_signers`]'s files beside the signer's, whose
/// issuer the root certified as `certified`.
fn beside_signers(certified: Vec<u8>) -> Vec<Vec<u8>> {
    let signer = |n| signed(&ca(n, "X", n, "P", P));
    let mut all = issuers("X", X, 2);
    all.pop();
    all.push(certified);
    let signers = (SIGNERS..SIGNERS + 8).map(signer);
    [all, issuers("P", P, 2), dead_ends(7, 7), signers.collect()].concat()
}

/// A PE of one signature, and its store's CRLs: 8 certificates of `X` that
/// `P` issued sign the CRLs of `X`, `crls` in all, and each path search, the
/// signer's and theirs, spends its 100 signature checks. A signature the root
/// itself certified is nested in it.
fn with_signers(crls: u16) -> (Vec<u8>, Vec<Vec<u8>>) {
    let certificates = beside_signers(signed(&ca(60, "X", X, "R", ROOT)));
    let der = signed(&of_algorithm(Cert::leaf("cheap", LEAF, "R", ROOT)));
    let certificate = [der.clone()];
    let nested = authenticode(&Signs { der, key: LEAF }, &certificate, &[]);
    (pe_of(&signature(certificates, &[nested])), crls_of(crls))
}

/// The CRLs of [`with_signers`]'s files, `crls` of them of `X`.
fn crls_of(crls: u16) -> Vec<Vec<u8>> {
    (0..crls)
        .map(|n| crl("X", SIGNERS + (n % 8) as u8, n))
        .chain([crl("P", P, 0), crl("R", ROOT, 0)])
        .collect()
}

/// The same as an RDP file, whose signer's issuer lets it be used for
/// serverAuth alone: the search for code signing ends at its 100 checks.
fn rdp_with_signers(crls: u16) -> (Vec<u8>, Vec<Vec<u8>>) {
    const SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
    let mut issuer = ca(60, "X", X, "R", ROOT);
    let extensions = issuer.extensions.as_mut().unwrap();
    extensions.push(forge::eku(&[SERVER_AUTH]));
    // `rdp_info` signs with the key 1.
    let mut leaf = Cert::leaf("signer", 1, "X", X);
    leaf.extensions.as_mut().unwrap()[0] = forge::eku(&[crate::trust::CODE_SIGNING, SERVER_AUTH]);
    let der = signed(&of_algorithm(leaf));
    let info = rdp_info(&der);
    let certificates = [vec![der], beside_signers(signed(&issuer))].concat();
    (rdp_of(&certificates, info), crls_of(crls))
}

/// Verifies one of the files and prints what it took: it must hold
/// `signatures` and spend `searches` path searches and `checks` signature
/// checks in them.
fn figures(
    what: &str,
    (file, crls): (Vec<u8>, Vec<Vec<u8>>),
    (format, policy): (Format, SignaturePolicy),
    (signatures, searches, checks): (usize, usize, usize),
) {
    use bundle_report_figures::{peak, reset_peak};
    let mut store = TrustStore::default();
    store.add_roots(&root()).unwrap();
    for crl in &crls {
        store.add_crl(crl).unwrap();
    }
    let options = VerifyOptions {
        signatures: policy,
        ..opts(Some(&store), true)
    };
    let budget = Budget::default();
    reset_peak();
    let before = peak();
    #[cfg(feature = "path-differential")]
    crate::trust::time_compared();
    let start = std::time::Instant::now();
    let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
    let took = start.elapsed();
    #[cfg(feature = "path-differential")]
    let took = took.saturating_sub(crate::trust::time_compared());
    std::println!(
        "{what} CRL signers: file {} KB, {} CRLs, {} path searches, {} signature checks, \
         {took:.2?}, peak {} KB ({before} before)",
        file.len() / 1024,
        crls.len(),
        budget.tally.searches.get(),
        budget.tally.checks.get(),
        peak(),
    );
    assert_eq!(result.unwrap().signatures.len(), signatures);
    assert_eq!(budget.tally.searches.get(), searches);
    assert_eq!(budget.tally.checks.get(), checks);
}

/// LIMIT-003, LIMIT-011: nothing counts the signature checks of a file. In
/// each file here one path search and the 8 it starts for its CRL signers make
/// 900 certificate signature checks, all that LIMIT-011 lets one make, and
/// 1,026 with those of 62 CRLs under each of two keys and of the two CRLs that
/// show the signers good. Each verifies: a PE beside a nested signature of one
/// path, under both policies, and an RDP signer whose search for code signing
/// ends at its limit first. The time and memory of each are printed. For figures, run it
/// in a release build, which runs no cross-check, one file to a process (`PE,
/// all`, `PE, any` or `RDP`):
///
/// `RSSIG_FIGURE_ONLY="PE, all" cargo test --release --locked -p rssig-engine --lib the_costliest_crl_signers -- --nocapture`
#[test]
fn the_costliest_crl_signers_verify() {
    use crate::domain::SignaturePolicy::{All, Any};
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    const CHECKS: usize = 900 + 2 * 62 + 2;
    // Side by side, as each takes many seconds in a debug build.
    std::thread::scope(|scope| {
        for (what, format, policy, spent) in [
            ("PE, all", Format::Pe, All, (2, 10, CHECKS + 2)),
            ("PE, any", Format::Pe, Any, (2, 10, CHECKS + 2)),
            ("RDP", Format::Rdp, All, (1, 10, CHECKS + 100)),
        ] {
            if only.as_ref().is_none_or(|only| only == what) {
                scope.spawn(move || {
                    let file = match format {
                        Format::Rdp => rdp_with_signers(62),
                        _ => with_signers(62),
                    };
                    figures(what, file, (format, policy), spent)
                });
            }
        }
    });
}

/// LIMIT-012: a path search that spends every signature check, and verifies:
/// 900 of certificates, all LIMIT-011 leaves it, and 1,024 of CRLs. It is the costliest by signature checks; name
/// constraints can cost a search more. It takes a library caller's store of 513 CRLs. For the figure, one file to a process:
///
/// `cargo test --release --locked -p rssig-engine --lib the_costliest_path_search -- --ignored --nocapture`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn the_costliest_path_search_makes_1024_crl_signature_checks() {
    let spent = (2, 10, 900 + 2 * 511 + 2 + 2);
    let run = (Format::Pe, SignaturePolicy::All);
    figures("511 CRLs of", with_signers(511), run, spent);
}

/// The costliest file found for the command line's 64 CRLs: the 8 signers of
/// `X`'s CRLs have one key identifier, which each CRL names, and five more keys
/// of `X` certify its own, so each CRL is asked about under many keys.
fn with_one_identifier() -> (Vec<u8>, Vec<Vec<u8>>) {
    const ABOVE: u8 = 10;
    const NAMED: u8 = 99;
    let mut certificates = issuers("X", X, 1);
    certificates.pop();
    certificates.extend((0..=5).map(|at| {
        let key = if at == 0 { X } else { ABOVE + at };
        let (issuer, above) = if at == 5 {
            ("R", ROOT)
        } else {
            ("X", ABOVE + at + 1)
        };
        signed(&ca(60 + at, "X", key, issuer, above))
    }));
    certificates.extend([issuers("P", P, 2), dead_ends(7, 7)].concat());
    certificates.extend((SIGNERS..SIGNERS + 8).map(|key| {
        let mut signer = ca(key, "X", key, "P", P);
        signer.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NAMED);
        signed(&signer)
    }));
    let crls = (0..62)
        .map(|n| crl_naming("X", SIGNERS + n.min(7) as u8, n, NAMED))
        .chain([crl("P", P, 0), crl("R", ROOT, 0)]);
    (pe_of(&signature(certificates, &[])), crls.collect())
}

/// ALG-009: what a search costs under RSA keys of 16,384 bits with exponent
/// 2^64 - 1, the costliest key rssig reads, and under P-384 ones: with the 64
/// CRLs the command line takes at most, and with the 513 that spend every
/// check LIMIT-011 and LIMIT-012 leave. One (`RSA, 64`, `RSA, 513`, `P-384, 64`
/// or `P-384, 513`) to a process:
///
/// `RSSIG_FIGURE_ONLY="RSA, 64" cargo test --release --locked -p rssig-engine --lib the_costliest_rsa_keys -- --ignored --nocapture`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn the_costliest_rsa_keys_in_a_path_search() {
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    for (what, rsa, most) in [
        ("RSA, 64", true, false),
        ("RSA, 513", true, true),
        ("P-384, 64", false, false),
        ("P-384, 513", false, true),
    ] {
        if only.as_ref().is_some_and(|only| only != what) {
            continue;
        }
        LARGE_RSA.set(rsa);
        let (file, spent) = if most {
            (with_signers(511), (2, 10, 900 + 2 * 511 + 2 + 2))
        } else {
            (with_one_identifier(), (1, 9, 1_698))
        };
        figures(what, file, (Format::Pe, SignaturePolicy::All), spent);
    }
}

/// ALG-009: a root and an intermediate of 16,384 bits certify a signer, and
/// their CRLs are used: with the intermediate's missing, its status is unknown.
#[test]
fn cas_of_16384_bit_rsa_keys_sign_certificates_and_crls() {
    LARGE_RSA.set(true);
    let file = pe_of(&signature(vec![signed(&ca(60, "X", X, "R", ROOT))], &[]));
    for crls in [
        vec![crl("R", ROOT, 0), crl("X", X, 0)],
        vec![crl("R", ROOT, 0)],
    ] {
        let mut store = TrustStore::default();
        store.add_roots(&root()).unwrap();
        for crl in &crls {
            store.add_crl(crl).unwrap();
        }
        let result = crate::verify::verify_inner_budget(
            &file,
            &opts(Some(&store), true),
            Format::Pe,
            &Budget::default(),
        );
        assert_eq!(result.is_ok(), crls.len() == 2, "{result:?}");
    }
}

/// A CRL of `issuer` by the P-256 key `key`, which it names, told apart by its
/// age: the tests below count and measure nothing.
fn crl256(issuer: &str, key: u8, age: u16) -> Vec<u8> {
    let naming = crate::x509_model::Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.35").into(),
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
            error
                .downcast::<VerificationError>()
                .unwrap()
                .details()
                .clone()
        };
        let budget = Budget::default();
        let details = ends(&budget);
        // The checks of certificates, and the pairs.
        if forgeries == 7 {
            assert_eq!(details["failure"], "signature_check_limit");
            assert_eq!(budget.tally.checks.get(), 100 + 64 * 16);
        } else {
            assert_eq!(details["resource"], "crl_signature_checks");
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
        let result =
            crate::verify::verify_inner_budget(&file, &options, format, &Budget::default());
        result
            .map(|bundle| bundle.signatures.len())
            .map_err(|error| error.downcast::<VerificationError>().unwrap())
    };
    assert_eq!(nested(1_023).unwrap(), 2);
    let error = nested(1_024).unwrap_err();
    assert_eq!(error.code, crate::domain::ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.details()["resource"], "crl_signature_checks");
}

/// LIMIT-010, LIMIT-012: an RDP signer whose search for code signing passes the
/// count fails the file there, under either policy, though the search for
/// serverAuth, the next usage, would verify it: the CA for code signing is
/// certified by one of many CRLs, that for serverAuth by the root.
#[test]
fn the_count_of_crl_signature_checks_ends_an_rdp_signers_usages() {
    use crate::domain::SignaturePolicy::{All, Any};
    const SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
    const Y: u8 = 6;
    let for_usage = |usage: &[u8], n: u8, issuer: &str, key: u8| {
        let mut cert = Cert::ca("X", X, issuer, key).with(forge::eku(&[usage]));
        cert.serial = tlv(2, &[n]);
        cert.der()
    };
    let verified = |usages: &[&[u8]], crls: u16, policy| {
        // `rdp_info` signs with the key 1.
        let mut leaf = Cert::leaf("signer", 1, "X", X);
        leaf.extensions.as_mut().unwrap()[0] = forge::eku(usages);
        let der = leaf.der();
        let info = rdp_info(&der);
        let certificates = [
            der,
            for_usage(crate::trust::CODE_SIGNING, 10, "Y", Y),
            for_usage(SERVER_AUTH, 11, "R", 3),
            Cert::ca("Y", Y, "R", 3).der(),
        ];
        let mut store = TrustStore::default();
        store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
        store.add_crl(&crl256("R", 3, 0)).unwrap();
        store.add_crl(&crl256("X", X, 0)).unwrap();
        for n in 0..crls {
            store.add_crl(&crl256("Y", Y, n)).unwrap();
        }
        let options = VerifyOptions {
            signatures: policy,
            ..opts(Some(&store), true)
        };
        let budget = Budget::default();
        let file = rdp_of(&certificates, info);
        let result = crate::verify::verify_inner_budget(&file, &options, Format::Rdp, &budget);
        let result = result.map_err(|error| error.downcast::<VerificationError>().unwrap());
        (result, budget.tally.searches.get())
    };
    let both = [crate::trust::CODE_SIGNING, SERVER_AUTH];
    for policy in [All, Any] {
        let (result, searches) = verified(&both, 1_024, policy);
        let error = result.unwrap_err();
        assert_eq!(error.code, crate::domain::ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details()["resource"], "crl_signature_checks");
        // A signature's own failure would list the outcomes under `any`.
        assert!(error.signatures.is_none());
        assert_eq!(searches, 1);
    }
    // Within the count the first usage verifies, and alone the second does.
    for (usages, crls) in [(&both[..], 1), (&both[1..], 1_024)] {
        let (result, searches) = verified(usages, crls, All);
        let verification = result.unwrap();
        let path = verification.verified().next().unwrap().path().unwrap();
        let usage = ObjectIdentifier::from_bytes(usages[0]).unwrap();
        assert_eq!(path.required_eku().oid, usage.to_string());
        assert_eq!(searches, 1);
    }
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
        &[43, 6, 1, 4, 1, 130, 55, 54, 1, 1],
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
        let naming = crate::x509_model::Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.35").into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(seq(&[tlv(0x80, &[key; 4])])).unwrap(),
        };
        let revoked = |n| crate::x509_model::RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::new(&serial(n)).unwrap(),
            ),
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
/// try of LIMIT-011 and no check of LIMIT-012. A search makes 100 signature checks and a path of two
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
        let budget = Budget::default();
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
            assert_eq!(error.details()["resource"], "crl_signers");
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
/// Each file verifies, reads each certificate once for all of its path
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
        let budget = Budget::default();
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
        assert_eq!(budget.tally.searches.get(), 1 + usize::from(signers));
        assert_eq!(read, certificates);
        assert!(peak() * 1024 <= bound, "{} KB of {bound}", peak());
    }
    assert!(ran, "RSSIG_FIGURE_ONLY={only:?} matches no file");
}

/// A file whose certificates are judged by many CRLs (LIMIT-T078).
#[derive(Clone, Copy, PartialEq)]
enum Judged {
    /// 64 signers, each with 50 issuers of its own, which 1,000 CRLs of the
    /// root judge that have no issuingDistributionPoint: 1,065 with the
    /// signers' and the root's full one.
    Whole,
    /// This many signers so, beside this many partitions of the root.
    Partitions { signers: u16, count: u16 },
    /// 24 signers whose 790 issuers are certificates of `X`, and 40 with 1,400
    /// points each over 50 shared certificates of `X`, which 1,000 partitions
    /// of 12 KB judge.
    ShortFirst,
    /// 64 signers, each with four CRL signers, whose searches judge 250
    /// certificates of the root beside this many partitions of it: the
    /// smallest certificates found that a path takes, and as many as a
    /// SignedData holds.
    CrlSigners(u16),
}

impl Judged {
    fn name(self) -> String {
        match self {
            Self::Whole => "64 signers, 1065 CRLs".into(),
            Self::Partitions { signers, count } => {
                format!("{signers} signers, {count} partitions")
            }
            Self::ShortFirst => "short certificates first".into(),
            Self::CrlSigners(count) => format!("CRL signers, {count} partitions"),
        }
    }

    fn signers(self) -> u16 {
        match self {
            Self::Partitions { signers, .. } => signers,
            _ => 64,
        }
    }

    /// How many times a CRL is matched with a certificate, and how many
    /// certificates keep 1,000 answers: each certificate, CRL and role once.
    fn answers(self) -> [usize; 2] {
        match self {
            Self::Whole => [0, 0],
            Self::Partitions { signers, count } => {
                [usize::from(signers) * 50 * usize::from(count), 0]
            }
            // The certificates of `X` that the first 24 judge, and the 40.
            Self::ShortFirst => {
                let judged = 24 * 33 + 40;
                [judged * 1_000, judged]
            }
            Self::CrlSigners(count) => {
                let judged = 64 * 250;
                let many = if count >= 1_000 { judged } else { 0 };
                [judged * usize::from(count), many]
            }
        }
    }

    /// The path searches of the file, and its signature checks: for each signer
    /// those of the certificates of every path offered, and one for each CRL and key a search asks about.
    fn spent(self) -> (usize, usize) {
        let of_two = 50 * 2;
        match self {
            Self::Whole => (64, 64 * (of_two + 1 + 1_001)),
            Self::Partitions { signers, count } => {
                let signers = usize::from(signers);
                let asked = 1 + usize::from(count) + 1;
                (signers, signers * (of_two + asked))
            }
            // The first 24 are offered 33 paths of three certificates and ask
            // about the CRL of their issuers' name too.
            Self::ShortFirst => {
                let asked = 1_001 + 1;
                (64, 24 * (33 * 3 + 1 + asked) + 40 * (of_two + asked))
            }
            // Four CRLs of the issuers' name, each under two keys, and one of
            // the name above each CRL signer.
            Self::CrlSigners(count) => {
                let asked = 4 * 2 + 4 + usize::from(count) + 1;
                (64 * 5, 64 * (5 * of_two + asked))
            }
        }
    }

    /// The file and its store's CRLs.
    fn build(self) -> (Vec<u8>, Vec<Vec<u8>>) {
        // `rdp_info` signs with the first.
        const OWN: u8 = 1;
        const ISSUER: u8 = 2;
        const TOP: u8 = 3;
        const ABOVE: u8 = 4;
        const FIRST_SIGNER: u8 = 5;
        let mut last = 0_u16;
        let mut numbered = |mut cert: Cert| {
            last += 1;
            cert.serial = tlv(2, &serial(last));
            (cert, last)
        };
        let usages: [&[u8]; 3] = [
            &[43, 6, 1, 5, 5, 7, 3, 3],
            &[43, 6, 1, 5, 5, 7, 3, 1],
            &[43, 6, 1, 4, 1, 130, 55, 54, 1, 1],
        ];
        let leaf = |issuer: &str, key: u8| {
            let mut leaf = Cert::leaf("signer", OWN, issuer, key);
            leaf.extensions.as_mut().unwrap()[0] = forge::eku(&usages);
            leaf
        };
        // A CA of the fewest octets: a compressed point, UTCTimes, and no
        // extension but those a path asks for (PATH-039), with key identifiers
        // of an octet, which no CRL names.
        let small = |subject: &str, key: u8| {
            let mut ca = Cert::ca(subject, key, "R", TOP);
            let point = forge::key(key).verifying_key().to_encoded_point(true);
            let algorithm = seq(&[
                oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
                oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]),
            ]);
            ca.spki = seq(&[algorithm, tlv(3, &[&[0][..], point.as_bytes()].concat())]);
            ca.validity = seq(&[forge::utc(NOW - 1_000), forge::utc(NOW + 1_000)]);
            ca.extensions = Some(vec![
                forge::basic_constraints(true, None),
                forge::extension(&forge::id_ce(14), false, &tlv(4, &[0])),
                forge::extension(&forge::id_ce(35), false, &seq(&[tlv(0x80, &[0])])),
            ]);
            ca
        };
        // A distributionPoint field of this many URIs of two letters, no two
        // of which are one for unlike `from`.
        let points = |from: u16, count: u16| {
            let uri = |n: u16| tlv(0x86, &[(n >> 7) as u8, n as u8 & 0x7f]);
            let names = (from..from + count).flat_map(uri).collect::<Vec<_>>();
            tlv(0xa0, &tlv(0xa0, &names))
        };
        let extension = |id: &str, critical: bool, value: Vec<u8>| crate::x509_model::Extension {
            extn_id: ObjectIdentifier::new_unwrap(id).into(),
            critical,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        };
        // A CRL of `issuer` that `key` signed and names, and that lists these.
        let listing = |issuer: &str, key: u8, listed: &[u16], more: Vec<_>| {
            let naming = extension("2.5.29.35", false, seq(&[tlv(0x80, &[key; 4])]));
            let revoked = |n: &u16| crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    x509_cert::serial_number::SerialNumber::new(&serial(*n)).unwrap(),
                ),
                revocation_date: tm(NOW - 500),
                crl_entry_extensions: None,
            };
            let extensions = [vec![naming], more].concat();
            crate::trust::crl_under(&forge::name(issuer), key, extensions, |tbs| {
                tbs.revoked_certificates =
                    (!listed.is_empty()).then(|| listed.iter().map(revoked).collect());
            })
        };
        let marked = |n: u16| extension("1.2.3.4", false, tlv(4, &n.to_be_bytes()));
        let partitions = |issuer: &str, key: u8, count: u16, names: u16| -> Vec<Vec<u8>> {
            let point = extension("2.5.29.28", true, seq(&[points(0, names)]));
            (0..count)
                .map(|n| listing(issuer, key, &[], vec![point.clone(), marked(n)]))
                .collect()
        };
        let (mut leaves, mut held, mut crls) = (Vec::new(), Vec::new(), Vec::new());
        // What the root and `X` revoke: every certificate of a name but the
        // last, so that each path is judged.
        let (mut by_root, mut by_x) = (Vec::new(), Vec::new());
        match self {
            Self::Whole | Self::Partitions { .. } => {
                for n in 0..self.signers() {
                    let name = format!("X{n}");
                    leaves.push(numbered(leaf(&name, ISSUER)).0.der());
                    for at in 0..50 {
                        let (ca, number) = numbered(Cert::ca(&name, ISSUER, "R", TOP));
                        held.push(ca.der());
                        by_root.extend((at < 49).then_some(number));
                    }
                    crls.push(listing(&name, ISSUER, &[], vec![]));
                }
                crls.extend(match self {
                    Self::Partitions { count, .. } => partitions("R", TOP, count, 1),
                    _ => (0..1_000)
                        .map(|n| listing("R", TOP, &[], vec![marked(n)]))
                        .collect(),
                });
            }
            Self::ShortFirst => {
                for n in 0..24 {
                    let name = format!("Z{n}");
                    leaves.push(numbered(leaf(&name, ABOVE)).0.der());
                    for at in 0..33 {
                        let (ca, number) = numbered(Cert::ca(&name, ABOVE, "X", ISSUER));
                        held.push(ca.der());
                        by_x.extend((at < 32).then_some(number));
                    }
                    crls.push(listing(&name, ABOVE, &[], vec![]));
                }
                for _ in 0..40 {
                    let listed = seq(&[seq(&[points(8_192, 1_400)])]);
                    let listed = forge::extension(&forge::id_ce(31), false, &listed);
                    let leaf = leaf("X", ISSUER).with(listed);
                    leaves.push(numbered(leaf).0.der());
                }
                // Only the last may stand above another CA, so the first 24
                // are offered paths through it alone.
                for at in 0..50 {
                    let mut ca = Cert::ca("X", ISSUER, "R", TOP);
                    if at < 49 {
                        ca.extensions.as_mut().unwrap()[0] =
                            forge::basic_constraints(true, Some(0));
                    }
                    let (ca, number) = numbered(ca);
                    held.push(ca.der());
                    by_root.extend((at < 49).then_some(number));
                }
                crls.extend(partitions("X", ISSUER, 1_000, 2_900));
                crls.push(listing("X", ISSUER, &by_x, vec![]));
            }
            Self::CrlSigners(count) => {
                for n in 0..64 {
                    let name = format!("X{n}");
                    leaves.push(numbered(leaf(&name, ISSUER)).0.der());
                    let mut issuers = |ca: Cert| {
                        for at in 0..50 {
                            let (ca, number) = numbered(ca.clone());
                            held.push(ca.der());
                            by_root.extend((at < 49).then_some(number));
                        }
                    };
                    issuers(small(&name, ISSUER));
                    let above = |k: u8| format!("P{n}.{k}");
                    for k in 0..4 {
                        issuers(small(&above(k), ABOVE));
                    }
                    for k in 0..4 {
                        let key = FIRST_SIGNER + k;
                        held.push(numbered(Cert::ca(&name, key, &above(k), ABOVE)).0.der());
                        crls.push(listing(&name, key, &[], vec![]));
                        crls.push(listing(&above(k), ABOVE, &[], vec![]));
                    }
                }
                crls.extend(partitions("R", TOP, count, 1));
            }
        }
        crls.push(listing("R", TOP, &by_root, vec![]));
        let infos = leaves.iter().flat_map(|der| rdp_info(der)).collect();
        let certificates = [leaves, held].concat();
        (rdp_of(&certificates, infos), crls)
    }
}

/// LIMIT-T078: what certificates judged by many CRLs hold and cost. The files
/// verify. Each holds what docs/verification-budgets.md allows, though a certificate
/// keeps what each CRL with an issuingDistributionPoint says of it, so that
/// none is matched with it again: the counts say so. For the figures, each a
/// process of its own (the names of `Judged`):
///
/// `RSSIG_FIGURE_ONLY="64 signers, 900 partitions" cargo test --release --locked -p rssig-engine --lib certificates_beside_many_crls -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn certificates_beside_many_crls_hold_what_the_file_and_the_crls_allow() {
    use bundle_report_figures::{peak, reset_peak};
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    let mut ran = false;
    for judged in [
        Judged::Whole,
        Judged::Partitions {
            signers: 64,
            count: 900,
        },
        Judged::Partitions {
            signers: 64,
            count: 250,
        },
        Judged::Partitions {
            signers: 10,
            count: 900,
        },
        Judged::ShortFirst,
        Judged::CrlSigners(1_000),
        Judged::CrlSigners(520),
    ] {
        let what = judged.name();
        if only.as_ref().is_some_and(|only| *only != what) {
            continue;
        }
        ran = true;
        let (file, crls) = judged.build();
        let mut store = TrustStore::default();
        store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
        for crl in &crls {
            store.add_crl(crl).unwrap();
        }
        let budget = Budget::default();
        let options = opts(Some(&store), true);
        reset_peak();
        let before = peak();
        crate::trust::time_compared();
        crate::trust::crl_answers();
        let start = std::time::Instant::now();
        let format = crate::format::Format::Rdp;
        let result = crate::verify::verify_inner_budget(&file, &options, format, &budget);
        let took = start.elapsed();
        let held = peak();
        let compared = crate::trust::time_compared();
        let answers = crate::trust::crl_answers();
        let lists: usize = crls.iter().map(Vec::len).sum();
        let bound = 40 * file.len() + 50 * lists + (24 << 20);
        std::println!(
            "{what}: file {} KB, {} CRLs of {} KB, {:.2?} ({compared:.2?} of webpki's comparison \
             left out), peak {held} of {} KB ({before} before), {} matches, {} certificates of \
             1,000 answers",
            file.len() / 1024,
            crls.len(),
            lists / 1024,
            took.saturating_sub(compared),
            bound / 1024,
            answers[0],
            answers[1],
        );
        assert_eq!(
            result.unwrap().signatures.len(),
            usize::from(judged.signers())
        );
        // Each search was offered every path, and judged it.
        let spent = (budget.tally.searches.get(), budget.tally.checks.get());
        assert_eq!(spent, judged.spent(), "{what}");
        assert_eq!(answers, judged.answers(), "{what}");
        assert!(held * 1024 <= bound, "{held} KB of {} KB", bound / 1024);
    }
    assert!(ran, "RSSIG_FIGURE_ONLY={only:?} matches no file");
}
