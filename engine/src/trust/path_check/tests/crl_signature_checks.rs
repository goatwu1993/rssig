//! LIMIT-012: how many CRL signatures one path search may check, with
//! `crypto_operations` out of reach: it counts the same checks and others, so
//! by the budget's own allowance it refuses first.
use crate::trust::counts;
use crate::trust::loaded_crl::tests::crl_scopes_read_once::crl_under;
use crate::trust::loaded_crl::tests::crls_read_whole_once::{extension, searched, store};
use crate::trust::rssig_path::tests::forge::{self, Cert, tlv};
use crate::trust::*;
use crate::verify::budget::Counter;
use ::der::{Decode, Encode, asn1::ObjectIdentifier};
use alloc::vec;
use x509_cert::crl::CertificateList;

/// The keys of the root `R`, of its CA `X`, of the leaf, of `X`'s CRL signer
/// and of `P`, which issued that signer.
const ROOT: u8 = 1;
const CA: u8 = 2;
const LEAF: u8 = 3;
const SIGNER: u8 = 4;
const ABOVE: u8 = 5;
/// A key no certificate has, but which one may name.
const NOBODY: u8 = 99;

/// `count` CRLs of `issuer` that `key` signed and that name it.
fn crls(issuer: &str, key: u8, count: u16) -> Vec<Vec<u8>> {
    let crl = |mark: u16| {
        let naming = extension("2.5.29.35", &forge::seq(&[tlv(0x80, &[key; 4])]));
        let mark = extension("1.2.3.4", &tlv(4, &mark.to_be_bytes()));
        crl_under(&forge::name(issuer), key, vec![naming, mark], |_| {})
    };
    (0..count).map(crl).collect()
}

/// A budget no signature check exhausts.
fn roomy() -> Budget<'static> {
    Budget {
        crypto: Counter::new("crypto_operations", usize::MAX),
        ..Budget::default()
    }
}

fn holding(crls: &[Vec<Vec<u8>>]) -> TrustStore {
    let crls: Vec<&[u8]> = crls.iter().flatten().map(Vec::as_slice).collect();
    store(&Cert::ca("R", ROOT, "R", ROOT).der(), &crls)
}

/// One search for `leaf`, beside `certificates`.
fn search(
    store: &TrustStore,
    leaf: &Cert,
    certificates: &[Cert],
    budget: &Budget,
) -> Result<CertificatePath, VerificationError> {
    let decoded = |cert: &Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let certificates: Vec<_> = certificates.iter().map(decoded).collect();
    searched(store, &decoded(leaf), &certificates, None, budget)
}

/// The leaf the root issued: a search asks one pair for each CRL of `R`.
fn under_root() -> Cert {
    Cert::leaf("signer", LEAF, "R", ROOT)
}

fn under_x() -> Cert {
    Cert::leaf("signer", LEAF, "X", CA)
}

/// `X`, and `count` certificates nobody issued that have its name, the key
/// identifier of `NOBODY` and a key each.
fn x_and_forged(count: u8) -> Vec<Cert> {
    let forged = |n: u8| {
        let mut cert = Cert::ca("X", 20 + n, "nobody", NOBODY);
        cert.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(NOBODY);
        cert
    };
    let x = Cert::ca("X", CA, "R", ROOT);
    core::iter::once(x).chain((0..count).map(forged)).collect()
}

/// That the 1,025th check is what ended a verification.
#[track_caller]
fn assert_refused(result: Result<CertificatePath, VerificationError>) {
    let error = result.err().unwrap();
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{error:?}");
    assert_eq!(error.stage, Stage::Cms);
    assert_eq!(error.details["resource"], "crl_signature_checks");
    assert_eq!(error.details["limit"], 1_024);
    assert_eq!(error.details["used"], 1_024);
    assert_eq!(error.details["requested"], 1);
}

/// 1,024 CRLs under one key are checked and the file verifies; the 1,025th is
/// not checked, leaves no outcome, and the verification fails though each of
/// the others clears the certificate.
#[test]
fn a_search_checks_1024_crl_signatures_and_refuses_the_next() {
    for count in [1_024, 1_025] {
        let budget = roomy();
        counts::crl_signature_work();
        let store = holding(&[crls("R", ROOT, count)]);
        let result = search(&store, &under_root(), &[], &budget);
        assert_eq!(counts::crl_signature_work(), (1_024, 1_024));
        assert_eq!(budget.trust.crl_signature_outcomes(), 1_024);
        if count == 1_024 {
            result.unwrap();
        } else {
            assert_refused(result);
        }
    }
}

/// The count is one search's: two searches of one verification that each ask
/// 1,024 pairs both verify, and what the first asked counts again in the
/// second, though nothing is checked again.
#[test]
fn each_search_has_a_count_of_its_own() {
    let budget = roomy();
    let mut store = holding(&[crls("R", ROOT, 1_024)]);
    let other = Cert::leaf("another signer", LEAF, "R", ROOT);
    counts::crl_signature_work();
    search(&store, &under_root(), &[], &budget).unwrap();
    assert_eq!(counts::crl_signature_work(), (1_024, 1_024));
    search(&store, &other, &[], &budget).unwrap();
    assert_eq!(counts::crl_signature_work(), (0, 0));
    store.add_crl(&crls("R", ROOT, 1_025)[1_024]).unwrap();
    assert_refused(search(&store, &under_root(), &[], &budget));
    assert_eq!(counts::crl_signature_work(), (0, 0));
}

/// A pair two candidate paths ask about is one: the paths through two
/// certificates of `X`'s key ask the same pairs, and neither has a CRL that
/// `X` signed.
#[test]
fn a_pair_two_paths_ask_about_counts_once() {
    let again = Cert {
        serial: tlv(2, &[77]),
        ..Cert::ca("X", CA, "R", ROOT)
    };
    let certificates = [Cert::ca("X", CA, "R", ROOT), again];
    for count in [1_023, 1_024] {
        let budget = roomy();
        let store = holding(&[crls("X", NOBODY, count), crls("R", ROOT, 1)]);
        let result = search(&store, &under_x(), &certificates, &budget);
        // Two certificate signatures for each path, and the pairs.
        assert_eq!(budget.crypto.used(), 2 * 2 + 1_024);
        if count == 1_023 {
            assert_eq!(result.err().unwrap().code, ErrorCode::RevocationUnknown);
        } else {
            assert_refused(result);
        }
    }
}

/// The checks under the keys of embedded certificates count, made before it is
/// asked whether anyone certified them: here nobody did.
#[test]
fn checks_under_keys_nobody_certified_count() {
    for under_the_root in [7, 8] {
        // `X`'s own key and eight others for each of 113 CRLs: 1,017.
        let store = holding(&[crls("X", NOBODY, 113), crls("R", ROOT, under_the_root)]);
        let result = search(&store, &under_x(), &x_and_forged(8), &roomy());
        if under_the_root == 7 {
            assert_eq!(result.err().unwrap().code, ErrorCode::RevocationUnknown);
        } else {
            assert_refused(result);
        }
    }
}

/// The checks on a CRL signer's own path are in the count of the search that
/// looks for it: `P`'s CRLs are asked about there alone.
#[test]
fn checks_on_a_crl_signers_own_path_count() {
    let certificates = [
        Cert::ca("X", CA, "R", ROOT),
        Cert::ca("X", SIGNER, "P", ABOVE),
        Cert::ca("P", ABOVE, "R", ROOT),
    ];
    for count in [1_021, 1_022] {
        // `X`'s CRL under its own key and its signer's, and the root's.
        let store = holding(&[
            crls("X", SIGNER, 1),
            crls("R", ROOT, 1),
            crls("P", ABOVE, count),
        ]);
        let result = search(&store, &under_x(), &certificates, &roomy());
        if count == 1_021 {
            result.unwrap();
        } else {
            assert_refused(result);
        }
    }
}

/// A pair counts though the CRL's signature algorithm is unsupported and
/// nothing is checked, as `crypto_operations` counts it.
#[test]
fn a_crl_of_an_unsupported_algorithm_counts() {
    let mut unsupported = CertificateList::from_der(&crls("R", ROOT, 1_025)[1_024]).unwrap();
    // ecdsa-with-SHA224.
    let algorithm = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
    unsupported.tbs_cert_list.signature.oid = algorithm;
    unsupported.signature_algorithm.oid = algorithm;
    let unsupported = vec![unsupported.to_der().unwrap()];
    for count in [1_023, 1_024] {
        let store = holding(&[unsupported.clone(), crls("R", ROOT, count)]);
        counts::crl_signature_work();
        let result = search(&store, &under_root(), &[], &roomy());
        assert_eq!(counts::crl_signature_work().0, 1_023);
        if count == 1_023 {
            result.unwrap();
        } else {
            assert_refused(result);
        }
    }
}

/// Which refusal is reported where a search meets several: the budget's
/// `crypto_operations`, then `crl_signers`, then this count.
#[test]
fn the_budgets_refusal_and_that_of_crl_signers_come_first() {
    let store = holding(&[crls("X", NOBODY, 114)]);
    let resource = |forged: u8, budget: &Budget| {
        let result = search(&store, &under_x(), &x_and_forged(forged), budget);
        result.err().unwrap().details["resource"].clone()
    };
    assert_eq!(resource(8, &roomy()), "crl_signature_checks");
    assert_eq!(resource(9, &roomy()), "crl_signers");
    assert_eq!(resource(9, &Budget::default()), "crypto_operations");
}
