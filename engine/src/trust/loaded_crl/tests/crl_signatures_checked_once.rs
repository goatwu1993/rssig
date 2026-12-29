//! LIMIT-T038: a CRL's signature is checked once under each issuer key, and
//! its tbsCertList digested once, for a verification, however many path
//! searches it runs; each search still counts each pair (LIMIT-012).
use crate::VerifyOptions;
use crate::format::Format;
use crate::trust::counts;
use crate::trust::issuer_key::Spki;
use crate::trust::loaded_crl::*;
use crate::trust::*;
use crate::verify::verify_inner_budget;

const AT: u64 = 1_800_000_000;
const ROOT: &[u8] = include_bytes!("../../../../../tests/fixtures/root.der");
const GOOD_CRL: &[u8] = include_bytes!("../../../../../tests/fixtures/good.crl");
/// `good.crl` with one signature octet changed.
const FORGED_CRL: &[u8] = include_bytes!("../../../../../tests/fixtures/forged.crl");

fn store(crls: &[&[u8]]) -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    for crl in crls {
        store.add_crl(crl).unwrap();
    }
    store
}

/// What `bytes` verifies to with revocation on, under `budget`.
fn verified(
    bytes: &[u8],
    store: &TrustStore,
    budget: &Budget,
) -> Result<crate::domain::VerificationBundle, VerificationError> {
    verify_inner_budget(
        bytes,
        &VerifyOptions::trusted(store, AT),
        Format::Pe,
        budget,
    )
    .map_err(|error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms))
}

/// A signer and its RFC 3161 timestamp, both issued by the root: two
/// searches, each judging the two CRLs of the root's name under the
/// root's key. The second meets the first's results, and counts the two
/// as its own all the same (LIMIT-012).
#[test]
fn two_searches_check_each_crl_once_and_count_it_twice() {
    let store = store(&[GOOD_CRL, FORGED_CRL]);
    let budget = Budget::default();
    counts::crl_signature_work();
    let bundle = verified(
        include_bytes!("../../../../../tests/fixtures/good-rfc3161.exe"),
        &store,
        &budget,
    )
    .unwrap();
    assert_eq!(bundle.signatures.len(), 1);
    assert_eq!(budget.tally.searches.get(), 2);
    // In each of the two searches the path's one certificate signature and
    // the two CRLs under the root's key.
    assert_eq!(budget.tally.checks.get(), 2 * (1 + 2));
    // One check and one digest for each CRL, for both searches.
    assert_eq!(counts::crl_signature_work(), (2, 2));
}

/// A forged CRL alone stays forged for every search of a verification,
/// whose later searches meet the first one's result.
#[test]
fn a_forged_crl_fails_every_search_alike() {
    let store = store(&[FORGED_CRL]);
    let budget = Budget::default();
    let json = |error: VerificationError| serde_json::to_value(error).unwrap();
    counts::crl_signature_work();
    let pe = include_bytes!("../../../../../tests/fixtures/good-pe64.exe");
    let first = verified(pe, &store, &budget).unwrap_err();
    assert_eq!(first.code, ErrorCode::InvalidCrlSignature);
    let second = verified(pe, &store, &budget).unwrap_err();
    assert_eq!(json(first), json(second));
    assert_eq!(budget.tally.searches.get(), 2);
    assert_eq!(counts::crl_signature_work(), (1, 1));
}

/// An outcome is the CRL's, not its place's in a store: under one budget,
/// a store whose one CRL is forged fails as it does alone after a store
/// whose one CRL, in the same place, verified. What a verification keeps
/// of a CRL goes by the CRL the store holds (`TrustCache`), and this fails
/// if it went by position.
#[test]
fn an_outcome_is_the_crls_not_its_places_in_a_store() {
    let budget = Budget::default();
    let pe = include_bytes!("../../../../../tests/fixtures/good-pe64.exe");
    verified(pe, &store(&[GOOD_CRL]), &budget).unwrap();
    let error = verified(pe, &store(&[FORGED_CRL]), &budget).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
    let alone = verified(pe, &store(&[FORGED_CRL]), &Budget::default()).unwrap_err();
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(alone).unwrap()
    );
}

/// Each key has its own outcome: a CRL the root signed verifies under the
/// root's key and not under another, asked in either order and again,
/// with one check for each key and one digest for the CRL.
#[test]
fn each_key_keeps_its_own_outcome() {
    let crl = LoadedCrl::load(GOOD_CRL).unwrap();
    let root: Spki = Certificate::from_der(ROOT)
        .unwrap()
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap()
        .into();
    let other = rssig_path::tests::forge::spki(0x5a).into();
    counts::crl_signature_work();
    for _ in 0..2 {
        assert_eq!(crl.signed_under(&other), Some(false));
        assert_eq!(crl.signed_under(&root), Some(true));
    }
    assert_eq!(counts::crl_signature_work(), (2, 1));
    // The forged copy fails under the root's key, after one digest of
    // its own.
    let forged = LoadedCrl::load(FORGED_CRL).unwrap();
    assert_eq!(forged.signed_under(&root), Some(false));
    assert_eq!(crl.signed_under(&root), Some(true));
    assert_eq!(counts::crl_signature_work(), (1, 1));
}
