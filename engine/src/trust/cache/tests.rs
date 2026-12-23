//! LIMIT-T029: the configured roots and CRLs are read once for a
//! verification, however many path searches it runs.
use crate::VerifyOptions;
use crate::format::Format;
use crate::trust::cache::*;
use crate::trust::counts::{self, Work};
use crate::trust::*;
use crate::verify::verify_inner_budget;

const AT: u64 = 1_800_000_000;
/// 32 signatures, each with a timestamp: 64 path searches.
const MANY: &[u8] = include_bytes!("../../../../tests/fixtures/limit-reports-64.exe");
const ROOT: &[u8] = include_bytes!("../../../../tests/fixtures/root.der");
const GOOD_CRL: &[u8] = include_bytes!("../../../../tests/fixtures/good.crl");
const UNRELATED_CRL: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-unrelated-1500-entries.crl");

fn store(crls: &[&[u8]]) -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    for crl in crls {
        store.add_crl(crl).unwrap();
    }
    store
}

/// The signatures `store` verifies in `MANY` with revocation on, under
/// `budget`.
fn verified(store: &TrustStore, budget: &Budget) -> usize {
    verify_inner_budget(MANY, &VerifyOptions::trusted(store, AT), Format::Pe, budget)
        .unwrap()
        .signatures
        .len()
}

/// Each of the 64 searches read the root and both CRLs again before.
#[test]
fn many_searches_read_each_root_and_crl_once() {
    let store = store(&[GOOD_CRL, UNRELATED_CRL]);
    let budget = Budget::default();
    counts::take();
    counts::root_readings();
    assert_eq!(verified(&store, &budget), 32);
    assert_eq!(budget.path_searches.used(), 64);
    assert_eq!(
        counts::take(),
        Work {
            anchors: 1,
            decodes: 1,
            loads: 1,
            issuers: 2,
        }
    );
    // The roots' cRLSign permissions and their subjects, each read once
    // for the 64 searches; no signer here is without an extKeyUsage.
    assert_eq!(counts::root_readings(), 2);
}

/// What one search of `good-pe64.exe` answers under `budget`, with
/// revocation on, and the work it did.
fn searched(store: &TrustStore, budget: &Budget) -> (Result<(), VerificationError>, Work) {
    counts::take();
    let result = verify_inner_budget(
        include_bytes!("../../../../tests/fixtures/good-pe64.exe"),
        &VerifyOptions::trusted(store, AT),
        Format::Pe,
        budget,
    )
    .map(|_| ())
    .map_err(|error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms));
    (result, counts::take())
}

/// PATH-007 without revocation: a signer that carries no extKeyUsage
/// has every root decoded and read for one, and no CRL read. The second
/// search of the verification decodes no root again.
#[test]
fn an_eku_free_signer_without_revocation_reads_the_roots_once() {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../../../tests/fixtures/path-root.der"))
        .unwrap();
    let options =
        VerifyOptions::trusted_with_revocation(&store, AT, crate::RevocationPolicy::Disabled);
    let budget = Budget::default();
    let search = || {
        counts::take();
        counts::root_readings();
        let verified = verify_inner_budget(
            include_bytes!("../../../../tests/fixtures/good-path-leaf-no-eku.exe"),
            &options,
            Format::Pe,
            &budget,
        )
        .unwrap();
        assert_eq!(verified.signatures.len(), 1);
        (counts::take(), counts::root_readings())
    };
    // The roots of an extKeyUsage's key are the one reading of the
    // decoded roots: without revocation no cRLSign or subject is read.
    assert_eq!(
        search(),
        (
            Work {
                anchors: 1,
                decodes: 1,
                loads: 0,
                issuers: 0,
            },
            1
        )
    );
    assert_eq!(
        search(),
        (
            Work {
                anchors: 0,
                decodes: 0,
                loads: 0,
                issuers: 0,
            },
            0
        )
    );
    assert_eq!(budget.path_searches.used(), 2);
}

/// Nothing is kept past a verification: another one, with its own
/// budget, reads the same store again.
#[test]
fn another_verification_reads_the_store_again() {
    let store = store(&[GOOD_CRL, UNRELATED_CRL]);
    for _ in 0..2 {
        let (result, work) = searched(&store, &Budget::default());
        result.unwrap();
        assert_eq!(
            work,
            Work {
                anchors: 1,
                decodes: 1,
                loads: 1,
                issuers: 2,
            }
        );
    }
}

/// A store that grows between the searches of one verification, as CRL
/// retrieval's does: the next search judges by what was added, and reads
/// that alone.
#[test]
fn a_search_reads_only_what_was_added_since_the_last() {
    let budget = Budget::default();
    let mut store = store(&[include_bytes!("../../../../tests/fixtures/expired.crl")]);
    let none = Work {
        anchors: 0,
        decodes: 0,
        loads: 0,
        issuers: 0,
    };
    let (result, work) = searched(&store, &budget);
    assert_eq!(result.unwrap_err().code, ErrorCode::CrlExpired);
    assert_eq!(
        work,
        Work {
            anchors: 1,
            decodes: 1,
            loads: 1,
            issuers: 1,
        }
    );
    // The good CRL is seen; the expired one is not loaded again.
    store.add_crl(GOOD_CRL).unwrap();
    let (result, work) = searched(&store, &budget);
    result.unwrap();
    assert_eq!(
        work,
        Work {
            loads: 1,
            issuers: 1,
            ..none
        }
    );
    // A clone holds the same roots and CRLs.
    let (result, work) = searched(&store.clone(), &budget);
    result.unwrap();
    assert_eq!(work, none);
    // Another root makes other roots, all read; the CRLs are the same.
    let before = store.clone();
    store
        .add_roots(include_bytes!(
            "../../../../tests/fixtures/path-roots-alternative.pem"
        ))
        .unwrap();
    assert!(store.root_count() > before.root_count());
    assert_eq!(before.root_count(), 1);
    let (result, work) = searched(&store, &budget);
    result.unwrap();
    assert_eq!(
        work,
        Work {
            anchors: store.root_count(),
            decodes: store.root_count(),
            ..none
        }
    );
}

/// A failure is not kept: a CRL, or a root, that does not read fails each
/// search of a verification with the same error.
#[test]
fn a_failure_is_met_again_by_every_search() {
    let garbage = [0x30, 0x00];
    let mut unread_crl = store(&[GOOD_CRL]);
    unread_crl.crls.push(garbage[..].into());
    let mut unread_root = store(&[GOOD_CRL]);
    Arc::make_mut(&mut unread_root.roots).push(CertificateDer::from(garbage.to_vec()));
    for (store, again) in [
        (
            unread_crl,
            Work {
                anchors: 0,
                decodes: 0,
                loads: 1,
                issuers: 0,
            },
        ),
        (
            unread_root,
            Work {
                anchors: 2,
                decodes: 0,
                loads: 0,
                issuers: 0,
            },
        ),
    ] {
        let budget = Budget::default();
        let json = |error: VerificationError| serde_json::to_value(error).unwrap();
        let first = json(searched(&store, &budget).0.unwrap_err());
        let (second, work) = searched(&store, &budget);
        assert_eq!(first, json(second.unwrap_err()));
        assert_eq!(work, again);
    }
}

/// An application may share a store across threads, whatever a
/// verification keeps of it.
#[test]
fn a_store_is_send_and_sync() {
    fn assert<T: Send + Sync + Clone + Default>() {}
    assert::<TrustStore>();
}
