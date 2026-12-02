//! The test-only `harness::verify_chain` (TEST-T028): the x509-limbo harness
//! in `limbo/` reads rssig's verdict from it, so it must judge a chain as a
//! signer's chain is judged.
#[path = "common/crosscheck.rs"]
mod crosscheck;

use rssig_engine::TrustStore;
use rssig_engine::domain::{ErrorCode, RevocationStatus};
use rssig_engine::harness::{Usage, verify_chain};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Inside the validity of `path-leaf.der` (2027-01-15 05:13:20 to 10:46:40).
const NOW: u64 = 1_800_000_000;

fn store() -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(&fixture("path-root.der")).unwrap();
    store
}

#[test]
fn a_code_signing_path_verifies_through_its_intermediate() {
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    let report = verify_chain(&store(), &leaf, &[&ca], Usage::CodeSigning, NOW, false).unwrap();
    assert_eq!(report.chain.len(), 3);
    assert_eq!(report.required_eku.oid, "1.3.6.1.5.5.7.3.3");
    assert!(matches!(
        report.revocation.status,
        RevocationStatus::NotChecked
    ));
}

#[test]
fn the_signer_must_list_the_usage_asked_for() {
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    let error = verify_chain(&store(), &leaf, &[&ca], Usage::ServerAuth, NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidEku);
}

#[test]
fn a_path_without_its_intermediate_is_not_trusted() {
    let leaf = fixture("path-leaf.der");
    let error = verify_chain(&store(), &leaf, &[], Usage::CodeSigning, NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::UntrustedRoot);
}

#[test]
fn revocation_without_the_leafs_crl_is_unknown() {
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    // The root's CRL (the `verify_chain` fuzz target loads it too) covers the
    // CA; nothing covers the leaf.
    let mut store = store();
    store.add_crl(&fixture("path-root.crl")).unwrap();
    let error = verify_chain(&store, &leaf, &[&ca], Usage::CodeSigning, NOW, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

#[test]
fn a_leaf_that_is_not_a_certificate_is_rejected() {
    let error =
        verify_chain(&store(), b"\x30\x00", &[], Usage::CodeSigning, NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidCertificate);
}

/// `good-path-ca-good-eku.exe` is signed by `path-leaf.der` and embeds
/// `path-ca-good-eku.der`: its signature's trust report and the harness's
/// report on the same chain are the same.
#[test]
fn the_chain_of_a_signed_file_gets_the_trust_report_its_signature_gets() {
    use rssig_engine::verify::{RevocationPolicy, VerifyOptions, verify};
    let store = store();
    let options = VerifyOptions::trusted_with_revocation(&store, NOW, RevocationPolicy::Disabled);
    let bundle = verify(&fixture("good-path-ca-good-eku.exe"), &options).unwrap();
    let signed = bundle.signatures[0].trust.as_ref().unwrap();
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    let harness = verify_chain(&store, &leaf, &[&ca], Usage::CodeSigning, NOW, false).unwrap();
    assert_eq!(
        serde_json::to_value(&harness).unwrap(),
        serde_json::to_value(signed).unwrap()
    );
}

/// docs/limbo.md judges limbo's peer-name and `max_chain_depth` cases not
/// applicable because rssig's verification policy takes neither. This
/// struct literal names every field of `VerifyOptions`, so adding one (a peer
/// name, a depth) stops it compiling and sends whoever adds it to that triage.
#[test]
fn verification_policy_takes_no_peer_name_and_no_depth() {
    use rssig_engine::verify::{SignaturePolicy, VerifyOptions};
    let store = store();
    let VerifyOptions {
        trust,
        check_revocation,
        allow_sha1,
        now,
        signatures,
        require_critical_tsa_eku,
    } = VerifyOptions {
        trust: Some(&store),
        check_revocation: true,
        allow_sha1: false,
        now: NOW,
        signatures: SignaturePolicy::All,
        require_critical_tsa_eku: false,
    };
    assert!(trust.is_some() && check_revocation && !allow_sha1 && now == NOW);
    assert!(!require_critical_tsa_eku);
    assert!(matches!(signatures, SignaturePolicy::All));
}

/// An untyped failure of the trust step is `certificate_chain_invalid`, as
/// the Authenticode verifier tags it, not the harness's own decode error.
/// `path-leaf.der` with its outer signature algorithm changed to
/// ecdsa-with-SHA384 still decodes (x509-cert does not compare the two
/// algorithms) and passes the signer checks, but webpki will not parse it.
#[test]
fn an_untyped_trust_failure_is_tagged_as_a_signed_files_is() {
    let mut leaf = fixture("path-leaf.der");
    let sha256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let outer = leaf
        .windows(sha256.len())
        .rposition(|w| w == sha256)
        .unwrap();
    assert!(outer > 100, "the outer AlgorithmIdentifier, after the TBS");
    leaf[outer + 7] = 0x03;
    let ca = fixture("path-ca-good-eku.der");
    let error = verify_chain(&store(), &leaf, &[&ca], Usage::CodeSigning, NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(error.stage, rssig_engine::domain::Stage::CertificateChain);
}
