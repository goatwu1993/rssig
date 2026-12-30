//! The test-only `harness::verify_chain` (TEST-T028): the x509-limbo harness
//! in `limbo/` reads rssig's verdict from it, so it must judge a chain as a
//! signer's chain is judged.
#[path = "common/crosscheck.rs"]
mod crosscheck;
/// What the `verify_chain` fuzz target runs (`run`), its time, store and CA.
#[path = "common/verify_chain_input.rs"]
mod fuzz_input;

use rssig_engine::TrustStore;
use rssig_engine::domain::{ErrorCode, RevocationStatus};
use rssig_engine::harness::{Usage, verify_chain, verify_chain_without_signer_usage};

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
    assert_eq!(report.certificates().len(), 3);
    assert_eq!(report.required_eku().oid, "1.3.6.1.5.5.7.3.3");
    assert!(matches!(
        report.revocation().status,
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
/// `path-ca-good-eku.der`: its signature's path and the harness's path of
/// the same chain are the same, in every member a path gives and in every
/// field it holds, which `Debug` writes.
#[test]
fn the_chain_of_a_signed_file_gets_the_trust_report_its_signature_gets() {
    use rssig_engine::verify::{RevocationPolicy, VerifyOptions, verify};
    let store = store();
    let options = VerifyOptions::trusted_with_revocation(&store, NOW, RevocationPolicy::Disabled);
    let verification = verify(&fixture("good-path-ca-good-eku.exe"), &options).unwrap();
    let signature = verification.signatures()[0].result().unwrap();
    let signed = signature.path().unwrap();
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    let harness = verify_chain(&store, &leaf, &[&ca], Usage::CodeSigning, NOW, false).unwrap();
    assert_eq!(harness.certificates(), signed.certificates());
    let reports = |path: &rssig_engine::CertificatePath| {
        let certificates = path.certificates().iter();
        let reports: Vec<_> = certificates
            .map(rssig_engine::inspect::certificate)
            .collect();
        serde_json::to_value(reports).unwrap()
    };
    assert_eq!(reports(&harness), reports(signed));
    assert_eq!(harness.anchor(), signed.anchor());
    assert_eq!(harness.validation_time(), signed.validation_time());
    assert_eq!(harness.time_from(), signed.time_from());
    assert_eq!(harness.lifetime_signing(), signed.lifetime_signing());
    assert_eq!(
        serde_json::to_value(harness.required_eku()).unwrap(),
        serde_json::to_value(signed.required_eku()).unwrap()
    );
    assert_eq!(harness.revocation(), signed.revocation());
    assert_eq!(signature.warnings(), []);
    assert_eq!(format!("{harness:?}"), format!("{signed:?}"));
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
        allow_countersignature_content_type,
    } = VerifyOptions {
        trust: Some(&store),
        check_revocation: true,
        allow_sha1: false,
        now: NOW,
        signatures: SignaturePolicy::All,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
    };
    assert!(trust.is_some() && check_revocation && !allow_sha1 && now == NOW);
    assert!(!require_critical_tsa_eku && !allow_countersignature_content_type);
    assert!(matches!(signatures, SignaturePolicy::All));
}

/// PATH-016: a signer the path builder does not read is its typed failure, as
/// for a signed file, not the harness's own decode error.
/// `path-leaf.der` with its outer signature algorithm changed to
/// ecdsa-with-SHA384 still decodes (x509-cert does not compare the two
/// algorithms) and passes the signer checks, but the builder does not read it.
#[test]
fn a_signer_the_builder_does_not_read_fails_as_a_signed_files_does() {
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
    assert_eq!(error.details()["failure"], "signature_algorithm_mismatch");
}

/// Every certificate embedded in `file`: each run of octets that decodes as
/// one, in file order.
fn embedded_certificates(file: &[u8]) -> Vec<Vec<u8>> {
    use der::Decode;
    let mut found = Vec::new();
    let mut at = 0;
    while at + 4 <= file.len() {
        if file[at] == 0x30 && file[at + 1] == 0x82 {
            let len = 4 + usize::from(u16::from_be_bytes([file[at + 2], file[at + 3]]));
            if let Some(der) = file.get(at..at + len)
                && x509_cert::Certificate::from_der(der).is_ok()
            {
                found.push(der.to_vec());
                at += len;
                continue;
            }
        }
        at += 1;
    }
    found
}

/// The signer of `good-path-leaf-no-eku.exe`, which carries no extKeyUsage,
/// and the CA that issued it under `path-root.der`.
fn signer_without_eku() -> (Vec<u8>, Vec<u8>) {
    use der::Decode;
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};
    let certificates = embedded_certificates(&fixture("good-path-leaf-no-eku.exe"));
    let decoded = |der: &Vec<u8>| x509_cert::Certificate::from_der(der).unwrap();
    let is_ca = |der: &Vec<u8>| {
        matches!(
            decoded(der).tbs_certificate.get::<BasicConstraints>(),
            Ok(Some((_, constraints))) if constraints.ca
        )
    };
    let leaf = certificates
        .iter()
        .find(|der| {
            !is_ca(der)
                && matches!(
                    decoded(der).tbs_certificate.get::<ExtendedKeyUsage>(),
                    Ok(None)
                )
        })
        .expect("the fixture embeds a signer without an extKeyUsage");
    let issuer = decoded(leaf).tbs_certificate.issuer;
    let ca = certificates
        .iter()
        .find(|der| is_ca(der) && decoded(der).tbs_certificate.subject == issuer)
        .expect("the fixture embeds the signer's issuer");
    (leaf.clone(), ca.clone())
}

/// PATH-T038: the PKITS harness asks the trust step without the signer's
/// usage. `verify_chain` takes the same signer, whose chain carries no
/// extKeyUsage, only for codeSigning, under the Authenticode formats' rule
/// (PATH-007, PATH-T054); for the other usages it still requires the usage.
#[test]
fn only_codesigning_and_the_harness_without_signer_usage_take_a_signer_without_an_eku() {
    let (leaf, ca) = signer_without_eku();
    let report = verify_chain(&store(), &leaf, &[&ca], Usage::CodeSigning, NOW, false).unwrap();
    assert_eq!(report.certificates().len(), 3);
    assert_eq!(report.required_eku().oid, "1.3.6.1.5.5.7.3.3");
    for usage in [Usage::ServerAuth, Usage::ClientAuth] {
        let error = verify_chain(&store(), &leaf, &[&ca], usage, NOW, false).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidEku, "{usage:?}");
    }
    let report = verify_chain_without_signer_usage(&store(), &leaf, &[&ca], NOW, false).unwrap();
    assert_eq!(report.certificates().len(), 3);
    assert_eq!(report.required_eku().oid, "2.5.29.37.0");
    // The rest of the trust step is asked as ever: without the CA there is
    // no path, and with revocation on nothing covers the signer.
    let error = verify_chain_without_signer_usage(&store(), &leaf, &[], NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::UntrustedRoot);
    let error = verify_chain_without_signer_usage(&store(), &leaf, &[&ca], NOW, true).unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

/// The path is searched for anyExtendedKeyUsage, so a certificate that does
/// carry an extKeyUsage must list it: `path-leaf.der` lists only codeSigning.
/// PKITS certificates carry none (docs/pkits.md).
#[test]
fn without_signer_usage_a_certificate_that_has_an_eku_must_list_any() {
    let (leaf, ca) = (fixture("path-leaf.der"), fixture("path-ca-good-eku.der"));
    let error = verify_chain_without_signer_usage(&store(), &leaf, &[&ca], NOW, false).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidEku);
}

/// The extensions of the fixtures `fuzz/seed-corpus.sh` copies into the
/// `verify_chain` target's corpus: those its line in `fuzz/targets.txt` lists.
fn verify_chain_seed_extensions() -> Vec<String> {
    let path = format!("{}/../fuzz/targets.txt", env!("CARGO_MANIFEST_DIR"));
    let targets = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    targets
        .lines()
        .map(|line| line.split('#').next().unwrap())
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("verify_chain")).then(|| words.map(String::from).collect())
        })
        .expect("fuzz/targets.txt lists verify_chain")
}

/// The verdicts the `verify_chain` fuzz target reaches for `seed`, as it
/// reaches them (`fuzz_input::run`). The seed must reach the target's
/// corpus: its extension is one `fuzz/targets.txt` seeds the target with.
struct FuzzVerdicts(Vec<fuzz_input::Verdict>);

impl FuzzVerdicts {
    fn of(seed: &str) -> Self {
        // `fuzz/seed-corpus.sh` copies top-level fixtures only.
        assert!(!seed.contains('/'), "{seed} is not a top-level fixture");
        let extension = seed.rsplit_once('.').map_or("", |(_, e)| e);
        assert!(
            verify_chain_seed_extensions()
                .iter()
                .any(|e| e == extension),
            "{seed} does not reach the verify_chain corpus"
        );
        let mut verdicts = Vec::new();
        fuzz_input::run(&fuzz_input::trust(), &fixture(seed), |verdict| {
            verdicts.push(verdict)
        });
        assert_eq!(
            verdicts.len(),
            10,
            "three usages and none, then none with policy inputs, each twice"
        );
        Self(verdicts)
    }

    /// The verdict for `usage` (none: without the signer's usage), with
    /// revocation required or not and rssig's own policy inputs.
    fn get(
        &self,
        usage: Option<Usage>,
        revocation: bool,
    ) -> &Result<rssig_engine::CertificatePath, rssig_engine::domain::VerificationError> {
        self.find(usage, revocation, false)
    }

    /// The verdict without the signer's usage and with the policy inputs
    /// the seed's last octet sets (`fuzz_input::policy_inputs`, PATH-T039).
    fn with_policy_inputs(
        &self,
        revocation: bool,
    ) -> &Result<rssig_engine::CertificatePath, rssig_engine::domain::VerificationError> {
        self.find(None, revocation, true)
    }

    fn find(
        &self,
        usage: Option<Usage>,
        revocation: bool,
        policy: bool,
    ) -> &Result<rssig_engine::CertificatePath, rssig_engine::domain::VerificationError> {
        let found: Vec<_> = self
            .0
            .iter()
            .filter(|(u, r, p, _)| *u == usage && *r == revocation && *p == policy)
            .collect();
        assert_eq!(found.len(), 1, "{usage:?} {revocation}");
        &found[0].3
    }
}

/// The DER of each certificate on `report`'s chain, signer first.
fn chain_der(report: &rssig_engine::CertificatePath) -> Vec<String> {
    let certificates = report.certificates().iter();
    certificates.map(|c| hex(c.der())).collect()
}

fn hex(der: &[u8]) -> String {
    der.iter().map(|b| format!("{b:02x}")).collect()
}

/// `path-leaf.der`, a `verify_chain` fuzz seed, reaches an accepted
/// code-signing path (the leaf, `path-ca-good-eku.der`, `path-root.der`) in
/// the target, and with revocation required reaches revocation, which ends
/// revocation_unknown.
#[test]
fn the_code_signing_seed_is_an_accepted_path() {
    let verdicts = FuzzVerdicts::of("path-leaf.der");
    let report = verdicts
        .get(Some(Usage::CodeSigning), false)
        .as_ref()
        .unwrap();
    let expected = ["path-leaf.der", "path-ca-good-eku.der", "path-root.der"];
    assert_eq!(chain_der(report), expected.map(|f| hex(&fixture(f))));
    let error = verdicts
        .get(Some(Usage::CodeSigning), true)
        .as_ref()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

/// PATH-T039: the target's policy-input verdicts reach the policy inputs.
/// `path-chain-leaf-no-eku.der`, the seed whose path the step without the
/// signer's usage accepts, ends in an octet that asks for an explicit
/// policy, which no certificate of its path asserts. The same trust step
/// that accepts it with rssig's own inputs rejects the path through its
/// issuer with the seed's (PATH-027); the only other candidate, the
/// target's fixed CA, lists codeSigning alone, and that failure outranks the
/// policy rejection (PATH-025). (`path-leaf.der` lists codeSigning, so that
/// step rejects its signer before any path.)
#[test]
fn the_chain_seed_reaches_the_policy_inputs() {
    let seed = "path-chain-leaf-no-eku.der";
    let inputs = fuzz_input::policy_inputs(&fixture(seed));
    assert!(inputs.explicit_policy);
    let verdicts = FuzzVerdicts::of(seed);
    assert!(verdicts.get(None, false).is_ok());
    let error = verdicts.with_policy_inputs(false).as_ref().unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidEku);
    // With revocation required the issuer's path reaches revocation first,
    // which ends revocation_unknown, as without the inputs.
    let error = verdicts.with_policy_inputs(true).as_ref().unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
}

/// TEST-T037: `path-chain-leaf-no-eku.der`, the `verify_chain` fuzz seed of
/// the signer of `good-path-leaf-no-eku.exe` (no extKeyUsage) and its issuer,
/// reaches in the target a path `verify_chain_without_signer_usage` accepts
/// (the signer, `path-issuer.der`, `path-root.der`), so the fuzzer starts from
/// an accepted path. With revocation required it reaches revocation, which
/// ends revocation_unknown. `verify_chain` takes the same path for
/// codeSigning, whose rule accepts a signer without an extKeyUsage on a path
/// free of EKUs, and rejects the signer for the other usages (PATH-007).
#[test]
fn the_chain_seed_without_an_eku_is_an_accepted_path() {
    let (signer, issuer) = signer_without_eku();
    assert_eq!(
        fixture("path-chain-leaf-no-eku.der"),
        [&signer[..], &issuer[..]].concat(),
        "the signer, then its issuer"
    );
    assert_eq!(issuer, fixture("path-issuer.der"));
    let verdicts = FuzzVerdicts::of("path-chain-leaf-no-eku.der");
    let report = verdicts.get(None, false).as_ref().unwrap();
    assert_eq!(
        chain_der(report),
        [hex(&signer), hex(&issuer), hex(&fixture("path-root.der"))]
    );
    assert_eq!(report.required_eku().oid, "2.5.29.37.0");
    let error = verdicts.get(None, true).as_ref().unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    let report = verdicts
        .get(Some(Usage::CodeSigning), false)
        .as_ref()
        .unwrap();
    assert_eq!(
        chain_der(report),
        [hex(&signer), hex(&issuer), hex(&fixture("path-root.der"))]
    );
    assert_eq!(report.required_eku().oid, "1.3.6.1.5.5.7.3.3");
    let error = verdicts
        .get(Some(Usage::CodeSigning), true)
        .as_ref()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RevocationUnknown);
    for usage in [Usage::ServerAuth, Usage::ClientAuth] {
        for revocation in [true, false] {
            let error = verdicts.get(Some(usage), revocation).as_ref().unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidEku, "{usage:?} {revocation}");
        }
    }
}

/// The seed tests above hold only while the `verify_chain` fuzz target runs
/// `run` from the file they share and nothing else: its code, outside
/// whole-line `//` comments, is exactly `TARGET`.
#[test]
fn the_verify_chain_target_runs_the_shared_file_and_nothing_else() {
    const TARGET: &str = r#"#![no_main]
use std::sync::LazyLock;
use libfuzzer_sys::fuzz_target;
use rssig_engine::TrustStore;
#[path = "../../engine/tests/common/verify_chain_input.rs"]
mod input;
static TRUST: LazyLock<TrustStore> = LazyLock::new(input::trust);
fuzz_target!(|data: &[u8]| {
    input::run(&TRUST, data, drop);
});"#;
    let path = format!(
        "{}/../fuzz/fuzz_targets/verify_chain.rs",
        env!("CARGO_MANIFEST_DIR")
    );
    let source = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let code: Vec<&str> = source
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with("//"))
        .collect();
    assert_eq!(
        code.join("\n"),
        TARGET,
        "the target must only run `run` from common/verify_chain_input.rs"
    );
    // And the fuzz crate builds the target from that file.
    let manifest = format!("{}/../fuzz/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(&manifest).unwrap_or_else(|e| panic!("{manifest}: {e}"));
    let bin = manifest
        .split("[[bin]]")
        .find(|bin| {
            bin.lines()
                .any(|line| line.trim() == "name = \"verify_chain\"")
        })
        .expect("fuzz/Cargo.toml has a verify_chain [[bin]]");
    assert!(
        bin.lines()
            .any(|line| line.trim() == "path = \"fuzz_targets/verify_chain.rs\""),
        "the verify_chain [[bin]] builds another file"
    );
}

/// Whether Rust source `text` names anyExtendedKeyUsage, 2.5.29.37.0: its
/// DER content octets as an array or a byte string, each octet in decimal or
/// hexadecimal with or without a type suffix, the dotted OID, or a constant
/// named for it. White space, case and underscores are ignored.
fn names_any_extended_key_usage(text: &str) -> bool {
    let text: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect::<String>()
        .to_ascii_lowercase()
        .replace("u8", "");
    let octet = |decimal: u8| [format!("{decimal}"), format!("{decimal:#04x}")];
    let array = octet(85).iter().any(|a| {
        octet(29).iter().any(|b| {
            octet(37).iter().any(|c| {
                ["0", "0x0", "0x00"]
                    .iter()
                    .any(|d| text.contains(&format!("{a},{b},{c},{d}")))
            })
        })
    });
    array
        || text.contains("\\x55\\x1d\\x25\\x00")
        || text.contains("2.5.29.37.0")
        || text.contains("anyextendedkeyusage")
}

#[test]
fn every_spelling_of_any_extended_key_usage_is_recognised() {
    for text in [
        "&[85, 29, 37, 0]",
        "&[85, 29, 37, 0,]",
        "[0x55, 0x1d, 0x25, 0x00]",
        "[0x55, 0x1D, 0x25, 0]",
        "[85u8, 29, 37, 0]",
        "[85_u8, 0x1d, 37, 0x0]",
        "[\n    85,\n    29,\n    37,\n    0,\n]",
        "b\"\\x55\\x1d\\x25\\x00\"",
        "b\"\\x55\\x1D\\x25\\x00\"",
        "ObjectIdentifier::new_unwrap(\"2.5.29.37.0\")",
        "const_oid::db::rfc5280::ANY_EXTENDED_KEY_USAGE.as_bytes()",
        "Some(\"any_extended_key_usage\")",
        "anyExtendedKeyUsage",
    ] {
        assert!(names_any_extended_key_usage(text), "{text}");
    }
    for text in [
        "&[43, 6, 1, 5, 5, 7, 3, 3]",
        "[85, 29, 37]",
        "[85, 29, 15, 0]",
        "\"2.5.29.37\"",
        "extended_key_usage",
    ] {
        assert!(!names_any_extended_key_usage(text), "{text}");
    }
}

/// A directory entry the source walk leaves out: any name that starts with
/// a dot.
fn is_by_product(name: &str) -> bool {
    name.starts_with('.')
}

/// Every `.rs` file under `dir`, but no entry whose name starts with a dot.
fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        // An editor's or the system's by-product (`.#name.rs`,
        // `._name.rs`) is no source.
        if is_by_product(&entry.file_name().to_string_lossy()) {
            continue;
        }
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

/// What an editor and macOS leave beside a source (`.#name.rs`, a dangling
/// link, and `._name.rs`, which is not text) is not read, nor is a hidden
/// directory.
#[test]
fn the_source_walk_skips_dot_names() {
    for name in [".#trust.rs", "._trust.rs", ".hidden", ".git"] {
        assert!(is_by_product(name), "{name}");
    }
    for name in ["trust.rs", "rssig_path", "a.b.rs"] {
        assert!(!is_by_product(name), "{name}");
    }
}

/// The trust step lifts PATH-007 for one usage, anyExtendedKeyUsage, which
/// only `verify_chain_without_signer_usage` asks for. That holds while no
/// other source names the usage: only `engine/src/harness.rs` does, beside
/// `engine/src/report.rs`, which names the OID in a certificate report, and
/// `engine/src/domain.rs`, whose `OidName` is the name that report writes
/// (with `engine/src/tests/vocabularies.rs`, which lists its variants, and
/// `engine/src/tests/certificate_paths.rs`, which writes it into fixtures); the
/// constant that holds the OID is read only in the harness and by the one
/// check in `engine/src/trust/signer.rs`. A format that came to ask for the usage
/// would have its signer's EKU go unchecked in test builds; this fails
/// first.
#[test]
fn no_format_asks_for_the_usage_that_lifts_the_signer_requirement() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&root.join("engine/src"), &mut files);
    sources(&root.join("src"), &mut files);
    assert!(files.len() > 20);
    let (mut named, mut constant) = (Vec::new(), Vec::new());
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        if names_any_extended_key_usage(&text) {
            named.push(name.clone());
        }
        if text.contains("NO_SIGNER_USAGE") {
            constant.push(name);
        }
    }
    named.sort();
    constant.sort();
    // `domain.rs` holds types, not policy; it names the usage only as the
    // `OidName` variant (its doc comment, serde name, variant and `as_str`
    // arm). A fifth line there is a new use to review.
    let domain = std::fs::read_to_string(root.join("engine/src/domain.rs")).unwrap();
    let (naming, other): (Vec<&str>, Vec<&str>) = domain
        .lines()
        .partition(|line| names_any_extended_key_usage(line));
    assert_eq!(
        naming.len(),
        4,
        "engine/src/domain.rs names anyExtendedKeyUsage"
    );
    // A spelling split over lines names it on none of them.
    assert!(
        !names_any_extended_key_usage(&other.join("\n")),
        "engine/src/domain.rs names anyExtendedKeyUsage over several lines"
    );
    assert_eq!(
        named,
        [
            "engine/src/domain.rs",
            "engine/src/harness.rs",
            "engine/src/report.rs",
            "engine/src/tests/certificate_paths.rs",
            "engine/src/tests/vocabularies.rs"
        ]
    );
    assert_eq!(
        constant,
        ["engine/src/harness.rs", "engine/src/trust/signer.rs"]
    );
}
