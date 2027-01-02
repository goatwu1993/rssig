//! LIMIT-T044: what a search needs of a whole CRL (its SHA-256, its header,
//! what the entries it holds for a certificate say) is read once for a
//! verification, and is what a fresh reading gives.
use crate::VerifyOptions;
use crate::format::Format;
use crate::result::CertificatePath;
use crate::trust::counts;
use crate::trust::loaded_crl::*;
use crate::trust::revocation::tests::{REVOKING, at, crl_header, crl_name, edited, reason};
use crate::trust::revocation::{CRL_ENTRIES, CRL_ENTRIES_OMITTED, CrlPlace, reported};
use crate::trust::rssig_path::tests::forge;
use crate::trust::*;
use crate::verify::verify_inner_budget;
use crate::x509_model::Extension;
use crate::x509_model::{CertificateList, TbsCertList};
use ::der::asn1::{BitString, ObjectIdentifier, OctetString};
use x509_cert::serial_number::SerialNumber;

const AT: u64 = 1_800_000_000;
const ROOT: &[u8] = include_bytes!("../../../../../tests/fixtures/root.der");
/// How often a [`listing`] lists its certificate.
const TIMES: usize = 1_000;
/// The most entries whose serial one lookup reads to find a serial listed
/// [`TIMES`] times: a binary search's, and the entry it ends at.
const TO_FIND: usize = 11 + 1;

pub(in crate::trust) fn store(root: &[u8], crls: &[&[u8]]) -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(root).unwrap();
    for crl in crls {
        store.add_crl(crl).unwrap();
    }
    store
}

/// What `pe` verifies to with revocation on, under `budget`.
fn verified(
    pe: &[u8],
    store: &TrustStore,
    budget: &Budget,
) -> Result<crate::result::Verification, VerificationError> {
    verify_inner_budget(pe, &VerifyOptions::trusted(store, AT), Format::Pe, budget).map_err(
        |error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms),
    )
}

pub(in crate::trust) fn extension(oid: &str, value: &[u8]) -> Extension {
    Extension {
        extn_id: ObjectIdentifier::new_unwrap(oid).into(),
        critical: false,
        extn_value: OctetString::new(value).unwrap(),
    }
}

/// A CRL of the CA `issuer`, signed by its key `key`, that lists `serial`
/// [`TIMES`] times, each entry dated 60 seconds before [`AT`] with
/// reasonCode `code`.
fn listing(issuer: &str, key: u8, serial: &SerialNumber, code: u8) -> Vec<u8> {
    use p256::ecdsa::{Signature, signature::Signer};
    let algorithm = crate::x509_model::AlgorithmIdentifier {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2").into(),
        parameters: None,
    };
    let entry = RevokedCert {
        serial_number: crate::x509_model::tests::listed(serial.clone()),
        revocation_date: at(AT - 60),
        crl_entry_extensions: Some(vec![reason(code)]),
    };
    let tbs = TbsCertList {
        version: x509_cert::Version::V2,
        signature: algorithm.clone(),
        issuer: crate::x509_model::Name::from_der(&forge::name(issuer)).unwrap(),
        this_update: at(AT - 50),
        next_update: Some(at(AT + 1000)),
        revoked_certificates: Some(vec![entry; TIMES]),
        crl_extensions: Some(vec![extension("2.5.29.20", &[2, 1, 1])]),
    };
    let signature: Signature = forge::key(key).sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// One path search for `leaf` under `budget`, signed at `signed_at`.
pub(in crate::trust) fn searched(
    store: &TrustStore,
    leaf: &DecodedCertificate,
    certificates: &[DecodedCertificate],
    signed_at: Option<u64>,
    budget: &Budget,
) -> Result<CertificatePath, VerificationError> {
    let request = ChainRequest {
        leaf,
        certificates,
        eku: CODE_SIGNING,
        signing_time: signed_at.map(|seconds| SigningTime {
            seconds,
            fraction: None,
        }),
        now: AT,
        revocation: true,
        critical_tsa_eku: false,
        absent_eku: AbsentEku::Rejected,
    };
    store
        .verify(request, budget)
        .map(|trusted| trusted.path)
        .map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
        })
}

/// Everything the accepted path `path` gives: its certificates as their
/// reports, what it was judged for and at, how revocation was decided, and
/// what its warnings are made of.
pub(in crate::trust) fn path_json(path: &CertificatePath) -> serde_json::Value {
    let chain: Vec<_> = path
        .certificates()
        .iter()
        .map(crate::x509::Certificate::report)
        .collect();
    serde_json::json!({
        "validation_time": path.validation_time(),
        "time_from": path.time_from(),
        "lifetime_signing": path.lifetime_signing(),
        "required_eku": path.required_eku(),
        "chain": chain,
        "revocation": {
            "status": path.revocation().status,
            "method": path.revocation().method,
            "decided_without_next_update": format!("{:?}", path.decided_without_next_update),
            "revoked_after_signing": format!("{:?}", path.revoked_after_signing),
        },
    })
}

/// Both searches of a file, its signer's and its TSA's, and the result's
/// own list name one CRL by its SHA-256: hashed once and not decoded
/// again, where each search hashed it and the list decoded and hashed it
/// too. One result relies on a CRL without nextUpdate
/// (`decided_without_next_update`), the other on listings dated after the
/// signing time (`revoked_after_signing`).
#[test]
fn a_crl_two_searches_and_the_result_name_is_hashed_once() {
    for (pe, crl, without, after) in [
        (
            &include_bytes!("../../../../../tests/fixtures/good-countersignature.exe")[..],
            &include_bytes!("../../../../../tests/fixtures/crl-root-no-next-update.crl")[..],
            2,
            0,
        ),
        (
            include_bytes!("../../../../../tests/fixtures/time-expired-timestamped.exe"),
            include_bytes!(
                "../../../../../tests/fixtures/time-root-revoked-leaf-twice-superseded-and-cessation-after.crl"
            ),
            0,
            1,
        ),
    ] {
        let store = store(ROOT, &[crl]);
        let budget = Budget::default();
        counts::whole_crl_work();
        let bundle = verified(pe, &store, &budget).unwrap();
        assert_eq!(counts::whole_crl_work(), (1, 0));
        assert_eq!(budget.tally.searches.get(), 2);
        let sha256 = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(crl));
        assert_eq!(bundle.crls.len(), 1);
        assert_eq!(bundle.crls[0].sha256(), sha256);
        let signature = bundle.signatures[0].result().unwrap();
        let named: Vec<_> = [
            signature.path(),
            signature.timestamp().and_then(|timestamp| timestamp.path()),
        ]
        .into_iter()
        .map(Option::unwrap)
        .collect();
        let without_next_update: Vec<_> = named
            .iter()
            .flat_map(|path| &path.decided_without_next_update)
            .map(|decided| &decided.crl_sha256)
            .collect();
        let after_signing: Vec<_> = named
            .iter()
            .flat_map(|path| &path.revoked_after_signing)
            .map(|listed| &listed.crl_sha256)
            .collect();
        assert_eq!(without_next_update, vec![&sha256; without]);
        assert_eq!(after_signing, vec![&sha256; after]);
    }
}

/// Every search that fails for one CRL reports it: hashed once for them
/// all and never decoded again, where each decoded and hashed it, and
/// one report of it made, which holds the digests of its large values.
#[test]
fn a_crl_failed_searches_name_is_hashed_once_and_not_decoded_again() {
    let crl = include_bytes!("../../../../../tests/fixtures/forged.crl");
    let store = store(ROOT, &[crl]);
    let budget = Budget::default();
    counts::whole_crl_work();
    counts::CRL_FAILURE_REPORTS.with(core::cell::Cell::take);
    for search in 0..3 {
        let error = verified(
            include_bytes!("../../../../../tests/fixtures/good-pe64.exe"),
            &store,
            &budget,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
        assert!(error.details()["crl"]["sha256"].is_string());
        assert_eq!(counts::whole_crl_work(), (usize::from(search == 0), 0));
        let made = counts::CRL_FAILURE_REPORTS.with(core::cell::Cell::take);
        assert_eq!(made, usize::from(search == 0));
    }
    assert_eq!(budget.tally.searches.get(), 3);
}

/// What a failure names of a CRL by its digest, a large value of an entry
/// that revokes the certificate among it, is hashed for the first failure
/// of a verification alone, and every one holds what a fresh reading
/// gives.
/// CRL-098: every failure holds the same digests.
#[test]
fn a_failures_large_crl_values_are_hashed_once_for_all_searches() {
    let hashed = || crate::report::FAILURE_VALUES_HASHED.with(core::cell::Cell::take);
    let pe = include_bytes!("../../../../../tests/fixtures/good-pe64.exe");
    let store = store(ROOT, &[&fixture("crl-root-past-report-bounds-revoked.crl")]);
    let json = |budget: &Budget| {
        let error = verified(pe, &store, budget).unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(error.details()[CRL_ENTRIES][0]["extensions"][2]["value_sha256"].is_string());
        serde_json::to_string(&error).unwrap()
    };
    let fresh = json(&Budget::default());
    let budget = Budget::default();
    hashed();
    for search in 0..3 {
        assert_eq!(json(&budget), fresh);
        // The issuer and one value of the entry's.
        assert_eq!(hashed(), if search == 0 { 2 } else { 0 }, "{search}");
    }
    // The entries kept are those of one certificate: another's are its own.
    let crls = [LoadedCrl::load(&fixture("crl-root-two-signers-listed-16-times.crl")).unwrap()];
    hashed();
    for (serial, more) in [(2, 48), (3, 48), (2, 0), (3, 0)] {
        let place = crls[0].place_of(&[serial]).unwrap();
        let error = VerificationError::new(ErrorCode::CertificateRevoked, Stage::Revocation, "x");
        let error = reported(&error, naming(Some(place)), &crls);
        for entry in error.details()[CRL_ENTRIES].as_array().unwrap() {
            assert_eq!(entry["serial_number"], crate::domain::hex(&[serial]));
        }
        assert_eq!(hashed(), more, "{serial}");
    }
}

pub(in crate::trust) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(alloc::format!(
        "{}/../tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The object made from a CRL's loaded form is the one its bytes decode
/// to, for every committed CRL that loads: among them ones without
/// nextUpdate, which the CRL reader judges through a copy with another
/// (`rssig_crl::read`). One it cannot judge is in
/// `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged`.
/// CRL-065: an object holds what its CRL's bytes decode to.
#[test]
fn a_loaded_crl_reports_what_its_bytes_decode_to() {
    let (mut loaded, mut without) = (0, 0);
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
    for entry in std::fs::read_dir(fixtures).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !name.ends_with(".crl") {
            continue;
        }
        let bytes = fixture(&name);
        let Ok(crl) = LoadedCrl::load(&bytes) else {
            continue;
        };
        let json = |object: crate::x509::Crl| {
            assert_eq!(object.der(), bytes, "{name}");
            serde_json::to_string(&crl_header(&object)).unwrap()
        };
        let decoded = json(crate::x509::Crl::from_der(&bytes).unwrap());
        assert_eq!(json(crl.object(bytes.as_slice().into())), decoded, "{name}");
        assert_eq!(
            json(crl.object(bytes.as_slice().into())),
            decoded,
            "{name}, again"
        );
        loaded += 1;
        without += usize::from(crl.tbs.next_update.is_none());
    }
    assert!(loaded > 100 && without > 5, "{loaded} {without}");
}

/// The failure a search reports is the same JSON whether it is the
/// verification's first, a later one that meets what the first kept of
/// the CRL, or alone, and names the CRL as decoding its bytes does: for
/// each code, each `reason` and each place under which a failure reports
/// a CRL.
#[test]
fn a_failure_reports_a_crl_alike_in_a_first_and_a_later_search() {
    let json = |error: &VerificationError| serde_json::to_string(error).unwrap();
    let direct = ("good-pe64.exe", "root.der");
    let unknown = ("good-intermediate.exe", "root.der");
    let listed = ("crl-leaf-crl-dp.exe", "path-root.der");
    let no_crl_sign = ("good-path-basic.exe", "crl-root-no-crl-sign.der");
    for ((pe, root), crls, code, reason) in [
        (direct, &["revoked.crl"][..], "certificate_revoked", None),
        (
            direct,
            &["crl-root-no-next-update-revoked.crl"],
            "certificate_revoked",
            None,
        ),
        (direct, &["expired.crl"], "crl_expired", None),
        (
            direct,
            &["bad-crl-not-yet-valid.crl"],
            "crl_not_yet_valid",
            None,
        ),
        (direct, &["forged.crl"], "invalid_crl_signature", None),
        (
            direct,
            &["crl-root-delta.crl"],
            "invalid_crl",
            Some("delta_crl"),
        ),
        (
            direct,
            &["crl-root-indirect.crl"],
            "invalid_crl",
            Some("indirect_crl"),
        ),
        (
            direct,
            &["crl-root-idp-named-point-no-next-update.crl"],
            "invalid_crl",
            Some("distribution_point_scope"),
        ),
        (
            listed,
            &["crl-issuer-idp-role-false.crl", "path-root.crl"],
            "invalid_crl",
            Some("issuing_distribution_point"),
        ),
        (
            direct,
            &["crl-root-malformed-aki.crl"],
            "invalid_crl",
            Some("malformed_authority_key_identifier"),
        ),
        (
            direct,
            &["crl-root-critical-crl-number.crl"],
            "invalid_crl",
            Some("unknown_critical_extension"),
        ),
        (
            direct,
            &["crl-root-repeated-aki.crl"],
            "invalid_crl",
            Some("unsupported_or_malformed"),
        ),
        (
            direct,
            &["crl-root-unsupported-signature-algorithm.crl"],
            "invalid_crl",
            Some("unsupported_signature_algorithm"),
        ),
        (
            no_crl_sign,
            &["path-root.crl", "path-issuer.crl"],
            "invalid_key_usage",
            None,
        ),
        // Beside a certificate without a CRL, the failure is
        // `unusable_crl` in the unknown status.
        (unknown, &["crl-root-aki-expired.crl"], "crl_expired", None),
        (
            unknown,
            &["bad-crl-not-yet-valid.crl"],
            "crl_not_yet_valid",
            None,
        ),
        (unknown, &["forged.crl"], "invalid_crl_signature", None),
        (
            unknown,
            &["crl-root-critical-crl-number.crl"],
            "invalid_crl",
            Some("unknown_critical_extension"),
        ),
    ] {
        let pe = fixture(pe);
        let crls_der: Vec<Vec<u8>> = crls.iter().map(|name| fixture(name)).collect();
        let der: Vec<&[u8]> = crls_der.iter().map(Vec::as_slice).collect();
        let store = store(&fixture(root), &der);
        let budget = Budget::default();
        let first = verified(&pe, &store, &budget).unwrap_err();
        let later = verified(&pe, &store, &budget).unwrap_err();
        let alone = verified(&pe, &store, &Budget::default()).unwrap_err();
        assert_eq!(json(&first), json(&later), "{crls:?}");
        assert_eq!(json(&first), json(&alone), "{crls:?}");
        let whole = serde_json::to_value(&first).unwrap();
        let failure = match whole["details"].get("unusable_crl") {
            Some(unusable) => {
                assert_eq!(first.code, ErrorCode::RevocationUnknown);
                unusable
            }
            None => &whole,
        };
        assert_eq!(failure["code"], code, "{crls:?}");
        let details = &failure["details"];
        assert_eq!(details.get("reason").and_then(|v| v.as_str()), reason);
        let decoded = crl_name(&crate::x509::Crl::from_der(der[0]).unwrap());
        assert_eq!(details["crl"], decoded, "{crls:?}");
        assert_eq!(
            details.get(CRL_ENTRIES).is_some(),
            code == "certificate_revoked"
        );
    }
}

/// A certificate a CRL lists many times is judged by all its entries
/// once for the verification, whatever the rule: the entries that revoke
/// it, that release it (CRL-016) and that are dated after its signing
/// time (TIME-015). The first search that reports a revocation reads the
/// first 16 again and counts the others (CRL-065); later searches read an
/// entry only to find the serial.
#[test]
fn a_serial_listed_many_times_is_judged_once_for_all_searches() {
    let root = forge::Cert::ca("R", 3, "R", 3).der();
    let leaf = DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "R", 3).der()).unwrap();
    let serial = &leaf.tbs_certificate.serial_number;
    for (code, signed_at, listed, released) in [
        (4, None, TIMES, false),
        (4, Some(AT - 61), 0, false),
        (4, Some(AT - 60), TIMES, false),
        (1, Some(AT - 61), TIMES, false),
        (8, None, 0, true),
    ] {
        let store = store(&root, &[&listing("R", 3, serial, code)]);
        let budget = Budget::default();
        counts::crl_entry_work();
        for search in 0..3 {
            let result = searched(&store, &leaf, &[], signed_at, &budget);
            let read = counts::crl_entry_work().1;
            match result {
                Ok(report) => {
                    assert_eq!(listed, 0, "{code} {signed_at:?}");
                    let dated = report.revoked_after_signing.len();
                    assert_eq!(dated, usize::from(!released));
                }
                Err(error) => {
                    assert_eq!(error.code, ErrorCode::CertificateRevoked);
                    let entries = error.details()[CRL_ENTRIES].as_array().unwrap();
                    assert_eq!(entries.len(), listed.min(16), "{code} {signed_at:?}");
                    assert_eq!(error.details()[CRL_ENTRIES_OMITTED], listed - 16);
                }
            }
            // All of them, and the first again: what releases and what is
            // read by date are read apart, each up to the first entry
            // that settles it, and here one of the two stops at once.
            // Then those an error lists, the one after them, and a search
            // by halves for the last.
            let once = if search == 0 {
                TIMES + 1 + 17 + TO_FIND
            } else {
                0
            };
            assert!(
                read <= once + 6 * TO_FIND,
                "{code} {signed_at:?}: search {search} read {read} entries"
            );
        }
    }
}

/// However many paths a search offers through one issuer key, the entries
/// that revoke the signer are listed once, for the error returned, where
/// each path listed them.
#[test]
fn a_revocation_on_several_paths_lists_the_entries_once() {
    let root = forge::Cert::ca("R", 3, "R", 3).der();
    let leaf = DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "X", 2).der()).unwrap();
    // Certificates of the signer's one issuer key: a path through each.
    let certificates: Vec<DecodedCertificate> = (1..=4)
        .map(|serial| {
            let mut ca = forge::Cert::ca("X", 2, "R", 3);
            ca.serial = forge::tlv(2, &[1, serial]);
            DecodedCertificate::decode(&ca.der()).unwrap()
        })
        .collect();
    let crl = listing("X", 2, &leaf.tbs_certificate.serial_number, 4);
    let store = store(&root, &[&crl]);
    counts::crl_entry_work();
    let error = searched(&store, &leaf, &certificates, None, &Budget::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::CertificateRevoked);
    assert_eq!(error.details()[CRL_ENTRIES].as_array().unwrap().len(), 16);
    assert_eq!(error.details()[CRL_ENTRIES_OMITTED], TIMES - 16);
    let read = counts::crl_entry_work().1;
    // Judged once, listed once (the first 16 and the one after them), and
    // found by each of four paths up to six times.
    let once = TIMES + 1 + 17 + TO_FIND;
    assert!(read <= once + 4 * 6 * TO_FIND, "{read} entries read");
    // More than one path found it: one alone reads no more than this.
    assert!(read > once + 6 * TO_FIND, "{read} entries read");
}

/// The OID of 39 octets, the most a failure writes in full, that is written
/// longest: each arc past the first two an octet of three digits.
fn long_oid(last: u8) -> ObjectIdentifier {
    let mut octets = [0x7f; 39];
    (octets[0], octets[38]) = (0x77, last);
    ObjectIdentifier::from_bytes(&octets).unwrap()
}

/// An extension of each of `lengths`, under OIDs that differ.
fn padding(lengths: &[usize]) -> Vec<Extension> {
    lengths
        .iter()
        .zip((0..=0x7f).rev())
        .map(|(&len, last)| Extension {
            extn_id: long_oid(last).into(),
            critical: false,
            extn_value: OctetString::new(vec![0x5a; len]).unwrap(),
        })
        .collect()
}

/// The DER of a name of `count` RDNs of one attribute each.
fn name_of(oid: &[u8], tag: u8, value: &[u8], count: usize) -> Vec<u8> {
    let attribute = [forge::tlv(6, oid), forge::tlv(tag, value)].concat();
    let rdn = forge::tlv(0x31, &forge::tlv(0x30, &attribute));
    forge::tlv(0x30, &rdn.repeat(count))
}

/// The octets of a commonName's type.
const CN: &[u8] = &[0x55, 4, 3];

/// A CRL, not signed, whose issuer is the DER `issuer` as given, with
/// `extensions` and one entry for each of `entries`, the INTEGER of its
/// serial number and its extensions, dated as late as X.509 writes.
fn unsigned(
    issuer: &[u8],
    extensions: &[Extension],
    entries: &[(&[u8], &[Extension])],
) -> LoadedCrl {
    let der = |extensions: &[Extension]| extensions.to_vec().to_der().unwrap();
    let algorithm = forge::tlv(0x30, &long_oid(0x7f).to_der().unwrap());
    let time = forge::tlv(0x18, b"99991231235959Z");
    let entries: Vec<u8> = entries
        .iter()
        .flat_map(|(serial, extensions)| {
            forge::seq(&[forge::tlv(2, serial), time.clone(), der(extensions)])
        })
        .collect();
    let tbs = forge::seq(&[
        forge::tlv(2, &[1]),
        algorithm.clone(),
        issuer.to_vec(),
        time.clone(),
        time.clone(),
        forge::tlv(0x30, &entries),
        forge::tlv(0xa0, &der(extensions)),
    ]);
    let crl = forge::seq(&[tbs, algorithm, forge::tlv(3, &[0, 0])]);
    LoadedCrl::load(&crl).unwrap()
}

/// The first CRL of a list, and the place of the entries a revocation names.
fn naming(listed_at: Option<usize>) -> Option<CrlPlace> {
    Some(CrlPlace {
        index: 0,
        listed_at,
    })
}

/// The details of a failure that names `crl` and its entries for
/// `serial`, the CRL alike as the unusable one of an unknown status.
fn held(crl: LoadedCrl, serial: &[u8]) -> serde_json::Value {
    let place = crl.place_of(serial).unwrap();
    let crls = [crl];
    let named = |code, listed_at| {
        let error = VerificationError::new(code, Stage::Revocation, "x");
        reported(&error, naming(listed_at), &crls)
    };
    let revoked = named(ErrorCode::CertificateRevoked, Some(place));
    let unusable = named(ErrorCode::CrlExpired, None);
    assert_eq!(unusable.details()["crl"], revoked.details()["crl"]);
    assert_eq!(unusable.details().len(), 1);
    serde_json::to_value(revoked.details()).unwrap()
}

/// CRL-098: what a failure holds of a CRL is bounded whatever the CRL
/// holds, at under half the 64 KiB the command line lets a failure's
/// report take (LIMIT-007). Built at the most each part can be: 16
/// entries, each with three extensions, under the longest OIDs, serial number and dates, with each value of
/// the length that writes the most JSON; and the longest of the issuers
/// of up to 256 octets tried. Only the digits of the 17 counts of what is
/// left out and of the 48 lengths of an entry's values are not at their
/// most, and are allowed for.
#[test]
fn what_a_failure_holds_of_a_crl_is_bounded() {
    const EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1];
    /// The longest serial number of a certificate that decodes: 21 octets.
    const SERIAL: &[u8] = &[0x7f; 21];
    let size = |value: &serde_json::Value| value.to_string().len();
    let mut issuers = Vec::new();
    for oid in [CN, EMAIL, &[0x77, 0x7f, 0x7f], long_oid(0x7f).as_bytes()] {
        for tag in [0x0c, 0x13, 0x16, 0x1a, 0x1e, 0x04] {
            let longest = |names: &mut dyn Iterator<Item = Vec<u8>>| {
                names
                    .filter(|der| der.len() <= 256)
                    .max_by_key(Vec::len)
                    .filter(|der| crate::x509_model::Name::from_der(der).is_ok())
            };
            for value in [&b""[..], b"\x01", b"\"\"", &[1; 100], &[b'"'; 100]] {
                // As many attributes as fit.
                issuers.extend(longest(
                    &mut (1..=32).map(|count| name_of(oid, tag, value, count)),
                ));
            }
            // One attribute as long as fits.
            issuers.extend(longest(
                &mut (1..=250).map(|len| name_of(oid, tag, &vec![1; len], 1)),
            ));
        }
    }
    assert!(issuers.len() > 100, "{}", issuers.len());
    let issuer = issuers
        .iter()
        .max_by_key(|der| {
            let name = crate::x509_model::Name::from_der(der).unwrap();
            let report = crate::domain::DistinguishedName::parse(&name);
            serde_json::to_string(&report.display).unwrap().len()
        })
        .unwrap();
    // Longer than any value of a certificate: only the CRL's own length bounds
    // one of a CRL (CRL-076).
    const LONGEST: usize = 70_000;
    let largest = [
        (32, 39),
        (33, 39),
        (LONGEST, 39),
        (32, 40),
        (LONGEST, LONGEST),
    ]
    .into_iter()
    .map(|(entry_value, id)| {
        let mut entry = padding(&[entry_value; 4]);
        if id > 39 {
            for (extension, last) in entry.iter_mut().zip(0x70..) {
                let content = [vec![0x7f; id - 1], vec![last]].concat();
                extension.extn_id = crate::x509_model::Oid::unchecked(&content);
            }
        }
        let entries = [(SERIAL, entry.as_slice()); 17];
        held(unsigned(issuer, &padding(&[LONGEST; 9]), &entries), SERIAL)
    })
    .max_by_key(size)
    .unwrap();
    let (crl, entries) = (&largest["crl"], &largest[CRL_ENTRIES]);
    assert_eq!(entries.as_array().unwrap().len(), 16);
    assert_eq!(largest[CRL_ENTRIES_OMITTED], 1);
    let parts = [
        size(&entries[0]["extensions"][0]),
        size(&entries[0]),
        size(&crl["issuer"]),
        size(crl) - size(&crl["issuer"]),
        size(&largest),
    ];
    assert_eq!(
        parts,
        [286, 992, 961, 141, 17_038],
        "the most each part holds"
    );
    // No count or length of a CRL's parts has more digits than the
    // longest DER the decoder reads, nine: eight more than each count
    // here, and four more than each length.
    assert_eq!(u32::from(::der::Length::MAX).to_string().len(), 9);
    assert!(size(&largest) + 17 * 8 + 48 * 4 < 18 * 1024);
}

/// CRL-065: each bound on what a failure holds of a CRL is met in full
/// and cut one past it, the entries counted being the certificate's own.
#[test]
fn a_failure_cuts_a_crl_one_past_each_bound() {
    // A name of `len` octets: one attribute, whose value ends 17 before.
    let issuer = |len: usize| name_of(CN, 0x0c, &vec![b'a'; len - 17], 1);
    let digest = |octets: &[u8]| crate::domain::hex(&crate::crypto::Hash::Sha256.digest(octets));
    // Entries for serial numbers below and above the certificate's, of
    // which it and they are the first octets.
    let own: &[u8] = &[1, 0];
    let others: [&[u8]; 5] = [&[2], &[1, 0, 0], &[1], &[1, 1], &[0x7f; 20]];
    for past in [0, 1] {
        let (issuer, entry) = (issuer(256 + past), padding(&vec![32 + past; 3 + past]));
        assert_eq!(issuer.len(), 256 + past);
        let mut entries: Vec<(&[u8], &[Extension])> = vec![(own, &entry); 16 + past];
        for (at, other) in others.into_iter().enumerate() {
            entries.insert(at * 3, (other, &[]));
            entries.push((other, &[]));
        }
        let details = held(unsigned(&issuer, &padding(&[1]), &entries), own);
        let omitted = |value: &serde_json::Value, name: &str| {
            value.get(name).map(|more| more.as_u64().unwrap())
        };
        let more = (past > 0).then_some(1);
        let value = |extension: &serde_json::Value, octets: &[u8]| {
            let mut expected = serde_json::json!({
                "oid": extension["oid"], "critical": false,
            });
            if past > 0 {
                expected["value_length"] = octets.len().into();
                expected["value_sha256"] = digest(octets).into();
            } else {
                expected["value_der_hex"] = crate::domain::hex(octets).into();
            }
            assert_eq!(extension, &expected);
        };
        let listed = details[CRL_ENTRIES].as_array().unwrap();
        assert_eq!(listed.len(), 16);
        assert_eq!(omitted(&details, CRL_ENTRIES_OMITTED), more);
        for entry in listed {
            assert_eq!(entry["serial_number"], "0100");
            let extensions = entry["extensions"].as_array().unwrap();
            assert_eq!(extensions.len(), 3);
            assert_eq!(omitted(entry, "extensions_omitted"), more);
            extensions
                .iter()
                .for_each(|e| value(e, &vec![0x5a; 32 + past]));
        }
        let crl = &details["crl"];
        assert_eq!(crl.get("issuer").is_some(), past == 0);
        assert_eq!(
            omitted(crl, "issuer_length"),
            (past > 0).then_some(issuer.len() as u64)
        );
        assert_eq!(
            crl.get("issuer_sha256").cloned(),
            (past > 0).then(|| digest(&issuer).into())
        );
    }
}

/// CRL-065: the id of an entry's extension is written at 39 octets and measured
/// one past it.
#[test]
fn a_failure_cuts_a_long_extension_id_of_an_entry() {
    for octets in [39, 40] {
        let id = vec![0x2a; octets];
        let mut entry = padding(&[1]);
        entry[0].extn_id = crate::x509_model::Oid::unchecked(&id);
        let details = held(
            unsigned(&name_of(CN, 0x0c, b"a", 1), &[], &[(&[1], &entry)]),
            &[1],
        );
        let mut expected = serde_json::json!({"critical": false, "value_der_hex": "5a"});
        if octets == 39 {
            expected["oid"] = format!("1.2{}", ".42".repeat(38)).into();
        } else {
            expected["oid_length"] = 40.into();
            let sha256 = crate::crypto::Hash::Sha256.digest(&id);
            expected["oid_sha256"] = crate::domain::hex(&sha256).into();
        }
        assert_eq!(details[CRL_ENTRIES][0]["extensions"][0], expected);
    }
}

/// CRL-065: an issuer named by its length and digest is named by its
/// octets in the CRL, as a reader of the CRL finds them, where they are
/// not what the decoded name encodes to: the decoder sorts an RDN's
/// attributes, a SET OF, into DER's order.
#[test]
fn a_large_issuer_is_named_by_its_octets_in_the_crl() {
    let attribute = |last: u8| {
        let value = forge::tlv(0x0c, &[b'a'; 120]);
        forge::tlv(0x30, &[forge::tlv(6, &[0x55, 4, last]), value].concat())
    };
    let issuer = forge::tlv(
        0x30,
        &forge::tlv(0x31, &[attribute(10), attribute(3)].concat()),
    );
    assert!(issuer.len() > 256);
    let crl = unsigned(&issuer, &padding(&[1]), &[(&[1], &[])]);
    assert_ne!(crl.issuer.der(), issuer);
    let report = crl.failure_name();
    assert_eq!(report.issuer_length, Some(issuer.len() as u64));
    let digest = crate::crypto::Hash::Sha256.digest(&issuer);
    assert_eq!(report.issuer_sha256, Some(crate::domain::hex(&digest)));
}

/// CRL-065: a CRL that is over no bound is named by a failure as the
/// readers of its object give it, and one over a bound by the same digest and
/// dates; the issuer's length and digest are of its bytes in the CRL.
#[test]
fn a_failure_names_a_small_crl_as_a_result_lists_it() {
    let mut cut = Vec::new();
    for entry in
        std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures")).unwrap()
    {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let Some(crl) = name
            .ends_with(".crl")
            .then(|| LoadedCrl::load(&fixture(&name)).ok())
            .flatten()
        else {
            continue;
        };
        let full = crl_name(&crl.object(crl.bytes.as_slice().into()));
        let held = serde_json::to_value(crl.failure_name()).unwrap();
        for same in ["sha256", "this_update", "next_update"] {
            assert_eq!(held.get(same), full.get(same), "{name}");
        }
        let issuer = crate::der::tbs_issuer(&crl.bytes, 0x02, 1).unwrap();
        if held != full {
            if held.get("issuer").is_none() {
                assert_eq!(held["issuer_length"], issuer.len(), "{name}");
                let digest = crate::crypto::Hash::Sha256.digest(issuer);
                assert_eq!(held["issuer_sha256"], crate::domain::hex(&digest));
            }
            cut.push(name);
        } else {
            assert!(issuer.len() <= 256, "{name}");
        }
    }
    for name in [
        "crl-root-past-report-bounds-expired.crl",
        "crl-root-past-report-bounds-revoked.crl",
    ] {
        assert!(cut.iter().any(|cut| cut == name), "{cut:?}");
    }
}

/// The one CRL that decides, releases or is discounted is never compared
/// with itself: only another CRL's bytes can tell a copy.
#[test]
fn a_crl_is_not_compared_with_itself() {
    let root = forge::Cert::ca("R", 3, "R", 3).der();
    let leaf = DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "R", 3).der()).unwrap();
    let serial = &leaf.tbs_certificate.serial_number;
    counts::CRL_COMPARISONS.with(core::cell::Cell::take);
    for (code, signed_at) in [(4, None), (4, Some(AT - 61)), (8, None)] {
        let store = store(&root, &[&listing("R", 3, serial, code)]);
        let _ = searched(&store, &leaf, &[], signed_at, &Budget::default());
        let compared = counts::CRL_COMPARISONS.with(core::cell::Cell::take);
        assert_eq!(compared, 0, "{code} {signed_at:?}");
    }
}

/// Whether `entries`, all a CRL holds for a serial, release it, as CRL-016
/// states it.
fn scan_releases(entries: &[&RevokedCert]) -> bool {
    !entries.is_empty()
        && entries.iter().all(|entry| {
            entry
                .crl_entry_extensions
                .iter()
                .flatten()
                .any(|e| e.extn_id == REASON_CODE && e.extn_value.as_bytes() == [0x0a, 1, 8])
        })
}

/// The entries of `serial`, by a scan of the CRL's list.
fn scanned<'a>(crl: &'a CrlContent, serial: &[u8]) -> Vec<&'a RevokedCert> {
    crl.tbs
        .revoked_certificates
        .iter()
        .flatten()
        .filter(|entry| entry.serial_number.as_bytes() == serial)
        .collect()
}

/// TIME-015 and TIME-017 asked of each of `entries` in turn, all a CRL
/// issued at `issued` holds for a serial, for one signing time: the first
/// entry when every one is dated after it.
fn scan_after(entries: &[&RevokedCert], issued: u64, signed: SignedAt) -> Option<DiscountedEntry> {
    let mut first = None;
    for entry in entries {
        let values = |oid: ObjectIdentifier| -> Vec<&[u8]> {
            entry
                .crl_entry_extensions
                .iter()
                .flatten()
                .filter(|extension| extension.extn_id == oid)
                .map(|extension| extension.extn_value.as_bytes())
                .collect()
        };
        let code = match values(REASON_CODE)[..] {
            [[0x0a, 1, code]] => *code,
            _ => return None,
        };
        if !([3, 4, 5].contains(&code) || code == 0 && signed.tsa) {
            return None;
        }
        let invalid_at = match values(INVALIDITY_DATE)[..] {
            [] => None,
            [value] => Some(
                ::der::asn1::GeneralizedTime::from_der(value)
                    .ok()?
                    .to_unix_duration()
                    .as_secs(),
            ),
            _ => return None,
        };
        let revoked_at = entry.revocation_date.to_unix_duration().as_secs();
        if [Some(revoked_at), invalid_at]
            .into_iter()
            .flatten()
            .any(|date| date <= signed.at || date > issued)
        {
            return None;
        }
        first.get_or_insert(DiscountedEntry {
            revoked_at,
            reason: code,
            invalid_at,
        });
    }
    first
}

/// What a CRL keeps of the entries of a serial answers each rule as those
/// entries do, for a signer and a TSA at any time: for every list of one
/// to three entries of these shapes, each a serial's in one CRL, asked
/// twice at each time around their dates, and again beside an entry with
/// a critical extension. The rules asked of the entries one by one
/// (`scan_releases`, `scan_after`) are written apart from the ones
/// checked.
#[test]
fn what_is_kept_of_a_serials_entries_answers_every_rule_as_they_do() {
    let invalid = |seconds: u64| {
        let time = ::der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds));
        extension("2.5.29.24", &time.unwrap().to_der().unwrap())
    };
    // The CRL is issued at AT - 50.
    let shapes = [
        (AT - 60, vec![reason(4)]),
        (AT - 62, vec![reason(5)]),
        (AT - 60, vec![reason(0)]),
        (AT - 60, vec![reason(1)]),
        (AT - 60, vec![reason(8)]),
        (AT - 60, vec![]),
        (AT - 50, vec![reason(3), invalid(AT - 61)]),
        (AT - 60, vec![reason(4), invalid(AT - 49)]),
        (AT - 49, vec![reason(4)]),
        (AT - 60, vec![reason(8), reason(4)]),
        (AT - 60, vec![reason(4), invalid(AT - 60), invalid(AT - 60)]),
        (AT - 60, vec![reason(4), extension("2.5.29.24", &[5, 0])]),
        (AT - 60, vec![reason(0), extension("1.2.3.4", &[5, 0])]),
    ];
    let mut lists: Vec<Vec<usize>> = vec![Vec::new()];
    let mut from = 0;
    for _ in 0..3 {
        let longer: Vec<Vec<usize>> = lists[from..]
            .iter()
            .flat_map(|list| (0..shapes.len()).map(|shape| [&list[..], &[shape]].concat()))
            .collect();
        from = lists.len();
        lists.extend(longer);
    }
    assert_eq!(lists.len(), 1 + 13 + 13 * 13 + 13 * 13 * 13);
    // The list at each place is the serial's of that place, the empty
    // one's not listed; the CRL lists each serial's first entry, then
    // each one's second, then each one's third.
    let serial = |place: usize| SerialNumber::from(0x1000 + u32::try_from(place).unwrap());
    let entries: Vec<RevokedCert> = (0..3)
        .flat_map(|nth| {
            lists
                .iter()
                .enumerate()
                .filter_map(move |(place, list)| list.get(nth).map(|&shape| (place, shape)))
        })
        .map(|(place, shape)| RevokedCert {
            serial_number: crate::x509_model::tests::listed(serial(place)),
            revocation_date: at(shapes[shape].0),
            crl_entry_extensions: Some(shapes[shape].1.clone()).filter(|e| !e.is_empty()),
        })
        .collect();
    let mut critical = reason(1);
    critical.critical = true;
    let beside = RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(1u8)),
        revocation_date: at(AT - 60),
        crl_entry_extensions: Some(vec![critical]),
    };
    for beside in [None, Some(beside)] {
        let plain = beside.is_none();
        let crl = edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 50);
            crl.tbs_cert_list.revoked_certificates =
                Some(entries.iter().cloned().chain(beside).collect());
        });
        let (mut discounted, mut released) = (0, 0);
        // The second time, by what the first kept.
        for _ in 0..2 {
            for (place, list) in lists.iter().enumerate() {
                let serial = serial(place);
                let serial = serial.as_bytes();
                let judged: Vec<&RevokedCert> = if plain {
                    scanned(&crl, serial)
                } else {
                    Vec::new()
                };
                for at in [AT - 63, AT - 62, AT - 61, AT - 60, AT - 59, AT - 50, AT] {
                    for tsa in [false, true] {
                        let signed = SignedAt { at, tsa };
                        let kept = listed_after_signing(&crl, serial, signed);
                        assert_eq!(
                            kept,
                            scan_after(&judged, AT - 50, signed),
                            "{list:?} {signed:?}"
                        );
                        discounted += usize::from(kept.is_some());
                    }
                }
                let releases = lists_releasing(&crl, serial);
                assert_eq!(releases, scan_releases(&judged), "{list:?}");
                assert_eq!(lists_revoking(&crl, serial), !list.is_empty() && !releases);
                released += usize::from(releases);
            }
        }
        // Every rule was met; beside a critical extension none discounts
        // or releases anything.
        assert_eq!(discounted > 100, plain, "{discounted}");
        // Of the shapes, two say removeFromCRL: 2 + 4 + 8 lists, twice.
        assert_eq!(released, if plain { 28 } else { 0 });
    }
}
