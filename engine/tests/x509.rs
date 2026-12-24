//! The certificate and CRL objects of `rssig_engine::x509` (LIB-T037),
//! through the public interface alone: what `from_der` accepts, what the
//! readers give beside the report of a certificate a verification gives, and
//! how the objects compare, clone and print.
#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    CertificatePath, Include, TrustLoadErrorCode, TrustStore, Verification, VerifyOptions,
    domain::{DistinguishedName, UndecodedReason},
    inspect,
    x509::{Certificate, Crl, DecodeError},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
};

const TIME: u64 = 1_800_000_000;
const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
const ROOT_EXPLICIT_FALSE: &[u8] = include_bytes!("../../tests/fixtures/root-explicit-false.der");
const ROOT_CRL: &[u8] = include_bytes!("../../tests/fixtures/good.crl");
const INTERMEDIATE_CRL: &[u8] = include_bytes!("../../tests/fixtures/good-intermediate.crl");
const PADDED_OID_ROOT: &[u8] =
    include_bytes!("../../tests/fixtures/bad-root-extension-oid-padded.der");
const PADDED_OID_CRL: &[u8] =
    include_bytes!("../../tests/fixtures/crl-root-extension-oid-padded.crl");

fn fixtures() -> impl Iterator<Item = (std::path::PathBuf, Vec<u8>)> {
    std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures"))
        .expect("the fixture directory reads")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.is_file())
        .map(|path| {
            let bytes = std::fs::read(&path).expect("a fixture reads");
            (path, bytes)
        })
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

/// Every certificate object `verification` gives, wherever it holds one:
/// of each verified signature the signer, the certificates its SignedData
/// carries, its path, and its timestamp's signer, token certificates and
/// path; then the same of each bundle member.
fn certificate_objects(verification: &Verification, found: &mut Vec<Certificate>) {
    for signature in verification.verified() {
        found.push(signature.signer().clone());
        found.extend_from_slice(signature.certificates());
        if let Some(timestamp) = signature.timestamp() {
            found.push(timestamp.signer().clone());
            found.extend(timestamp.certificates());
        }
    }
    let mut found_paths = Vec::new();
    paths(verification, &mut found_paths);
    for path in found_paths {
        found.extend_from_slice(path.certificates());
    }
    for member in verification.bundle_members() {
        certificate_objects(member, found);
    }
}

/// Every path `verification` holds, a signer's or a TSA's: the signer's or
/// TSA's certificate first and the root's last.
fn paths<'a>(verification: &'a Verification, found: &mut Vec<&'a CertificatePath>) {
    for signature in verification.verified() {
        found.extend(signature.path());
        found.extend(signature.timestamp().and_then(|timestamp| timestamp.path()));
    }
    for member in verification.bundle_members() {
        paths(member, found);
    }
}

/// What a reader of a decoded extension must give beside `report`: the
/// field when the report has it, the reason when the report lists the
/// extension `oid` as undecoded, and nothing otherwise.
fn extension_beside_report<T: serde::Serialize>(
    read: Result<Option<T>, UndecodedReason>,
    report: &Value,
    field: &str,
    oid: &str,
) {
    let undecoded = report
        .get("undecoded_extensions")
        .and_then(Value::as_array)
        .and_then(|listed| listed.iter().find(|entry| entry["oid"] == oid));
    match read {
        Ok(Some(value)) => {
            assert_eq!(
                serde_json::to_value(value).unwrap(),
                report[field],
                "{field}"
            );
            assert!(undecoded.is_none(), "{field}");
        }
        Ok(None) => {
            assert!(report.get(field).is_none(), "{field}");
            assert!(undecoded.is_none(), "{field}");
        }
        Err(reason) => {
            assert!(report.get(field).is_none(), "{field}");
            let listed = undecoded.unwrap_or_else(|| panic!("{field} is not listed"));
            assert_eq!(listed["reason"], serde_json::to_value(reason).unwrap());
        }
    }
}

/// Each reader of `certificate` beside the member `report` has for it.
fn readers_beside_report(certificate: &Certificate, report: &Value) {
    let json = |value: &dyn erased::Json| value.json();
    assert_eq!(report["sha256"], certificate.sha256());
    assert_eq!(
        unhex(report["der_hex"].as_str().unwrap()),
        certificate.der()
    );
    assert_eq!(report["version"], certificate.version());
    assert_eq!(report["serial_number"], certificate.serial_number());
    assert_eq!(report["subject"], json(&certificate.subject()));
    assert_eq!(report["issuer"], json(&certificate.issuer()));
    assert_eq!(report["not_before"], certificate.not_before());
    assert_eq!(report["not_after"], certificate.not_after());
    assert_eq!(
        report["public_key_algorithm"],
        json(&certificate.public_key_algorithm())
    );
    assert_eq!(
        report["signature_algorithm"],
        json(&certificate.signature_algorithm())
    );
    assert_eq!(report["extensions"], json(&certificate.extensions()));
    extension_beside_report(
        certificate.basic_constraints(),
        report,
        "basic_constraints",
        "2.5.29.19",
    );
    extension_beside_report(certificate.key_usage(), report, "key_usage", "2.5.29.15");
    extension_beside_report(
        certificate.extended_key_usage(),
        report,
        "extended_key_usage",
        "2.5.29.37",
    );
    // Apart from the three decoded extensions and `undecoded_extensions`,
    // the members the report writes are those read above: a member added to
    // the report and written for this certificate fails here.
    let members: Vec<&str> = report
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .filter(|member| {
            ![
                "basic_constraints",
                "key_usage",
                "extended_key_usage",
                "undecoded_extensions",
            ]
            .contains(member)
        })
        .collect();
    assert_eq!(
        members,
        [
            "der_hex",
            "extensions",
            "issuer",
            "not_after",
            "not_before",
            "public_key_algorithm",
            "serial_number",
            "sha256",
            "signature_algorithm",
            "subject",
            "version",
        ]
    );
}

mod erased {
    /// A reader's value as the JSON a report writes for it.
    pub trait Json {
        fn json(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Json for T {
        fn json(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap()
        }
    }
}

/// A store of the test root, its CRL and the intermediate's CRL, which
/// `good-pe64.exe` verifies against with revocation.
fn store() -> TrustStore {
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    store.add_crl(ROOT_CRL).unwrap();
    store.add_crl(INTERMEDIATE_CRL).unwrap();
    store
}

/// A certificate a verification gives, decoded again from its `der`, is
/// the same object, whose report is the given one's and whose readers give
/// that report's members: the signer, the certificates a file carries, a
/// path with its root, and a timestamp's, of several formats.
#[test]
fn a_certificate_object_reads_as_the_report_a_verification_gives() {
    let store = store();
    let trusted = VerifyOptions::trusted(&store, TIME);
    let integrity = VerifyOptions::integrity_only(TIME);
    let results = [
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &trusted,
        ),
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/tsa-good.exe"),
            &integrity,
        ),
        rssig_engine::verify(include_bytes!("../../tests/fixtures/good.msix"), &integrity),
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/good-rdp-remote-auth.rdp"),
            &integrity,
        ),
    ];
    let mut distinct = HashSet::new();
    let mut paths_to_root = 0;
    for result in results {
        let result = result.unwrap();
        let mut found = Vec::new();
        paths(&result, &mut found);
        paths_to_root += found
            .iter()
            .filter(|path| path.anchor().is_some_and(|last| last.der() == ROOT))
            .count();
        let mut given = Vec::new();
        certificate_objects(&result, &mut given);
        assert!(!given.is_empty());
        for given in given {
            let report = serde_json::to_value(inspect::certificate(&given)).unwrap();
            let der = unhex(report["der_hex"].as_str().unwrap());
            assert_eq!(der, given.der());
            let certificate = Certificate::from_der(&der).unwrap();
            assert_eq!(certificate, given);
            assert_eq!(
                serde_json::to_value(inspect::certificate(&certificate)).unwrap(),
                report
            );
            readers_beside_report(&certificate, &report);
            readers_beside_report(&given, &report);
            assert_eq!(certificate.sha256(), sha256(&der));
            assert_eq!(given.sha256(), sha256(&der));
            distinct.insert(certificate);
        }
    }
    // The trusted run's path ends in the configured root, whose report is
    // among those read above.
    assert!(paths_to_root > 0, "no path reported its root");
    assert!(distinct.len() >= 4, "only {} certificates", distinct.len());
}

/// A CRL object decoded from a CRL's bytes gives what the object a result
/// lists of the same CRL gives (CRL-065), reader by reader, and an answer
/// asked for the CRLs lists each by that digest and as that PEM.
#[test]
fn a_crl_object_reads_as_a_result_lists_it() {
    let store = store();
    let result = rssig_engine::verify(
        include_bytes!("../../tests/fixtures/good-pe64.exe"),
        &VerifyOptions::trusted(&store, TIME),
    )
    .unwrap();
    let listed = result.crls();
    assert_eq!(listed.len(), 2);
    let answer = serde_json::to_value(result.answer(Include::none().crls(true))).unwrap();
    let printed = answer["crls"]
        .as_array()
        .expect("the answer lists its CRLs");
    assert_eq!(printed.len(), 2);
    let read = |crl: &Crl| {
        json!({
            "sha256": crl.sha256(),
            "issuer": crl.issuer(),
            "this_update": crl.this_update(),
            "next_update": crl.next_update(),
            "signature_algorithm": crl.signature_algorithm(),
            "extensions": crl.extensions(),
        })
    };
    let mut with_next_update = 0;
    let held = [ROOT_CRL, INTERMEDIATE_CRL].into_iter();
    for ((der, entry), printed) in held.zip(listed).zip(printed) {
        let crl = Crl::from_der(der).unwrap();
        assert_eq!(crl.der(), der);
        assert_eq!(crl.sha256(), sha256(der));
        assert_eq!(entry.der(), der);
        assert_eq!(crl, *entry);
        assert_eq!(read(&crl), read(entry));
        assert_eq!(
            *printed,
            json!({ "sha256": crl.sha256(), "pem": crl.to_pem() })
        );
        with_next_update += usize::from(crl.next_update().is_some());
    }
    assert!(with_next_update > 0);
    // A CRL without nextUpdate reads `None`, as its entry leaves the member out.
    let without = Crl::from_der(include_bytes!(
        "../../tests/fixtures/crl-root-no-next-update.crl"
    ))
    .unwrap();
    assert_eq!(without.next_update(), None);
    assert!(without.this_update() > 0);
}

/// `from_der` decodes what trust loading decodes, and nothing else: over
/// every committed `.der` file a certificate object is made exactly where
/// `add_roots` does not report the encoding (a root it decodes and cannot
/// use as an anchor is `UnsupportedAnchor`), and over every `.crl` file
/// that is DER a CRL object exactly where `add_crl` loads it.
#[test]
fn from_der_accepts_what_trust_loading_decodes() {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (path, bytes) in fixtures() {
        let name = path.display();
        // Trust loading reads input that starts with a PEM marker, after
        // whitespace, as PEM; an object is made from DER alone.
        let pem = bytes.trim_ascii_start().starts_with(b"-----BEGIN");
        match path.extension().and_then(|e| e.to_str()) {
            Some("der") if !pem => {
                let loaded = TrustStore::default().add_roots(&bytes);
                let decodes = match &loaded {
                    Ok(()) => true,
                    Err(error) => error.code() == TrustLoadErrorCode::UnsupportedAnchor,
                };
                let object = Certificate::from_der(&bytes);
                assert_eq!(object.is_ok(), decodes, "{name}");
                if let Ok(object) = object {
                    assert_eq!(object.der(), bytes, "{name}");
                    // Every reader runs on whatever decodes.
                    let report = serde_json::to_value(inspect::certificate(&object)).unwrap();
                    readers_beside_report(&object, &report);
                }
                *counts
                    .entry(match (decodes, loaded.is_ok()) {
                        (true, true) => "roots loaded",
                        (true, false) => "certificates that are no anchor",
                        _ => "certificates refused",
                    })
                    .or_default() += 1;
            }
            Some("crl") if !pem => {
                let loaded = TrustStore::default().add_crl(&bytes).is_ok();
                let object = Crl::from_der(&bytes);
                assert_eq!(object.is_ok(), loaded, "{name}");
                if let Ok(object) = object {
                    assert_eq!(object.der(), bytes, "{name}");
                    assert_eq!(object.sha256(), sha256(&bytes), "{name}");
                    let _ = (object.issuer(), object.extensions(), object.to_pem());
                }
                *counts
                    .entry(if loaded {
                        "CRLs loaded"
                    } else {
                        "CRLs refused"
                    })
                    .or_default() += 1;
            }
            _ => {}
        }
    }
    // Each outcome is met, so the comparison is of both answers.
    for (outcome, least) in [
        ("roots loaded", 50),
        ("certificates that are no anchor", 1),
        ("certificates refused", 5),
        ("CRLs loaded", 100),
        ("CRLs refused", 5),
    ] {
        let met = counts.get(outcome).copied().unwrap_or(0);
        assert!(met >= least, "{outcome}: {met}");
    }
}

/// `{}` names the failure, `source()` walks its causes, and `{:#}` is
/// exactly `{}` followed by each cause once.
fn assert_causes_once(error: &DecodeError, summary: &str) {
    assert_eq!(error.to_string(), summary);
    let mut walked = error.to_string();
    let mut cause = error.source();
    assert!(cause.is_some(), "the decoder's cause is kept");
    while let Some(next) = cause {
        walked.push_str(&format!(": {next}"));
        cause = next.source();
    }
    assert_eq!(walked, format!("{error:#}"));
}

/// DER that does not decode is no object: nothing, a file cut short at any
/// octet, an octet after the end, PEM text, the other kind of object, and a
/// certificate or CRL with an OID that is no DER OID (PATH-033).
#[test]
fn from_der_fails_closed() {
    let certificate = |der: &[u8]| {
        let error = Certificate::from_der(der).expect_err("no certificate");
        assert_causes_once(&error, "invalid certificate encoding");
    };
    let crl = |der: &[u8]| {
        let error = Crl::from_der(der).expect_err("no CRL");
        assert_causes_once(&error, "invalid CRL encoding");
    };
    certificate(b"");
    crl(b"");
    for end in 0..ROOT.len() {
        certificate(&ROOT[..end]);
    }
    for end in 0..ROOT_CRL.len() {
        crl(&ROOT_CRL[..end]);
    }
    for extra in [0x00, 0x30, b'\n'] {
        certificate(&[ROOT, &[extra]].concat());
        crl(&[ROOT_CRL, &[extra]].concat());
    }
    certificate(Certificate::from_der(ROOT).unwrap().to_pem().as_bytes());
    crl(Crl::from_der(ROOT_CRL).unwrap().to_pem().as_bytes());
    certificate(ROOT_CRL);
    crl(ROOT);
    certificate(PADDED_OID_ROOT);
    crl(PADDED_OID_CRL);
}

/// Two encodings of one certificate are two objects: `root-explicit-false.der`
/// writes out a `critical FALSE` that `root.der` leaves out, so they decode
/// to the same fields and differ in their bytes (PATH-031). A clone is the
/// same object and shares its bytes.
#[test]
fn objects_compare_and_hash_by_their_der() {
    let root = Certificate::from_der(ROOT).unwrap();
    let written_out = Certificate::from_der(ROOT_EXPLICIT_FALSE).unwrap();
    let fields = |certificate: &Certificate| {
        let mut report = serde_json::to_value(inspect::certificate(certificate)).unwrap();
        let members = report.as_object_mut().unwrap();
        members.remove("sha256").unwrap();
        members.remove("der_hex").unwrap();
        report
    };
    assert_eq!(fields(&root), fields(&written_out));
    assert_ne!(root.der(), written_out.der());
    assert_ne!(root, written_out);
    assert_ne!(root.sha256(), written_out.sha256());

    let again = Certificate::from_der(ROOT).unwrap();
    let clone = root.clone();
    assert_eq!(root, again);
    assert_eq!(root, clone);
    assert!(std::ptr::eq(root.der(), clone.der()));
    assert!(!std::ptr::eq(root.der(), again.der()));
    let set: HashSet<Certificate> = [root.clone(), again, clone, written_out].into();
    assert_eq!(set.len(), 2);

    let crl = Crl::from_der(ROOT_CRL).unwrap();
    let other = Crl::from_der(INTERMEDIATE_CRL).unwrap();
    let clone = crl.clone();
    assert_eq!(crl, clone);
    assert_ne!(crl, other);
    assert!(std::ptr::eq(crl.der(), clone.der()));
    let set: HashSet<Crl> = [crl.clone(), clone, Crl::from_der(ROOT_CRL).unwrap(), other].into();
    assert_eq!(set.len(), 2);

    // `Debug` names an object by its digest and prints no other field.
    assert_eq!(
        format!("{root:?}"),
        format!("Certificate {{ sha256: {:?}, .. }}", sha256(ROOT))
    );
    assert_eq!(
        format!("{crl:?}"),
        format!("Crl {{ sha256: {:?}, .. }}", sha256(ROOT_CRL))
    );
}

/// `to_pem` writes the block trust loading reads back to the same bytes:
/// the label's markers, the base64 in lines of 64 characters, and a line
/// feed after every line.
#[test]
fn pem_is_what_trust_loading_reads_back() {
    fn well_formed(pem: &str, label: &str, der: &[u8]) {
        let lines: Vec<&str> = pem.split('\n').collect();
        assert_eq!(
            lines.first(),
            Some(&format!("-----BEGIN {label}-----").as_str())
        );
        assert_eq!(lines.last(), Some(&""), "a line feed ends the block");
        assert_eq!(
            lines[lines.len() - 2],
            format!("-----END {label}-----").as_str()
        );
        let body = &lines[1..lines.len() - 2];
        let (last, full) = body.split_last().expect("a body");
        assert!(full.iter().all(|line| line.len() == 64), "{pem}");
        assert!((1..=64).contains(&last.len()), "{pem}");
        // Four characters for every three octets, padded.
        let characters: usize = body.iter().map(|line| line.len()).sum();
        assert_eq!(characters, der.len().div_ceil(3) * 4);
        assert!(pem.is_ascii() && !pem.contains('\r'));
    }
    let root = Certificate::from_der(ROOT).unwrap();
    let crl = Crl::from_der(ROOT_CRL).unwrap();
    well_formed(&root.to_pem(), "CERTIFICATE", ROOT);
    well_formed(&crl.to_pem(), "X509 CRL", ROOT_CRL);

    // A store that holds the DER takes the PEM as a repeat of it, and a
    // store given the PEM alone then takes the DER as one.
    let mut store = TrustStore::default();
    store.add_roots(ROOT).unwrap();
    store.add_crl(ROOT_CRL).unwrap();
    store.add_roots(root.to_pem().as_bytes()).unwrap();
    store.add_crl(crl.to_pem().as_bytes()).unwrap();
    assert_eq!((store.root_count(), store.crl_count()), (1, 1));
    let mut store = TrustStore::default();
    store.add_roots(root.to_pem().as_bytes()).unwrap();
    store.add_crl(crl.to_pem().as_bytes()).unwrap();
    store.add_roots(ROOT).unwrap();
    store.add_crl(ROOT_CRL).unwrap();
    assert_eq!((store.root_count(), store.crl_count()), (1, 1));
    // The other label is not read as this kind.
    assert!(
        TrustStore::default()
            .add_roots(crl.to_pem().as_bytes())
            .is_err()
    );
}

/// The objects cross threads and are shared between them, and the error is
/// one a caller can box and send.
#[test]
fn the_objects_are_send_and_sync() {
    fn object<T: Send + Sync + Clone + Eq + std::hash::Hash + std::fmt::Debug + 'static>() {}
    fn error<T: Send + Sync + Error + 'static>() {}
    object::<Certificate>();
    object::<Crl>();
    error::<DecodeError>();
    let root = Certificate::from_der(ROOT).unwrap();
    let shared = root.clone();
    let subject = std::thread::spawn(move || shared.subject().display)
        .join()
        .unwrap();
    assert_eq!(subject, root.subject().display);
}

// The checks of decoded fields that `verify` cases make, or made, of a
// certificate or a CRL the command is given as a file
// (`tests/decoded-field-homes.tsv` names the cases, and
// `tests/moved-assertions.tsv` those whose check left them): read here from
// the same file through the objects.

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Asserts that the attribute has each member of `expected` with its value
/// and none of `absent`.
fn attribute_holds(
    name: &DistinguishedName,
    (rdn, of): (usize, usize),
    expected: Value,
    absent: &[&str],
) {
    // A case's list is compared whole, so it says how many RDNs the name
    // has and how many attributes the RDN has.
    assert_eq!(name.rdns.len(), of, "{name:?}");
    assert_eq!(name.rdns[rdn].len(), 1);
    let read = serde_json::to_value(&name.rdns[rdn][0]).unwrap();
    for (member, value) in expected.as_object().unwrap() {
        assert_eq!(&read[member], value, "rdn {rdn}, `{member}`: {read}");
    }
    for member in absent {
        assert!(read.get(member).is_none(), "rdn {rdn}, `{member}`: {read}");
    }
}

const UNIVERSAL_ROOT_NAME: &str = "0000007200000073000000730000006900000067000000200000007400000065000000730000007400000020000000720000006f0000006f00000074";

#[test]
fn a_crl_issuer_keeps_the_string_type_and_the_value_of_each_attribute() {
    let issuer = |name: &str| Crl::from_der(&fixture(name)).unwrap().issuer();
    attribute_holds(
        &issuer("crl-root-issuer-bmp.crl"),
        (0, 1),
        json!({"oid": "2.5.4.3", "asn1_tag": "bmp_string", "value": "rssig test root"}),
        &[],
    );
    // A TeletexString has no text the report gives: its octets alone.
    attribute_holds(
        &issuer("crl-root-issuer-teletex.crl"),
        (0, 1),
        json!({"oid": "2.5.4.3", "asn1_tag": "teletex_string",
            "raw_value_hex": "5253534947205465737420526f6f74"}),
        &["value"],
    );
    attribute_holds(
        &issuer("crl-root-issuer-visible.crl"),
        (0, 1),
        json!({"oid": "2.5.4.3", "asn1_tag": "visible_string", "value": "rssig  Test Root"}),
        &[],
    );
    attribute_holds(
        &issuer("crl-root-issuer-universal.crl"),
        (0, 1),
        json!({"oid": "2.5.4.3", "asn1_tag": "universal_string", "value": "rssig test root",
            "raw_value_hex": UNIVERSAL_ROOT_NAME}),
        &[],
    );
    attribute_holds(
        &issuer("crl-root-issuer-universal-no-next-update.crl"),
        (0, 1),
        json!({"oid": "2.5.4.3", "asn1_tag": "universal_string", "value": "rssig test root"}),
        &[],
    );
    // serialNumber has no short name, so the attribute is given by OID alone.
    let unrelated = issuer("crl-unrelated-issuer-serial-number.crl");
    attribute_holds(
        &unrelated,
        (0, 2),
        json!({"oid": "2.5.4.3", "name": "CN", "value": "unrelated test root"}),
        &[],
    );
    attribute_holds(
        &unrelated,
        (1, 2),
        json!({"oid": "2.5.4.5", "value": "7", "asn1_tag": "printable_string",
            "raw_value_hex": "37"}),
        &["name"],
    );
}

#[test]
fn a_root_keeps_the_string_type_and_the_value_of_its_names() {
    let root = Certificate::from_der(&fixture("universal-names-root.der")).unwrap();
    for name in [root.subject(), root.issuer()] {
        attribute_holds(
            &name,
            (0, 1),
            json!({"oid": "2.5.4.3", "asn1_tag": "universal_string", "value": "rssig test root",
                "raw_value_hex": UNIVERSAL_ROOT_NAME}),
            &[],
        );
    }
}

#[test]
fn a_root_gives_its_version_and_says_that_it_has_no_key_usage() {
    let version_1 = Certificate::from_der(&fixture("root-v1.der")).unwrap();
    assert_eq!(version_1.version(), 1);
    let no_key_usage = Certificate::from_der(&fixture("crl-root-no-key-usage.der")).unwrap();
    assert_eq!(
        no_key_usage
            .key_usage()
            .unwrap()
            .map(|usage| usage.critical),
        None
    );
}

#[test]
fn a_crl_gives_its_signature_algorithm_and_each_extension_whole() {
    let ecdsa_sha256 = json!({"oid": "1.2.840.10045.4.3.2", "name": "ecdsa_sha256"});
    let algorithm = |crl: &Crl| serde_json::to_value(crl.signature_algorithm()).unwrap();
    assert_eq!(algorithm(&Crl::from_der(ROOT_CRL).unwrap()), ecdsa_sha256);
    // The two CRLs whose values a failure's report cuts (CRL-065): the object
    // gives each extension whole, the value of 257 octets too.
    let extension = |arc: u8, octets: usize| {
        json!({"oid": format!("1.3.6.1.4.1.99999.58.{arc}"), "critical": false,
            "value_der_hex": "5a".repeat(octets)})
    };
    let expected = json!([
        {"oid": "2.5.29.20", "critical": false, "value_der_hex": "020101"},
        extension(1, 256),
        extension(2, 257),
        extension(3, 1),
        extension(4, 1),
        extension(5, 1),
        extension(6, 1),
        extension(7, 1),
        extension(8, 1),
    ]);
    for name in [
        "crl-root-past-report-bounds-revoked.crl",
        "crl-root-past-report-bounds-expired.crl",
    ] {
        let crl = Crl::from_der(&fixture(name)).unwrap();
        assert_eq!(algorithm(&crl), ecdsa_sha256, "{name}");
        assert_eq!(
            serde_json::to_value(crl.extensions()).unwrap(),
            expected,
            "{name}"
        );
    }
}
