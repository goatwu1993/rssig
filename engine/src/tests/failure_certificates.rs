//! What the failures of a file hold of certificates (POLICY-003, PATH-042,
//! LIMIT-T047, LIMIT-T053): each signature's failure names only certificates of
//! that signature's own CMS, at most [`COPIES`] times each, and the file's error
//! names those of one failure again. A name takes at most [`NAME_JSON`] octets
//! of JSON whatever the certificate holds, and the octets of a certificate named
//! are held once for the signature that carries it: so all the failures
//! together hold at most the octets of their signatures' certificates, however
//! many signatures there are.
//! The files are built here, with public test-only keys, and never run.
use super::*;
use crate::{
    asked::tests::asked_as_listed as asked,
    domain::{Policy, SignaturePolicy, VerificationError},
    format::Format,
    result::Rejection,
    verify::{budget::Budget, verify_inner_budget},
};
use ::der::Decode;
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};

/// How often one failure can name one certificate: as `certificate` (the
/// signer or the TSA whose path failed, or in two errors that carry no list, a
/// certificate of that path, TIME-013), as `affected_certificate`, its own or its
/// `unusable_crl`'s, and in one of the three
/// lists for a CRL source (`certificates_without_crl`, `certificates_with_expired_crl`,
/// `certificates_with_replaceable_crl`), which name a certificate once each
/// and never in two of them (`lists`). Every other detail gives a
/// certificate's SHA-256 alone.
const COPIES: usize = 3;

/// The most JSON an error writes to name a certificate (PATH-042).
const NAME_JSON: usize = 8 * 1024;

/// The most JSON one certificate's report takes for each octet of the
/// certificate (`a_report_is_at_most_a_fixed_multiple_of_its_certificate`).
const JSON_PER_OCTET: usize = 20;

/// One signature's signer, and what its SignedData holds.
pub(super) struct Party {
    pub(super) id: Identity,
    /// The certificates, the signer's first.
    pub(super) held: Vec<Vec<u8>>,
}

pub(super) fn key(number: u32) -> SigningKey {
    let mut octets = [0x47; 32];
    octets[28..].copy_from_slice(&number.to_be_bytes());
    SigningKey::from_bytes((&octets).into()).unwrap()
}

pub(super) fn named(text: &str) -> Name {
    Name::from_str(&format!("CN={text}")).unwrap()
}

/// A certificate with `padding` octets in an extension rssig ignores, and an
/// extKeyUsage of `usage` alone.
#[allow(clippy::too_many_arguments)]
fn certificate(
    profile: Profile,
    serial: u32,
    subject: Name,
    key: &SigningKey,
    by: &SigningKey,
    usage: Option<&str>,
    not_after: u64,
    padding: usize,
) -> Certificate {
    let mut builder = CertificateBuilder::new(
        profile,
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(not_after),
        },
        subject,
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        by,
    )
    .unwrap();
    if let Some(usage) = usage {
        builder
            .add_extension(&ExtendedKeyUsage(vec![usage.parse().unwrap()]))
            .unwrap();
    }
    let mut cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    if padding > 0 {
        cert = edited(cert, by, |tbs| {
            let extensions = tbs.extensions.as_mut().unwrap();
            extensions.push(crl_applicability::padding_extension(padding));
        });
    }
    cert
}

/// `cert` as `change` makes it, signed again by `by`.
pub(super) fn edited(
    mut cert: Certificate,
    by: &SigningKey,
    change: impl FnOnce(&mut crate::x509_model::TbsCertificate),
) -> Certificate {
    change(&mut cert.tbs_certificate);
    let signature: Signature = by.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}

/// Replace the value of the extension `id` of `tbs`.
fn set_extension(tbs: &mut crate::x509_model::TbsCertificate, id: &str, value: &[u8]) {
    let extension = tbs
        .extensions
        .iter_mut()
        .flatten()
        .find(|e| e.extn_id.to_string() == id)
        .unwrap();
    extension.extn_value = ::der::asn1::OctetString::new(value).unwrap();
}

const KEY_USAGE: &str = "2.5.29.15";

pub(super) const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
const LATER: u64 = NOW + 10000;

/// A CA `name` of the test root `by`.
pub(super) fn issuer(
    serial: u32,
    name: &Name,
    key: &SigningKey,
    by: &Identity,
    padding: usize,
) -> Certificate {
    let profile = Profile::SubCA {
        issuer: by.root.tbs_certificate.subject.clone(),
        path_len_constraint: None,
    };
    certificate(
        profile,
        serial,
        name.clone(),
        key,
        &by.root_key,
        None,
        LATER,
        padding,
    )
}

pub(super) fn leaf(
    serial: u32,
    issuer: &Name,
    by: &SigningKey,
    usage: Option<&str>,
    not_after: u64,
    padding: usize,
) -> Identity {
    let own = key(serial);
    let profile = Profile::Leaf {
        issuer: issuer.clone(),
        enable_key_agreement: false,
        enable_key_encipherment: false,
    };
    let subject = named("rssig test publisher");
    let cert = certificate(
        profile, serial, subject, &own, by, usage, not_after, padding,
    );
    Identity {
        key: own,
        cert,
        root_key: identity().root_key.clone(),
        root: identity().root.clone(),
    }
}

/// Signer `number`, sharing nothing with any other: its own certificate and
/// its own CA's, issued by the test root.
pub(super) fn party(number: u32, usage: Option<&str>, not_after: u64, padding: usize) -> Party {
    let (name, ca_key) = (named(&format!("CA {number}")), key(10_000 + number));
    let issuer = issuer(10_000 + number, &name, &ca_key, identity(), padding);
    let id = leaf(1000 + number, &name, &ca_key, usage, not_after, padding);
    let held = vec![id.cert.to_der().unwrap(), issuer.to_der().unwrap()];
    Party { id, held }
}

/// `party`'s SignedData over the test image, holding `held`.
pub(super) fn signed(id: &Identity, held: &[Vec<u8>], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let content = signature_policy::pe_content(crypto::Hash::Sha256);
    signed_over(id, content, held, unsigned)
}

pub(super) fn signed_over(
    id: &Identity,
    content: Vec<u8>,
    held: &[Vec<u8>],
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    let body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned);
    signed_data_parts(
        &[sha256_alg()],
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        held.concat(),
        si,
    )
}

/// A PE whose primary signature is the first party's and carries the others'
/// as nested signatures.
fn file(parties: &[&Party]) -> Vec<u8> {
    let nested: Vec<u8> = parties[1..]
        .iter()
        .flat_map(|party| signed(&party.id, &party.held, vec![]))
        .collect();
    let unsigned = if nested.is_empty() {
        vec![]
    } else {
        vec![attr(cms::NESTED, nested)]
    };
    let primary = signed(&parties[0].id, &parties[0].held, unsigned);
    attach(base_pe(true), &primary, true)
}

fn failure(file: &[u8], format: Format, store: &TrustStore, revocation: bool) -> Rejection {
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..opts(Some(store), revocation)
    };
    let error = verify_inner_budget(file, &options, format, &Budget::default()).unwrap_err();
    rejection(error, &options, format)
}

/// The rejection of a file of `format` that failed with `error` under
/// `options`.
fn rejection(error: anyhow::Error, options: &VerifyOptions<'_>, format: Format) -> Rejection {
    let error = VerificationError::from_internal(
        error,
        crate::domain::ErrorCode::InternalError,
        crate::domain::Stage::Cms,
    );
    Rejection::new(error, Policy::of(options, matches!(format, Format::Rdp)))
}

/// The `signatures` of `answer`, a file's answer: each signature as the
/// answer prints it.
fn printed(answer: &impl serde::Serialize) -> Vec<Value> {
    let answer = serde_json::to_value(answer).unwrap();
    answer["signatures"].as_array().unwrap().clone()
}

/// Every certificate named anywhere in `value`, by its SHA-256: how often it
/// is named and the JSON the names take. A name is `{sha256, subject}`, or
/// `subject_length` in place of `subject`, and nothing else; and nothing in
/// `value` is a report.
fn named_in(value: &Value, into: &mut BTreeMap<String, usize>, json: &mut usize) {
    match value {
        Value::Object(fields) => {
            assert!(!fields.contains_key("der_hex"), "a report: {value}");
            let subject = ["subject", "subject_length"].map(|key| fields.contains_key(key));
            if subject != [false; 2] {
                assert_eq!(subject.iter().filter(|there| **there).count(), 1, "{value}");
                assert_eq!(fields.len(), 2, "{value}");
                let sha256 = fields["sha256"].as_str().unwrap();
                *into.entry(sha256.to_owned()).or_default() += 1;
                let size = value.to_string().len();
                assert!(size <= NAME_JSON, "{size}");
                *json += size;
                return;
            }
            fields.values().for_each(|v| named_in(v, into, json));
        }
        Value::Array(items) => items.iter().for_each(|v| named_in(v, into, json)),
        _ => {}
    }
}

/// The octets `error` holds of the certificate it names by `sha256`.
fn der_held<'e>(error: &'e VerificationError, sha256: &str) -> Option<&'e [u8]> {
    error
        .held_certificates()
        .find(|certificate| certificate.sha256() == sha256)
        .map(|certificate| &**certificate.der())
}

/// The octets `error` holds of each certificate in `named`, by where they
/// are, so that what two errors share counts once.
fn octets_held(error: &VerificationError, named: &BTreeMap<String, usize>) -> Octets {
    named
        .keys()
        .map(|sha256| {
            let der = der_held(error, sha256).unwrap();
            assert_eq!(sha_of(der), *sha256);
            (der.as_ptr(), der.len())
        })
        .collect()
}
type Octets = BTreeMap<*const u8, usize>;

fn sha_of(der: &[u8]) -> String {
    crate::domain::hex(&crypto::Hash::Sha256.digest(der))
}

/// What the failures of a file hold of certificates.
struct Held {
    /// For each outcome, how often it names each certificate it names.
    outcomes: Vec<BTreeMap<String, usize>>,
    /// For each failure, the lists for a CRL source it holds, by name, each
    /// with the SHA-256 of the certificates it names (`lists`).
    listed: Vec<BTreeMap<&'static str, Vec<String>>>,
    /// The octets of the certificates named, as often as they are held, and
    /// the JSON of their names.
    held: Octets,
    names_json: usize,
    /// The whole failure's JSON.
    json: usize,
}
impl Held {
    fn octets(&self) -> usize {
        self.held.values().sum()
    }
}

/// Check the bound on `rejection`, whose signature `i` holds the
/// certificates `own[i]` and whose signatures take `octets` octets.
fn check(rejection: &Rejection, own: &[&[Vec<u8>]], octets: usize) -> Held {
    let error = rejection.error();
    let outcomes = rejection.signatures();
    assert!(!outcomes.is_empty());
    let mut held = check_outcomes(outcomes, &printed(&rejection.answer()), own);
    // The file's error is one outcome's, copied once, and reports no more.
    let whole = serde_json::to_value(error).unwrap();
    assert!(whole.get("signatures").is_none());
    let (mut copy, mut json) = (BTreeMap::new(), 0);
    named_in(&whole, &mut copy, &mut json);
    let failed = outcomes.iter().position(|o| !o.is_verified()).unwrap();
    assert_eq!(copy, held.outcomes[failed], "the file's error");
    // It shares that outcome's octets: no certificate is held for it again.
    for octets in octets_held(error, &copy).keys() {
        assert!(held.held.contains_key(octets), "the file's error");
    }
    lists(&whole);
    asked(error);
    held.names_json += json;
    held.json = serde_json::to_string(&rejection.answer()).unwrap().len();
    assert!(held.octets() <= octets, "{} of {octets}", held.octets());
    held
}

/// The lists for a CRL source in `error` (and in its `unusable_crl`), by
/// name, each with the SHA-256 of the certificates it names. A certificate is
/// in one list at most, once: a certificate's CRLs are judged alike on every
/// path that is not stuck, as its issuer's key is the same on each.
fn lists(error: &Value) -> BTreeMap<&'static str, Vec<String>> {
    let mut found = BTreeMap::new();
    for key in LISTS {
        let named: Vec<String> = error["details"][key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|report| report["sha256"].as_str().unwrap().to_owned())
            .collect();
        if !named.is_empty() {
            found.insert(key, named);
        }
    }
    let mut every: Vec<&String> = found.values().flatten().collect();
    let all = every.len();
    every.sort();
    every.dedup();
    assert_eq!(every.len(), all, "a certificate in two lists: {found:?}");
    assert!(
        error["details"]["unusable_crl"]["details"]
            .as_object()
            .is_none_or(|details| LISTS.iter().all(|key| !details.contains_key(*key)))
    );
    found
}

/// The lists that name certificates a CRL source could be asked about.
const LISTS: [&str; 3] = [
    "certificates_without_crl",
    "certificates_with_expired_crl",
    "certificates_with_replaceable_crl",
];

/// Each outcome that failed names only its own signature's certificates,
/// each at most [`COPIES`] times, as `printed` writes it, the entry of each
/// in its file's answer; one that verified has no error there.
fn check_outcomes(
    outcomes: &[crate::result::Signature],
    printed: &[Value],
    own: &[&[Vec<u8>]],
) -> Held {
    assert_eq!(outcomes.len(), own.len());
    let mut held = Held {
        outcomes: Vec::new(),
        listed: Vec::new(),
        held: BTreeMap::new(),
        names_json: 0,
        json: 0,
    };
    assert_eq!(printed.len(), outcomes.len());
    for (index, ((outcome, value), own)) in outcomes.iter().zip(printed).zip(own).enumerate() {
        let own: Vec<String> = own.iter().map(|der| sha_of(der)).collect();
        let mut names = BTreeMap::new();
        assert_eq!(value["verified"], outcome.is_verified());
        match outcome.result() {
            // What an accepted file's answer names of a signature that
            // verified, its signer and its path, is no failure's.
            Ok(_) => assert!(value.get("error").is_none(), "outcome {index}"),
            Err(error) => {
                named_in(value, &mut names, &mut held.names_json);
                held.listed.push(lists(&value["error"]));
                asked(error);
                held.held.extend(octets_held(error, &names));
            }
        }
        for (sha256, times) in &names {
            assert!(own.contains(sha256), "outcome {index} names another's");
            assert!(*times <= COPIES, "outcome {index}: {times} copies");
        }
        held.outcomes.push(names);
    }
    held
}

/// How often `held` names each of `certificates` in outcome `index`.
fn times(held: &Held, index: usize, certificates: &[Vec<u8>]) -> Vec<usize> {
    let of = |der: &Vec<u8>| held.outcomes[index].get(&sha_of(der));
    certificates
        .iter()
        .map(|der| of(der).copied().unwrap_or(0))
        .collect()
}

/// Shown with `--nocapture`: the figures LIMIT-T047's PR gives.
fn show(case: &str, file: usize, held: &Held) {
    std::println!(
        "{case}: file {file}, JSON {}, ratio {:.2}, {} of names, certificate octets held {}",
        held.json,
        held.json as f64 / file as f64,
        held.names_json,
        held.octets()
    );
}

/// The test root, with a CRL of `next_update` that lists `revoked`.
pub(super) fn store_with_crl(next_update: u64, revoked: &[u32]) -> TrustStore {
    store_with_crl_from(NOW - 100, next_update, revoked)
}

/// [`store_with_crl`], the CRL's thisUpdate `this_update`.
fn store_with_crl_from(this_update: u64, next_update: u64, revoked: &[u32]) -> TrustStore {
    let entry = |serial: &u32| crate::x509_model::RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(*serial)),
        revocation_date: tm(NOW - 50),
        crl_entry_extensions: None,
    };
    let mut store = trust();
    let revoked = (!revoked.is_empty()).then(|| revoked.iter().map(entry).collect());
    let crl = root_crl(this_update, next_update, revoked);
    store.add_crl(&crl).unwrap();
    store
}

/// A CRL of the test root, DER.
pub(super) fn root_crl(
    this_update: u64,
    next_update: u64,
    revoked: Option<Vec<crate::x509_model::RevokedCert>>,
) -> Vec<u8> {
    crl_applicability::crl_full(
        "CN=rssig test root",
        &identity().root_key,
        this_update,
        Some(next_update),
        None,
        vec![],
        revoked,
    )
}

/// Signatures that share nothing, each failing alike: every reason's failure
/// names its own signature's certificates alone, as often as given here, so
/// what a file of 64 signatures names is their sum and one more failure.
#[test]
fn failures_of_signatures_sharing_nothing_report_each_its_own_certificates() {
    use crate::domain::ErrorCode::*;
    let all: Vec<u32> = (0..64).map(|number| 10_000 + number).collect();
    let mut untrusted = TrustStore::default();
    untrusted.add_roots(&another_root()).unwrap();
    let parties = |usage, not_after| -> Vec<Party> {
        (0..64)
            .map(|number| party(number, usage, not_after, 2000))
            .collect()
    };
    let usual = parties(Some(CODE_SIGNING), LATER);
    let expired = parties(Some(CODE_SIGNING), NOW - 1);
    let wrong = parties(Some(TIME_STAMPING), LATER);
    let (root, revoking) = (trust(), store_with_crl(LATER, &all));
    let late = store_with_crl(NOW - 1, &[]);
    let early = store_with_crl_from(NOW + 100, LATER, &[]);
    // `expected`: how often the signer's certificate is named, and its CA's.
    for (case, code, parties, store, revocation, expected) in [
        (
            "untrusted",
            UntrustedRoot,
            &usual,
            &untrusted,
            false,
            [1, 0],
        ),
        (
            "expired",
            CertificateExpired,
            &expired,
            &root,
            false,
            [1, 0],
        ),
        ("wrong usage", InvalidEku, &wrong, &root, false, [1, 0]),
        (
            "unknown status",
            RevocationUnknown,
            &usual,
            &root,
            true,
            [2, 1],
        ),
        (
            "CA revoked",
            CertificateRevoked,
            &usual,
            &revoking,
            true,
            [1, 1],
        ),
        (
            "CRL expired",
            RevocationUnknown,
            &usual,
            &late,
            true,
            [2, 2],
        ),
        (
            "CRL not yet valid",
            RevocationUnknown,
            &usual,
            &early,
            true,
            [2, 2],
        ),
    ] {
        for count in [1, 64] {
            let parties: Vec<&Party> = parties[..count].iter().collect();
            let file = file(&parties);
            let rejection = failure(&file, Format::Pe, store, revocation);
            let error = rejection.error();
            assert_eq!(error.code, code, "{case}: {error:?}");
            let own: Vec<&[Vec<u8>]> = parties.iter().map(|p| p.held.as_slice()).collect();
            let held = check(&rejection, &own, file.len());
            show(&format!("{case}, {count} signature(s)"), file.len(), &held);
            for (index, own) in own.iter().enumerate() {
                assert_eq!(times(&held, index, own), expected, "{case} {index}");
            }
            // Which list for a CRL source names the CA: the signer is named
            // in the list without a CRL, as its CA signs none, whenever
            // revocation was checked and decided nothing.
            let list = match case {
                "unknown status" => Some("certificates_without_crl"),
                "CRL expired" => Some("certificates_with_expired_crl"),
                "CRL not yet valid" => Some("certificates_with_replaceable_crl"),
                _ => None,
            };
            let sha = |der: &Vec<u8>| sha_of(der);
            for (index, own) in own.iter().enumerate() {
                let mut expected = BTreeMap::new();
                if let Some(list) = list {
                    expected.insert("certificates_without_crl", vec![sha(&own[0])]);
                    expected
                        .entry(list)
                        .or_insert_with(Vec::new)
                        .push(sha(&own[1]));
                }
                assert_eq!(held.listed[index], expected, "{case} {index}");
            }
        }
    }
}

/// A certificate is judged alike on each path that is not stuck, so it is in
/// one list for a CRL source at most: here the signer's CA has two
/// certificates of one name and key, the second without cRLSign. On the path
/// through the first the signer's CRL has expired; through the second no CRL
/// of the signer's can be used, a path no source could complete, which is not
/// asked about. The signer is named as `certificate`, as the one whose CRL is the
/// `unusable_crl`, and among the certificates with an expired CRL; the second CA
/// certificate not at all.
#[test]
fn a_certificate_is_in_one_list_whatever_its_paths() {
    let (name, ca_key) = (named("CA 0"), key(10_000));
    let first = issuer(10_000, &name, &ca_key, identity(), 0);
    let second = issuer(10_001, &name, &ca_key, identity(), 0);
    // keyCertSign alone.
    let second = edited(second, &identity().root_key, |tbs| {
        set_extension(tbs, KEY_USAGE, &[3, 2, 2, 4]);
    });
    let id = leaf(1000, &name, &ca_key, Some(CODE_SIGNING), LATER, 2000);
    let held = vec![
        id.cert.to_der().unwrap(),
        first.to_der().unwrap(),
        second.to_der().unwrap(),
    ];
    let party = Party { id, held };
    let mut store = trust();
    let crl = crl_applicability::crl_full(
        "CN=CA 0",
        &ca_key,
        NOW - 100,
        Some(NOW - 1),
        None,
        vec![],
        None,
    );
    store.add_crl(&crl).unwrap();
    let file = file(&[&party]);
    let rejection = failure(&file, Format::Pe, &store, true);
    let error = rejection.error();
    assert_eq!(
        error.code,
        crate::domain::ErrorCode::RevocationUnknown,
        "{error:?}"
    );
    let held = check(&rejection, &[&party.held], file.len());
    show("one signer on two paths that differ", file.len(), &held);
    let sha = |der: &Vec<u8>| sha_of(der);
    let expected = BTreeMap::from([
        ("certificates_with_expired_crl", vec![sha(&party.held[0])]),
        ("certificates_without_crl", vec![sha(&party.held[1])]),
    ]);
    assert_eq!(held.listed[0], expected);
    assert_eq!(times(&held, 0, &party.held), [3, 1, 0]);
}

/// The same where a revocation decides: the root's CRL revokes the first of
/// the CA's two certificates and not the second, whose path lacks only a CRL
/// of the signer's. The signer is named in that list and in no other.
#[test]
fn a_revocation_names_another_paths_certificate_in_one_list() {
    let (name, ca_key) = (named("CA 0"), key(10_000));
    let [first, second] = [10_000, 10_001].map(|serial| {
        let ca = issuer(serial, &name, &ca_key, identity(), 0);
        ca.to_der().unwrap()
    });
    let id = leaf(1000, &name, &ca_key, Some(CODE_SIGNING), LATER, 2000);
    let held = vec![id.cert.to_der().unwrap(), first, second];
    let party = Party { id, held };
    let file = file(&[&party]);
    let store = store_with_crl(LATER, &[10_000]);
    let rejection = failure(&file, Format::Pe, &store, true);
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::CertificateRevoked);
    let held = check(&rejection, &[&party.held], file.len());
    show("a revoked path beside an open one", file.len(), &held);
    let sha = sha_of(&party.held[0]);
    let expected = BTreeMap::from([("certificates_without_crl", vec![sha])]);
    assert_eq!(held.listed[0], expected);
    assert_eq!(times(&held, 0, &party.held), [2, 1, 0]);
}

/// A root no signature chains to.
fn another_root() -> Vec<u8> {
    let own = key(1);
    certificate(
        Profile::Root,
        1,
        named("another root"),
        &own,
        &own,
        None,
        LATER,
        0,
    )
    .to_der()
    .unwrap()
}

/// Signatures that hold the same certificates hold them each in its own
/// octets, and name them each. One that lacks a certificate another
/// signature holds, its signer's or its CA's, does not take it from there:
/// a large certificate of the primary's is not named for each nested one.
#[test]
fn a_nested_signature_reports_nothing_of_the_signature_around_it() {
    let party = party(0, Some(CODE_SIGNING), LATER, 2000);
    let copies = [&party; 64];
    let same = file(&copies);
    let rejection = failure(&same, Format::Pe, &trust(), true);
    let held = check(&rejection, &[party.held.as_slice(); 64], same.len());
    show("unknown status, 64 holding the same", same.len(), &held);

    let (name, ca_key) = (named("CA 0"), key(10_000));
    let large = issuer(10_000, &name, &ca_key, identity(), 60_000);
    let holding = |held: &[Vec<u8>]| Party {
        id: leaf(1000, &name, &ca_key, Some(CODE_SIGNING), LATER, 0),
        held: held.to_vec(),
    };
    let signer = holding(&[]).id.cert.to_der().unwrap();
    let full = holding(&[signer.clone(), large.to_der().unwrap()]);
    for (case, nested, expected) in [
        ("CA's certificate", holding(&[signer]), 1),
        ("signer's certificate", holding(&[another_root()]), 0),
    ] {
        let mut parties = vec![&nested; 64];
        parties[0] = &full;
        let file = file(&parties);
        let rejection = failure(&file, Format::Pe, &trust(), true);
        let own: Vec<&[Vec<u8>]> = parties.iter().map(|p| p.held.as_slice()).collect();
        let held = check(&rejection, &own, file.len());
        show(&format!("63 nested without the {case}"), file.len(), &held);
        assert_eq!(times(&held, 0, &full.held), [2, 1]);
        for index in 1..64 {
            assert_eq!(times(&held, index, &nested.held)[0], expected);
        }
    }
}

/// A result keeps the failure of each signature `any` set aside, without the
/// file's own copy of one.
#[test]
fn a_result_holds_each_set_aside_failure_once() {
    let good = party(0, Some(CODE_SIGNING), LATER, 0);
    let expired: Vec<Party> = (1..64)
        .map(|number| party(number, Some(CODE_SIGNING), NOW - 1, 2000))
        .collect();
    let parties: Vec<&Party> = core::iter::once(&good).chain(&expired).collect();
    let file = file(&parties);
    let store = trust();
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..opts(Some(&store), false)
    };
    let result = verify_inner_budget(&file, &options, Format::Pe, &Budget::default()).unwrap();
    assert_eq!(result.verified().count(), 1);
    let own: Vec<&[Vec<u8>]> = parties.iter().map(|p| p.held.as_slice()).collect();
    let answer = result.answer(crate::Include::none());
    let mut held = check_outcomes(&result.signatures, &printed(&answer), &own);
    held.json = serde_json::to_string(&answer).unwrap().len();
    show("result, 1 verified and 63 expired", file.len(), &held);
    assert!(held.octets() <= file.len());
    // The one that verified has no failure, and names its own signer.
    assert!(result.signatures[0].is_verified() && answer.signatures[0].error.is_none());
    let signer = answer.signatures[0].signer.as_ref().unwrap();
    assert_eq!(signer.sha256, sha_of(&own[0][0]));
    for (index, own) in own.iter().enumerate().skip(1) {
        assert_eq!(times(&held, index, own), [1, 0]);
    }
}

/// However many paths go through a certificate, a failure lists it once.
/// Here each of four CAs above the signer has two certificates, so 16 paths
/// share the signer's; and 40 certificates of one CA make 40 paths.
#[test]
fn a_failure_lists_a_certificate_once_however_many_paths_it_is_on() {
    let mut held = Vec::new();
    let mut above = Identity {
        key: identity().key.clone(),
        cert: identity().cert.clone(),
        root_key: identity().root_key.clone(),
        root: identity().root.clone(),
    };
    for layer in 0..4 {
        let (name, own) = (named(&format!("layer {layer}")), key(500 + layer));
        let pair = [0, 1].map(|n| issuer(600 + 2 * layer + n, &name, &own, &above, 2000));
        held.extend(pair.iter().map(|cert| cert.to_der().unwrap()));
        [above.root, _] = pair;
        above.root_key = own;
    }
    let name = above.root.tbs_certificate.subject.clone();
    let lattice = (name, above.root_key.clone(), held);
    let (name, own) = (named("wide"), key(700));
    let wide = (0..40)
        .map(|n| {
            issuer(700 + n, &name, &own, identity(), 2000)
                .to_der()
                .unwrap()
        })
        .collect();
    for (case, paths, (name, own, mut held)) in
        [("lattice", 16, lattice), ("wide", 40, (name, own, wide))]
    {
        let id = leaf(800, &name, &own, Some(CODE_SIGNING), LATER, 2000);
        held.insert(0, id.cert.to_der().unwrap());
        let party = Party { id, held };
        let file = file(&[&party]);
        let rejection = failure(&file, Format::Pe, &trust(), true);
        let held = check(&rejection, &[&party.held], file.len());
        show(&format!("{case}, {paths} paths"), file.len(), &held);
        let mut expected = vec![1; party.held.len()];
        expected[0] = 2;
        assert_eq!(times(&held, 0, &party.held), expected, "{case}");
    }
}

/// A failure names a configured root the signature does not hold only by its
/// SHA-256, so a store of large roots does not make it grow: with one root and
/// with 60 of the name the signer's CA was issued under, the failure is the
/// same size, and a root of 60 KB is not named so where its own extKeyUsage
/// decides, or its KeyUsage, which does not decode (CRL-054).
#[test]
fn a_failure_reports_no_configured_root() {
    let root = |number: u32, own: &SigningKey, usage| {
        let name = identity().root.tbs_certificate.subject.clone();
        certificate(Profile::Root, number, name, own, own, usage, LATER, 60_000)
            .to_der()
            .unwrap()
    };
    let parties = [0, 1].map(|n| party(n, Some(CODE_SIGNING), LATER, 0));
    let parties = [&parties[0], &parties[1]];
    let own = [parties[0].held.as_slice(), parties[1].held.as_slice()];
    let file_of_two = file(&parties);
    let sizes = [1, 60].map(|count| {
        let mut store = TrustStore::default();
        for number in 0..count {
            store
                .add_roots(&root(900 + number, &key(900 + number), None))
                .unwrap();
        }
        let rejection = failure(&file_of_two, Format::Pe, &store, true);
        let held = check(&rejection, &own, file_of_two.len());
        show(
            &format!("{count} root(s) of 60 KB"),
            file_of_two.len(),
            &held,
        );
        held.json
    });
    assert_eq!(sizes[0], sizes[1]);

    let plain = party(2, None, LATER, 0);
    let file = file(&[&plain]);
    let mut store = TrustStore::default();
    store
        .add_roots(&root(1, &identity().root_key, Some(CODE_SIGNING)))
        .unwrap();
    let rejection = failure(&file, Format::Pe, &store, true);
    let error = rejection.error();
    assert_eq!(error.details()["reason"], "chain_carries_eku");
    let held = check(&rejection, &[&plain.held], file.len());
    show("a root of 60 KB decides", file.len(), &held);

    let malformed = Certificate::from_der(&root(1, &identity().root_key, None)).unwrap();
    let malformed = edited(malformed, &identity().root_key, |tbs| {
        set_extension(tbs, KEY_USAGE, &[5, 0]);
    });
    let mut store = store_with_crl(LATER, &[]);
    store.add_roots(&malformed.to_der().unwrap()).unwrap();
    let rejection = failure(&file_of_two, Format::Pe, &store, true);
    let error = rejection.error();
    let unusable = &error.details()["unusable_crl"]["details"];
    assert_eq!(unusable["reason"], "malformed_extension", "{error:?}");
    let held = check(&rejection, &own, file_of_two.len());
    show("a malformed root of 60 KB", file_of_two.len(), &held);
}

/// A signature may hold a configured root, which is then one of its own
/// certificates, and a CA on the path to itself: a failure names it as any
/// other the signature holds, and one that does not hold it does not.
#[test]
fn a_failure_reports_a_configured_root_its_signature_holds() {
    let mut parties = [0, 1].map(|n| party(n, Some(CODE_SIGNING), LATER, 2000));
    let root = identity().root.to_der().unwrap();
    parties[0].held.push(root.clone());
    let parties = [&parties[0], &parties[1]];
    let own = [parties[0].held.as_slice(), parties[1].held.as_slice()];
    let file = file(&parties);
    let rejection = failure(&file, Format::Pe, &trust(), true);
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::RevocationUnknown);
    let held = check(&rejection, &own, file.len());
    show("the root held by one of two", file.len(), &held);
    assert_eq!(times(&held, 0, own[0]), [2, 1, 1]);
    assert_eq!(times(&held, 1, own[1]), [2, 1]);
    assert_eq!(times(&held, 1, &[root]), [0]);
}

/// `signer`'s SignedData over the test image, holding `held`, with the
/// attribute `stamp` makes of its signature value and those in `nested`.
pub(super) fn stamped(
    signer: &Identity,
    held: &[Vec<u8>],
    stamp: impl FnOnce(&[u8]) -> Vec<u8>,
    nested: Vec<Vec<u8>>,
) -> Vec<u8> {
    let content = signature_policy::pe_content(crypto::Hash::Sha256);
    let body = der::one(&content, 0x30).unwrap().body;
    // RFC 6979 signing is deterministic: this is the signature stamped.
    let plain = signer_info(signer, body, Some(cms::INDIRECT), vec![], vec![]);
    let value = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let mut unsigned = [vec![stamp(value)], nested].concat();
    unsigned.sort();
    signed(signer, held, unsigned)
}

/// An RFC 3161 token by `tsa` over `value`, at `time`, a GeneralizedTime,
/// holding the TSA's certificates.
pub(super) fn token(tsa: &Party, value: &[u8], time: Vec<u8>) -> Vec<u8> {
    let info = seq(&[
        vec![2, 1, 1],
        oid(&[42, 3, 4]),
        seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(value))]),
        vec![2, 1, 1],
        time,
    ]);
    token_of(tsa, &info)
}

/// The same of a TSTInfo.
pub(super) fn token_of(tsa: &Party, info: &[u8]) -> Vec<u8> {
    let token = seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 3],
                tlv(0x31, &sha256_alg()),
                seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, info))]),
                tlv(0xa0, &tsa.held.concat()),
                tlv(0x31, &token_signer_info(&tsa.id, info, vec![], vec![])),
            ]),
        ),
    ]);
    attr(cms::RFC3161, token)
}

/// A timestamp's failure names the token's certificates, which the
/// signature it stamps holds in its unsigned attributes, and is that
/// signature's one failure.
#[test]
fn a_timestamp_failure_reports_the_certificates_of_its_own_signature() {
    let signatures: Vec<(Party, Party)> = (0..32)
        .map(|n| {
            (
                party(n, Some(CODE_SIGNING), LATER, 0),
                party(100 + n, Some(TIME_STAMPING), LATER, 2000),
            )
        })
        .collect();
    let sign = |(signer, tsa): &(Party, Party), nested: Vec<Vec<u8>>| {
        let stamp = |value: &[u8]| token(tsa, value, tm(NOW).to_der().unwrap());
        stamped(&signer.id, &signer.held, stamp, nested)
    };
    let nested: Vec<u8> = signatures[1..]
        .iter()
        .flat_map(|signature| sign(signature, vec![]))
        .collect();
    let primary = sign(&signatures[0], vec![attr(cms::NESTED, nested)]);
    let file = attach(base_pe(true), &primary, true);
    let rejection = failure(&file, Format::Pe, &trust(), true);
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::RevocationUnknown);
    let all: Vec<Vec<Vec<u8>>> = signatures
        .iter()
        .map(|(signer, tsa)| [tsa.held.clone(), signer.held.clone()].concat())
        .collect();
    let own: Vec<&[Vec<u8>]> = all.iter().map(Vec::as_slice).collect();
    let held = check(&rejection, &own, file.len());
    show("32 timestamps of unknown status", file.len(), &held);
    for (index, own) in own.iter().enumerate() {
        assert_eq!(times(&held, index, own), [2, 1, 0, 0]);
    }
}

/// A PKCS#9 countersignature by `tsa` over `value`, at [`NOW`].
fn countersignature(tsa: &Party, value: &[u8]) -> Vec<u8> {
    let time = attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW));
    let info = signer_info(&tsa.id, value, None, vec![time], vec![]);
    attr(cms::COUNTERSIGN, info)
}

/// A PKCS#9 countersignature's signer is found among the signature's own
/// certificates, and its failure names the TSA's path alone, not the others.
#[test]
fn a_countersignature_failure_reports_the_tsas_path_alone() {
    let signer = party(0, Some(CODE_SIGNING), LATER, 2000);
    let tsa = party(100, Some(TIME_STAMPING), LATER, 2000);
    let held = [signer.held.clone(), tsa.held.clone()].concat();
    let stamp = |value: &[u8]| countersignature(&tsa, value);
    let file = attach(
        base_pe(true),
        &stamped(&signer.id, &held, stamp, vec![]),
        true,
    );
    let rejection = failure(&file, Format::Pe, &trust(), true);
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::RevocationUnknown);
    let found = check(&rejection, &[&held], file.len());
    show("a countersignature of unknown status", file.len(), &found);
    assert_eq!(times(&found, 0, &held), [0, 0, 2, 1]);
}

/// The errors that name as `certificate` one that need not be the signer's
/// name it once and no other: a certificate issued after a lifetime
/// signer's signing time, the signer's (judged before any path, TIME-009) or a
/// CA's, and a CA's that expires within the second of a fractional signing
/// time. TIME-013 says these two errors name the certificate that failed.
#[test]
fn a_failure_of_the_signing_time_reports_one_certificate_once() {
    use crate::domain::ErrorCode::{CertificateExpired, CertificateNotYetValid};
    let at = NOW - 5000;
    let tsa = party(100, Some(TIME_STAMPING), LATER, 0);
    let (name, ca_key) = (named("CA 0"), key(10_000));
    // codeSigning and Microsoft's lifetime signing.
    let lifetime = seq(&[
        oid(&[43, 6, 1, 5, 5, 7, 3, 3]),
        oid(&[43, 6, 1, 4, 1, 130, 55, 10, 3, 13]),
    ]);
    // A GeneralizedTime half a second past `at`.
    let half = {
        let whole = tm(at).to_der().unwrap();
        let digits = &der::one(&whole, 0x18).unwrap().body[..14];
        tlv(0x18, &[digits, b".5Z"].concat())
    };
    let whole = tm(at).to_der().unwrap();
    // The notBefore of the signer's and the notBefore and notAfter of the
    // CA's certificate.
    let (old, new) = (NOW - 10000, NOW - 1000);
    for (case, code, time, signer_from, ca_valid, expected) in [
        (
            "signer issued after signing",
            CertificateNotYetValid,
            &whole,
            new,
            (old, LATER),
            [1, 0],
        ),
        (
            "CA issued after signing",
            CertificateNotYetValid,
            &whole,
            old,
            (new, LATER),
            [0, 1],
        ),
        (
            "CA expired within the second",
            CertificateExpired,
            &half,
            old,
            (old, at),
            [0, 1],
        ),
    ] {
        let ca = issuer(10_000, &name, &ca_key, identity(), 2000);
        let ca = edited(ca, &identity().root_key, |tbs| {
            tbs.validity.not_before = tm(ca_valid.0);
            tbs.validity.not_after = tm(ca_valid.1);
        });
        let mut id = leaf(1000, &name, &ca_key, Some(CODE_SIGNING), LATER, 2000);
        id.cert = edited(id.cert, &ca_key, |tbs| {
            tbs.validity.not_before = tm(signer_from);
            if code == CertificateNotYetValid {
                set_extension(tbs, "2.5.29.37", &lifetime);
            }
        });
        let held = vec![id.cert.to_der().unwrap(), ca.to_der().unwrap()];
        let stamp = |value: &[u8]| token(&tsa, value, time.clone());
        let file = attach(base_pe(true), &stamped(&id, &held, stamp, vec![]), true);
        let rejection = failure(&file, Format::Pe, &trust(), false);
        let error = rejection.error();
        assert_eq!(error.code, code, "{case}: {error:?}");
        let own = [held.clone(), tsa.held.clone()].concat();
        let found = check(&rejection, &[&own], file.len());
        show(case, file.len(), &found);
        assert_eq!(times(&found, 0, &held), expected, "{case}");
        assert_eq!(times(&found, 0, &tsa.held), [0, 0], "{case}");
        assert!(found.listed[0].is_empty(), "{case}");
    }
}

/// LIMIT-T055: the certificates an error carries for the engine are those its
/// `details` list, in each gap and in order: of the file's error and of each
/// outcome, whatever gap (every failure the tests here build is checked so,
/// `check`), and of a bundle member's.
#[test]
fn what_a_failure_asks_about_is_what_its_details_list() {
    let parties = [0, 1].map(|n| party(n, Some(CODE_SIGNING), LATER, 0));
    let file = file(&[&parties[0], &parties[1]]);
    for store in [
        trust(),
        store_with_crl(NOW - 1, &[]),
        store_with_crl_from(NOW + 100, LATER, &[]),
    ] {
        let rejection = failure(&file, Format::Pe, &store, true);
        let error = rejection.error();
        assert_eq!(asked(error).len(), 2);
        let outcomes = rejection.signatures();
        assert_eq!(outcomes.len(), 2);
        for outcome in outcomes {
            assert_eq!(asked(outcome.result().unwrap_err()).len(), 2);
        }
    }
    // A bundle whose own signer the root's CRL covers, and whose member's
    // signer has a CA without one.
    let hash = crypto::Hash::Sha256;
    let (member, _) = bundle_report_figures::finish(appx_fixtures::parts("", hash), false, &|c| {
        signed_over(&parties[0].id, c, &parties[0].held, vec![])
    });
    let own = [identity().cert.to_der().unwrap()];
    let (bundle, _) =
        bundle_report_figures::bundle_of(&member, 1, &|c| signed_over(identity(), c, &own, vec![]));
    let rejection = failure(&bundle, Format::Appx, &store_with_crl(LATER, &[]), true);
    let error = rejection.error();
    let code = crate::domain::ErrorCode::RevocationUnknown;
    assert_eq!(error.code, code, "{error:?}");
    assert_eq!(error.details()["bundle_package"], "p00.appx");
    let [asked] = asked(error)[..] else {
        panic!("the member's signer alone");
    };
    assert_eq!(asked.der()[..], parties[0].held[0]);
}

/// LIMIT-T055: an error holds the octets of a certificate it asks about once,
/// with its clones and the outcome it is, and while the certificate is
/// decoded with that. No case can show it.
#[test]
fn a_failure_shares_the_octets_of_what_it_asks_about() {
    let certificate = identity().cert.to_der().unwrap();
    let certificate = crate::report::DecodedCertificate::decode(&certificate).unwrap();
    let mut error = VerificationError::new(
        crate::domain::ErrorCode::RevocationUnknown,
        crate::domain::Stage::Revocation,
        "x",
    );
    error.ask_about([vec![certificate.clone()], vec![], vec![]]);
    let shared = |error: &VerificationError| Arc::clone(asked(error)[0].der());
    assert!(Arc::ptr_eq(&shared(&error), &certificate.shared_der()));
    assert!(Arc::ptr_eq(
        &shared(&error.clone()),
        &certificate.shared_der()
    ));

    // The verification's decoded certificates are gone when it returns.
    let parties = [0, 1].map(|n| party(n, Some(CODE_SIGNING), LATER, 0));
    let rejection = failure(
        &file(&[&parties[0], &parties[1]]),
        Format::Pe,
        &trust(),
        true,
    );
    let error = rejection.error();
    let outcome = rejection.signatures()[0].result().err();
    let (own, outcome) = (asked(error), asked(outcome.unwrap()));
    assert_eq!(own.len(), 2);
    for (own, outcome) in own.into_iter().zip(outcome) {
        assert!(Arc::ptr_eq(own.der(), outcome.der()));
    }
}

/// A source is asked about the certificates without a CRL first, then those
/// whose CRLs have expired, then those whose CRLs it could replace, whatever
/// their order on the path (CRL-031): here each of the three on one path is
/// in another list, in the reverse of the path's order.
#[cfg(feature = "retrieval")]
#[test]
fn certificates_are_asked_about_in_the_order_of_their_lists() {
    use crate::retrieval::{
        CrlRequest, CrlResponse, CrlSource, CrlSourceError, verify_with_crl_source,
    };
    struct Recorder(Vec<Vec<u8>>);
    impl CrlSource for Recorder {
        fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            self.0.push(request.certificate.to_vec());
            Ok(CrlResponse::default())
        }
    }
    let [(outer, outer_key), (inner, inner_key)] =
        [("outer", 500), ("inner", 501)].map(|(text, number)| (named(text), key(number)));
    let outer_ca = issuer(600, &outer, &outer_key, identity(), 0);
    let above = Identity {
        key: identity().key.clone(),
        cert: identity().cert.clone(),
        root_key: outer_key.clone(),
        root: outer_ca.clone(),
    };
    let inner_ca = issuer(601, &inner, &inner_key, &above, 0);
    let id = leaf(1000, &inner, &inner_key, Some(CODE_SIGNING), LATER, 0);
    let [signer, inner_ca, outer_ca] =
        [&id.cert, &inner_ca, &outer_ca].map(|cert| cert.to_der().unwrap());
    let held = vec![signer.clone(), inner_ca.clone(), outer_ca.clone()];
    let mut store = trust();
    for (issuer, key, from, until) in [
        // The signer's is not yet valid, the inner CA's has expired, and
        // the outer CA has none.
        ("CN=inner", &inner_key, NOW + 100, LATER),
        ("CN=outer", &outer_key, NOW - 100, NOW - 1),
    ] {
        let crl = crl_applicability::crl_full(issuer, key, from, Some(until), None, vec![], None);
        store.add_crl(&crl).unwrap();
    }
    let mut source = Recorder(Vec::new());
    let file = file(&[&Party { id, held }]);
    let options = opts(Some(&store), true);
    let error = verify_with_crl_source(&file, None, &options, &mut source).unwrap_err();
    assert_eq!(
        error.error().code,
        crate::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(source.0, [outer_ca, inner_ca, signer]);
}

/// CRL retrieval adds its own record to the error and no certificate: the
/// error is the file's as without a source, whether the source finds nothing
/// or stops, and where a signature `any` set aside is the result (CRL-011).
#[cfg(feature = "retrieval")]
#[test]
fn an_error_after_crl_retrieval_reports_no_certificate_again() {
    use crate::{
        domain::{CrlSourceErrorKind, ErrorCode},
        retrieval::{CrlRequest, CrlResponse, CrlSource, CrlSourceError, verify_with_crl_source},
    };
    struct Nothing(Option<CrlSourceErrorKind>);
    impl CrlSource for Nothing {
        fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
            match self.0 {
                Some(kind) => Err(CrlSourceError::new(kind, "no CRL")),
                None => Ok(CrlResponse::default()),
            }
        }
    }
    let usual = [0, 1].map(|n| party(n, Some(CODE_SIGNING), LATER, 2000));
    let expired = party(2, Some(CODE_SIGNING), NOW - 1, 2000);
    let abort = Some(CrlSourceErrorKind::Abort);
    let store = trust();
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..opts(Some(&store), true)
    };
    let both: [&[usize]; 2] = [&[2, 1], &[2, 1]];
    for (case, source, nested, code, expected) in [
        (
            "nothing found",
            None,
            &usual[1],
            ErrorCode::RevocationUnknown,
            both,
        ),
        (
            "the source stops",
            abort,
            &usual[1],
            ErrorCode::CrlFetchAborted,
            both,
        ),
        (
            "one set aside",
            None,
            &expired,
            ErrorCode::CertificateExpired,
            [&[0, 0], &[1, 0]],
        ),
    ] {
        let parties = [&usual[0], nested];
        let file = file(&parties);
        let rejection =
            verify_with_crl_source(&file, None, &options, &mut Nothing(source)).unwrap_err();
        let error = rejection.error();
        assert_eq!(error.code, code, "{case}: {error:?}");
        assert!(error.details().contains_key("crl_retrieval"), "{case}");
        let own = parties.map(|party| party.held.as_slice());
        let held = check(&rejection, &own, file.len());
        show(&format!("CRL retrieval, {case}"), file.len(), &held);
        for (index, own) in own.iter().enumerate() {
            assert_eq!(times(&held, index, own), expected[index], "{case}");
        }
    }
}

/// A bundle member's failure is the file's error, once, with the member's
/// name. The member here is signed by the test publisher's second certificate,
/// which the CRL revokes.
#[test]
fn a_bundle_members_failure_is_the_files_once() {
    let none = Files::new();
    let bundle = appx_fixtures::bundle(
        &Generated::new(&none),
        "policy-child-other-alone",
        crypto::Hash::Sha256,
    );
    let appx = crate::parse::Appx::parse(&bundle).unwrap();
    let packages = appx.bundle_packages().unwrap();
    let member = crate::parse::Appx::parse(packages[0].bytes).unwrap();
    let signature = cms::SignedData::parse(member.signature()).unwrap();
    let own: Vec<Vec<u8>> = signature.certs.iter().map(|c| c.der().to_vec()).collect();
    let rejection = failure(&bundle, Format::Appx, &store_with_crl(LATER, &[3]), true);
    let error = rejection.error();
    assert_eq!(error.code, crate::domain::ErrorCode::CertificateRevoked);
    assert_eq!(error.details()["bundle_package"], "neutral.appx");
    let held = check(&rejection, &[&own], bundle.len());
    show("a bundle's member is revoked", bundle.len(), &held);
    assert_eq!(times(&held, 0, &own)[0], 2);
}

/// The failure of an RDP signer's timestamp names the TSA's path alone, the
/// file's error repeating it once: an RFC 3161 token's certificates or, for a
/// countersignature, the signature's. The signature also holds the root,
/// which is then a CA on that path.
#[test]
fn an_rdp_timestamp_failure_reports_the_tsas_path_alone() {
    let id = identity();
    let tsa = party(100, Some(TIME_STAMPING), LATER, 2000);
    let plain = rdp_fixtures::ec_signer(&id.cert, false);
    let fields = der::one(&plain, 0x30).unwrap();
    let value = fields.children().unwrap().last().unwrap().body;
    let own = [
        vec![id.cert.to_der().unwrap(), id.root.to_der().unwrap()],
        tsa.held.clone(),
    ]
    .concat();
    let time = tm(NOW).to_der().unwrap();
    for (case, stamp, embedded) in [
        ("token", token(&tsa, value, time), &[][..]),
        ("countersignature", countersignature(&tsa, value), &own[2..]),
    ] {
        let signer = tlv(0x30, &[fields.body, &tlv(0xa1, &stamp)].concat());
        let cms = rdp_fixtures::envelope(&id.cert, crypto::Hash::Sha256, &signer, embedded);
        let file = rdp_fixtures::frame(&cms);
        let rejection = failure(file.as_bytes(), Format::Rdp, &trust(), true);
        let error = rejection.error();
        assert_eq!(
            error.code,
            crate::domain::ErrorCode::RevocationUnknown,
            "{case}: {error:?}"
        );
        let held = check(&rejection, &[&own], file.len());
        show(
            &format!("RDP, a {case} of unknown status"),
            file.len(),
            &held,
        );
        assert_eq!(times(&held, 0, &own), [0, 1, 2, 1], "{case}");
    }
}

/// An RDP signature's signers share its certificates, but the first that
/// fails ends the verification: its failure is the only one, held as the
/// outcome's and the file's, whether the first signer fails or the last.
#[test]
fn an_rdp_file_has_one_failure_whatever_its_signers_share() {
    let id = identity();
    let shared = certificate(
        Profile::Leaf {
            issuer: id.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        5,
        named("shared"),
        &id.key,
        &id.root_key,
        Some(CODE_SIGNING),
        LATER,
        60_000,
    );
    let expired = certificate(
        Profile::Leaf {
            issuer: id.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        6,
        named("expired"),
        &id.key,
        &id.root_key,
        Some(CODE_SIGNING),
        NOW - 1,
        60_000,
    );
    let (one, late) = (
        rdp_fixtures::ec_signer(&shared, false),
        rdp_fixtures::ec_signer(&expired, false),
    );
    let own = [
        shared.to_der().unwrap(),
        id.root.to_der().unwrap(),
        expired.to_der().unwrap(),
    ];
    for (case, signers, revocation, failed, expected) in [
        (
            "the first of 64 signers",
            one.repeat(64),
            true,
            0,
            [2, 1, 0],
        ),
        (
            "the last",
            [one.repeat(63), late].concat(),
            false,
            63,
            [0, 0, 1],
        ),
    ] {
        let hash = crypto::Hash::Sha256;
        let cms = rdp_fixtures::envelope(&shared, hash, &signers, &own[2..]);
        let file = rdp_fixtures::frame(&cms);
        let rejection = failure(file.as_bytes(), Format::Rdp, &trust(), revocation);
        let error = rejection.error();
        let outcomes = rejection.signatures();
        assert_eq!(outcomes.len(), failed + 1, "{case}: {error:?}");
        let held = check(&rejection, &vec![own.as_slice(); failed + 1], file.len());
        show(&format!("RDP, {case} fails"), file.len(), &held);
        assert_eq!(times(&held, failed, &own), expected);
    }
}

/// `good.msix` signed by `id`, whose certificate names the package's
/// publisher, with a SignedData that holds `held` and is stored compressed;
/// and that SignedData.
pub(super) fn compressed_msix(id: &Identity, held: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    use std::io::Write;
    let good = std::fs::read(generated_fixtures::fixtures_dir().join("good.msix")).unwrap();
    let name = b"AppxSignature.p7x";
    let word = |at: usize| u32::from_le_bytes(good[at..at + 4].try_into().unwrap()) as usize;
    let end = good.len() - 22;
    let directory = word(end + 16);
    let last = end - 46 - name.len();
    assert_eq!(&good[last + 46..end], name);
    let local = word(last + 42);
    let package = crate::parse::Appx::parse(&good).unwrap();
    let old = cms::SignedData::parse(package.signature()).unwrap();
    let content = old.content.full.to_vec();
    let signature = signed_over(id, content, held, vec![]);
    let blob = [b"PKCX", signature.as_slice()].concat();
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&blob).unwrap();
    let packed = encoder.finish().unwrap();
    let put = |record: &mut [u8], method: usize, crc: usize| {
        record[method..method + 2].copy_from_slice(&8u16.to_le_bytes());
        for (at, value) in [
            crc32fast::hash(&blob),
            packed.len() as u32,
            blob.len() as u32,
        ]
        .into_iter()
        .enumerate()
        {
            record[crc + 4 * at..crc + 4 * at + 4].copy_from_slice(&value.to_le_bytes());
        }
    };
    let mut head = good[local..local + 30 + name.len()].to_vec();
    put(&mut head, 8, 14);
    let mut central = good[directory..end].to_vec();
    put(&mut central[last - directory..], 10, 16);
    let mut footer = good[end..].to_vec();
    let start = local + head.len() + packed.len();
    footer[16..20].copy_from_slice(&(start as u32).to_le_bytes());
    let file = [&good[..local], &head, &packed, &central, &footer].concat();
    (file, signature)
}

/// An MSIX/AppX signature may be stored compressed, so its failure can hold
/// more octets of certificates than the file has. The bound is of the signature's octets
/// as rssig reads them, which are at most 4 MiB: the error for one that
/// expands to more names no certificate.
#[test]
fn an_msix_failure_is_bounded_by_the_signature_as_it_expands() {
    use crate::domain::ErrorCode;
    let root = &identity().root.tbs_certificate.subject;
    let by = &identity().root_key;
    let late = leaf(1000, root, by, Some(CODE_SIGNING), NOW - 1, 60_000);
    let (name, own) = (named("wide"), key(700));
    let id = leaf(800, &name, &own, Some(CODE_SIGNING), LATER, 60_000);
    let mut wide = vec![id.cert.to_der().unwrap()];
    wide.extend((0..45).map(|n| {
        let ca = issuer(700 + n, &name, &own, identity(), 60_000);
        ca.to_der().unwrap()
    }));
    for (case, id, held, code) in [
        (
            "a 60 KB certificate",
            &late,
            vec![late.cert.to_der().unwrap()],
            ErrorCode::CertificateExpired,
        ),
        (
            "46 of 60 KB",
            &id,
            wide.clone(),
            ErrorCode::RevocationUnknown,
        ),
    ] {
        let (file, signature) = compressed_msix(id, &held);
        let revocation = code == ErrorCode::RevocationUnknown;
        let rejection = failure(&file, Format::Appx, &trust(), revocation);
        let error = rejection.error();
        assert_eq!(error.code, code, "{error:?}");
        let found = check(&rejection, &[&held], signature.len());
        show(&format!("MSIX, compressed, {case}"), file.len(), &found);
        assert!(times(&found, 0, &held).iter().all(|times| *times >= 1));
        assert!(found.octets() > file.len());
    }
    let (file, signature) = compressed_msix(&id, &[wide.clone(), wide].concat());
    assert!(signature.len() > 4 * 1024 * 1024);
    let rejection = failure(&file, Format::Appx, &trust(), true);
    let error = rejection.error();
    assert_eq!(error.code, ErrorCode::InvalidAppx, "{error:?}");
    assert!(serde_json::to_string(&rejection.answer()).unwrap().len() < 1024);
}

/// The octets of a certificate that differs from the test publisher's as
/// `change` makes it, and those of its report's JSON.
fn sizes(change: impl FnOnce(&mut Certificate)) -> [usize; 2] {
    let mut cert = identity().cert.clone();
    change(&mut cert);
    let cert = report::DecodedCertificate::from_certificate(cert);
    let json = serde_json::to_string(&cert.object().report()).unwrap();
    [cert.der().len(), json.len()]
}

/// The JSON of a report for each octet of its certificate, for the contents
/// that take the most. A report writes each part of a certificate a fixed
/// number of times, so it is the ratio of the part that has the most, tried
/// here: the smallest attributes a name can hold, values of the octets JSON
/// or RFC 4514 escapes, the smallest extension and the smallest purpose, each
/// measured by what 100 more of it add. A keyUsage of every bit writes more,
/// but a report writes it once: it is tried in the largest whole certificate,
/// beside names of the octet that writes the most.
#[test]
fn a_report_is_at_most_a_fixed_multiple_of_its_certificate() {
    let more =
        |few: [usize; 2], many: [usize; 2]| (many[1] - few[1]) as f64 / (many[0] - few[0]) as f64;
    // Every field at its least: a report's fixed part.
    let [octets, json] = sizes(|_| {});
    let mut largest = (json as f64 / octets as f64, "the certificate".to_owned());
    let mut keep = |ratio: f64, label: String| {
        if ratio > largest.0 {
            largest = (ratio, label);
        }
    };
    let names = |rdns: Vec<u8>| {
        let name = crate::universal_string::name_from_der(&tlv(0x30, &rdns)).ok()?;
        Some(sizes(|cert| {
            cert.tbs_certificate.subject = name.clone();
            cert.tbs_certificate.issuer = name;
        }))
    };
    // UTF8String, PrintableString, IA5String, UniversalString, BMPString, and
    // the tag of the longest name. Of all 256 tags, the first gives the most.
    const TAGS: [u8; 6] = [0x0c, 0x13, 0x16, 0x1c, 0x1e, 0xbe];
    // commonName, organizationalUnitName, emailAddress (rssig's longest short
    // name), and the shortest OID.
    const EMAIL: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 1];
    for id in [&[85, 4, 3][..], &[85, 4, 11], EMAIL, &[41, 1, 1]] {
        let mut tried = 0;
        for tag in TAGS {
            let rdn = |value: &[u8]| tlv(0x31, &seq(&[oid(id), tlv(tag, value)]));
            for value in [&b""[..], b"\x01", b"\0", b"\"", b"\\", b",", b"\x7f"] {
                // More attributes, one an RDN, and one longer attribute.
                for (few, many) in [
                    (rdn(value), rdn(value).repeat(101)),
                    (rdn(&value.repeat(300)), rdn(&value.repeat(400))),
                ] {
                    if many.len() > few.len()
                        && let (Some(few), Some(many)) = (names(few), names(many))
                    {
                        tried += 1;
                        keep(more(few, many), format!("{id:?} {tag:#x} {value:?}"));
                    }
                }
            }
        }
        assert!(tried > 30, "{id:?}: {tried}");
    }
    // One RDN of many attributes, which share the RDN's own octets.
    let attributes: Vec<Vec<u8>> = (0..=0x7f)
        .map(|id| seq(&[oid(&[41, 1, id]), vec![0x9e, 0]]))
        .collect();
    let rdn = |count: usize| tlv(0x31, &attributes[..count].concat());
    let (few, many) = (names(rdn(1)).unwrap(), names(rdn(101)).unwrap());
    keep(more(few, many), "one RDN".to_owned());
    let extensions = |id: &[u8], value: &[u8], count: usize| {
        let extension = crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::from_bytes(id)
                .unwrap()
                .into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        };
        sizes(|cert| cert.tbs_certificate.extensions = Some(vec![extension; count]))
    };
    let (few, many) = (
        extensions(&[41, 1, 1], &[], 1),
        extensions(&[41, 1, 1], &[], 101),
    );
    keep(more(few, many), "extensions".to_owned());
    let purposes = |count: usize| {
        let value = seq(&[oid(&[41, 1, 1]).repeat(count)]);
        extensions(&[85, 29, 37], &value, 1)
    };
    keep(more(purposes(1), purposes(101)), "purposes".to_owned());
    let name = tlv(0x31, &seq(&[oid(&[85, 4, 3]), tlv(0x0c, &[1; 60_000])]));
    let name = crate::universal_string::name_from_der(&tlv(0x30, &name)).unwrap();
    let [octets, json] = sizes(|cert| {
        cert.tbs_certificate.subject = name.clone();
        cert.tbs_certificate.issuer = name;
        set_extension(&mut cert.tbs_certificate, KEY_USAGE, &[3, 3, 7, 0xff, 0x80]);
    });
    let whole = json as f64 / octets as f64;
    std::println!("a certificate of 60,000 control characters a name: {whole:.3}");
    assert!(whole > 19.9, "{whole}");
    keep(whole, "a whole certificate".to_owned());
    std::println!("most JSON for an octet: {largest:?}");
    assert!(largest.0 <= JSON_PER_OCTET as f64, "{largest:?}");
}

/// The verification a case of `tests/cases.json` asks for, with the failure it
/// gives and how many certificate reports it built.
fn case_failure(id: &str) -> (Rejection, usize) {
    static CASES: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("../../../tests/cases.json")).unwrap()
    });
    let mut cases = CASES["cases"].as_array().unwrap().iter();
    let case = cases.find(|case| case["id"] == id).unwrap();
    let read = |name: &str| std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
    let name = case["input"].as_str().unwrap();
    let mut store = TrustStore::default();
    let mut options = VerifyOptions::integrity_only(NOW);
    let (mut trusted, mut revocation) = (true, true);
    let mut arguments = case["command"].as_array().unwrap()[1..]
        .iter()
        .map(|argument| argument.as_str().unwrap());
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().unwrap();
        match argument {
            "--no-system-roots" => {}
            "--roots" => {
                let der = read(value().strip_prefix("fixtures/").unwrap());
                store.add_roots(&der).unwrap();
            }
            "--crl" => {
                let der = read(value().strip_prefix("fixtures/").unwrap());
                store.add_crl(&der).unwrap();
            }
            "--time" => options.now = value().parse().unwrap(),
            "--no-revocation" => revocation = false,
            "--integrity-only" => trusted = false,
            "--require-critical-tsa-eku" => options.require_critical_tsa_eku = true,
            other => panic!("{id}: {other}"),
        }
    }
    options.trust = trusted.then_some(&store);
    options.check_revocation = trusted && revocation;
    let format = match name.rsplit('.').next().unwrap() {
        "exe" => Format::Pe,
        "msix" => Format::Appx,
        "rdp" => Format::Rdp,
        other => panic!("{id}: {other}"),
    };
    report::REPORTS_BUILT.with(|built| built.set(0));
    let error = verify_inner_budget(&read(name), &options, format, &Budget::default()).unwrap_err();
    let built = report::REPORTS_BUILT.with(core::cell::Cell::get);
    (rejection(error, &options, format), built)
}

/// The file's error takes the outcomes the walk kept, which copying them would
/// hold twice while it is made (LIMIT-T053): the list is the same allocation.
#[test]
fn the_files_error_takes_the_outcomes_and_copies_none() {
    use crate::domain::{ErrorCode, Stage};
    for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
        let outcomes = Vec::with_capacity(4);
        let kept = outcomes.as_ptr();
        let failed = VerificationError::new(ErrorCode::InvalidEku, Stage::Certificate, "x");
        let error = crate::verify::primary_signer_failure(failed.into(), policy, outcomes);
        let error = error.downcast_ref::<VerificationError>().unwrap();
        let outcomes = error.signatures.as_ref().unwrap();
        assert_eq!((outcomes.len(), outcomes.as_ptr()), (1, kept), "{policy:?}");
    }
}

/// PATH-042: each place that names a certificate in an error writes its
/// SHA-256 and its subject and nothing else, builds no report to do it, and
/// gives the caller the certificate's octets by that SHA-256: the ones of the
/// file's error, its outcome and their clones are one allocation. One case for
/// each place, whose fixture is the file.
#[test]
fn a_failure_names_its_certificates_and_builds_no_report() {
    for (id, subject) in [
        // `check_signer`.
        ("path-013-bad-leaf-malformed-bc", "CN=SEC-06 publisher"),
        // `verify_with_policy`, for CRLs that cannot be told apart.
        (
            "time-013-lifetime-ambiguous-issuer-keys-untimestamped",
            "CN=SEC-09 lifetime-self-issued-rollover-untimestamped",
        ),
        // `defective_root`.
        ("path-013-bad-root-malformed-bc", "CN=SEC-06 publisher"),
        // `path_error`: a fractional expiry, and any other failed search.
        (
            "time-005-leaf-not-after-fraction",
            "CN=SEC-09 leaf-not-after-fraction",
        ),
        ("path-007-bad-ca-eku", "CN=SEC-06 publisher"),
        // `SignerRequirements`: a signer's usage, a TSA's, a signer's
        // KeyUsage, and a signing time before the certificate's.
        ("path-007-bad-signer-eku", "CN=rssig test publisher"),
        (
            "tsa-009-a-mixed-eku-reports-tsa-eku-not-exclusive",
            "CN=rssig test TSA",
        ),
        ("path-008-bad-signer-key-usage", "CN=rssig test publisher"),
        (
            "time-013-lifetime-not-valid-at-signing-details",
            "CN=SEC-09 intermediate",
        ),
        // `check_tsa_name`.
        (
            "tsa-008-a-dns-name-mismatch-reports-the-name-and-the-certificate",
            "CN=rssig test TSA",
        ),
        // `publisher`.
        ("appx-003-mismatch", "CN=rssig test publisher"),
        // An RDP signer of no RDP usage.
        ("rdp-003-no-eku", "CN=rssig test publisher"),
    ] {
        let (rejection, built) = case_failure(id);
        let error = rejection.error();
        // Nor does a timestamp verified before the signer failed: it holds
        // the TSA's certificate and the root's as objects.
        assert_eq!(built, 0, "{id}");
        let named = &error.details()["certificate"];
        assert_eq!(named["subject"], subject, "{id}");
        assert_eq!(named.as_object().unwrap().len(), 2, "{id}: {named}");
        // What `publisher` wrote before: the parsed name.
        assert!(!error.details().contains_key("certificate_subject"), "{id}");
        let sha256 = named["sha256"].as_str().unwrap();
        let object = error.certificate().unwrap();
        let der = object.der();
        assert_eq!(sha_of(der), sha256, "{id}");
        assert_eq!(object.sha256(), sha256, "{id}");
        assert_eq!(object.subject().display, subject, "{id}");
        assert_eq!(
            error.clone().certificate().unwrap().der().as_ptr(),
            der.as_ptr()
        );
        let outcome = rejection.signatures().last().unwrap();
        let outcome = outcome.result().unwrap_err();
        let shared = outcome.certificate().unwrap();
        assert_eq!(shared.der().as_ptr(), der.as_ptr(), "{id}");
        // No CRL is in question.
        assert!(error.affected_certificate().is_none(), "{id}");
        let json = serde_json::to_string(error).unwrap();
        let read: VerificationError = serde_json::from_str(&json).unwrap();
        assert!(read.certificate().is_none(), "{id}");
    }
    // One that only `certificate_sha256` gives, the issuing CA's here.
    let (rejection, _) = case_failure("path-013-bad-ca-malformed-ku");
    let error = rejection.error();
    let other = error.details()["certificate_sha256"].as_str().unwrap();
    assert_ne!(error.details()["certificate"]["sha256"], other);
    assert_ne!(error.certificate().unwrap().sha256(), other);
    // Each entry of a list, in order, with its own octets.
    let party = party(0, Some(CODE_SIGNING), LATER, 0);
    let rejection = failure(&file(&[&party]), Format::Pe, &trust(), true);
    let error = rejection.error();
    let listed = error.details()["certificates_without_crl"]
        .as_array()
        .unwrap();
    assert_eq!(listed.len(), party.held.len());
    let objects = error.certificates_without_crl();
    assert_eq!(objects.len(), listed.len());
    for ((named, object), der) in listed.iter().zip(&objects).zip(&party.held) {
        assert_eq!(object.der(), der);
        assert_eq!(named["sha256"], object.sha256());
        assert_eq!(named["subject"], object.subject().display);
    }
    assert!(error.certificates_with_expired_crl().is_empty());
    assert!(error.certificates_with_replaceable_crl().is_empty());
}

/// PATH-042, PATH-026: what an error writes of a certificate is a name of at
/// most [`NAME_JSON`] octets, `subject` for a Name of 1,024 octets of DER and
/// `subject_length` for one more, whatever fills the certificate and however
/// long it is; and what it writes of the purposes a CA lists is at most 16 KiB
/// in `details` and 8 KiB in the message, for 12,000 of them and for one of
/// 60,000 octets.
#[test]
fn what_a_failure_writes_does_not_grow_with_its_certificates() {
    use crate::{
        domain::{ErrorCode, NamedCertificate, Stage},
        report::DecodedCertificate,
        trust::path_forge::{self as forge, Cert},
    };
    let error = |cert: &DecodedCertificate| {
        let error = VerificationError::new(ErrorCode::RevocationUnknown, Stage::Revocation, "x");
        let mut error = error.about(cert);
        error.ask_about([vec![cert.clone()], vec![], vec![]]);
        error
    };
    let check = |what: &str, der: &[u8]| {
        let cert = DecodedCertificate::decode(der).unwrap();
        let error = error(&cert);
        let (mut named, mut json) = (BTreeMap::new(), 0);
        let details = serde_json::to_value(error.details()).unwrap();
        // Asserts the members and the size of each name.
        named_in(&details, &mut named, &mut json);
        assert_eq!(named, BTreeMap::from([(sha_of(der), 2)]), "{what}");
        assert_eq!(error.certificate().unwrap().der(), der, "{what}");
        details["certificate"].clone()
    };
    for shape in held_memory::SHAPES {
        for octets in [600, 100_000, 300_000] {
            let der = held_memory::filled(shape, "filled", octets);
            check(&format!("{shape:?}, {octets}"), &der);
        }
    }
    // Subjects on each side of the bound, of the text JSON and RFC 4514
    // write longest.
    let of = |octets: usize, value: u8| {
        let mut cert = Cert::ca("X", 2, "X", 2);
        let name = |value: &[u8]| {
            let attribute = seq(&[oid(&[85, 4, 3]), tlv(0x0c, value)]);
            tlv(0x30, &tlv(0x31, &attribute))
        };
        let around = name(&vec![value; octets - 50]).len() - (octets - 50);
        cert.subject = name(&vec![value; octets - around]);
        assert_eq!(cert.subject.len(), octets);
        cert.der()
    };
    for value in [b'a', 1, 0, b'"', b'\\', b',', 0x7f] {
        let short = check("1,024 octets", &of(1024, value));
        assert!(short["subject"].is_string() && short.get("subject_length").is_none());
        let long = check("1,025 octets", &of(1025, value));
        assert_eq!(long["subject_length"], 1025);
        assert!(long.get("subject").is_none());
    }
    let named = NamedCertificate::of(&DecodedCertificate::decode(&of(1025, b'a')).unwrap());
    assert_eq!((named.subject, named.subject_length), (None, Some(1025)));

    // The purposes of a CA on the path.
    let mut store = TrustStore::default();
    store.add_roots(&Cert::ca("R", 3, "R", 3).der()).unwrap();
    let long = vec![3; 60_000];
    let many = vec![&[42u8, 3, 4][..]; 12_000];
    for (what, purposes) in [("many", &many[..]), ("long", &[&long[..]])] {
        let ca = Cert::ca("CA", 2, "R", 3).with(forge::eku(purposes)).der();
        let leaf = Cert::leaf("signer", 1, "CA", 2).der();
        let root = identity();
        let id = Identity {
            key: forge::key(1),
            cert: crate::oid::certificate_from_der(&leaf).unwrap(),
            root_key: root.root_key.clone(),
            root: root.root.clone(),
        };
        let file = attach(base_pe(true), &signed(&id, &[leaf, ca], vec![]), true);
        let rejection = failure(&file, Format::Pe, &store, false);
        let error = rejection.error();
        assert_eq!(error.code, ErrorCode::InvalidEku, "{what}: {error:?}");
        assert_eq!(
            error.details()["failure"],
            "required_eku_not_found",
            "{what}"
        );
        let details = serde_json::to_string(&error.details()).unwrap();
        assert!(details.len() <= 16 * 1024, "{what}: {}", details.len());
        assert!(error.message.len() <= 8 * 1024, "{what}");
        assert_eq!(error.problem.detail, error.message, "{what}");
        assert!(
            error.causes.iter().all(|cause| cause.len() <= 8 * 1024),
            "{what}"
        );
    }
}

/// PATH-042: a revocation failure names the certificate a CRL failed for
/// beside the signer, two where it is the issuing CA's, and gives the object
/// of each by its role; so does each list. One read back names both and gives
/// neither.
#[test]
fn a_revocation_failure_gives_the_affected_certificate_beside_the_signer() {
    let fixture =
        |name: &str| std::fs::read(super::generated_fixtures::fixtures_dir().join(name)).unwrap();
    let failed = |crl: &str| {
        let mut store = TrustStore::default();
        store
            .add_roots(&fixture("root-explicit-false.der"))
            .unwrap();
        store.add_crl(&fixture(crl)).unwrap();
        store.add_crl(&fixture("good-intermediate.crl")).unwrap();
        let file = fixture("good-intermediate-explicit-false.exe");
        crate::verify(&file, &VerifyOptions::trusted(&store, 1_800_000_000))
            .unwrap_err()
            .into_error()
    };
    for (crl, expired) in [("expired.crl", true), ("bad-crl-not-yet-valid.crl", false)] {
        let error = failed(crl);
        let (signer, affected) = (
            error.certificate().unwrap(),
            error.affected_certificate().unwrap(),
        );
        assert_ne!(signer.sha256(), affected.sha256(), "{crl}");
        for (member, object) in [
            ("certificate", &signer),
            ("affected_certificate", &affected),
        ] {
            let named = serde_json::to_value(object.named()).unwrap();
            assert_eq!(error.details()[member], named, "{crl}: {member}");
        }
        let lists = [
            error.certificates_without_crl(),
            error.certificates_with_expired_crl(),
            error.certificates_with_replaceable_crl(),
        ];
        let affected = vec![affected];
        let wanted = if expired {
            [vec![], affected, vec![]]
        } else {
            [vec![], vec![], affected]
        };
        assert!(lists == wanted, "{crl}");
        let json = serde_json::to_string(&error).unwrap();
        let read: VerificationError = serde_json::from_str(&json).unwrap();
        assert_eq!(read.details(), error.details());
        assert!(read.certificate().is_none() && read.affected_certificate().is_none());
    }
}
