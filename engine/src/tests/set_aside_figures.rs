//! What the nested signatures that `any` sets aside whole cost (LIMIT-T052),
//! those that do not parse and those of several SignerInfos (CMS-017): time,
//! peak memory and the JSON of the result or the failure, with the counters of
//! today's budget and with `reports` alone, which LIMIT-T027 keeps.
//! The files are built here, with public test-only keys, and never run.
use super::{
    appx_fixtures::parts,
    bundle_report_figures::{
        Fill, MIB, budget, bundle_of, finish, json, many_chains, minimal, names, peak,
        processor_time, reset_peak,
    },
    signature_policy::{Sig, pe_content, signature},
    *,
};
use crate::{
    domain::{SignatureOutcome, SignaturePolicy, VerificationError},
    format::Format,
    verify::verify_inner_budget,
};

/// The most values the parser reads of one attribute (`der::Node::children`).
const VALUES: usize = 16_384;

/// One nested signature that is set aside whole, the smallest of its kind.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    /// An empty SEQUENCE: two octets, which do not parse.
    Empty,
    /// A SignedData whose digest algorithm rssig does not know, which does not
    /// parse either; its error names the algorithm.
    Algorithm,
    /// A SignedData whose one certificate is an empty SEQUENCE: its error
    /// repeats what the decoder says of it.
    BadCertificate,
    /// A SignedData of two empty SignerInfos.
    TwoSigners,
    /// A SignedData of 64 empty SignerInfos, the most the parser reads.
    ManySigners,
    /// [`Kind::Algorithm`] whose algorithm's OID takes about 4 MiB, which the
    /// error writes dotted and in hex.
    LongAlgorithm,
    /// [`Kind::TwoSigners`] with 16,000 of the smallest certificates, which
    /// are decoded before the SignerInfos are counted.
    Certificates,
    /// [`Kind::TwoSigners`] with 85 certificates of about 12 KiB, whose names
    /// hold the attributes found to take the most time to decode.
    DenseCertificates,
    /// [`Kind::TwoSigners`] with so many certificates of two names each as
    /// long as rssig reads (PATH-041), of RDNs of 12 octets, each a CN of one
    /// letter, and one RDN of two attributes out of DER order, so that the
    /// certificate is copied to put it in order: what is found to take the most
    /// memory for its octets.
    LongNames(usize),
}
/// The RDNs of 12 octets of one such name, of 1 MiB with the one of two
/// attributes and its header.
const RDNS: usize = (MIB - 40) / 12;

/// The kinds of few octets: what they cost is their number's.
const SMALL: [Kind; 5] = [
    Kind::Empty,
    Kind::Algorithm,
    Kind::BadCertificate,
    Kind::TwoSigners,
    Kind::ManySigners,
];

/// The certificates of [`Kind::LongNames`].
fn long_names(certificates: usize) -> Vec<u8> {
    let attribute = |arc: u8| seq(&[oid(&[85, 4, 2 + arc]), tlv(0x0c, b"a")]);
    let unordered = tlv(0x31, &[attribute(2), attribute(1)].concat());
    let name = [tlv(0x31, &attribute(1)).repeat(RDNS), unordered].concat();
    assert!((MIB - 40..=MIB).contains(&tlv(0x30, &name).len()));
    names(&name, &name).repeat(certificates)
}

fn envelope(algorithms: Vec<u8>, certificates: Vec<u8>, signers: usize) -> Vec<u8> {
    let content = seq(&[oid(&[42]), tlv(0xa0, &[0x30, 0])]);
    let signers = tlv(0x31, &[0x30, 0].repeat(signers));
    let certificates = match certificates.len() {
        0 => vec![],
        _ => tlv(0xa0, &certificates),
    };
    let algorithms = tlv(0x31, &algorithms);
    let data = seq(&[vec![2, 1, 1], algorithms, content, certificates, signers]);
    seq(&[oid(cms::SIGNED_DATA), tlv(0xa0, &data)])
}

impl Kind {
    pub(super) fn der(self) -> Vec<u8> {
        match self {
            Kind::Empty => vec![0x30, 0],
            Kind::Algorithm => envelope(seq(&[oid(&[42])]), vec![], 1),
            Kind::BadCertificate => envelope(vec![], vec![0x30, 0], 1),
            Kind::TwoSigners => envelope(vec![], vec![], 2),
            Kind::ManySigners => envelope(vec![], vec![], 64),
            // Each octet 0x7f is an arc of its own, 127.
            Kind::LongAlgorithm => envelope(seq(&[oid(&vec![0x7f; 4 * MIB - 5000])]), vec![], 1),
            Kind::Certificates => envelope(vec![], minimal(16_000), 2),
            Kind::DenseCertificates => {
                envelope(vec![], many_chains(Fill::Dense, MIB).1.concat(), 2)
            }
            Kind::LongNames(certificates) => envelope(vec![], long_names(certificates), 2),
        }
    }
}

/// The file the signatures sit in.
#[derive(Clone, Copy, Debug)]
enum File {
    Pe,
    /// A PE each of whose carriers fails (`Sig::BadSignature`), so the file
    /// fails and its error repeats every outcome.
    FailingPe,
    /// A PE of one signature that verifies and itself holds, unused, the
    /// certificates of a [`Kind::LongNames`]: nothing is set aside.
    VerifyingPe,
    Package,
    /// A bundle of so many members, each with the carriers.
    Bundle(usize),
}

/// A file whose `carriers` signatures, the primary and others nested in it,
/// each hold `each` values at most in their nested-signature attribute.
#[derive(Clone, Copy, Debug)]
struct Input {
    kind: Kind,
    file: File,
    carriers: usize,
    each: usize,
}

/// The signature of `content` that `input` describes: a primary, and
/// `carriers - 1` signatures nested in it, each reading the most it can.
fn carriers(input: Input, content: &[u8]) -> Vec<u8> {
    let sig = match input.file {
        File::FailingPe => Sig::BadSignature,
        _ => Sig::Good,
    };
    let content = |_| content.to_vec();
    let one = input.kind.der();
    let holding = |values: Vec<u8>| signature(&content, sig, vec![attr(cms::NESTED, values)]);
    let more = input.carriers - 1;
    let mut values = if more == 0 {
        vec![]
    } else {
        holding(one.repeat(input.each)).repeat(more)
    };
    values.extend(one.repeat(input.each - more));
    holding(values)
}

fn build(input: Input) -> (Vec<u8>, Format) {
    let package = || {
        let sign = |content: Vec<u8>| carriers(input, &content);
        finish(parts("", crypto::Hash::Sha256), false, &sign).0
    };
    match input.file {
        File::Pe | File::FailingPe => {
            let signed = carriers(input, &pe_content(crypto::Hash::Sha256));
            (attach(base_pe(true), &signed, true), Format::Pe)
        }
        File::VerifyingPe => {
            let Kind::LongNames(certificates) = input.kind else {
                unreachable!()
            };
            let (id, content) = (identity(), pe_content(crypto::Hash::Sha256));
            let held = [id.cert.to_der().unwrap(), long_names(certificates)];
            let signed = failure_certificates::signed_over(id, content, &held, vec![]);
            (attach(base_pe(true), &signed, true), Format::Pe)
        }
        File::Package => (package(), Format::Appx),
        File::Bundle(members) => {
            let sign = |content: Vec<u8>| signature(&|_| content.clone(), Sig::Good, vec![]);
            (bundle_of(&package(), members, &sign).0, Format::Appx)
        }
    }
}

fn run(file: &[u8], format: Format, today: bool) -> Result<VerificationBundle, VerificationError> {
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    verify_inner_budget(file, &options, format, &budget(today)).map_err(|error| {
        VerificationError::from_internal(
            error,
            crate::domain::ErrorCode::InternalError,
            crate::domain::Stage::Cms,
        )
    })
}

/// How many signatures `outcomes` says failed.
pub(super) fn failed(outcomes: &[SignatureOutcome]) -> usize {
    outcomes.iter().filter(|outcome| !outcome.verified).count()
}

fn failures(result: &VerificationBundle) -> usize {
    let members = result
        .appx
        .iter()
        .filter_map(|a| a.bundle_packages.as_ref());
    let of_members = members.flatten().map(|m| failures(&m.verification));
    failed(&result.signature_outcomes) + of_members.sum::<usize>()
}

/// Names the file a row verifies.
const FILE: &str = "RSSIG_FIGURE_FILE";

impl File {
    fn format(self) -> Format {
        match self {
            File::Pe | File::FailingPe | File::VerifyingPe => Format::Pe,
            File::Package | File::Bundle(_) => Format::Appx,
        }
    }
}

/// Writes the file of `input` for another process, which prints its row, so
/// that what building it freed is not there for the verification to use
/// unseen.
fn verify_apart(input: Input) {
    let name = format!("rssig-set-aside-{}", std::process::id());
    let at = std::env::temp_dir().join(name);
    std::fs::write(&at, build(input).0).unwrap();
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(std::env::args().skip(1))
        .env(FILE, &at)
        .status();
    std::fs::remove_file(&at).unwrap();
    assert!(run.unwrap().success());
}

fn print_row(input: Input, today: bool) {
    let Ok(at) = std::env::var(FILE) else {
        return verify_apart(input);
    };
    let file = std::fs::read(at).unwrap();
    let format = input.file.format();
    reset_peak();
    let (before, spent) = (peak(), processor_time());
    let start = std::time::Instant::now();
    let result = run(&file, format, today);
    let (took, after) = (start.elapsed(), peak());
    let spent = processor_time() - spent;
    let (size, count, said) = match &result {
        Ok(result) => (json(result), failures(result), "verifies".to_owned()),
        Err(error) => {
            let resource = error.details.get("resource").map(ToString::to_string);
            (
                json(error),
                failed(error.signature_outcomes.as_deref().unwrap_or_default()),
                format!("fails, {:?} {}", error.code, resource.unwrap_or_default()),
            )
        }
    };
    std::println!(
        "row: {input:?} of {} octets, {}: file {:.1} KiB, {took:.2?} ({spent:.2} s of processor time), peak {} MiB ({} before), JSON {:.3} MiB, {count} failed outcomes, {said}",
        input.kind.der().len(),
        if today { "today" } else { "only reports" },
        file.len() as f64 / 1024.0,
        after / 1024,
        before / 1024,
        size as f64 / MIB as f64,
    );
}

/// What signatures set aside whole cost, each line of a process of its
/// own, which reads the file another built; `RSSIG_FIGURE_ONLY=<text>`
/// prints only the rows whose input, as the line begins, contains the text.
///
/// LIMIT-T052's bound with only `reports` left, memory being what is added to
/// what was held before. A row of more than 63 ends as `reports` refuses it,
/// or with its primary's failure; it, and a row of 63 of a [`SMALL`] kind,
/// take at most 0.5 s of processor time, 16 MiB and 64 KiB of JSON. The other
/// rows take at most 0.4 s for each MiB of the nested signatures as they
/// expand, 16 MiB and 40 times the octets of the largest, and 64 KiB and 8
/// octets of JSON for each octet. Those of `VerifyingPe` set nothing aside and
/// are for comparison.
///
/// `(ulimit -v 9000000; cargo test --release --locked -p rssig-engine --features retrieval --lib set_aside_figures -- --ignored --nocapture)`
#[test]
#[ignore = "measures; run by hand in a release build"]
fn set_aside_figures() {
    const ROW: &str = "RSSIG_FIGURE_ROW";
    let mut rows = Vec::new();
    let mut add = |kind, file, carriers, each| {
        let input = Input {
            kind,
            file,
            carriers,
            each,
        };
        rows.extend([(input, true), (input, false)]);
    };
    for kind in SMALL {
        // As many as today's `cms_objects`, and as many as `reports` would
        // allow were each charged one.
        add(kind, File::Pe, 1, 63);
        add(kind, File::FailingPe, 1, 63);
        // One attribute, whole; and one in each signature 64 reports allow.
        add(kind, File::Pe, 1, VALUES);
        add(kind, File::Pe, 64, VALUES);
        add(kind, File::FailingPe, 64, VALUES);
        // As many as the 4 MiB of the signature parts hold (APPX-001).
        let room = 4 * MIB - 64 * 2000;
        let most = (room / kind.der().len()).min(64 * VALUES);
        let carriers = most.div_ceil(VALUES);
        add(kind, File::Package, 1, 63);
        add(kind, File::Package, carriers, most / carriers);
        add(kind, File::Bundle(63), 1, (most / 63).min(VALUES));
    }
    // What one costs for its octets, whatever their number: as many as the
    // 4 MiB hold, and more of the last two in a PE.
    add(Kind::LongAlgorithm, File::Package, 1, 1);
    add(Kind::LongAlgorithm, File::FailingPe, 1, 1);
    for kind in [Kind::Certificates, Kind::DenseCertificates] {
        let most = (4 * MIB - 5000) / kind.der().len();
        add(kind, File::Package, 1, most);
        add(kind, File::Pe, 1, 63);
        add(kind, File::FailingPe, 1, 63);
    }
    // The most memory for the octets, which the largest one decides; and the
    // same certificate where a signature that verifies holds it.
    for certificates in [1, 16, 24] {
        add(Kind::LongNames(certificates), File::Pe, 1, 1);
        add(Kind::LongNames(certificates), File::FailingPe, 1, 1);
        add(Kind::LongNames(certificates), File::VerifyingPe, 1, 0);
    }
    if let Ok(row) = std::env::var(ROW) {
        let (input, today) = rows[row.parse::<usize>().unwrap()];
        return print_row(input, today);
    }
    let only = std::env::var("RSSIG_FIGURE_ONLY").ok();
    for (row, (input, today)) in rows.iter().enumerate() {
        let what = format!("{input:?} today={today}");
        if only.as_ref().is_some_and(|only| !what.contains(only)) {
            continue;
        }
        let test = "tests::set_aside_figures::set_aside_figures";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact", test])
            .env(ROW, row.to_string())
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&run.stdout);
        match printed.lines().find_map(|line| line.split_once("row: ")) {
            Some((_, line)) => std::println!("{line}"),
            None => {
                let said = String::from_utf8_lossy(&run.stderr);
                let last = said.lines().find(|line| !line.is_empty()).unwrap_or("");
                std::println!("{what}: did not finish ({}, {last})", run.status);
            }
        }
    }
}

/// A PE whose primary, the test publisher's, carries `values`.
pub(super) fn carrying(values: Vec<u8>) -> Vec<u8> {
    let primary = signature(&pe_content, Sig::Good, vec![attr(cms::NESTED, values)]);
    attach(base_pe(true), &primary, true)
}

/// LIMIT-T052: what `any` keeps of a signature set aside whole, one outcome,
/// is at most 1 KiB of JSON and 8 octets for each octet of the signature, so
/// a bound on their number bounds them: for each kind measured but those of
/// certificates, whose outcomes hold the number of SignerInfos alone, as
/// `TwoSigners` does, and for every failure found by setting each octet of a good nested signature to each of
/// 18 values, the longest of which is printed.
#[test]
fn a_signature_set_aside_whole_has_an_outcome_of_bounded_size() {
    let outcomes = |nested: &[Vec<u8>]| -> Vec<usize> {
        let result = run(&carrying(nested.concat()), Format::Pe, false).unwrap();
        let outcomes = &result.signature_outcomes[1..];
        assert_eq!(
            (outcomes.len(), failed(outcomes)),
            (nested.len(), nested.len())
        );
        for (outcome, nested) in outcomes.iter().zip(nested) {
            assert!(json(outcome) <= 1024 + 8 * nested.len(), "{outcome:?}");
        }
        outcomes.iter().map(json).collect()
    };
    for kind in SMALL.into_iter().chain([Kind::LongAlgorithm]) {
        outcomes(&[kind.der()]);
    }
    let good = signature(&pe_content, Sig::Good, vec![]);
    let values = [
        0, 1, 2, 3, 5, 6, 0x0c, 0x13, 0x17, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x84, 0xa0, 0xff,
    ];
    let mut whole = Vec::new();
    for at in 0..good.len() {
        for value in values.into_iter().chain([good[at] ^ 1]) {
            let mut nested = good.clone();
            nested[at] = value;
            // One value of the attribute still, which is set aside whole.
            let mut rest = nested.as_slice();
            let framed = der::take(&mut rest).is_ok() && rest.is_empty();
            if framed && cms::SignedData::parse(&nested).map_or(true, |sd| sd.signers.len() > 1) {
                whole.push(nested);
            }
        }
    }
    assert!(whole.len() > 1000, "{}", whole.len());
    // As many a file as today's 64 CMS objects, and 64 reports, allow.
    let longest = whole.chunks(63).flat_map(outcomes).max().unwrap();
    std::println!(
        "{} failures, the longest outcome {longest} octets",
        whole.len()
    );
}

/// LIMIT-003: without a PKCS#9 countersignature, `cms_objects` refuses a file
/// of signatures set aside whole before `reports` could: each takes one CMS
/// object, as the primary and its RFC 3161 token do.
#[test]
fn signatures_set_aside_whole_without_a_countersignature_meet_cms_objects_first() {
    for kind in [Kind::Empty, Kind::TwoSigners] {
        for (timestamped, most) in [(false, 63), (true, 62)] {
            let file = |count| {
                let values = kind.der().repeat(count);
                match timestamped {
                    false => carrying(values),
                    true => attach(base_pe(true), &timestamped_with(0, true, values), true),
                }
            };
            let result = run(&file(most), Format::Pe, true).unwrap();
            assert_eq!(failed(&result.signature_outcomes), most);
            assert_eq!(result.signatures[0].timestamp.is_some(), timestamped);
            let error = run(&file(most + 1), Format::Pe, true).unwrap_err();
            assert_eq!(error.code, crate::domain::ErrorCode::ResourceLimitExceeded);
            assert_eq!(error.details["resource"], "cms_objects");
            assert_eq!(error.details["used"], 64);
        }
    }
}

/// LIMIT-003: a bundle and its packages share the count of signatures set
/// aside whole: the bundle's signature, two packages' and one such signature
/// nested in each are five, and the last is refused with room for four.
/// `cms_objects`, which refuses first at its allowance, is out of reach.
#[test]
fn a_bundle_and_its_packages_share_the_count_of_signatures_set_aside_whole() {
    use crate::verify::budget::{Budget, Counter};
    for kind in [Kind::Empty, Kind::TwoSigners] {
        let (file, format) = build(Input {
            kind,
            file: File::Bundle(2),
            carriers: 1,
            each: 1,
        });
        let options = VerifyOptions {
            signatures: SignaturePolicy::Any,
            ..VerifyOptions::integrity_only(NOW)
        };
        let run = |limit| {
            let budget = Budget {
                reports: Counter::new("reports", limit),
                ..budget(false)
            };
            verify_inner_budget(&file, &options, format, &budget)
        };
        assert_eq!(failures(&run(5).unwrap()), 2);
        let error = VerificationError::from_internal(
            run(4).unwrap_err(),
            crate::domain::ErrorCode::InternalError,
            crate::domain::Stage::Cms,
        );
        assert_eq!(
            error.code,
            crate::domain::ErrorCode::ResourceLimitExceeded,
            "{kind:?}"
        );
        assert_eq!(error.details["resource"], "reports");
        assert_eq!(error.details["bundle_package"], "p01.appx");
    }
}
