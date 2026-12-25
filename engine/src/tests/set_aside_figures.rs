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
    domain::{SignaturePolicy, VerificationError},
    format::Format,
    result::{Rejection, Signature, Verification},
    verify::verify_inner_budget,
};
use std::collections::BTreeMap;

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

impl Kind {
    /// The error of one set aside, as [`ending`] says it.
    fn set_aside(self) -> &'static str {
        match self {
            Kind::Empty => "MalformedCms (expected 2 DER fields, got 0)",
            Kind::Algorithm | Kind::LongAlgorithm => {
                "UnsupportedAlgorithm (unsupported digest OID)"
            }
            Kind::BadCertificate => {
                "MalformedCms (invalid embedded certificate: \
                 ASN.1 DER message is incomplete: expected 3, actual 2 at DER byte 2)"
            }
            // Of several SignerInfos: a certificate among them that did not
            // decode would be another message.
            _ => "MalformedCms (an Authenticode SignedData holds more than one SignerInfo)",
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

fn run(file: &[u8], format: Format, today: bool) -> Result<Verification, Rejection> {
    let options = VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..VerifyOptions::integrity_only(NOW)
    };
    verify_inner_budget(file, &options, format, &budget(today)).map_err(|error| {
        let error = VerificationError::from_internal(
            error,
            crate::domain::ErrorCode::InternalError,
            crate::domain::Stage::Cms,
        );
        Rejection::new(error, crate::domain::Policy::of(&options, false))
    })
}

/// How many signatures `outcomes` says failed.
pub(super) fn failed(outcomes: &[Signature]) -> usize {
    let failed = outcomes.iter().filter(|outcome| !outcome.is_verified());
    failed.count()
}

fn failures(result: &Verification) -> usize {
    let of_members = result.members.iter().map(failures);
    failed(&result.signatures) + of_members.sum::<usize>()
}

/// How a verification ended: `verifies`, or its error; then each error of the
/// signatures that failed, a bundle's members' included, and how many had it.
/// An error is its code with `details.failure`, `details.resource` or, with
/// neither, its message. So a row whose signatures fail for
/// another reason than it is meant to measure ends otherwise, though the file
/// verifies all the same.
pub(super) fn ending(result: &Result<Verification, Rejection>) -> String {
    fn said(error: &VerificationError) -> String {
        let named = ["failure", "resource"]
            .iter()
            .find_map(|key| error.details.get(*key)?.as_str());
        let why = named.map_or_else(|| error.message.clone(), str::to_owned);
        format!("{:?} ({why})", error.code)
    }
    fn count(signatures: &[Signature], failed: &mut BTreeMap<String, usize>) {
        for error in signatures.iter().filter_map(|one| one.result().err()) {
            *failed.entry(said(error)).or_default() += 1;
        }
    }
    fn walk(result: &Verification, failed: &mut BTreeMap<String, usize>) {
        count(&result.signatures, failed);
        for member in &result.members {
            walk(member, failed);
        }
    }
    let mut failed = BTreeMap::new();
    let mut ending = match result {
        Ok(result) => {
            walk(result, &mut failed);
            "verifies".to_owned()
        }
        Err(rejection) => {
            count(rejection.signatures(), &mut failed);
            said(rejection.error())
        }
    };
    for (error, times) in failed {
        ending.push_str(&format!("; {times} {error}"));
    }
    ending
}

/// Runs each of `rows`, its number and what it is, in a process of its own,
/// `test` run again with the number as [`given_row`] reads it, and prints the line it prints
/// after `row: `. When all have run it fails, naming each row whose process
/// failed, as one does that ends otherwise than its row says, or printed none.
/// A row's process does not inherit [`FILE`]: one left set would have each row
/// measure that file and not its own.
pub(super) fn each_row(test: &str, rows: &[(usize, String)]) {
    let mut wrong = Vec::new();
    for (row, what) in rows {
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact", test])
            .arg(format!("{ROW}{row}"))
            .env_remove(FILE)
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&run.stdout);
        let line = printed.lines().find_map(|line| line.split_once("row: "));
        match line {
            Some((_, line)) => std::println!("{line}"),
            None => std::println!("{what}: printed no row"),
        }
        if !run.status.success() || line.is_none() {
            let said = String::from_utf8_lossy(&run.stderr);
            wrong.push(format!("{what}: {}\n{}", run.status, said.trim()));
        }
    }
    let (count, all) = (wrong.len(), rows.len());
    assert!(
        wrong.is_empty(),
        "{count} of {all} rows:\n{}",
        wrong.join("\n")
    );
}

/// Those of `rows` that contain the text of `RSSIG_FIGURE_ONLY`, or all,
/// with their numbers.
pub(super) fn chosen(rows: impl Iterator<Item = String>) -> Vec<(usize, String)> {
    let only = std::env::var("RSSIG_FIGURE_ONLY").unwrap_or_default();
    let chosen: Vec<_> = rows
        .enumerate()
        .filter(|(_, what)| what.contains(&only))
        .collect();
    // A text that matches no row would run nothing and pass.
    assert!(
        !chosen.is_empty(),
        "RSSIG_FIGURE_ONLY={only:?} matches no row"
    );
    chosen
}

/// What goes before the number of the row a process is to run, in an argument
/// of its own: for the test harness the exact name of one more test, which none
/// has.
const ROW: &str = "row=";

/// The row this process is to run, or none for the one that runs them all. No
/// variable of the environment says it: one left set would have the whole test
/// run that row alone and pass.
pub(super) fn given_row() -> Option<usize> {
    std::env::args().find_map(|given| given.strip_prefix(ROW)?.parse().ok())
}

/// Names the file a row verifies, for the process [`verify_apart`] starts.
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

fn print_row(input: Input, today: bool, ends: &str) {
    let Ok(at) = std::env::var(FILE) else {
        return verify_apart(input);
    };
    let file = std::fs::read(at).unwrap();
    let format = input.file.format();
    reset_peak();
    let (before, spent) = (peak(), processor_time());
    let start = std::time::Instant::now();
    let result = run(&file, format, today);
    let (took, spent) = (start.elapsed(), processor_time() - spent);
    // The peak is of the result and the answer its JSON is written from.
    let answer = match &result {
        Ok(result) => Ok(result.answer(crate::Include::none())),
        Err(rejection) => Err(rejection.answer()),
    };
    let after = peak();
    let size = match &answer {
        Ok(answer) => json(answer),
        Err(answer) => json(answer),
    };
    let ended = ending(&result);
    std::println!(
        "row: {input:?} of {} octets, {}: file {:.1} KiB, {took:.2?} ({spent:.2} s of processor time), peak {} MiB ({} before), JSON {:.3} MiB, {ended}",
        input.kind.der().len(),
        if today { "today" } else { "only reports" },
        file.len() as f64 / 1024.0,
        after / 1024,
        before / 1024,
        size as f64 / MIB as f64,
    );
    assert_eq!(ended, ends, "{input:?} today={today}");
}

/// What signatures set aside whole cost, each line of a process of its
/// own, which reads the file another built; `RSSIG_FIGURE_ONLY=<text>`
/// prints only the rows whose input, as the line begins, contains the text.
/// Each row says how it ends ([`ending`]); the test fails, when every row has
/// run, if one ends otherwise.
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
    const REPORTS: &str = "ResourceLimitExceeded (reports)";
    let mut rows = Vec::new();
    let mut add = |kind, file, carriers, each, ends: [&str; 2]| {
        let input = Input {
            kind,
            file,
            carriers,
            each,
        };
        rows.extend(
            [true, false].map(|today| (input, today, ends[usize::from(!today)].to_owned())),
        );
    };
    let refused = |by: &str| format!("ResourceLimitExceeded ({by})");
    // A PE each of whose `carriers` that is judged fails, with these others.
    let failing = |carriers: usize, others: &str| {
        let own = "InvalidSignature (CMS signature verification: signature error)";
        format!("{own}; {carriers} {own}; {others}")
    };
    for kind in SMALL {
        let why = kind.set_aside();
        let aside = format!("verifies; 63 {why}");
        // As many as today's `cms_objects`, and as many as `reports` would
        // allow were each charged one.
        add(kind, File::Pe, 1, 63, [&aside; 2]);
        let whole = failing(1, &format!("63 {why}"));
        add(kind, File::FailingPe, 1, 63, [&whole; 2]);
        // One attribute, whole; and one in each signature 64 reports allow.
        let objects = &refused("cms_objects");
        add(kind, File::Pe, 1, VALUES, [objects, REPORTS]);
        // The largest of these files is read under neither.
        let large = matches!(kind, Kind::ManySigners).then(|| refused("decoded_bytes"));
        let first = large.as_ref().unwrap_or(objects);
        add(kind, File::Pe, 64, VALUES, [first, REPORTS]);
        // The primary, the first carrier and 62 more; then the refusal, which
        // does not mask the primary's failure.
        let most = |by| {
            failing(
                2,
                &sorted([format!("62 {why}"), format!("1 {}", refused(by))]),
            )
        };
        let today = large.clone().unwrap_or_else(|| most("cms_objects"));
        add(
            kind,
            File::FailingPe,
            64,
            VALUES,
            [&today, &most("reports")],
        );
        // As many as the 4 MiB of the signature parts hold (APPX-014).
        let room = 4 * MIB - 64 * 2000;
        let most = (room / kind.der().len()).min(64 * VALUES);
        let carriers = most.div_ceil(VALUES);
        add(kind, File::Package, 1, 63, [&aside; 2]);
        let each = most / carriers;
        add(kind, File::Package, carriers, each, [objects, REPORTS]);
        let each = (most / 63).min(VALUES);
        add(kind, File::Bundle(63), 1, each, [objects, REPORTS]);
    }
    // What one costs for its octets, whatever their number: as many as the
    // 4 MiB hold, and more of the last two in a PE.
    let why = Kind::LongAlgorithm.set_aside();
    let aside = format!("verifies; 1 {why}");
    add(Kind::LongAlgorithm, File::Package, 1, 1, [&aside; 2]);
    let whole = failing(1, &format!("1 {why}"));
    add(Kind::LongAlgorithm, File::FailingPe, 1, 1, [&whole; 2]);
    let octets = &refused("cms_bytes");
    for kind in [Kind::Certificates, Kind::DenseCertificates] {
        let why = kind.set_aside();
        let most = (4 * MIB - 5000) / kind.der().len();
        let aside = format!("verifies; {most} {why}");
        add(
            kind,
            File::Package,
            1,
            most,
            [&refused("certificates"), &aside],
        );
        let aside = format!("verifies; 63 {why}");
        add(kind, File::Pe, 1, 63, [octets, &aside]);
        // Of the smaller, the primary is read before a counter refuses.
        let today = match kind {
            Kind::Certificates => octets.clone(),
            _ => failing(1, &sorted([format!("1 {why}"), format!("1 {octets}")])),
        };
        let whole = failing(1, &format!("63 {why}"));
        add(kind, File::FailingPe, 1, 63, [&today, &whole]);
    }
    // The most memory for the octets, which the largest one decides; and the
    // same certificate where a signature that verifies holds it.
    for certificates in [1, 16, 24] {
        let kind = Kind::LongNames(certificates);
        let why = kind.set_aside();
        let aside = format!("verifies; 1 {why}");
        let whole = failing(1, &format!("1 {why}"));
        let over = failing(1, &format!("1 {octets}"));
        let today = if certificates == 1 {
            [&aside, &whole]
        } else {
            [octets, &over]
        };
        add(kind, File::Pe, 1, 1, [today[0], &aside]);
        add(kind, File::FailingPe, 1, 1, [today[1], &whole]);
        let decoded = &refused("decoded_bytes");
        let today = if certificates == 24 {
            decoded
        } else {
            "verifies"
        };
        add(kind, File::VerifyingPe, 1, 0, [today, "verifies"]);
    }
    if let Some(row) = given_row() {
        let (input, today, ends) = &rows[row];
        return print_row(*input, *today, ends);
    }
    let rows = rows
        .iter()
        .map(|(input, today, _)| format!("{input:?} today={today}"));
    each_row("tests::set_aside_figures::set_aside_figures", &chosen(rows));
}

/// Two failures and their counts as [`ending`] lists them, by their names.
fn sorted(mut two: [String; 2]) -> String {
    two.sort_by_key(|one| one.split_once(' ').unwrap().1.to_owned());
    two.join("; ")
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
        let outcomes = &result.signatures[1..];
        assert_eq!(
            (outcomes.len(), failed(outcomes)),
            (nested.len(), nested.len())
        );
        // Each as the result's answer prints it.
        let answer = result.answer(crate::Include::none());
        let outcomes = &answer.signatures[1..];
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
            assert_eq!(failed(&result.signatures), most);
            let primary = result.signatures[0].result().unwrap();
            assert_eq!(primary.timestamp().is_some(), timestamped);
            let error = run(&file(most + 1), Format::Pe, true)
                .unwrap_err()
                .into_error();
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
