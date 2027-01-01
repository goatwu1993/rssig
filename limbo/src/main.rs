//! TEST-T028: run every x509-limbo case through rssig's path validation
//! (`rssig_engine::harness::verify_chain`) and through plain webpki, and
//! report agreement with limbo's expected result.
//!
//! Usage: `rssig-limbo <limbo.json> <output-dir> [--label <text>]
//! [--triaged <file>]`. Writes `results.jsonl` (one line per case, in corpus
//! order) and `summary.md` (totals, agreement per group, and the full lists)
//! to the output directory, and prints the totals. With `--triaged`, the
//! fail-open cases are compared with the triaged list (`limbo/triaged.txt`).
//! Exits 1 if any case panicked or could not be read, or a fail-open case is
//! not in the triaged list; 2 on a harness error (bad arguments, an
//! unreadable corpus or list, unwritable output).
//!
//! What each side is asked is in docs/limbo.md.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use rssig_engine::TrustStore;
use rssig_engine::harness::{Usage, algorithms, verify_chain};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use serde::Deserialize;
use serde_json::{Value, json};
use webpki::{
    EndEntityCert, ExpirationPolicy, KeyUsage, OwnedCertRevocationList, RevocationCheckDepth,
    RevocationOptionsBuilder, UnknownStatusPolicy, anchor_from_trusted_cert,
};

/// The validation time of a case that gives none: the day of the pinned
/// corpus commit (limbo's own harnesses use the wall clock; this does not).
const DEFAULT_TIME: &str = "2026-11-17T00:00:00+00:00";

#[derive(Deserialize)]
struct Limbo {
    version: u32,
    testcases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(default)]
    features: Vec<String>,
    validation_kind: String,
    trusted_certs: Vec<String>,
    untrusted_intermediates: Vec<String>,
    peer_certificate: String,
    validation_time: Option<String>,
    expected_result: String,
    expected_peer_name: Option<PeerName>,
    #[serde(default)]
    expected_peer_names: Vec<PeerName>,
    /// Recorded, never applied: neither rssig nor webpki takes a depth.
    max_chain_depth: Option<u64>,
    #[serde(default)]
    crls: Vec<String>,
}

#[derive(Deserialize)]
struct PeerName {
    kind: String,
    value: String,
}

/// A case's inputs as DER.
struct Prepared {
    roots: Vec<CertificateDer<'static>>,
    intermediates: Vec<CertificateDer<'static>>,
    leaf: CertificateDer<'static>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    time: u64,
    usage: Usage,
}

/// One side's verdict on a case.
enum Verdict {
    Accept,
    /// rssig's error code (or `trust_load:` and the Debug name of the
    /// trust-load code, or webpki's stage), and the message.
    Reject {
        code: String,
        message: String,
    },
    Panic(String),
    /// The harness could not read the case: no verdict, and the run fails.
    Unread(String),
}

impl Verdict {
    fn accepted(&self) -> Option<bool> {
        match self {
            Self::Accept => Some(true),
            Self::Reject { .. } => Some(false),
            Self::Panic(_) | Self::Unread(_) => None,
        }
    }

    fn json(&self) -> Value {
        match self {
            Self::Accept => json!({ "verdict": "accept" }),
            Self::Reject { code, message } => {
                json!({ "verdict": "reject", "code": code, "message": message })
            }
            Self::Panic(message) => json!({ "verdict": "panic", "message": message }),
            Self::Unread(message) => json!({ "verdict": "unread", "message": message }),
        }
    }

    fn code(&self) -> &str {
        match self {
            Self::Accept => "",
            Self::Reject { code, .. } => code,
            Self::Panic(_) => "panic",
            Self::Unread(_) => "unread",
        }
    }
}

/// webpki's verdict: the path, then the peer name where it can check one.
struct Webpki {
    path: Verdict,
    /// `None` when no name was checked: the path failed, limbo gives no
    /// name, or only names webpki cannot check (RFC 822).
    name: Option<Result<(), String>>,
    /// The name check panicked, after the path was accepted.
    name_panic: Option<String>,
}

impl Webpki {
    /// webpki's whole verdict, path and name; `None` on a panic or an
    /// unread case.
    fn accepted(&self) -> Option<bool> {
        if self.name_panic.is_some() {
            return None;
        }
        self.path
            .accepted()
            .map(|path| path && !matches!(self.name, Some(Err(_))))
    }

    fn panicked(&self) -> bool {
        matches!(self.path, Verdict::Panic(_)) || self.name_panic.is_some()
    }
}

/// How rssig's verdict compares with limbo's expected result.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    CorrectAccept,
    CorrectReject,
    /// limbo expects FAILURE and rssig accepts.
    FailOpen,
    /// limbo expects SUCCESS and rssig rejects.
    FailClosed,
    /// limbo expects FAILURE, webpki accepts the path and rejects only the
    /// peer name, which rssig never checks: not judged.
    NameOnly,
    Panic,
    /// The harness could not read the case (`Verdict::Unread`): not judged,
    /// listed, and the run exits 1.
    Unread,
    /// rssig accepts what limbo rejects, and webpki panicked (on the path or
    /// the name), so whether the case is name-only is unknown: not judged,
    /// listed, and the run exits 1.
    WebpkiPanic,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::CorrectAccept => "correct_accept",
            Self::CorrectReject => "correct_reject",
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
            Self::NameOnly => "not_applicable_name_only",
            Self::Panic => "panic",
            Self::Unread => "unread",
            Self::WebpkiPanic => "not_judged_webpki_panicked",
        }
    }
}

struct Outcome {
    id: String,
    group: String,
    /// limbo's `expected_result` as written.
    expected: String,
    /// Meaningless for an unread case, which is never judged.
    expected_success: bool,
    features: Vec<String>,
    max_chain_depth: Option<u64>,
    rssig: Verdict,
    webpki: Webpki,
    class: Class,
}

const USAGE: &str =
    "usage: rssig-limbo <limbo.json> <output-dir> [--label <text>] [--triaged <file>]";

/// The command line.
#[derive(Debug, PartialEq)]
struct Args {
    corpus: String,
    out: String,
    label: Option<String>,
    triaged: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut positional = Vec::new();
    let (mut label, mut triaged) = (None, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let slot = match arg.as_str() {
            "--label" => &mut label,
            "--triaged" => &mut triaged,
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => {
                positional.push(arg.clone());
                continue;
            }
        };
        let value = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{arg} given twice"));
        }
    }
    match <[String; 2]>::try_from(positional) {
        Ok([corpus, out]) => Ok(Args {
            corpus,
            out,
            label,
            triaged,
        }),
        Err(_) => Err("expected a corpus and an output directory".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&args).unwrap_or_else(|message| {
        eprintln!("rssig-limbo: {message}\n{USAGE}");
        std::process::exit(2);
    });
    match run(&args) {
        Ok(fails) => std::process::exit(i32::from(fails)),
        Err(message) => {
            eprintln!("rssig-limbo: {message}");
            std::process::exit(2);
        }
    }
}

fn run(args: &Args) -> Result<bool, String> {
    let corpus = args.corpus.as_str();
    let triage = match &args.triaged {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Some((
                path.as_str(),
                parse_triaged(&text).map_err(|e| format!("{path}: {e}"))?,
            ))
        }
        None => None,
    };
    let bytes = std::fs::read(corpus).map_err(|e| format!("{corpus}: {e}"))?;
    let limbo: Limbo = serde_json::from_slice(&bytes).map_err(|e| format!("{corpus}: {e}"))?;
    if limbo.version != 1 {
        return Err(format!(
            "{corpus}: limbo version {}, expected 1",
            limbo.version
        ));
    }
    let default_time = parse_time(DEFAULT_TIME).expect("the default time parses");
    // Panics are caught per case; std's own hook still prints each one, with
    // its location, on stderr.
    let crosscheck_before = rssig_engine::revocation_crosscheck_counts();
    let outcomes = evaluate_all(&limbo.testcases, |case| evaluate(case, default_time));
    let crosscheck_problem = crosscheck_since(
        crosscheck_before,
        limbo
            .testcases
            .iter()
            .zip(&outcomes)
            .any(|(case, o)| !case.crls.is_empty() && o.rssig.accepted() == Some(true)),
    );
    let crls = CrlsCompared {
        cases: limbo
            .testcases
            .iter()
            .filter(|c| !c.crls.is_empty())
            .count(),
        counts: rssig_engine::crl_differential_counts(),
    };
    let fails = report(
        args,
        triage.as_ref().map(|(path, t)| (*path, t)),
        &outcomes,
        rssig_engine::path_differential_counts(),
        crls,
    )?;
    match crosscheck_problem {
        Some(problem) => Err(problem),
        None => Ok(fails),
    }
}

/// CRL-T100: what the revocation cross-check compared over the run, printed
/// with the totals; the problem if it compared none (or found none it
/// cannot read by design, PATH-020, PATH-027 and PATH-045) though `with_crls`. The run takes a build with debug assertions
/// (`[profile.release]` in `Cargo.toml`), where the cross-check is compiled.
fn crosscheck_since(
    before: rssig_engine::RevocationCrosscheckCounts,
    with_crls: bool,
) -> Option<String> {
    let now = rssig_engine::revocation_crosscheck_counts();
    let delta = |field: fn(&rssig_engine::RevocationCrosscheckCounts) -> usize| {
        field(&now) - field(&before)
    };
    println!(
        "Revocation cross-check (CRL-T100): {} paths, {} certificates confirmed, {} predicted \
         (no nextUpdate), {} predicted (relative point), {} predicted (role alone), {} predicted (CRL date before 1970), {} predicted (long CRL value), {} predicted (CRL without extensions), {} predicted (issuer encoding), {} predicted (removeFromCRL), {} predicted (issuer name spelling), {} predicted (path length), {} predicted (CA signer), {} predicted (scope name), {} predicted (another key, CRL-007), {} predicted (revoked after signing, TIME-015, TIME-017), {} paths with a certificate webpki cannot \
         read (PATH-020, PATH-027, PATH-045), {} ambiguous-key rejections webpki cannot show.",
        delta(|c| c.paths),
        delta(|c| c.confirmed),
        delta(|c| c.without_next_update),
        delta(|c| c.issuer_relative_point),
        delta(|c| c.role_without_point),
        delta(|c| c.early_crl_date),
        delta(|c| c.long_crl_value),
        delta(|c| c.without_crl_extensions),
        delta(|c| c.issuer_encoding),
        delta(|c| c.remove_from_crl),
        delta(|c| c.issuer_name_spelling),
        delta(|c| c.path_length),
        delta(|c| c.ca_signer),
        delta(|c| c.scope_name),
        delta(|c| c.another_key),
        delta(|c| c.revoked_after_signing),
        delta(|c| c.unreadable_paths),
        delta(|c| c.unconfirmed_rejections),
    );
    (with_crls && delta(|c| c.paths) + delta(|c| c.unreadable_paths) == 0)
        .then(|| "the revocation cross-check (CRL-T100) compared no path".into())
}

/// What the CRL differential (CRL-T093) compared over a run, and how many
/// of its cases carry CRLs.
#[derive(Clone, Copy, Debug, Default)]
struct CrlsCompared {
    cases: usize,
    counts: rssig_engine::CrlDifferentialCounts,
}

impl CrlsCompared {
    /// CRL-T093: rssig's reader reads each CRL of a case the trust step loads
    /// for a verification (whose issuer names a root or a supplied
    /// certificate, `crl_may_apply`, and that x509-cert decodes), so a run
    /// with such a case and no compared reading ran without the CRL
    /// differential.
    fn problem(self) -> Option<String> {
        (self.cases > 0 && self.counts.admitted + self.counts.rejected == 0)
            .then(|| "the CRL differential (CRL-T093) compared no CRL reading".into())
    }
}

/// PATH-T028: rssig accepts a path only after a search, so a run with an
/// accepted case and no compared accepted search ran without the path
/// differential.
fn differential_problem(
    outcomes: &[Outcome],
    counts: rssig_engine::PathDifferentialCounts,
) -> Option<String> {
    let accepting = outcomes.iter().any(|o| o.rssig.accepted() == Some(true));
    // A predicted search counts only if rssig's builder accepted in it, and a
    // predicted signer only if rssig's builder accepted its search: it has no
    // search to compare, and its reading is all the differential can compare
    // (PATH-027, PATH-045).
    (accepting
        && counts.accepted + counts.predicted_accepted + counts.predicted_signers_accepted == 0)
        .then(|| "the path differential (PATH-T028) compared no accepted search".into())
}

/// Write the run's report for `outcomes`, with what the path differential
/// compared (`counts`), and print its totals; whether the run fails. A run
/// that ran without the differential is an error, after the report is
/// written.
fn report(
    args: &Args,
    triage: Option<(&str, &Triage)>,
    outcomes: &[Outcome],
    counts: rssig_engine::PathDifferentialCounts,
    crls: CrlsCompared,
) -> Result<bool, String> {
    let (corpus, out) = (args.corpus.as_str(), args.out.as_str());
    std::fs::create_dir_all(out).map_err(|e| format!("{out}: {e}"))?;
    let mut lines = String::new();
    for outcome in outcomes {
        lines.push_str(&results_line(outcome));
        lines.push('\n');
    }
    let results = format!("{out}/results.jsonl");
    std::fs::write(&results, lines).map_err(|e| format!("{results}: {e}"))?;
    let mut summary = with_differential(
        summary(outcomes, args.label.as_deref().unwrap_or(corpus)),
        counts,
        crls,
    );
    let problems = match triage {
        Some((list, triage)) => {
            let problems = triage_problems(outcomes, triage);
            summary.push_str(&triage_report(list, triage.len(), &problems));
            problems
        }
        None => Vec::new(),
    };
    let path = format!("{out}/summary.md");
    std::fs::write(&path, &summary).map_err(|e| format!("{path}: {e}"))?;
    // The totals: the summary up to its first list, then every triage
    // problem, so a failing run's log names the cases.
    let totals = summary.split("\n## Per group").next().unwrap_or("");
    println!("{totals}");
    if let Some((list, triage)) = triage {
        println!(
            "Triage `{list}`: {} cases listed, {} problems.",
            triage.len(),
            problems.len()
        );
        for problem in &problems {
            println!("triage problem: {problem}");
        }
    }
    println!("\nFull report: {path}\nPer case: {results}");
    // A CRL differential's difference panics before it is counted, and a
    // case that is not read never reaches it: with an rssig panic or an
    // unread case, which fail the run themselves, no reading compared is no
    // proof that the differential is missing.
    let failed_cases = outcomes
        .iter()
        .any(|o| matches!(o.class, Class::Panic | Class::Unread));
    let missing: Vec<String> = differential_problem(outcomes, counts)
        .into_iter()
        .chain(crls.problem().filter(|_| !failed_cases))
        .collect();
    if !missing.is_empty() {
        return Err(missing.join("; "));
    }
    Ok(run_fails(outcomes) || !problems.is_empty())
}

/// The one group whose name-only cases need no triage: bettertls is a
/// generated matrix of name constraints against a peer name, and a case of it
/// that fails only webpki's name check is a hostname mismatch by construction.
/// In any other group such a case may also break a certificate rule, so it
/// must be in the triaged list.
const NAME_MATRIX_GROUP: &str = "bettertls";

/// The triaged cases (`limbo/triaged.txt`): each case rssig accepts where
/// limbo expects FAILURE, with its class in docs/limbo.md: `2` deliberate,
/// `3` not applicable to code signing, `4` inherited from webpki, `n`
/// name-only (webpki rejects only the peer name, outside bettertls), `6`
/// deliberate like `2`, where webpki rejects the path. Class 5, an rssig-only
/// acceptance no entry allows, is a bug and is never listed.
type Triage = BTreeMap<String, char>;

/// One `<case id> <class>` per line; `#` starts a comment.
fn parse_triaged(text: &str) -> Result<Triage, String> {
    let mut triage = Triage::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = number + 1;
        let (id, class) = match line.split_whitespace().collect::<Vec<_>>()[..] {
            [id, class] => (id, class),
            _ => return Err(format!("line {at}: expected `<case id> <class>`")),
        };
        let class = match class {
            "2" => '2',
            "3" => '3',
            "4" => '4',
            "6" => '6',
            "n" => 'n',
            other => {
                return Err(format!(
                    "line {at}: class {other}, expected 2, 3, 4, 6 or n"
                ));
            }
        };
        if triage.insert(id.to_string(), class).is_some() {
            return Err(format!("line {at}: {id} listed twice"));
        }
    }
    Ok(triage)
}

/// Whether the triage must list `outcome`: rssig accepts it, limbo expects
/// FAILURE, and it is not a bettertls name-only case.
fn needs_triage(outcome: &Outcome) -> bool {
    match outcome.class {
        Class::FailOpen => true,
        Class::NameOnly => outcome.group != NAME_MATRIX_GROUP,
        _ => false,
    }
}

/// Every way this run and the triaged list disagree, one line each, in case
/// order; any one fails the run. The list is exact: it names every case that
/// needs triage and no other, so a fixed case's line cannot stay as a
/// standing allowance, and each listed case is still one webpki accepts too, or,
/// in class 6, one it still rejects.
fn triage_problems(outcomes: &[Outcome], triage: &Triage) -> Vec<String> {
    let by_id: BTreeMap<&str, &Outcome> = outcomes.iter().map(|o| (o.id.as_str(), o)).collect();
    let mut problems = BTreeMap::new();
    for outcome in outcomes.iter().filter(|o| needs_triage(o)) {
        if !triage.contains_key(&outcome.id) {
            let kind = match outcome.class {
                Class::NameOnly => "webpki rejects only its peer name",
                _ => "fail-open",
            };
            problems.insert(
                outcome.id.as_str(),
                format!("rssig accepts it, limbo expects FAILURE ({kind}), and it is not triaged"),
            );
        }
    }
    for (id, class) in triage {
        let problem = match by_id.get(id.as_str()) {
            None => "is not in this corpus".to_string(),
            Some(outcome) if !needs_triage(outcome) => format!(
                "is now `{}`: remove it from the list and mark its row fixed in docs/limbo.md",
                outcome.class.name()
            ),
            Some(outcome) if *class == '6' => match outcome.webpki.path.accepted() {
                Some(false) => continue,
                _ => "webpki's path check does not reject it: triage it as class 2".to_string(),
            },
            Some(outcome) if outcome.webpki.path.accepted() != Some(true) => {
                "is no longer accepted by webpki's path check: an rssig-only acceptance (class 5)"
                    .to_string()
            }
            Some(outcome) if *class == 'n' && outcome.class != Class::NameOnly => {
                "is listed name-only, but webpki's name check no longer rejects it: triage it as \
                 fail-open"
                    .to_string()
            }
            Some(_) => continue,
        };
        problems.insert(id.as_str(), format!("listed (class {class}) but {problem}"));
    }
    problems
        .into_iter()
        .map(|(id, problem)| format!("`{id}`: {problem}"))
        .collect()
}

/// The summary's section on the triaged list.
fn triage_report(list: &str, listed: usize, problems: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "\n## Against the triage (`{list}`)\n");
    let _ = writeln!(
        out,
        "| | Cases |\n| --- | ---: |\n\
         | Listed | {listed} |\n\
         | Problems (each fails the run) | {} |",
        problems.len()
    );
    if !problems.is_empty() {
        out.push('\n');
        for problem in problems {
            let _ = writeln!(out, "- {problem}");
        }
    }
    out
}

/// Whether the run fails (exit 1) whatever the triage says: a panic on
/// either side, or a case the harness could not read.
fn run_fails(outcomes: &[Outcome]) -> bool {
    outcomes
        .iter()
        .any(|o| matches!(o.class, Class::Panic | Class::Unread) || o.webpki.panicked())
}

/// Every case through `evaluate`, with a panic outside the guarded verifier
/// calls (a harness bug) recorded as an unread case with its message, so the
/// run still writes its report and fails.
fn evaluate_all(cases: &[Case], evaluate: impl Fn(&Case) -> Outcome) -> Vec<Outcome> {
    cases
        .iter()
        .map(|case| guard_case(case, || evaluate(case)))
        .collect()
}

fn guard_case(case: &Case, evaluate: impl FnOnce() -> Outcome) -> Outcome {
    catch_unwind(AssertUnwindSafe(evaluate)).unwrap_or_else(|payload| {
        let message = format!("harness panic: {}", panic_message(&*payload));
        Outcome {
            id: case.id.clone(),
            group: case.id.split("::").next().unwrap_or("").to_string(),
            expected: case.expected_result.clone(),
            expected_success: case.expected_result == "SUCCESS",
            features: case.features.clone(),
            max_chain_depth: case.max_chain_depth,
            rssig: Verdict::Unread(message.clone()),
            webpki: Webpki {
                path: Verdict::Unread(message),
                name: None,
                name_panic: None,
            },
            class: Class::Unread,
        }
    })
}

fn evaluate(case: &Case, default_time: u64) -> Outcome {
    let group = case.id.split("::").next().unwrap_or("").to_string();
    let expected = match case.expected_result.as_str() {
        "SUCCESS" => Ok(true),
        "FAILURE" => Ok(false),
        other => Err(format!("unknown expected_result {other}")),
    };
    let (rssig, webpki) = match expected.clone().and_then(|_| prepare(case, default_time)) {
        Ok(prepared) => {
            let path = guarded(|| run_webpki_path(&prepared));
            let webpki = match path {
                Verdict::Accept => guarded_names(|| check_names(case, &prepared)),
                path => Webpki {
                    path,
                    name: None,
                    name_panic: None,
                },
            };
            (guarded(|| run_rssig(&prepared)), webpki)
        }
        // A case the harness cannot read has no verdict on either side: it is
        // listed and fails the run, never counted as a rejection.
        Err(message) => {
            let webpki = Webpki {
                path: Verdict::Unread(message.clone()),
                name: None,
                name_panic: None,
            };
            (Verdict::Unread(message), webpki)
        }
    };
    let expected_success = expected.unwrap_or(false);
    Outcome {
        id: case.id.clone(),
        group,
        expected: case.expected_result.clone(),
        expected_success,
        features: case.features.clone(),
        max_chain_depth: case.max_chain_depth,
        class: classify(expected_success, &rssig, &webpki),
        rssig,
        webpki,
    }
}

/// How rssig's verdict compares with limbo's expected result.
fn classify(expected_success: bool, rssig: &Verdict, webpki: &Webpki) -> Class {
    match rssig {
        Verdict::Unread(_) => Class::Unread,
        Verdict::Panic(_) => Class::Panic,
        Verdict::Accept if expected_success => Class::CorrectAccept,
        Verdict::Accept if webpki.panicked() => Class::WebpkiPanic,
        Verdict::Accept
            if webpki.path.accepted() == Some(true) && matches!(webpki.name, Some(Err(_))) =>
        {
            Class::NameOnly
        }
        Verdict::Accept => Class::FailOpen,
        Verdict::Reject { .. } if expected_success => Class::FailClosed,
        Verdict::Reject { .. } => Class::CorrectReject,
    }
}

fn prepare(case: &Case, default_time: u64) -> Result<Prepared, String> {
    let certificate = |pem: &str| {
        CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| format!("certificate PEM: {e:?}"))
    };
    let usage = match case.validation_kind.as_str() {
        "SERVER" => Usage::ServerAuth,
        "CLIENT" => Usage::ClientAuth,
        other => return Err(format!("unknown validation_kind {other}")),
    };
    let time = match &case.validation_time {
        Some(text) => parse_time(text).ok_or_else(|| format!("validation_time {text}"))?,
        None => default_time,
    };
    Ok(Prepared {
        roots: case
            .trusted_certs
            .iter()
            .map(|pem| certificate(pem))
            .collect::<Result<_, _>>()?,
        intermediates: case
            .untrusted_intermediates
            .iter()
            .map(|pem| certificate(pem))
            .collect::<Result<_, _>>()?,
        leaf: certificate(&case.peer_certificate)?,
        crls: case
            .crls
            .iter()
            .map(|pem| {
                CertificateRevocationListDer::from_pem_slice(pem.as_bytes())
                    .map_err(|e| format!("CRL PEM: {e:?}"))
            })
            .collect::<Result<_, _>>()?,
        time,
        usage,
    })
}

/// Run `f`, recording a panic as the verdict.
fn guarded(f: impl FnOnce() -> Verdict) -> Verdict {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|payload| Verdict::Panic(panic_message(&*payload)))
}

/// webpki's verdict after its path accepted: the name check `f`, with a
/// panic in it recorded beside the accepted path.
fn guarded_names(f: impl FnOnce() -> Option<Result<(), String>>) -> Webpki {
    let (name, name_panic) = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(name) => (name, None),
        Err(payload) => (None, Some(panic_message(&*payload))),
    };
    Webpki {
        path: Verdict::Accept,
        name,
        name_panic,
    }
}

/// A caught panic's message; where it happened is on stderr, from std's
/// panic hook.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".into())
}

/// rssig: each trusted certificate a configured root, each CRL loaded,
/// revocation checked exactly when the case has a CRL, no signing time.
fn run_rssig(case: &Prepared) -> Verdict {
    let mut store = TrustStore::default();
    let loaded = case
        .roots
        .iter()
        .try_for_each(|root| store.add_roots(root))
        .and_then(|()| case.crls.iter().try_for_each(|crl| store.add_crl(crl)));
    if let Err(error) = loaded {
        return Verdict::Reject {
            code: format!("trust_load:{:?}", error.code()),
            message: error.to_string(),
        };
    }
    let intermediates: Vec<&[u8]> = case.intermediates.iter().map(|c| c.as_ref()).collect();
    match verify_chain(
        &store,
        &case.leaf,
        &intermediates,
        case.usage,
        case.time,
        !case.crls.is_empty(),
    ) {
        Ok(_) => Verdict::Accept,
        Err(error) => Verdict::Reject {
            code: serde_json::to_value(error.code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", error.code)),
            message: error.message,
        },
    }
}

/// webpki as limbo's own rustls harness drives it: every root that webpki
/// takes as an anchor, the usage, and with CRLs the whole chain checked,
/// unknown status denied and CRL expiry enforced.
fn run_webpki_path(case: &Prepared) -> Verdict {
    let reject = |code: &str, message: String| Verdict::Reject {
        code: code.into(),
        message,
    };
    let anchors: Vec<_> = case
        .roots
        .iter()
        .filter_map(|root| anchor_from_trusted_cert(root).ok())
        .collect();
    if anchors.is_empty() {
        return reject("anchor", "no root is a usable trust anchor".into());
    }
    let crls = match case
        .crls
        .iter()
        .map(|crl| OwnedCertRevocationList::from_der(crl).map(webpki::CertRevocationList::from))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(crls) => crls,
        Err(error) => return reject("crl", format!("{error:?}")),
    };
    let crl_refs: Vec<_> = crls.iter().collect();
    let revocation = match RevocationOptionsBuilder::new(&crl_refs) {
        Ok(builder) => Some(
            builder
                .with_depth(RevocationCheckDepth::Chain)
                .with_status_policy(UnknownStatusPolicy::Deny)
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build(),
        ),
        // Only for an empty list: no CRL, no revocation check.
        Err(_) => None,
    };
    let leaf = match EndEntityCert::try_from(&case.leaf) {
        Ok(leaf) => leaf,
        Err(error) => return reject("leaf", format!("{error:?}")),
    };
    // No wildcard: a new `Usage` must name its webpki usage here.
    let usage = match case.usage {
        Usage::ServerAuth => KeyUsage::server_auth(),
        Usage::ClientAuth => KeyUsage::client_auth(),
        Usage::CodeSigning => KeyUsage::required(&[43, 6, 1, 5, 5, 7, 3, 3]),
    };
    match leaf.verify_for_usage(
        algorithms(),
        &anchors,
        &case.intermediates,
        UnixTime::since_unix_epoch(Duration::from_secs(case.time)),
        usage,
        revocation,
        None,
    ) {
        Ok(_) => Verdict::Accept,
        Err(error) => reject("path", format!("{error:?}")),
    }
}

/// webpki's peer-name check of every DNS or IP name limbo expects.
fn check_names(case: &Case, prepared: &Prepared) -> Option<Result<(), String>> {
    let names: Vec<&PeerName> = case
        .expected_peer_name
        .iter()
        .chain(&case.expected_peer_names)
        .filter(|name| matches!(name.kind.as_str(), "DNS" | "IP"))
        .collect();
    if names.is_empty() {
        return None;
    }
    let leaf = EndEntityCert::try_from(&prepared.leaf).ok()?;
    Some(names.iter().try_for_each(|name| {
        let server = ServerName::try_from(name.value.as_str())
            .map_err(|_| format!("{} {} is not a server name", name.kind, name.value))?;
        leaf.verify_is_valid_for_subject_name(&server)
            .map_err(|e| format!("{} {}: {e:?}", name.kind, name.value))
    }))
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` as Unix seconds; a fraction
/// is dropped. Anything else, an out-of-range field or a date that does not
/// exist included, is `None`.
fn parse_time(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if bytes.len() < 20 || separators.iter().any(|&(at, c)| bytes[at] != c) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| {
        let digits = text.get(range)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<i64>().ok())?
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month)
        || !(1..=month_days[usize::try_from(month - 1).ok()?]).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.find(|c: char| !c.is_ascii_digit())?;
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    let offset = if rest == "Z" {
        0
    } else {
        let sign = match rest.as_bytes() {
            [b'+', _, _, b':', _, _] => 1,
            [b'-', _, _, b':', _, _] => -1,
            _ => return None,
        };
        let parse = |digits: &str| {
            digits
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| digits.parse::<i64>().ok())?
        };
        let (hours, minutes) = (parse(&rest[1..3])?, parse(&rest[4..6])?);
        if hours > 23 || minutes > 59 {
            return None;
        }
        sign * (hours * 3600 + minutes * 60)
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hour * 3600 + minute * 60 + second - offset).ok()
}

/// `text` for a Markdown table cell, on one line.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn results_line(outcome: &Outcome) -> String {
    let name = match (&outcome.webpki.name, &outcome.webpki.name_panic) {
        (_, Some(message)) => json!({ "verdict": "panic", "message": message }),
        (None, None) => Value::Null,
        (Some(Ok(())), None) => json!({ "verdict": "accept" }),
        (Some(Err(message)), None) => json!({ "verdict": "reject", "message": message }),
    };
    json!({
        "id": outcome.id,
        "group": outcome.group,
        "expected": outcome.expected,
        "features": outcome.features,
        "max_chain_depth": outcome.max_chain_depth,
        "rssig": outcome.rssig.json(),
        "webpki": { "path": outcome.webpki.path.json(), "name": name },
        "class": outcome.class.name(),
    })
    .to_string()
}

/// `summary` with what the path differential (PATH-T028) and the CRL
/// differential (CRL-T093) compared, after the totals: every search rssig's
/// harness made with rssig's own path builder ran webpki's beside it, every
/// CRL rssig's reader read was read by webpki's too (with the number of
/// cases carrying CRLs), and a difference panics, which is an rssig panic
/// above and fails the run.
fn with_differential(
    summary: String,
    counts: rssig_engine::PathDifferentialCounts,
    crls: CrlsCompared,
) -> String {
    let rows = format!(
        "\n## Path differential (PATH-T028)\n\n\
         webpki ran beside rssig's own path builder, the one rssig uses, on \
         every search and every root loaded; any \
         difference panics (an rssig panic above).\n\n\
         | | Count |\n| --- | ---: |\n\
         | Searches compared: accepted | {} |\n\
         | Searches compared: rejected | {} |\n\
         | Searches compared with the prediction where a certificate, a root or the search's names have a predicted difference (PATH-003, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023, PATH-027, PATH-037, PATH-039, PATH-044, PATH-045), or the search more path-build calls than webpki allows (LIMIT-001) | {} |\n\
         | of them, rssig's builder accepted | {} |\n\
         | Signers with a predicted difference, read as predicted (PATH-027, PATH-045) | {} |\n\
         | of them, rssig's builder accepted | {} |\n\
         | Signers compared | {} |\n\
         | Root sets compared | {} |\n\
         | Roots compared as loaded | {} |\n",
        counts.accepted,
        counts.rejected,
        counts.predicted,
        counts.predicted_accepted,
        counts.predicted_signers,
        counts.predicted_signers_accepted,
        counts.signers,
        counts.anchors,
        counts.roots
    );
    let rows = format!(
        "{rows}\n## CRL differential (CRL-T093)\n\n\
         webpki read every CRL rssig's own CRL reader read; any difference \
         panics (an rssig panic above). None is skipped.\n\n\
         | | Count |\n| --- | ---: |\n\
         | Cases with CRLs | {} |\n\
         | CRL readings compared: admitted | {} |\n\
         | CRL readings compared: rejected | {} |\n",
        crls.cases, crls.counts.admitted, crls.counts.rejected
    );
    match summary.find("\n## Per group") {
        Some(at) => format!("{}{rows}{}", &summary[..at], &summary[at..]),
        None => summary + &rows,
    }
}

fn summary(outcomes: &[Outcome], label: &str) -> String {
    let mut out = String::new();
    let count = |class: Class| outcomes.iter().filter(|o| o.class == class).count();
    let judged = outcomes
        .iter()
        .filter(|o| {
            !matches!(
                o.class,
                Class::NameOnly | Class::Panic | Class::Unread | Class::WebpkiPanic
            )
        })
        .count();
    let webpki_agree = |o: &Outcome| o.webpki.accepted() == Some(o.expected_success);
    let _ = writeln!(out, "# x509-limbo: rssig and webpki\n");
    let _ = writeln!(out, "Corpus: {label}  ");
    let _ = writeln!(
        out,
        "Cases without a validation_time are judged at {DEFAULT_TIME}.\n"
    );
    let _ = writeln!(out, "| | Cases |\n| --- | ---: |");
    let _ = writeln!(out, "| Total | {} |", outcomes.len());
    let _ = writeln!(
        out,
        "| limbo expects SUCCESS / FAILURE | {} / {} |",
        outcomes.iter().filter(|o| o.expected == "SUCCESS").count(),
        outcomes.iter().filter(|o| o.expected == "FAILURE").count()
    );
    let _ = writeln!(
        out,
        "| Not judged for rssig: fails only the peer-name check | {} |",
        count(Class::NameOnly)
    );
    let _ = writeln!(out, "| Judged for rssig | {judged} |");
    let _ = writeln!(
        out,
        "| rssig correct accept | {} |",
        count(Class::CorrectAccept)
    );
    let _ = writeln!(
        out,
        "| rssig correct reject | {} |",
        count(Class::CorrectReject)
    );
    let _ = writeln!(
        out,
        "| rssig fail-open (accepts, limbo FAILURE) | {} |",
        count(Class::FailOpen)
    );
    let _ = writeln!(
        out,
        "| rssig fail-closed (rejects, limbo SUCCESS) | {} |",
        count(Class::FailClosed)
    );
    let _ = writeln!(out, "| rssig panic | {} |", count(Class::Panic));
    let _ = writeln!(
        out,
        "| Not read by the harness (no verdict; fails the run) | {} |",
        count(Class::Unread)
    );
    let _ = writeln!(
        out,
        "| Not judged: rssig accepts, limbo FAILURE, webpki panicked | {} |",
        count(Class::WebpkiPanic)
    );
    let _ = writeln!(
        out,
        "| webpki (path and name) agrees with limbo | {} |",
        outcomes.iter().filter(|o| webpki_agree(o)).count()
    );
    let _ = writeln!(
        out,
        "| webpki panic | {} |",
        outcomes.iter().filter(|o| o.webpki.panicked()).count()
    );
    let disagree: Vec<&Outcome> = outcomes
        .iter()
        .filter(|o| match (o.rssig.accepted(), o.webpki.path.accepted()) {
            (Some(rssig), Some(webpki)) => rssig != webpki,
            _ => false,
        })
        .collect();
    let _ = writeln!(
        out,
        "| rssig and webpki's path verdict differ | {} |",
        disagree.len()
    );

    let _ = writeln!(out, "\n## Per group\n");
    let _ = writeln!(
        out,
        "| Group | Cases | rssig judged | rssig agrees | fail-open | fail-closed | name-only | other not judged | webpki agrees |"
    );
    let _ = writeln!(
        out,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    let mut groups: BTreeMap<&str, Vec<&Outcome>> = BTreeMap::new();
    for outcome in outcomes {
        groups.entry(&outcome.group).or_default().push(outcome);
    }
    for (group, members) in &groups {
        let of = |class: Class| members.iter().filter(|o| o.class == class).count();
        let judged = members
            .iter()
            .filter(|o| {
                !matches!(
                    o.class,
                    Class::NameOnly | Class::Panic | Class::Unread | Class::WebpkiPanic
                )
            })
            .count();
        let _ = writeln!(
            out,
            "| {group} | {} | {judged} | {} | {} | {} | {} | {} | {} |",
            members.len(),
            of(Class::CorrectAccept) + of(Class::CorrectReject),
            of(Class::FailOpen),
            of(Class::FailClosed),
            of(Class::NameOnly),
            of(Class::Panic) + of(Class::Unread) + of(Class::WebpkiPanic),
            members.iter().filter(|o| webpki_agree(o)).count(),
        );
    }

    fn webpki_word(o: &Outcome) -> &str {
        match o.webpki.accepted() {
            Some(true) => "accepts",
            Some(false) => "rejects",
            None if o.webpki.name_panic.is_some() => "panics (name check)",
            None => o.webpki.path.code(),
        }
    }
    let list = |out: &mut String, title: &str, class: Class| {
        let members: Vec<&Outcome> = outcomes.iter().filter(|o| o.class == class).collect();
        let _ = writeln!(out, "\n## {title} ({})\n", members.len());
        if members.is_empty() {
            return;
        }
        let _ = writeln!(
            out,
            "| Case | rssig | webpki | Features |\n| --- | --- | --- | --- |"
        );
        for o in members {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                o.id,
                match &o.rssig {
                    Verdict::Accept => "accepts".to_string(),
                    Verdict::Panic(message) | Verdict::Unread(message) => {
                        format!("`{}`: {}", o.rssig.code(), cell(message))
                    }
                    other => format!("`{}`", other.code()),
                },
                webpki_word(o),
                o.features.join(", ")
            );
        }
    };
    list(
        &mut out,
        "Fail-open: limbo expects FAILURE, rssig accepts",
        Class::FailOpen,
    );
    list(
        &mut out,
        "Fail-closed: limbo expects SUCCESS, rssig rejects",
        Class::FailClosed,
    );
    list(&mut out, "rssig panics", Class::Panic);
    list(&mut out, "Not read by the harness", Class::Unread);
    list(
        &mut out,
        "Not judged: rssig accepts, limbo expects FAILURE, webpki panicked",
        Class::WebpkiPanic,
    );

    let _ = writeln!(
        out,
        "\n## rssig and webpki's path verdict differ ({})\n",
        disagree.len()
    );
    if !disagree.is_empty() {
        let _ = writeln!(
            out,
            "| Case | limbo | rssig | webpki path |\n| --- | --- | --- | --- |"
        );
        for o in disagree {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                o.id,
                if o.expected_success {
                    "SUCCESS"
                } else {
                    "FAILURE"
                },
                match &o.rssig {
                    Verdict::Accept => "accepts".to_string(),
                    other => format!("`{}`", other.code()),
                },
                match &o.webpki.path {
                    Verdict::Accept => "accepts".to_string(),
                    Verdict::Reject { message, .. } => format!("rejects: {message}"),
                    Verdict::Panic(message) => format!("panics: {message}"),
                    Verdict::Unread(message) => format!("unread: {message}"),
                },
            );
        }
    }
    let webpki_panics: Vec<&Outcome> = outcomes.iter().filter(|o| o.webpki.panicked()).collect();
    let _ = writeln!(out, "\n## webpki panics ({})\n", webpki_panics.len());
    for o in webpki_panics {
        let message = match (&o.webpki.path, &o.webpki.name_panic) {
            (_, Some(message)) => format!("name check: {message}"),
            (Verdict::Panic(message), None) => format!("path: {message}"),
            _ => String::new(),
        };
        let _ = writeln!(out, "- `{}`: {}", o.id, message.replace('\n', " "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_parse_as_limbo_writes_them() {
        assert_eq!(parse_time("1970-01-01T00:00:00+00:00"), Some(0));
        assert_eq!(parse_time("2024-01-01T00:00:00+00:00"), Some(1_704_067_200));
        assert_eq!(
            parse_time("2024-01-01T00:00:00.123+00:00"),
            Some(1_704_067_200)
        );
        assert_eq!(parse_time("2024-01-01T01:00:00+01:00"), Some(1_704_067_200));
        assert_eq!(parse_time("2023-12-31T23:00:00-01:00"), Some(1_704_067_200));
        assert_eq!(parse_time("2024-01-01T00:00:00Z"), Some(1_704_067_200));
        assert_eq!(parse_time("2024-02-29T00:00:00Z"), Some(1_709_164_800));
    }

    /// Counts of a run whose differential compared searches.
    fn compared() -> rssig_engine::PathDifferentialCounts {
        rssig_engine::PathDifferentialCounts {
            accepted: 1,
            rejected: 1,
            ..Default::default()
        }
    }

    /// PATH-T028: a run that accepted a case without comparing an accepted
    /// search fails, after its report is written; one that accepted nothing
    /// need not have compared one.
    #[test]
    fn a_run_without_the_differential_fails_after_its_report() {
        let scratch = Scratch::new("no-differential");
        let args = Args {
            corpus: "corpus".into(),
            out: scratch.path("out"),
            label: None,
            triaged: None,
        };
        let accepted = [outcome("SUCCESS", Verdict::Accept, webpki(Verdict::Accept))];
        let none = rssig_engine::PathDifferentialCounts::default();
        assert_eq!(
            report(&args, None, &accepted, none, CrlsCompared::default()),
            Err("the path differential (PATH-T028) compared no accepted search".into())
        );
        let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
        assert!(
            summary.contains("| Searches compared: accepted | 0 |"),
            "{summary}"
        );
        assert!(std::fs::metadata(scratch.path("out/results.jsonl")).is_ok());
        assert_eq!(
            report(&args, None, &accepted, compared(), CrlsCompared::default()),
            Ok(false)
        );
        // A predicted search (PATH-027) is an accepted one only if rssig's
        // builder accepted in it, and a signer with a predicted difference,
        // which has no search, only if rssig's builder accepted its search.
        let predicted = |searches: (usize, usize), signers: (usize, usize)| {
            rssig_engine::PathDifferentialCounts {
                predicted: searches.0,
                predicted_accepted: searches.1,
                predicted_signers: signers.0,
                predicted_signers_accepted: signers.1,
                ..Default::default()
            }
        };
        for counts in [predicted((1, 1), (0, 0)), predicted((0, 0), (1, 1))] {
            assert_eq!(
                report(&args, None, &accepted, counts, CrlsCompared::default()),
                Ok(false)
            );
        }
        for counts in [predicted((1, 0), (0, 0)), predicted((0, 0), (1, 0))] {
            assert_eq!(
                report(&args, None, &accepted, counts, CrlsCompared::default()),
                Err("the path differential (PATH-T028) compared no accepted search".into())
            );
        }
        let rejected = [outcome(
            "FAILURE",
            Verdict::Reject {
                code: "untrusted_root".into(),
                message: String::new(),
            },
            webpki(Verdict::Accept),
        )];
        assert!(report(&args, None, &rejected, none, CrlsCompared::default()).is_ok());
    }

    /// CRL-T093: a run with a case that carries CRLs and no compared CRL
    /// reading fails, after its report is written; one without such a case
    /// need not have compared one.
    #[test]
    fn a_run_without_the_crl_differential_fails_after_its_report() {
        let scratch = Scratch::new("no-crl-differential");
        let args = Args {
            corpus: "corpus".into(),
            out: scratch.path("out"),
            label: None,
            triaged: None,
        };
        let accepted = [outcome("SUCCESS", Verdict::Accept, webpki(Verdict::Accept))];
        let uncompared = CrlsCompared {
            cases: 1,
            ..Default::default()
        };
        assert_eq!(
            report(&args, None, &accepted, compared(), uncompared),
            Err("the CRL differential (CRL-T093) compared no CRL reading".into())
        );
        let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
        assert!(summary.contains("| Cases with CRLs | 1 |"), "{summary}");
        let read = CrlsCompared {
            cases: 1,
            counts: rssig_engine::CrlDifferentialCounts {
                admitted: 0,
                rejected: 1,
            },
        };
        assert_eq!(report(&args, None, &accepted, compared(), read), Ok(false));
        // A case rssig panicked on (a CRL differential's difference, say)
        // fails the run itself, and is not misreported as a missing
        // differential.
        let panicked = [outcome(
            "SUCCESS",
            Verdict::Panic("CRL-T093 CRL differential: webpki differs".into()),
            webpki(Verdict::Accept),
        )];
        assert_eq!(
            report(&args, None, &panicked, compared(), uncompared),
            Ok(true)
        );
        // Both differentials missing: both are reported.
        let none = rssig_engine::PathDifferentialCounts::default();
        assert_eq!(
            report(&args, None, &accepted, none, uncompared),
            Err(
                "the path differential (PATH-T028) compared no accepted search; \
                 the CRL differential (CRL-T093) compared no CRL reading"
                    .into()
            )
        );
    }

    /// PATH-T028: the differential's counts sit after the totals, which a
    /// run prints, and before the per-group lists.
    #[test]
    fn the_differential_counts_follow_the_totals() {
        let counts = rssig_engine::PathDifferentialCounts {
            roots: 6,
            signers: 5,
            anchors: 4,
            accepted: 3,
            rejected: 2,
            predicted: 7,
            predicted_accepted: 6,
            predicted_signers: 8,
            predicted_signers_accepted: 5,
        };
        let crls = CrlsCompared {
            cases: 9,
            counts: rssig_engine::CrlDifferentialCounts {
                admitted: 8,
                rejected: 7,
            },
        };
        let text = with_differential("# totals\n\n## Per group\nrows\n".into(), counts, crls);
        let totals = text.split("\n## Per group").next().unwrap();
        assert!(
            totals.contains("| Searches compared: accepted | 3 |"),
            "{text}"
        );
        assert!(
            totals.contains(
                "| Searches compared with the prediction where a certificate, a root \
                 or the search's names have a predicted difference (PATH-003, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023, PATH-027, PATH-037, PATH-039, PATH-044, PATH-045), or the search more path-build calls than webpki allows (LIMIT-001) | 7 |"
            ),
            "{text}"
        );
        assert!(
            totals.contains("| of them, rssig's builder accepted | 6 |"),
            "{text}"
        );
        assert!(
            totals.contains(
                "| Signers with a predicted difference, read as predicted (PATH-027, PATH-045) | 8 |"
            ),
            "{text}"
        );
        assert!(
            totals.contains("| of them, rssig's builder accepted | 5 |"),
            "{text}"
        );
        assert!(
            totals.contains("| Searches compared: rejected | 2 |"),
            "{text}"
        );
        assert!(totals.contains("| Signers compared | 5 |"), "{text}");
        assert!(totals.contains("| Root sets compared | 4 |"), "{text}");
        assert!(
            totals.contains("| Roots compared as loaded | 6 |"),
            "{text}"
        );
        assert!(totals.contains("| Cases with CRLs | 9 |"), "{text}");
        assert!(
            totals.contains("| CRL readings compared: admitted | 8 |"),
            "{text}"
        );
        assert!(
            totals.contains("| CRL readings compared: rejected | 7 |"),
            "{text}"
        );
        assert!(text.ends_with("## Per group\nrows\n"), "{text}");
    }

    /// A harness bug that panics outside the guarded verifier calls leaves
    /// an unread case with its message, not an aborted run.
    #[test]
    fn a_panic_in_the_harness_itself_is_an_unread_case() {
        let cases = [case("FAILURE", "2024-01-01T00:00:00Z")];
        let outcomes = evaluate_all(&cases, |_| panic!("boom"));
        assert!(outcomes[0].class == Class::Unread);
        assert!(
            matches!(&outcomes[0].rssig, Verdict::Unread(m) if m == "harness panic: boom"),
            "{}",
            results_line(&outcomes[0])
        );
        assert!(run_fails(&outcomes));
        let outcome = guard_case(&case("FAILURE", "2024-01-01T00:00:00Z"), || panic!("boom"));
        assert!(outcome.class == Class::Unread);
        assert!(
            matches!(&outcome.rssig, Verdict::Unread(m) if m.starts_with("harness panic: boom"))
        );
        assert!(matches!(outcome.webpki.path, Verdict::Unread(_)));
        assert_eq!(outcome.expected, "FAILURE");
        assert!(run_fails(&[outcome]));
    }

    /// An rssig panic is in no judged count and in the group's "other not
    /// judged" column.
    #[test]
    fn an_rssig_panic_is_not_judged() {
        let reject = Verdict::Reject {
            code: "x".into(),
            message: String::new(),
        };
        let o = outcome("FAILURE", Verdict::Panic("p".into()), webpki(reject));
        let text = summary(&[o], "test");
        assert!(text.contains("| Judged for rssig | 0 |"), "{text}");
        assert!(
            text.contains("| group | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |"),
            "{text}"
        );
    }

    /// `run` end to end on a one-case corpus the harness cannot read: the
    /// report is written, the case is listed, and the run fails.
    #[test]
    fn a_run_writes_its_report_and_fails_on_an_unread_case() {
        let scratch = Scratch::new("unread-run");
        let dir = scratch.0.clone();
        let corpus = dir.join("limbo.json");
        let one = serde_json::to_value(json!({
            "version": 1,
            "testcases": [{
                "id": "group::unread",
                "validation_kind": "SERVER",
                "trusted_certs": [],
                "untrusted_intermediates": [],
                "peer_certificate": "not PEM",
                "validation_time": null,
                "expected_result": "FAILURE",
                "expected_peer_name": null,
                "max_chain_depth": null,
            }],
        }))
        .unwrap();
        std::fs::write(&corpus, one.to_string()).unwrap();
        let out = dir.join("out");
        let fails = run(&Args {
            corpus: corpus.to_str().unwrap().into(),
            out: out.to_str().unwrap().into(),
            label: None,
            triaged: None,
        })
        .unwrap();
        assert!(fails);
        let summary = std::fs::read_to_string(out.join("summary.md")).unwrap();
        assert!(summary.contains("| Not read by the harness (no verdict; fails the run) | 1 |"));
        let listed = summary
            .split("## Not read by the harness (1)")
            .nth(1)
            .unwrap_or("");
        assert!(
            listed.contains("| `group::unread` | `unread`: "),
            "{summary}"
        );
        let results = std::fs::read_to_string(out.join("results.jsonl")).unwrap();
        assert!(results.contains("\"class\":\"unread\""), "{results}");
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn arguments_parse_in_any_order() {
        let args = parse_args(&strings(&[
            "c.json",
            "--triaged",
            "t.txt",
            "out",
            "--label",
            "L",
        ]));
        assert_eq!(
            args,
            Ok(Args {
                corpus: "c.json".into(),
                out: "out".into(),
                label: Some("L".into()),
                triaged: Some("t.txt".into()),
            })
        );
        for bad in [
            &["c.json"][..],
            &["c.json", "out", "extra"],
            &["c.json", "out", "--label"],
            &["c.json", "out", "--nope", "x"],
            &["c.json", "out", "--label", "a", "--label", "b"],
        ] {
            assert!(parse_args(&strings(bad)).is_err(), "{bad:?}");
        }
    }

    /// A scratch directory, removed however the test ends.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("rssig-limbo-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_triaged_list_parses_ids_and_classes() {
        let triage = parse_triaged("# comment\n\na::b 2 # why\nc::d 4\ne::f n\n").unwrap();
        assert_eq!(triage.len(), 3);
        assert_eq!(triage["a::b"], '2');
        assert_eq!(triage["e::f"], 'n');
        for bad in ["a::b", "a::b 5", "a::b 1", "a::b 2 3", "a::b 2\na::b 3"] {
            assert!(parse_triaged(bad).is_err(), "{bad}");
        }
    }

    fn in_group(group: &str, name: &str, mut o: Outcome) -> Outcome {
        o.group = group.into();
        o.id = format!("{group}::{name}");
        o
    }

    fn rejects() -> Verdict {
        Verdict::Reject {
            code: "x".into(),
            message: String::new(),
        }
    }

    fn name_only() -> Outcome {
        let rejected_name = Webpki {
            path: Verdict::Accept,
            name: Some(Err("mismatch".into())),
            name_panic: None,
        };
        outcome("FAILURE", Verdict::Accept, rejected_name)
    }

    /// The list is exact. A case that needs triage and is not listed is a
    /// problem; so is a listed case that no longer needs it, is not in the
    /// corpus, is no longer accepted by webpki, or is listed name-only while
    /// webpki's name check accepts.
    #[test]
    fn every_disagreement_with_the_triaged_list_is_a_problem() {
        let open = || outcome("FAILURE", Verdict::Accept, webpki(Verdict::Accept));
        let outcomes = [
            in_group("rfc5280", "open", open()),
            in_group("rfc5280", "name", name_only()),
            in_group("bettertls", "name", name_only()),
            in_group(
                "rfc5280",
                "fixed",
                outcome("FAILURE", rejects(), webpki(rejects())),
            ),
            in_group(
                "rfc5280",
                "only-rssig",
                outcome("FAILURE", Verdict::Accept, webpki(rejects())),
            ),
            in_group("rfc5280", "name-now-ok", open()),
        ];
        // Exactly the cases that need triage: no problem. bettertls's
        // name-only case needs none.
        let exact = parse_triaged(
            "rfc5280::open 4\nrfc5280::name n\nrfc5280::only-rssig 4\nrfc5280::name-now-ok 3\n",
        )
        .unwrap();
        let problems = triage_problems(&outcomes, &exact);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with(
            "`rfc5280::only-rssig`: listed (class 4) but is no longer accepted by webpki"
        ));
        // Nothing listed: every case that needs triage is named.
        let problems = triage_problems(&outcomes, &Triage::new());
        let named: Vec<&str> = problems
            .iter()
            .map(|p| p.split('`').nth(1).unwrap())
            .collect();
        assert_eq!(
            named,
            [
                "rfc5280::name",
                "rfc5280::name-now-ok",
                "rfc5280::only-rssig",
                "rfc5280::open"
            ]
        );
        assert!(
            problems[0].contains("webpki rejects only its peer name"),
            "{problems:?}"
        );
        assert!(
            problems[3].contains("(fail-open), and it is not triaged"),
            "{problems:?}"
        );
        // Stale, unknown and wrongly classed lines.
        let stale = parse_triaged(
            "rfc5280::open 4\nrfc5280::name n\nrfc5280::fixed 2\nno::such 3\n\
             rfc5280::name-now-ok n\nbettertls::name n\n",
        )
        .unwrap();
        let problems = triage_problems(&outcomes, &stale).join("\n");
        assert!(
            problems.contains("`rfc5280::fixed`: listed (class 2) but is now `correct_reject`"),
            "{problems}"
        );
        assert!(
            problems.contains("`no::such`: listed (class 3) but is not in this corpus"),
            "{problems}"
        );
        assert!(
            problems.contains("`rfc5280::name-now-ok`: listed (class n) but is listed name-only"),
            "{problems}"
        );
        assert!(
            problems.contains(
                "`bettertls::name`: listed (class n) but is now `not_applicable_name_only`"
            ),
            "{problems}"
        );
        assert!(
            problems.contains("`rfc5280::only-rssig`: rssig accepts it"),
            "{problems}"
        );
        // An acceptance of rssig's alone is class 6 and no other, and only it is.
        let alone = parse_triaged(
            "rfc5280::open 6\nrfc5280::name n\nrfc5280::only-rssig 6\nrfc5280::name-now-ok 4\n",
        )
        .unwrap();
        let problems = triage_problems(&outcomes, &alone);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains("`rfc5280::open`: listed (class 6) but webpki's path check does"),
            "{problems:?}"
        );
        let wrong = parse_triaged(
            "rfc5280::open 4\nrfc5280::name n\nrfc5280::only-rssig 2\nrfc5280::name-now-ok 4\n",
        )
        .unwrap();
        let problems = triage_problems(&outcomes, &wrong);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains("rssig-only acceptance"),
            "{problems:?}"
        );
    }

    /// The run's report with a triaged list: a problem fails the run and is
    /// in the summary; an exact list lets it pass; without a list nothing is
    /// compared.
    #[test]
    fn a_triage_problem_fails_the_report() {
        let scratch = Scratch::new("triage-report");
        let args = Args {
            corpus: "corpus".into(),
            out: scratch.path("out"),
            label: None,
            triaged: None,
        };
        let open = [outcome("FAILURE", Verdict::Accept, webpki(Verdict::Accept))];
        let empty = Triage::new();
        assert!(
            report(
                &args,
                Some(("t.txt", &empty)),
                &open,
                compared(),
                CrlsCompared::default()
            )
            .unwrap()
        );
        let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
        assert!(
            summary.contains("## Against the triage (`t.txt`)"),
            "{summary}"
        );
        assert!(
            summary.contains("| Problems (each fails the run) | 1 |"),
            "{summary}"
        );
        assert!(
            summary.contains("- `group::FAILURE`: rssig accepts it"),
            "{summary}"
        );
        let listed = parse_triaged("group::FAILURE 4").unwrap();
        assert!(
            !report(
                &args,
                Some(("t.txt", &listed)),
                &open,
                compared(),
                CrlsCompared::default()
            )
            .unwrap()
        );
        assert!(!report(&args, None, &open, compared(), CrlsCompared::default()).unwrap());
        let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
        assert!(!summary.contains("## Against the triage"), "{summary}");
    }

    /// `run` reads `--triaged` and applies it: a listed case the corpus lacks
    /// fails the run, and a list that is missing or does not parse is a
    /// harness error.
    #[test]
    fn a_run_applies_the_triaged_list_it_is_given() {
        let scratch = Scratch::new("triage-run");
        std::fs::write(
            scratch.path("limbo.json"),
            r#"{"version":1,"testcases":[]}"#,
        )
        .unwrap();
        let run_with = |list: Option<&str>| {
            if let Some(list) = list {
                std::fs::write(scratch.path("triaged.txt"), list).unwrap();
            }
            run(&Args {
                corpus: scratch.path("limbo.json"),
                out: scratch.path("out"),
                label: None,
                triaged: Some(scratch.path("triaged.txt")),
            })
        };
        assert!(run_with(None).is_err(), "a missing list");
        assert!(
            run_with(Some("a::b 9\n")).is_err(),
            "a list that does not parse"
        );
        assert_eq!(run_with(Some("")), Ok(false));
        assert_eq!(run_with(Some("no::such 2\n")), Ok(true));
        let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
        assert!(
            summary.contains("- `no::such`: listed (class 2) but is not in this corpus"),
            "{summary}"
        );
    }

    /// `limbo/triaged.txt` is exactly docs/limbo.md's two triage tables, the
    /// fail-open one without its class-1 rows (fixed since the last run) and
    /// the name-only one, with the same classes.
    #[test]
    fn the_triaged_list_matches_the_documented_triage() {
        let root = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let list = std::fs::read_to_string(format!("{root}/limbo/triaged.txt")).unwrap();
        let triage = parse_triaged(&list).unwrap();
        let doc = std::fs::read_to_string(format!("{root}/docs/limbo.md")).unwrap();
        let mut documented = Triage::new();
        for heading in ["\n### Fail-open\n", "\n### Name-only outside bettertls\n"] {
            let table = doc
                .split(heading)
                .nth(1)
                .and_then(|rest| rest.split("\n### ").next())
                .unwrap_or_else(|| panic!("docs/limbo.md has no {heading:?} section"));
            let rows: Vec<&str> = table.lines().filter(|l| l.starts_with("| `")).collect();
            assert!(!rows.is_empty(), "{heading:?}");
            for row in rows {
                let cells: Vec<&str> = row.split(" | ").collect();
                let id = cells[0].trim_start_matches("| `").trim_end_matches('`');
                let class = match cells[1] {
                    "1" => continue,
                    "2" => '2',
                    "3" => '3',
                    "4" => '4',
                    "6" => '6',
                    "n" => 'n',
                    other => panic!("{id}: class {other}"),
                };
                assert!(documented.insert(id.to_string(), class).is_none(), "{id}");
            }
        }
        assert_eq!(triage, documented);
    }

    #[test]
    fn a_malformed_time_does_not_parse() {
        for text in [
            "2024-01-01",
            "2024/01/01T00:00:00Z",
            "2024-01-01 00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-01-32T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00+01:00junk",
            "2024-01-01T00:00:00+0100",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00",
            "+024-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }

    fn case(expected_result: &str, validation_time: &str) -> Case {
        serde_json::from_value(json!({
            "id": "group::case",
            "validation_kind": "SERVER",
            "trusted_certs": [],
            "untrusted_intermediates": [],
            "peer_certificate": "",
            "validation_time": validation_time,
            "expected_result": expected_result,
            "expected_peer_name": null,
            "max_chain_depth": null,
        }))
        .unwrap()
    }

    /// A case the harness cannot read is never a verdict: not a correct
    /// reject on either side, whatever limbo expects.
    #[test]
    fn a_case_the_harness_cannot_read_is_unread_not_a_rejection() {
        for (expected, time) in [
            ("FAILURE", "not a time"),
            ("SUCCESS", "not a time"),
            ("MAYBE", "2024-01-01T00:00:00Z"),
        ] {
            let outcome = evaluate(&case(expected, time), 0);
            assert!(outcome.class == Class::Unread, "{expected} {time}");
            assert!(matches!(outcome.rssig, Verdict::Unread(_)));
            assert!(matches!(outcome.webpki.path, Verdict::Unread(_)));
            assert_eq!(outcome.webpki.accepted(), None);
        }
    }

    /// A panic in the name check is webpki's panic, and keeps the path
    /// verdict it came after, so the case stays in the rssig-and-webpki
    /// path comparison.
    #[test]
    fn a_panic_in_the_name_check_is_webpkis_panic_beside_its_path() {
        let webpki = guarded_names(|| panic!("boom"));
        assert!(matches!(webpki.path, Verdict::Accept));
        assert_eq!(webpki.name_panic.as_deref(), Some("boom"));
        assert!(webpki.panicked());
        assert_eq!(webpki.accepted(), None);
        let webpki = guarded_names(|| Some(Err("mismatch".into())));
        assert!(!webpki.panicked());
        assert_eq!(webpki.accepted(), Some(false));
    }

    fn outcome(expected: &str, rssig: Verdict, webpki: Webpki) -> Outcome {
        let expected_success = expected == "SUCCESS";
        Outcome {
            id: format!("group::{expected}"),
            group: "group".into(),
            expected: expected.into(),
            expected_success,
            features: Vec::new(),
            max_chain_depth: None,
            class: classify(expected_success, &rssig, &webpki),
            rssig,
            webpki,
        }
    }

    fn webpki(path: Verdict) -> Webpki {
        Webpki {
            path,
            name: None,
            name_panic: None,
        }
    }

    /// An unread case or a panic on either side fails the run; nothing
    /// else does.
    #[test]
    fn the_run_fails_on_an_unread_case_or_a_panic() {
        let reject = || Verdict::Reject {
            code: "x".into(),
            message: String::new(),
        };
        let fine = outcome("FAILURE", reject(), webpki(reject()));
        let open = outcome("FAILURE", Verdict::Accept, webpki(Verdict::Accept));
        assert!(!run_fails(&[fine, open]));
        let unread = Verdict::Unread("bad".into());
        assert!(run_fails(&[outcome(
            "MAYBE",
            unread,
            webpki(Verdict::Unread("bad".into()))
        )]));
        assert!(run_fails(&[outcome(
            "FAILURE",
            Verdict::Panic("p".into()),
            webpki(reject())
        )]));
        assert!(run_fails(&[outcome(
            "FAILURE",
            reject(),
            webpki(Verdict::Panic("p".into()))
        )]));
        let named = guarded_names(|| panic!("boom"));
        assert!(run_fails(&[outcome("FAILURE", reject(), named)]));
    }

    /// An unread case is in neither the judged count nor limbo's
    /// SUCCESS / FAILURE totals, keeps its expected_result as written, and
    /// is listed with its reason.
    #[test]
    fn an_unread_case_is_listed_with_its_reason_and_never_counted() {
        let unread = || Verdict::Unread("unknown expected_result MAYBE".into());
        let outcomes = [
            outcome("MAYBE", unread(), webpki(unread())),
            outcome("FAILURE", Verdict::Accept, webpki(Verdict::Accept)),
        ];
        let text = summary(&outcomes, "test");
        assert!(
            text.contains("| limbo expects SUCCESS / FAILURE | 0 / 1 |"),
            "{text}"
        );
        assert!(text.contains("| Judged for rssig | 1 |"), "{text}");
        assert!(
            text.contains("| rssig fail-open (accepts, limbo FAILURE) | 1 |"),
            "{text}"
        );
        assert!(text.contains("| Not read by the harness (no verdict; fails the run) | 1 |"));
        assert!(
            text.contains("`unread`: unknown expected_result MAYBE"),
            "{text}"
        );
        assert!(
            text.contains("| group | 2 | 1 | 0 | 1 | 0 | 0 | 1 | 0 |"),
            "{text}"
        );
        let line: Value = serde_json::from_str(&results_line(&outcomes[0])).unwrap();
        assert_eq!(line["expected"], "MAYBE");
        assert_eq!(line["class"], "unread");
        // An unread case limbo states an expectation for counts in limbo's
        // totals, never in the judged ones.
        let outcomes = [outcome("FAILURE", unread(), webpki(unread()))];
        let text = summary(&outcomes, "test");
        assert!(
            text.contains("| limbo expects SUCCESS / FAILURE | 0 / 1 |"),
            "{text}"
        );
        assert!(text.contains("| Judged for rssig | 0 |"), "{text}");
    }

    /// When webpki's name check panics on a case rssig accepts and limbo
    /// rejects, whether it is name-only is unknown: it is not judged, and
    /// the lists say webpki panicked.
    #[test]
    fn a_name_check_panic_leaves_a_fail_open_candidate_unjudged() {
        let panicked = guarded_names(|| panic!("boom"));
        let o = outcome("FAILURE", Verdict::Accept, panicked);
        assert!(o.class == Class::WebpkiPanic);
        let path = outcome(
            "FAILURE",
            Verdict::Accept,
            webpki(Verdict::Panic("p".into())),
        );
        assert!(path.class == Class::WebpkiPanic);
        let text = summary(&[o, path], "test");
        assert!(
            text.contains("| Not judged: rssig accepts, limbo FAILURE, webpki panicked | 2 |"),
            "{text}"
        );
        assert!(
            text.contains("| group | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |"),
            "{text}"
        );
        assert!(
            text.contains("| rssig fail-open (accepts, limbo FAILURE) | 0 |"),
            "{text}"
        );
        assert!(text.contains("| Judged for rssig | 0 |"), "{text}");
        assert!(text.contains("| accepts | panics (name check) |"), "{text}");
        assert!(
            text.contains("- `group::FAILURE`: name check: boom"),
            "{text}"
        );
    }

    #[test]
    fn rssig_accepting_what_only_the_name_check_rejects_is_name_only() {
        let named = |name| Webpki {
            path: Verdict::Accept,
            name,
            name_panic: None,
        };
        let mismatch = named(Some(Err("mismatch".into())));
        assert!(classify(false, &Verdict::Accept, &mismatch) == Class::NameOnly);
        assert!(classify(false, &Verdict::Accept, &named(None)) == Class::FailOpen);
        assert!(classify(true, &Verdict::Accept, &mismatch) == Class::CorrectAccept);
        let reject = Verdict::Reject {
            code: "x".into(),
            message: String::new(),
        };
        assert!(classify(true, &reject, &mismatch) == Class::FailClosed);
        assert!(classify(false, &reject, &mismatch) == Class::CorrectReject);
    }
}
