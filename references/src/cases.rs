//! What each case asks, as jobs for the references.
use crate::cms::{self, Signature, Stamp};
use rssig_engine::format::{Format, detect};
use rssig_engine::parse::{Appx, Cab, Msi, Navx, Pe, Powershell, Rdp, Wsh};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// The codes rssig gives for what neither reference reads: the file around
/// the signature, the digests of it, a retrieval of CRLs that failed, and
/// rssig's own limits.
const NOT_THE_SIGNATURES: [&str; 31] = [
    "appx_digest_mismatch",
    "appx_publisher_mismatch",
    "block_hash_mismatch",
    "cab_digest_mismatch",
    "duplicate_certificate_entry",
    "extended_digest_mismatch",
    "file_not_in_catalog",
    "image_digest_mismatch",
    "invalid_appx",
    "invalid_cab",
    "invalid_certificate_table",
    "invalid_msi",
    "invalid_navx",
    "invalid_pe",
    "invalid_powershell",
    "invalid_rdp",
    "invalid_wsh",
    "msi_digest_mismatch",
    "navx_digest_mismatch",
    "package_digest_mismatch",
    "page_hash_mismatch",
    "read_failed",
    "resource_limit_exceeded",
    "script_digest_mismatch",
    "unsigned",
    "unsupported_appx",
    "unsupported_format",
    "unsupported_rdp_scope",
    "crl_fetch_aborted",
    "crl_fetch_denied",
    "crl_fetch_failed",
];

/// One part of a signature, as a line of `jobs.tsv`. The columns, in order:
/// number, kind, the CMS, what it signs or `-`, the signer's index, the
/// signature around it or `-`, the roots, the CRLs, the time of the path, the
/// time of the revocation check, whether trust is asked, whether revocation
/// is, and the usage. A file is its number under `blobs/`.
#[derive(Default)]
pub struct Job {
    pub kind: &'static str,
    pub columns: [String; 11],
}

/// A primary signature with those nested in it, each as the jobs that must
/// all be accepted for it to verify.
pub type Primary = Vec<Vec<usize>>;

pub struct Compared {
    pub id: String,
    pub decision: String,
    /// `accept`, or the code of rssig's refusal.
    pub rssig: String,
    pub primaries: Vec<Primary>,
    /// `--signatures any`: one signature of each primary is enough.
    pub any: bool,
}

#[derive(Default)]
pub struct Plan {
    pub jobs: Vec<Job>,
    pub blobs: Vec<Vec<u8>>,
    numbers: HashMap<Vec<u8>, usize>,
    /// The case being planned has such a part.
    incomplete: bool,
    pub compared: Vec<Compared>,
    /// The compared cases with a part that could not be taken apart, and so
    /// is not asked about on its own.
    pub lost: BTreeSet<String>,
    /// The other cases, by the reason they cannot be compared.
    pub skipped: BTreeMap<&'static str, Vec<String>>,
}

/// What a command asks of every file.
struct Asked {
    roots: String,
    crls: String,
    now: u64,
    trust: bool,
    revocation: bool,
    any: bool,
}

impl Plan {
    fn blob(&mut self, bytes: &[u8]) -> String {
        let next = self.blobs.len();
        let number = *self.numbers.entry(bytes.to_vec()).or_insert(next);
        if number == next {
            self.blobs.push(bytes.to_vec());
        }
        number.to_string()
    }

    pub fn write(&self, out: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(out.join("blobs"))?;
        for (number, bytes) in self.blobs.iter().enumerate() {
            std::fs::write(out.join("blobs").join(number.to_string()), bytes)?;
        }
        let lines: String = self
            .jobs
            .iter()
            .enumerate()
            .map(|(number, job)| format!("{number}\t{}\t{}\n", job.kind, job.columns.join("\t")))
            .collect();
        std::fs::write(out.join("jobs.tsv"), lines)
    }

    /// The jobs of `signature` and, after it, of each one nested in it.
    fn signatures(
        &mut self,
        signature: &Signature,
        asked: &Asked,
        usage: &str,
        depth: usize,
    ) -> Primary {
        self.incomplete |= signature.lost;
        let whole = self.blob(&signature.cms);
        let content = match &signature.content {
            Some(content) => self.blob(content),
            None => "-".into(),
        };
        let mut own = Vec::new();
        let mut nested = Vec::new();
        // One it cannot take apart is still asked about, as one signer's.
        let unread = [cms::Signer::default()];
        let signers = if signature.signers.is_empty() {
            &unread[..]
        } else {
            &signature.signers
        };
        for (index, signer) in signers.iter().enumerate() {
            let mut at = asked.now;
            let signed = self.blob(&signer.signature);
            for stamp in &signer.timestamps {
                at = stamp.at.unwrap_or(asked.now);
                let (kind, part) = match &stamp.stamp {
                    Stamp::Token(token) => ("token", self.blob(token)),
                    Stamp::Counter(counter) => ("counter", self.blob(counter)),
                };
                // OpenSSL finds the countersigner in a SignedData of its own.
                own.push(self.job(
                    kind,
                    [part, signed.clone(), index.to_string(), whole.clone()],
                    asked,
                    at,
                    "time",
                ));
            }
            own.push(self.job(
                "signature",
                [
                    whole.clone(),
                    content.clone(),
                    index.to_string(),
                    "-".into(),
                ],
                asked,
                at,
                usage,
            ));
            // rssig reads nested signatures to depth eight (LIMIT-004).
            if depth < 8 {
                for inner in &signer.nested {
                    nested.extend(self.signatures(
                        &cms::read(inner, None),
                        asked,
                        usage,
                        depth + 1,
                    ));
                }
            }
        }
        nested.insert(0, own);
        nested
    }

    fn job(
        &mut self,
        kind: &'static str,
        part: [String; 4],
        asked: &Asked,
        at: u64,
        usage: &str,
    ) -> usize {
        let [cms, content, index, outer] = part;
        let yes = |set: bool| if set { "1".to_owned() } else { "0".to_owned() };
        self.jobs.push(Job {
            kind,
            columns: [
                cms,
                content,
                index,
                outer,
                asked.roots.clone(),
                asked.crls.clone(),
                at.to_string(),
                asked.now.to_string(),
                yes(asked.trust),
                yes(asked.trust && asked.revocation),
                usage.to_owned(),
            ],
        });
        self.jobs.len() - 1
    }
}

/// The signatures a file embeds, a bundle's own before its packages', with
/// the usage its signers need; `None` when rssig's parser finds none.
fn embedded(bytes: &[u8], name: &str) -> Option<(Vec<Signature>, &'static str)> {
    let one = |cms: &[u8]| Some((vec![cms::read(cms, None)], "code"));
    match detect(bytes, Some(name)).ok()? {
        Format::Pe => one(Pe::parse(bytes).ok()?.signature().ok()?),
        Format::Msi => one(Msi::parse(bytes).ok()?.signature()),
        Format::Cab => one(Cab::parse(bytes).ok()?.signature()),
        Format::Catalog => one(bytes),
        Format::Navx => one(Navx::parse(bytes).ok()?.signature()),
        Format::Powershell => one(Powershell::parse(bytes).ok()?.signature()),
        Format::PowershellXml => one(Powershell::parse_xml(bytes).ok()?.signature()),
        Format::Wsh(kind) => one(Wsh::parse(bytes, kind).ok()?.signature()),
        Format::Appx => {
            let appx = Appx::parse(bytes).ok()?;
            let mut found = vec![cms::read(appx.signature(), None)];
            if appx.is_bundle() {
                for package in appx.bundle_packages().ok()? {
                    found.push(cms::read(
                        Appx::parse(package.bytes).ok()?.signature(),
                        None,
                    ));
                }
            }
            Some((found, "code"))
        }
        // An RDP signer has a choice of usages (RDP-003), which is no purpose
        // of either reference.
        Format::Rdp => {
            let rdp = Rdp::parse(bytes).ok()?;
            Some((
                vec![cms::read(rdp.signature(), Some(rdp.canonical_bytes()))],
                "any",
            ))
        }
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// The files of the responses a case's CRL source gives.
fn responses(case: &Value) -> Vec<&str> {
    let by_url = case["crl_responses"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.values());
    let by_certificate = case["crl_certificate_responses"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.values());
    let mut found: Vec<&str> = by_url.filter_map(Value::as_str).collect();
    for answer in by_certificate {
        found.extend(answer.as_str());
        let crls = answer["crls"].as_array().into_iter().flatten();
        found.extend(crls.filter_map(|crl| crl["file"].as_str()));
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Sort every case of the suite into those compared and those that cannot be.
pub fn plan(suite: &Value, tests: &Path) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut read_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut file = |path: String| -> Result<Vec<u8>, String> {
        if let Some(bytes) = read_files.get(&path) {
            return Ok(bytes.clone());
        }
        let bytes = std::fs::read(tests.join(&path)).map_err(|error| format!("{path}: {error}"))?;
        read_files.insert(path, bytes.clone());
        Ok(bytes)
    };
    let cases = suite["cases"].as_array().ok_or("the suite has no cases")?;
    let mut alone = BTreeSet::new();
    let mut batches = Vec::new();
    for case in cases {
        let id = case["id"].as_str().ok_or("a case without an ID")?;
        let command = strings(&case["command"]);
        let mut skip = |reason| plan.skipped.entry(reason).or_default().push(id.to_owned());
        if command.first() != Some(&"verify") {
            skip("it verifies nothing");
            continue;
        }
        if case["expect"]["exit_code"].as_u64() > Some(1) {
            skip("rssig refuses the command");
            continue;
        }
        let Some(input) = case["input"].as_str() else {
            batches.push((id.to_owned(), strings(&case["inputs"])));
            skip("a batch: each file has a case of its own");
            continue;
        };
        alone.insert(input.to_owned());
        let mut paths: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut now = None;
        for (flag, value) in command.iter().zip(command.iter().skip(1)) {
            match *flag {
                "--roots" | "--crl" | "--catalog" => {
                    paths.entry(flag).or_default().push((*value).to_owned())
                }
                "--time" => now = value.parse().ok(),
                _ => {}
            }
        }
        let has = |flag: &str| command.contains(&flag);
        let trust = !has("--integrity-only");
        let Some(now) = now else {
            skip("it names no time");
            continue;
        };
        if trust && !has("--no-system-roots") && !paths.contains_key("--roots") {
            skip("it trusts the machine's roots");
            continue;
        }
        let expected = &case["expect"]["json"];
        let result = &expected["results"][0];
        let rssig = if case["expect"]["exit_code"] == 0 {
            "accept".to_owned()
        } else {
            match result["error"]["code"]
                .as_str()
                .or(expected["type"].as_str())
            {
                Some(code) => code.rsplit('#').next().unwrap_or(code).to_owned(),
                None => {
                    skip("the case pins no code");
                    continue;
                }
            }
        };
        let of_a_member = result["error"]["stage"] == "catalog";
        if of_a_member || NOT_THE_SIGNATURES.contains(&rssig.as_str()) {
            skip(
                "rssig refuses what no reference reads: the file around the signature, a failed CRL retrieval or a limit",
            );
            continue;
        }
        // A file verified through a catalog is judged by the catalog's signature.
        let through = paths.contains_key("--catalog");
        let signed = match paths.remove("--catalog").unwrap_or_default().pop() {
            Some(catalog) => catalog,
            None => format!("fixtures/{input}"),
        };
        let bytes = file(signed.clone())?;
        if through && !matches!(detect(&bytes, None), Ok(Format::Catalog)) {
            skip("what `--catalog` names is no catalog");
            continue;
        }
        let Some((signatures, usage)) = embedded(&bytes, &signed) else {
            skip("no parser of rssig's finds the signature");
            continue;
        };
        let mut load = |paths: Vec<String>| -> Result<String, String> {
            let mut numbers = Vec::new();
            for path in paths {
                numbers.push(plan.blob(&file(path)?));
            }
            Ok(numbers.join(","))
        };
        let mut crls = paths.remove("--crl").unwrap_or_default();
        if has("--fetch-crls") {
            crls.extend(
                responses(case)
                    .iter()
                    .map(|name| format!("fixtures/{name}")),
            );
        }
        let asked = Asked {
            roots: load(paths.remove("--roots").unwrap_or_default())?,
            crls: load(crls)?,
            now,
            trust,
            revocation: !has("--no-revocation"),
            any: command
                .windows(2)
                .any(|pair| pair == ["--signatures", "any"]),
        };
        plan.incomplete = false;
        let primaries = signatures
            .iter()
            .map(|signature| plan.signatures(signature, &asked, usage, 0))
            .collect();
        if plan.incomplete {
            plan.lost.insert(id.to_owned());
        }
        plan.compared.push(Compared {
            id: id.to_owned(),
            decision: case["decision"].as_str().unwrap_or_default().to_owned(),
            rssig,
            primaries,
            any: asked.any,
        });
    }
    for (id, inputs) in batches {
        for input in inputs {
            if tests.join("fixtures").join(input).exists() && !alone.contains(input) {
                return Err(format!("{id}: no case of its own reads {input}"));
            }
        }
    }
    Ok(plan)
}
