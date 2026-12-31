//! TEST-T084: compare rssig's verdict on each case of `tests/cases.json` with
//! OpenSSL's and Bouncy Castle's.
//!
//! Usage, from `references/run.sh`:
//!
//! - `rssig-references extract <dir>` writes `<dir>/jobs.tsv`, one part of a
//!   signature a line, and the files it names under `<dir>/blobs/`;
//! - `rssig-references compare <dir> <list>` reads the two drivers' answers,
//!   `<dir>/openssl.tsv` and `<dir>/bouncycastle.tsv`, writes the report and
//!   compares the differences with the committed list.
//!
//! Exit 1: the run and the list disagree. Exit 2: the harness failed, as when
//! a driver gave no answer for a part.
//!
//! What each reference is asked is in docs/testing.md, "Reference
//! harness".
mod cases;
mod cms;
mod der;
mod report;

use std::path::Path;
use std::process::ExitCode;

fn run(arguments: &[String]) -> Result<bool, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let suite = std::fs::read_to_string(root.join("tests/cases.json"))
        .map_err(|error| format!("tests/cases.json: {error}"))?;
    let suite =
        serde_json::from_str(&suite).map_err(|error| format!("tests/cases.json: {error}"))?;
    let plan = cases::plan(&suite, &root.join("tests"))?;
    match arguments {
        [command, out] if command == "extract" => {
            plan.write(Path::new(out))
                .map_err(|error| error.to_string())?;
            println!("{} parts of {} cases", plan.jobs.len(), plan.compared.len());
            Ok(true)
        }
        [command, out, list] if command == "compare" => {
            let read = |path: &Path| {
                std::fs::read_to_string(path)
                    .map_err(|error| format!("{}: {error}", path.display()))
            };
            let out = Path::new(out);
            let found = report::compare(
                &plan,
                &read(&out.join("openssl.tsv"))?,
                &read(&out.join("bouncycastle.tsv"))?,
            )?;
            let summary = report::summary(&plan, &found);
            std::fs::write(out.join("summary.md"), &summary).map_err(|error| error.to_string())?;
            let problems = report::against(&found, &read(Path::new(list))?);
            println!("{}", report::totals(&plan, &found));
            for problem in &problems {
                println!("{problem}");
            }
            Ok(problems.is_empty())
        }
        _ => Err("usage: rssig-references extract <dir> | compare <dir> <list>".into()),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("references: {error}");
            ExitCode::from(2)
        }
    }
}

/// The committed list beside the repository, with no reference run.
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }
    fn read(path: &str) -> String {
        std::fs::read_to_string(root().join(path)).unwrap()
    }
    fn suite() -> serde_json::Value {
        serde_json::from_str(&read("tests/cases.json")).unwrap()
    }
    /// The text of every file of `directory` with `extension`.
    fn texts(directory: &str, extension: &str) -> String {
        std::fs::read_dir(root().join(directory))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|found| found == extension))
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect()
    }

    #[test]
    fn every_case_is_compared_or_has_the_reason_it_cannot_be() {
        let suite = suite();
        let plan = cases::plan(&suite, &root().join("tests")).unwrap();
        let ids = plan
            .compared
            .iter()
            .map(|case| &case.id)
            .chain(plan.skipped.values().flatten());
        let mut planned: Vec<&str> = ids.map(String::as_str).collect();
        planned.sort_unstable();
        let mut all: Vec<&str> = suite["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| case["id"].as_str().unwrap())
            .collect();
        all.sort_unstable();
        assert_eq!(planned, all);
        assert!(
            plan.compared
                .iter()
                .all(|case| case.primaries.iter().flatten().flatten().count() > 0)
        );
        // Where rssig accepts, a part left out would hide a refusal. With
        // `--signatures any` it sets aside a nested signature it cannot read.
        let accepted = |id: &&String| {
            let case = plan.compared.iter().find(|case| case.id == **id);
            case.is_none_or(|case| case.rssig == "accept" && !case.any)
        };
        assert_eq!(plan.lost.iter().find(accepted), None);
    }

    /// What is wrong with `list`, a reference run aside: each line is of a
    /// case that is compared, gives the case's verdict and stands under the
    /// heading its three verdicts call for, and is explained by decision
    /// entries of `docs` and tasks open in `todo` that `milestones` holds.
    fn problems(list: &str, docs: &str, todo: &str, milestones: &str) -> Vec<String> {
        let plan = cases::plan(&suite(), &root().join("tests")).unwrap();
        let entries: BTreeSet<&str> = docs
            .lines()
            .filter_map(|line| line.strip_prefix("### ")?.split_once(": "))
            .map(|(id, _)| id)
            .collect();
        let open: BTreeSet<&str> = todo
            .lines()
            .filter_map(|line| line.strip_prefix("- [ ] **")?.split_once("**"))
            .map(|(id, _)| id)
            .collect();
        let held: BTreeSet<&str> = milestones
            .lines()
            .filter_map(|line| {
                line.strip_prefix("required ")
                    .or(line.strip_prefix("if-ready "))
            })
            .collect();
        let mut found = Vec::new();
        for (id, (direction, verdicts, why)) in report::listed(list).unwrap() {
            let Some(case) = plan.compared.iter().find(|case| case.id == id) else {
                found.push(format!("{id} is no case that is compared"));
                continue;
            };
            let mut verdicts = verdicts.split(' ');
            if verdicts.next() != Some(&case.rssig) {
                found.push(format!("{id}: rssig's verdict is {}", case.rssig));
            }
            let accepts = verdicts.filter(|verdict| *verdict == "accept").count();
            if report::Direction::of(case.rssig == "accept", accepts) != Some(direction) {
                found.push(format!(
                    "{id} does not belong under {}",
                    direction.heading()
                ));
            }
            for reference in why.split(' ') {
                let known = entries.contains(reference)
                    || (open.contains(reference) && held.contains(reference));
                if !known {
                    found.push(format!(
                        "{id}: {reference} is no decision entry and no open task of a milestone"
                    ));
                }
            }
        }
        found
    }

    #[test]
    fn every_listed_difference_is_explained_by_an_entry_or_an_open_task() {
        let list = read("references/differences.txt");
        let (docs, todo) = (texts("docs", "md"), read("TODO.md"));
        let milestones = texts("milestones", "txt");
        assert_eq!(
            problems(&list, &docs, &todo, &milestones),
            Vec::<String>::new()
        );
        assert!(report::listed(&list).unwrap().len() > 100);

        let line = |line: &str| format!("[rssig accepts, one refuses]\n{line}\n");
        for (line, problem) in [
            (line("none accept accept path PATH-024"), "is no case"),
            (
                line("path-024-good-six-intermediates weak accept path PATH-024"),
                "verdict is accept",
            ),
            (
                line("path-024-good-six-intermediates accept path path PATH-024"),
                "does not belong",
            ),
            (
                line("path-024-good-six-intermediates accept accept path PATH-999"),
                "PATH-999 is no",
            ),
            (
                line("path-024-good-six-intermediates accept accept path "),
                " is no decision",
            ),
        ] {
            let found = problems(&line, &docs, &todo, &milestones);
            assert!(
                found.len() == 1 && found[0].contains(problem),
                "{line}: {found:?}"
            );
        }
        let task = line("path-024-good-six-intermediates accept accept path XYZ-T001");
        let open = "- [ ] **XYZ-T001** fix: It.\n";
        assert!(problems(&task, &docs, open, "required XYZ-T001\n").is_empty());
        assert_eq!(problems(&task, &docs, open, "out XYZ-T001\n").len(), 1);
        assert_eq!(problems(&task, &docs, "", "required XYZ-T001\n").len(), 1);
    }
}
