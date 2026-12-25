//! The two forms a person or an agent fills (docs/harness.md, "Forms"): a pull
//! request's description and a task's document. Each is one YAML block of
//! fixed fields. The checks are of form; whether a field says the right thing
//! is the review's question.
//!
//! `scripts/pr-check.sh` runs [`the_description_given_has_the_form`] on the
//! description of a branch, and `scripts/ci-state.sh`
//! [`the_description_given_names_the_reports_moves`] on it beside CI's report.

use std::collections::BTreeMap;

use yaml_rust2::{Yaml, YamlLoader};

use crate::{
    milestones::as_task,
    tasks::{document_id, read, scopes, task_documents},
};

/// The most words of an item: a text, or the parts of an item together.
const ITEM_WORDS: usize = 40;
/// The most words of a description, its ledger left out.
const DESCRIPTION_WORDS: usize = 1200;
/// The most words of a row of the review ledger.
const ROW_WORDS: usize = 50;
/// The most words of a task's document.
const DOCUMENT_WORDS: usize = 600;
/// The most characters of a description, all of it: GitHub takes 65,536.
const DESCRIPTION_CHARACTERS: usize = 60_000;

/// What to cut first and what never, as the table of docs/harness.md, "Size
/// limits", says it: a failing limit prints it.
const CUT_DESCRIPTION: &str = "cut first how the work went, then what a test or a linked file \
     shows; never `owner_answers`, `decided_without_asking` or `not_checked`";
const CUT_DOCUMENT: &str =
    "cut first history and what is finished; never `done_when`, `ask` or an owner's answer";

/// What the value of a field is.
enum Shape {
    /// The ID of the pull request's task, or `none`.
    Task,
    /// One text.
    Text,
    /// A list of texts, with at least so many.
    Texts(usize),
    /// `none`, or a list of texts.
    NoneOrTexts,
    /// A list of items of these parts, with at least so many.
    Items(&'static [&'static str], usize),
    /// A list of task IDs.
    Ids,
}

type Form = [(&'static str, Shape)];

/// A pull request's description.
const DESCRIPTION: &Form = &[
    ("task", Shape::Task),
    ("outcome", Shape::Text),
    ("changes", Shape::Items(&["path", "what"], 1)),
    ("must_not_change", Shape::Texts(1)),
    (MOVES, Shape::NoneOrTexts),
    (ANSWERS, Shape::Items(&["date", "question", "answer"], 0)),
    (DECIDED, Shape::Items(&["what", "why"], 0)),
    ("follow_ups", Shape::Ids),
    ("not_checked", Shape::Texts(0)),
    ("done_when", Shape::Items(&["item", "shown"], 1)),
];

/// The description of a claim with a question; one without holds the task.
const CLAIM: &Form = &[
    ("task", Shape::Task),
    (ANSWERS, Shape::Items(&["date", "question", "answer"], 1)),
];

/// The field that quotes the owner, which has no word limit.
const ANSWERS: &str = "owner_answers";

/// The field of the session's own calls.
const DECIDED: &str = "decided_without_asking";

/// The one part an item may leave out, of these two fields: the newly accepted
/// cases, or their families, that the session says the answer covers, or that
/// the base refused for their command line alone.
const COVERS: &str = "covers";

/// The field `scripts/ci-state.sh` compares with CI's verdict report.
const MOVES: &str = "verdict_moves";

/// A task's document.
const DOCUMENT: &Form = &[
    ("goal", Shape::Text),
    ("facts", Shape::Items(&["fact", "source", "reason"], 0)),
    ("change", Shape::Texts(1)),
    ("done_when", Shape::Texts(1)),
    ("ask", Shape::Texts(0)),
    (WAITS_FOR, Shape::Ids),
];

/// The field `scripts/status.sh` reads, from its one line.
const WAITS_FOR: &str = "waits_for";

/// The heading the block of a task's document sits under.
const HEADING: &str = "## Task form";

const LEDGER: &str = "## Review ledger";
const LEDGER_HEAD: &str = "| Round | Head | Reviewer | Found | Fixed or tracked |";
/// What a line of the report starts with when a verdict moved
/// (`scripts/verdict-report.sh`); the first needs the owner's answer.
const KINDS_OF_MOVE: [&str; 4] = [
    "REJECT-TO-ACCEPT",
    "accept-to-reject",
    "changed",
    "only one side ran",
];

/// The parts that may be open: a pull request that is ready has none.
const MAY_BE_OPEN: [(&str, &str); 2] = [(ANSWERS, "answer"), ("done_when", "shown")];

/// The word `text` says that it is open with, if it does.
fn open_word(text: &str) -> Option<&'static str> {
    let text = text.trim_start().to_lowercase();
    let open = |word: &&str| text.starts_with(word);
    ["not answered", "not yet"].into_iter().find(open)
}

/// What is open in a description's `texts`.
fn open_items(texts: &Texts) -> Vec<String> {
    let may_be = texts
        .iter()
        .filter(|(field, part, _)| MAY_BE_OPEN.contains(&(*field, *part)));
    may_be
        .filter_map(|(field, part, text)| {
            open_word(text).map(|open| format!("`{field}` has `{part}: {open}`"))
        })
        .collect()
}

fn words(text: &str) -> usize {
    text.split_whitespace().count()
}

/// Whether `value` is a date of the calendar written `YYYY-MM-DD`.
fn is_date(value: &str) -> bool {
    let written = value.len() == 10
        && value.bytes().enumerate().all(|(at, b)| match at {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !written {
        return false;
    }
    let number = |from: usize, to: usize| value[from..to].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=days).contains(&day)
}

/// The YAML of the block that opens at the first of `lines`, and the lines
/// after it; an error when none opens there or it does not close.
fn block<'a>(mut lines: impl Iterator<Item = &'a str>) -> Result<(String, Vec<&'a str>), String> {
    if lines.next().map(str::trim_end) != Some("```yaml") {
        return Err("does not start with a ```yaml block".to_owned());
    }
    let mut yaml = String::new();
    while let Some(line) = lines.next() {
        if line.trim_end() == "```" {
            return Ok((yaml, lines.collect()));
        }
        yaml.push_str(line);
        yaml.push('\n');
    }
    Err("has a ```yaml block that does not close".to_owned())
}

/// The YAML of the block under [`HEADING`] in a task's document: `None` when
/// it has no such heading.
pub(crate) fn form_block(text: &str) -> Option<Result<String, String>> {
    let mut lines = text.lines().skip_while(|line| line.trim_end() != HEADING);
    lines.next()?;
    Some(block(lines.skip_while(|line| line.trim().is_empty())).map(|(yaml, _)| yaml))
}

/// The texts of a form that was read: the field, the part or nothing, and
/// the value.
type Texts = Vec<(&'static str, &'static str, String)>;

/// Reads `yaml` by `form`: what is wrong with it, and its texts.
fn read_form(yaml: &str, form: &'static Form, scopes: &[String]) -> (Vec<String>, Texts) {
    let documents = match YamlLoader::load_from_str(yaml) {
        Ok(documents) => documents,
        Err(error) => return (vec![format!("the form is not valid YAML: {error}")], vec![]),
    };
    let [Yaml::Hash(fields)] = documents.as_slice() else {
        return (vec!["the form is not one YAML mapping".to_owned()], vec![]);
    };
    let field = |name: &str| fields.get(&Yaml::String(name.to_owned()));
    let is_task = |value: &str| as_task(value).is_some_and(|(scope, _)| scopes.contains(&scope));
    let known = |key: &Yaml| form.iter().any(|(name, _)| key.as_str() == Some(*name));
    let mut problems: Vec<String> = fields
        .keys()
        .filter(|key| !known(key))
        .map(|key| format!("the form has an unknown field {key:?}"))
        .collect();
    let mut texts = Texts::new();
    for (name, shape) in form {
        let Some(value) = field(name) else {
            problems.push(format!("the form has no `{name}`"));
            continue;
        };
        // Its items, each a list of parts, and how many it needs.
        let (parts, least): (&[&str], usize) = match shape {
            Shape::NoneOrTexts if value.as_str() == Some("none") => continue,
            Shape::Task | Shape::Text | Shape::NoneOrTexts => (&[""], 1),
            Shape::Texts(least) => (&[""], *least),
            Shape::Ids => (&[""], 0),
            Shape::Items(parts, least) => (parts, *least),
        };
        let one = [value.clone()];
        let items = match shape {
            Shape::Task | Shape::Text => Some(&one[..]),
            _ => value.as_vec().map(Vec::as_slice),
        };
        let Some(items) = items else {
            problems.push(format!("`{name}` is not a list"));
            continue;
        };
        if items.len() < least {
            problems.push(format!("`{name}` is empty"));
        }
        for item in items {
            let covers = Yaml::String(COVERS.to_owned());
            let covers = item.as_hash().and_then(|item| item.get(&covers));
            let covers = covers.filter(|_| [ANSWERS, DECIDED].contains(name));
            let held: Option<Vec<&Yaml>> = if let Shape::Items(..) = shape {
                item.as_hash()
                    .filter(|item| item.len() == parts.len() + usize::from(covers.is_some()))
                    .and_then(|item| {
                        let part = |part: &&str| item.get(&Yaml::String((*part).to_owned()));
                        parts.iter().map(part).collect()
                    })
            } else {
                Some(vec![item])
            };
            let Some(held) = held else {
                problems.push(format!("`{name}` has an item that is not of {parts:?}"));
                continue;
            };
            let mut counted = 0;
            for (part, value) in parts.iter().zip(held) {
                if value.as_hash().is_some() {
                    problems.push(format!(
                        "`{name}` has a value YAML reads as a mapping: put it in double quotes"
                    ));
                    continue;
                }
                let Some(text) = value.as_str().filter(|text| !text.trim().is_empty()) else {
                    problems.push(format!("`{name}` has a value that is no nonblank text"));
                    continue;
                };
                counted += words(text);
                if *part == "date" && !is_date(text) {
                    problems.push(format!("`{name}` has {text:?}, not a `<YYYY-MM-DD>`"));
                }
                // `task` is held to the subject's.
                if matches!(shape, Shape::Ids) && !is_task(text) {
                    problems.push(format!("`{name}` names {text:?}, which is no task's ID"));
                }
                if *name == MOVES && moves_of(text).is_none() {
                    problems.push(format!(
                        "`{MOVES}` has `{text}`, not \"<kind>: <case>, <case>\" (a kind is one of \
                         {KINDS_OF_MOVE:?}; `crl-012-*` is a family, never of the first)"
                    ));
                }
                texts.push((name, part, text.to_owned()));
            }
            // After the item's other parts, whose they are.
            if let Some(covers) = covers {
                let names = covers.as_vec().filter(|names| !names.is_empty());
                let names: Option<Vec<&str>> =
                    names.and_then(|names| names.iter().map(Yaml::as_str).collect());
                match names.filter(|names| names.iter().all(|name| is_name(name, true))) {
                    Some(names) => {
                        texts.extend(names.iter().map(|case| (*name, COVERS, (*case).to_owned())));
                    }
                    None => problems.push(format!(
                        "`{COVERS}` is not a list of cases and families, such as `[crl-012-*]`"
                    )),
                }
            }
            if counted > ITEM_WORDS && *name != ANSWERS {
                problems.push(format!(
                    "an item of `{name}` has {counted} words, over {ITEM_WORDS}"
                ));
            }
        }
    }
    (problems, texts)
}

/// A description that was read.
#[derive(Default)]
struct Description {
    problems: Vec<String>,
    /// What keeps the pull request from being ready.
    open: Vec<String>,
    texts: Texts,
    /// The words the limit is on.
    words: usize,
}

/// Whether `line` is one a session or a host ends a description with.
fn is_attribution(line: &str) -> bool {
    line == "---"
        || line.starts_with("_Generated by [Claude Code]")
        || line == "🤖 Generated with [Claude Code](https://claude.com/claude-code)"
        || (line.starts_with("https://claude.ai/code/") && words(line) == 1)
}

/// Reads a description: the form, the review ledger and the attribution
/// lines; no other text. `task` is the one of the commit's subject. A `claim` changes no file, and its form may
/// hold the task alone, or the task and the question for the owner.
fn description(text: &str, task: Option<&str>, claim: bool, scopes: &[String]) -> Description {
    let mut read = Description::default();
    let characters = text.chars().count();
    if characters > DESCRIPTION_CHARACTERS {
        read.problems.push(format!(
            "it has {characters} characters, over {DESCRIPTION_CHARACTERS}, and GitHub takes \
             65,536: {CUT_DESCRIPTION}"
        ));
    }
    let (yaml, rest) = match block(text.lines().skip_while(|line| line.trim().is_empty())) {
        Ok(found) => found,
        Err(problem) => {
            read.problems.push(format!("it {problem}"));
            return read;
        }
    };
    let mut lines = rest
        .into_iter()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .peekable();
    let alone = claim && task.is_some_and(|task| yaml == format!("task: {task}\n"));
    let short = claim && read_form(&yaml, CLAIM, scopes).0.is_empty();
    if !alone {
        let form = if short { CLAIM } else { DESCRIPTION };
        let (problems, texts) = read_form(&yaml, form, scopes);
        read.problems.extend(problems);
        read.texts = texts;
        let subjects = task.unwrap_or("none");
        for (.., named) in read.texts.iter().filter(|(name, ..)| *name == "task") {
            if named != subjects {
                read.problems.push(format!(
                    "`task` is {named}, and the subject's is {subjects}"
                ));
            }
        }
        for (.., shown) in read.texts.iter().filter(|(_, part, _)| *part == "shown") {
            let after = shown.to_lowercase();
            let after = after.strip_prefix("after merge");
            if after.is_some_and(|by| by.strip_prefix(", ").is_none_or(|by| by.trim().is_empty())) {
                read.problems.push(format!(
                    "`done_when` has `shown: {shown}`, not `after merge, <task ID or check>`"
                ));
            }
        }
        read.open = open_items(&read.texts);
    }
    if !alone && !short {
        let table = [LEDGER, LEDGER_HEAD, "|---|---|---|---|---|"];
        if !table.iter().all(|line| lines.next_if_eq(line).is_some()) {
            read.problems.push(format!(
                "the form is not followed by \"{LEDGER}\" and its table `{LEDGER_HEAD}`"
            ));
        }
        while let Some(row) = lines.next_if(|line| line.starts_with('|')) {
            let inside = row.strip_prefix('|').and_then(|row| row.strip_suffix('|'));
            let cells: Vec<&str> = inside.unwrap_or("").split('|').map(str::trim).collect();
            let round = cells[0].parse::<u32>().is_ok()
                || ["rebase", "wording", "task"].contains(&cells[0]);
            if cells.len() != 5 || !round || cells.contains(&"") {
                read.problems.push(format!(
                    "a ledger row is not five filled cells, the first a number, `rebase`, \
                     `wording` or `task`: {row}"
                ));
            }
            let counted = cells.iter().map(|cell| words(cell)).sum::<usize>();
            if counted > ROW_WORDS {
                read.problems.push(format!(
                    "a ledger row has {counted} words, over {ROW_WORDS}: {row}"
                ));
            }
        }
    }
    if let Some(line) = lines.find(|line| !is_attribution(line)) {
        read.problems
            .push(format!("it has text outside the form: {line}"));
    }
    read.words = words(&yaml);
    if read.words > DESCRIPTION_WORDS {
        read.problems.push(format!(
            "it has {} words, over {DESCRIPTION_WORDS}: {CUT_DESCRIPTION}",
            read.words
        ));
    }
    read
}

/// Run by `scripts/pr-check.sh`, with a file of the description, the task of
/// the subject (or nothing) and whether the commit changes no file in the
/// environment.
#[test]
#[ignore = "run by scripts/pr-check.sh on a pull request's description"]
fn the_description_given_has_the_form() {
    let given = |name: &str| std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    let text = std::fs::read_to_string(given("PR_CHECK_FORM_IN")).expect("the file is read");
    let task = given("PR_CHECK_TASK");
    let task = Some(task.as_str()).filter(|task| !task.is_empty());
    let read = description(&text, task, given("PR_CHECK_CLAIM") == "yes", &scopes());
    let line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    // Each on a line of its own, whatever the harness prints before it.
    println!();
    for problem in &read.problems {
        println!("form: problem: {}", line(problem));
    }
    for open in &read.open {
        println!("form: open: {open}");
    }
    for (name, part, text) in &read.texts {
        match (*name, *part) {
            ("changes", "path") => println!("form: path: {}", line(text)),
            // A quotation.
            (ANSWERS, _) => {}
            _ => println!("form: text: - {}", line(text)),
        }
    }
    println!("form: words: {} of {DESCRIPTION_WORDS}", read.words);
    println!("form: read");
}

/// Whether `name` is written as a case is or, where one may stand, as the
/// family of the cases of an entry: `crl-012-*`, its number never left out.
fn is_name(name: &str, family: bool) -> bool {
    let start = name.strip_suffix("-*").filter(|start| {
        let mut parts = start.split('-');
        let number = |part: &str| part.len() == 3 && part.chars().all(|c| c.is_ascii_digit());
        family
            && parts.next().is_some_and(|prefix| !prefix.is_empty())
            && parts.next().is_some_and(number)
    });
    let start = start.unwrap_or(name);
    !start.is_empty() && start.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Whether `name`, a case or a family, holds `case`.
fn holds(name: &str, case: &str) -> bool {
    name.strip_suffix('*')
        .map_or(name == case, |start| case.starts_with(start))
}

/// An item of `verdict_moves`, `<kind>: <case>, <case>`: the kind as the report
/// writes it and the names. A newly accepted case is named itself, any other by
/// itself or its family. `None` when the item is not that.
fn moves_of(item: &str) -> Option<(&'static str, Vec<&str>)> {
    let (written, names) = item.split_once(':')?;
    let kind = KINDS_OF_MOVE.into_iter().find(|kind| *kind == written)?;
    let names: Vec<&str> = names.split(',').map(str::trim).collect();
    let family = kind != KINDS_OF_MOVE[0];
    let written = names.iter().all(|name| is_name(name, family));
    written.then_some((kind, names))
}

/// The moves of CI's report, a kind and a case each: it has its two passes,
/// and each lists as many as it counts. With each, whether the base ended at
/// `exit 2 []` in every line of it: it does for a command line it refuses, and
/// also for a trust input it cannot read, so this is no proof of the first.
fn moves_in(report: &str) -> Result<BTreeMap<(&'static str, &str), bool>, String> {
    // Of each pass, what it counts and what it lists.
    let mut passes: Vec<(Option<usize>, usize)> = Vec::new();
    let mut moves = BTreeMap::new();
    for line in report.lines() {
        if line.starts_with("== ") {
            passes.push((None, 0));
        }
        let Some(pass) = passes.last_mut() else {
            continue;
        };
        if let Some((count, _)) = line.split_once(" verdict change(s)") {
            pass.0 = count.parse().ok();
        }
        let of = |kind: &'static str| {
            let case = line.strip_prefix(kind)?.strip_prefix(": ")?;
            let (case, verdicts) = case.split_once(':')?;
            Some(((kind, case), verdicts.starts_with(" exit 2 [] -> ")))
        };
        if let Some((moved, no_result)) = KINDS_OF_MOVE.into_iter().find_map(of) {
            pass.1 += 1;
            *moves.entry(moved).or_insert(true) &= no_result;
        }
    }
    if passes.len() != 2 {
        return Err(format!("the report has {} passes, not 2", passes.len()));
    }
    for (said, listed) in passes {
        if said != Some(listed) {
            return Err(format!(
                "a pass of the report counts {said:?} moves and lists {listed}"
            ));
        }
    }
    Ok(moves)
}

/// What is wrong with the description `text` beside `report`, what CI printed
/// for its head: `verdict_moves` names each move, and nothing else; `covers` of
/// an answered item of `owner_answers` has each newly accepted case, or that of
/// a session's own call where the base ended at `exit 2 []`, and nothing else.
/// Nothing is open: it is read before a review and a merge.
fn moves_problems(text: &str, report: &str, scopes: &[String]) -> Vec<String> {
    let texts = match block(text.lines().skip_while(|line| line.trim().is_empty())) {
        Ok((yaml, _)) => match read_form(&yaml, DESCRIPTION, scopes) {
            (problems, texts) if problems.is_empty() => texts,
            (problems, _) => return problems,
        },
        Err(problem) => return vec![format!("the description {problem}")],
    };
    let moves = match moves_in(report) {
        Ok(moves) => moves,
        Err(problem) => return vec![problem],
    };
    let mut named = Vec::new();
    let (mut covered, mut decided) = (Vec::new(), Vec::new());
    let mut answered = false;
    for (field, part, text) in &texts {
        match (*field, *part) {
            (MOVES, _) => named.extend(
                moves_of(text)
                    .into_iter()
                    .flat_map(|(kind, names)| names.into_iter().map(move |name| (kind, name))),
            ),
            (_, "answer") => answered = open_word(text).is_none(),
            (ANSWERS, COVERS) if answered => covered.push(text.as_str()),
            (DECIDED, COVERS) => decided.push(text.as_str()),
            _ => {}
        }
    }
    let same = |name: &(&str, &str), case: &(&str, &str)| name.0 == case.0 && holds(name.1, case.1);
    let accepted = |name: &str| {
        let accepts = |(kind, case): &(&str, &str)| *kind == KINDS_OF_MOVE[0] && holds(name, case);
        moves.keys().any(accepts)
    };
    let mut problems = Vec::new();
    for (case, no_result) in &moves {
        if !named.iter().any(|name| same(name, case)) {
            problems.push(format!("`{MOVES}` has no item `{}: {}`", case.0, case.1));
        }
        let has = |names: &[&str]| names.iter().any(|name| holds(name, case.1));
        if case.0 != KINDS_OF_MOVE[0] || has(&covered) {
            continue;
        }
        if !has(&decided) {
            problems.push(format!(
                "`{}` is newly accepted, and no answered item of `{ANSWERS}` has it in `{COVERS}`",
                case.1
            ));
        } else if !no_result {
            problems.push(format!(
                "`{}` is newly accepted, and `{DECIDED}` cannot cover it: the base did not end \
                 at `exit 2 []`",
                case.1
            ));
        }
    }
    for name in &named {
        if !moves.keys().any(|case| same(name, case)) {
            problems.push(format!(
                "`{MOVES}` has `{}: {}`, which the report has not",
                name.0, name.1
            ));
        }
    }
    let covered = covered.iter().chain(&decided);
    for name in covered.filter(|name| !accepted(name)) {
        problems.push(format!(
            "`{COVERS}` has `{name}`, which the report does not newly accept"
        ));
    }
    problems.extend(open_items(&texts));
    problems
}

/// Run by `scripts/ci-state.sh`, with a file of the description and one of the
/// report in the environment.
#[test]
#[ignore = "run by scripts/ci-state.sh on a pull request's description"]
fn the_description_given_names_the_reports_moves() {
    let given = |name: &str| {
        let path = std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        std::fs::read_to_string(path).expect("the file is read")
    };
    let (text, report) = (given("CI_STATE_DESCRIPTION"), given("CI_STATE_REPORT"));
    println!();
    for problem in moves_problems(&text, &report, &scopes()) {
        println!("verdicts: problem: {problem}");
    }
    println!("verdicts: read");
}

/// The documents written before the form, which only shrink: name and words.
const BEFORE: &str = "tests/repository/task-documents.txt";

/// What is wrong with a task's document `name` of the task `id`: more words
/// than it may have, a form with a mistake, or no form where `listed`, the
/// documents before the form, has not the name.
fn document_problems(
    name: &str,
    id: &str,
    text: &str,
    listed: &BTreeMap<String, usize>,
    scopes: &[String],
) -> Vec<String> {
    let mut problems = Vec::new();
    let most = listed
        .get(name)
        .map_or(DOCUMENT_WORDS, |&count| count.max(DOCUMENT_WORDS));
    let counted = words(text);
    if counted > most {
        problems.push(format!(
            "it has {counted} words, over {most}: {CUT_DOCUMENT}"
        ));
    }
    match form_block(text) {
        None if listed.contains_key(name) => {}
        None => problems.push(format!(
            "it has no \"{HEADING}\" (.claude/skills/take-task/scope.md has it)"
        )),
        Some(Err(problem)) => problems.push(format!("\"{HEADING}\" {problem}")),
        Some(Ok(yaml)) => {
            let (wrong, texts) = read_form(&yaml, DOCUMENT, scopes);
            problems.extend(wrong);
            let waits: Vec<&str> = texts
                .iter()
                .filter(|(name, ..)| *name == WAITS_FOR)
                .map(|(.., id)| id.as_str())
                .collect();
            if waits.contains(&id) {
                problems.push(format!("`{WAITS_FOR}` names the task itself"));
            }
            let line = format!("{WAITS_FOR}: [{}]", waits.join(", "));
            if yaml.contains(WAITS_FOR) && !yaml.lines().any(|written| written == line) {
                problems.push(format!("`{WAITS_FOR}` is not on one line as `{line}`"));
            }
        }
    }
    problems
        .into_iter()
        .map(|problem| format!("docs/tasks/{name}: {problem}"))
        .collect()
}

#[test]
fn every_task_document_has_the_form_or_is_listed_and_has_not_grown() {
    let (listed, scopes) = (crate::tasks::shrinking(BEFORE, &read(BEFORE)), scopes());
    let mut found = 0;
    let mut problems = Vec::new();
    for (name, text) in task_documents() {
        if let (Some(text), Some((scope, number))) = (text, document_id(&name)) {
            let id = format!("{scope}-T{number:03}");
            problems.extend(document_problems(&name, &id, &text, &listed, &scopes));
            found += 1;
        }
    }
    assert!(found > 0, "the scan finds the task documents");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The templates a session copies are forms the checks pass, and the table a
/// session reads says what a failing limit prints.
#[test]
fn the_templates_and_the_table_of_limits_are_those_checked() {
    let scopes = scopes();
    let template = read(".claude/skills/take-task/scope.md");
    assert_eq!(
        document_problems("x.md", "DOC-T000", &template, &BTreeMap::new(), &scopes),
        Vec::<String>::new()
    );
    let skill = read(".claude/skills/pr-maintenance/SKILL.md");
    let (_, form) = skill.split_once("````markdown\n").expect("the template");
    let (form, _) = form.split_once("\n````\n").expect("its end");
    let read_ = description(form, Some("CRL-T001"), false, &scopes);
    assert_eq!(read_.problems, Vec::<String>::new());
    let harness = read("docs/harness.md");
    for (limit, cut) in [
        (format!("{} words", "1,200"), CUT_DESCRIPTION),
        (format!("{DOCUMENT_WORDS} words"), CUT_DOCUMENT),
        ("three lines".to_owned(), crate::tasks::CUT_ENTRY),
        (
            format!("{} characters", crate::tasks::ENTRY_WIDTH),
            crate::tasks::CUT_WIDTH,
        ),
    ] {
        let row = |line: &str| line.contains(&limit) && line.contains(cut);
        assert!(harness.lines().any(row), "no row of {limit} with: {cut}");
    }
}

const GOOD: &str = "\
```yaml
task: CRL-T001
outcome: One read, not two.
changes:
  - path: engine/src/lib.rs
    what: the read
must_not_change: [any verdict]
verdict_moves: none
owner_answers: []
decided_without_asking: []
follow_ups: []
not_checked: []
done_when:
  - item: it reads once
    shown: a_test_in_the_tree
```

## Review ledger

| Round | Head | Reviewer | Found | Fixed or tracked |
|---|---|---|---|---|
| 1 | 0123abc | Opus | real: none; wording: 1 | fixed |
| rebase | 0123abc to 1234abc | session | TODO.md by hand | checked |

🤖 Generated with [Claude Code](https://claude.com/claude-code)

https://claude.ai/code/session_1
";

const ROW: &str = "| 1 | 0123abc | Opus | real: none; wording: 1 | fixed |\n";

fn some_words(count: usize) -> String {
    vec!["word"; count].join(" ")
}

/// The owner's answer in these words.
fn answered(answer: &str) -> String {
    let field = format!(
        "owner_answers:\n  - date: 2026-12-24\n    question: which\n    answer: {answer}\n"
    );
    GOOD.replace("owner_answers: []\n", &field)
}

/// The good description with these items of `verdict_moves`.
fn moving(items: &str) -> String {
    GOOD.replace("moves: none", &format!("moves: [{items}]"))
}

fn problems_of(text: &str) -> Vec<String> {
    description(text, Some("CRL-T001"), false, &["CRL".to_owned()]).problems
}

#[test]
fn a_description_in_the_form_passes() {
    let good = description(GOOD, Some("CRL-T001"), false, &["CRL".to_owned()]);
    assert_eq!(good.problems, Vec::<String>::new());
    assert_eq!(good.open, Vec::<String>::new());
    for text in [
        // At each limit, and none on a quotation.
        GOOD.replace("One read, not two.", &some_words(40)),
        answered(&some_words(200)),
        GOOD.replace("| fixed |", &format!("| {} |", some_words(43))),
        // An empty ledger, no attribution, what a host puts there.
        GOOD.replace(ROW, ""),
        GOOD.split("\n🤖").next().unwrap().to_owned(),
        GOOD.replace(
            "https://claude.ai/code/session_1",
            "---\n_Generated by [Claude Code](x)_",
        ),
        GOOD.replace("follow_ups: []", "follow_ups: [CRL-T002]"),
        GOOD.replace("| 1 |", "| wording |"),
        GOOD.replace("| 1 |", "| task |"),
        // The ledger is not counted.
        GOOD.replace(ROW, &ROW.repeat(200)),
        moving("\"changed: crl-001-a, crl-002-*\", \"REJECT-TO-ACCEPT: crl-3\""),
        answered("yes\n    covers: [crl-001-a, crl-012-*]"),
        moving("\"accept-to-reject: a\", \"only one side ran: b\""),
    ] {
        assert_eq!(problems_of(&text), Vec::<String>::new(), "{text}");
    }
    // With no task, it says so.
    let none = GOOD.replace("task: CRL-T001", "task: none");
    let none = description(&none, None, false, &["CRL".to_owned()]);
    assert_eq!(none.problems, Vec::<String>::new());
}

/// Each text of `texts` has the one problem that holds these words.
#[track_caller]
fn each_fails(texts: &[(String, &str)]) {
    for (text, says) in texts {
        let found = problems_of(text);
        assert!(
            found.len() == 1 && found[0].contains(says),
            "{says}: {found:?}\n{text}"
        );
    }
}

#[test]
fn a_description_with_an_unknown_or_a_missing_field_fails() {
    each_fails(&[
        (
            GOOD.replace("not_checked: []\n", ""),
            "has no `not_checked`",
        ),
        (GOOD.replace("task: CRL-T001\n", ""), "has no `task`"),
        (
            GOOD.replace("not_checked: []", "not_checked: []\nrisk: low"),
            "unknown field",
        ),
        (
            GOOD.replace("not_checked: []", "not_checked: []\nchecks: []"),
            "unknown field",
        ),
        (
            GOOD.replace("    what: the read\n", ""),
            "`changes` has an item that is not of",
        ),
        (
            GOOD.replace("    what: the read\n", "    what: the read\n    why: x\n"),
            "`changes` has an item that is not of",
        ),
        // The part one field's items may have is no other's.
        (
            GOOD.replace(
                "    what: the read\n",
                "    what: the read\n    covers: [a]\n",
            ),
            "`changes` has an item that is not of",
        ),
    ]);
}

#[test]
fn a_description_with_a_value_of_the_wrong_type_fails() {
    each_fails(&[
        (
            GOOD.replace("One read, not two.", "[a]"),
            "no nonblank text",
        ),
        (GOOD.replace("One read, not two.", "3"), "no nonblank text"),
        (
            GOOD.replace("[any verdict]", "any verdict"),
            "`must_not_change` is not a list",
        ),
        (
            GOOD.replace("follow_ups: []", "follow_ups: [CRL-002]"),
            "no task's ID",
        ),
        (
            GOOD.replace("follow_ups: []", "follow_ups: [XYZ-T002]"),
            "no task's ID",
        ),
        (
            answered("yes").replace("12-24", "02-30"),
            "not a `<YYYY-MM-DD>`",
        ),
        (
            GOOD.replace("task: CRL-T001", "task: none"),
            "`task` is none, and the subject's is CRL-T001",
        ),
        (
            GOOD.replace("task: CRL-T001", "task: CRL-T002"),
            "`task` is CRL-T002",
        ),
    ]);
    let found = problems_of(&GOOD.replace("task: CRL-T001", "a: ["));
    assert!(found[0].contains("not valid YAML"), "{found:?}");
    let found = problems_of(&GOOD.replace("not_checked", "---\nnot_checked"));
    assert!(found[0].contains("not one YAML mapping"), "{found:?}");
}

#[test]
fn a_move_is_a_quoted_kind_and_its_cases() {
    let quote = "`verdict_moves` has a value YAML reads as a mapping: put it in double quotes";
    let unquoted = GOOD.replace("moves: none", "moves:\n  - changed: crl-001-a, crl-001-b");
    each_fails(&[(unquoted, quote)]);
    for item in [
        "crl-001-a",
        "moved: crl-001-a",
        "Changed: crl-001-a",
        "changed:",
        "changed: a,",
        "changed: a b",
        "changed: *",
        "changed: crl-*",
        "changed: crl-01-*",
        "changed: crl-0a1-*",
        "changed: crl-0*",
        "changed: -012-*",
        "changed: -*",
        "changed: a*",
        "changed: a-*-b",
        "REJECT-TO-ACCEPT: crl-001-*",
    ] {
        each_fails(&[(moving(&format!("\"{item}\"")), "not \"<kind>: <case>")]);
    }
}

#[test]
fn a_description_with_an_empty_required_value_fails() {
    each_fails(&[
        (GOOD.replace("One read, not two.", ""), "no nonblank text"),
        (
            GOOD.replace("One read, not two.", "\" \""),
            "no nonblank text",
        ),
        (
            GOOD.replace("[any verdict]", "[]"),
            "`must_not_change` is empty",
        ),
        (
            GOOD.replace("verdict_moves: none", "verdict_moves: []"),
            "`verdict_moves` is empty",
        ),
    ]);
}

#[test]
fn a_description_with_text_outside_the_form_fails() {
    let outside = "text outside the form";
    each_fails(&[
        (format!("Text.\n{GOOD}"), "does not start with a ```yaml"),
        (
            GOOD.replace("```yaml", "```"),
            "does not start with a ```yaml",
        ),
        ("```yaml\na: 1\n".to_owned(), "does not close"),
        (GOOD.replace("\n🤖", "\nText.\n\n🤖"), outside),
        (format!("{GOOD}\nText."), outside),
        // CI holds the report.
        (GOOD.replace("\n🤖", "\n## Verdict report\n\n🤖"), outside),
        (GOOD.replace("session_1", "session_1 more"), outside),
    ]);
}

#[test]
fn a_ledger_that_is_no_table_of_its_columns_fails() {
    let row = "a ledger row is not five";
    each_fails(&[
        (GOOD.replace("| fixed |", "|"), row),
        (GOOD.replace("| fixed |", "| |"), row),
        (GOOD.replace("| fixed |", "| fixed | more |"), row),
        (GOOD.replace("| 1 |", "| first |"), row),
    ]);
    for text in [
        GOOD.replace("Found | Fixed", "Finds | Fixed"),
        GOOD.replace("## Review ledger", "## Ledger"),
        GOOD.replace("|---|---|---|---|---|\n", ""),
    ] {
        let found = problems_of(&text);
        assert!(found[0].contains("is not followed by"), "{found:?}");
    }
}

/// CI's report with these lines of moves in its two passes; one that does not
/// say from what to what a case moved gets a refused file that is accepted.
fn report_of(plain: &[&str], any: &[&str]) -> String {
    let pass = |name: &str, lines: &[&str]| {
        let count = lines.len();
        let lines: String = lines
            .iter()
            .map(|line| match line.contains(" -> ") {
                true => format!("{line}\n"),
                false => format!("{line}: exit 1 [a@b] -> exit 0 [ok]\n"),
            })
            .collect();
        format!(
            "== {name}\n{count} verdict change(s); cases not run, so not compared: base 0, head 0\n{lines}"
        )
    };
    let passes = pass("plain ", plain) + &pass("any (--signatures any)", any);
    format!("base: merge-base of origin/main and HEAD, a\nhead: b\n{passes}")
}

/// The whole of the comparison: `verdict_moves`, the items of `owner_answers`
/// as answer and `covers`, the report, and what is wrong. An answer that is
/// `DECIDED` stands for an item of that field.
#[test]
fn a_description_is_compared_with_the_report_move_by_move() {
    const A: &str = "REJECT-TO-ACCEPT: crl-001-a";
    const B: &str = "REJECT-TO-ACCEPT: crl-001-b";
    const NAMED: &str = "[\"REJECT-TO-ACCEPT: crl-001-a\"]";
    const YES: &[(&str, &str)] = &[("yes", "[crl-001-a]")];
    const NOT_COVERED: &str =
        "`crl-001-a` is newly accepted, and no answered item of `owner_answers` has it in `covers`";
    const BARE: &str = "`covers` is not a list of cases";
    const ITEM: &str = "not \"<kind>: <case>";
    const YET: &str = "`owner_answers` has `answer: not yet`";
    const UNANSWERED: &str = "`owner_answers` has `answer: not answered`";
    const FILE: &str =
        "`crl-001-a` is newly accepted, and `decided_without_asking` cannot cover it";
    const MINE: &[(&str, &str)] = &[(DECIDED, "[crl-001-a]")];
    type Row<'a> = (&'a str, &'a [(&'a str, &'a str)], String, &'a [&'a str]);
    let one = |line: &str| report_of(&[line], &[]);
    let none = report_of(&[], &[]);
    let (first, both) = (one(A), report_of(&[A, B], &[A, B]));
    let from = |base: &str| one(&format!("{A}: {base} -> exit 0 [ok]"));
    let no_result = format!("{A}: exit 2 [] -> exit 0 [ok]");
    let option = one(&no_result);
    let two = report_of(&["changed: crl-001-a", "changed: crl-001-b"], &[]);
    let crossed = report_of(&["changed: crl-001-a"], &[A]);
    let rows: &[Row] = &[
        // Equal.
        ("none", &[], none.clone(), &[]),
        ("none", &[("yes", "")], none.clone(), &[]),
        (
            "[\"changed: crl-001-a\"]",
            &[],
            one("changed: crl-001-a"),
            &[],
        ),
        (
            "[\"changed: crl-001-a\"]",
            &[],
            report_of(&[], &["changed: crl-001-a"]),
            &[],
        ),
        (
            "[\"accept-to-reject: crl-001-a\"]",
            &[],
            one("accept-to-reject: crl-001-a"),
            &[],
        ),
        // An added or a removed case, or one that ran on one side.
        (
            "[\"only one side ran: crl-001-a\"]",
            &[],
            one("only one side ran: crl-001-a"),
            &[],
        ),
        ("[\"changed: revoked\"]", &[], one("changed: revoked"), &[]),
        ("[\"changed: crl-001-a, crl-001-b\"]", &[], two.clone(), &[]),
        (
            "[\"changed: crl-001-a\", \"changed: crl-001-b\"]",
            &[],
            two.clone(),
            &[],
        ),
        // Missing, in either pass, and by each kind.
        (
            "none",
            &[],
            one("changed: crl-001-a"),
            &["no item `changed: crl-001-a`"],
        ),
        (
            "none",
            &[],
            report_of(&[], &["changed: crl-001-a"]),
            &["no item `changed: crl-001-a`"],
        ),
        (
            "none",
            &[],
            one("accept-to-reject: crl-001-a"),
            &["no item `accept-to-reject: crl-001-a`"],
        ),
        (
            "none",
            &[],
            one("only one side ran: crl-001-a"),
            &["no item `only one side ran: crl-001-a`"],
        ),
        (
            "none",
            YES,
            first.clone(),
            &["no item `REJECT-TO-ACCEPT: crl-001-a`"],
        ),
        (
            "[\"changed: crl-001-a\"]",
            &[],
            two.clone(),
            &["no item `changed: crl-001-b`"],
        ),
        // Extra.
        (
            "[\"changed: crl-001-a\"]",
            &[],
            none.clone(),
            &["has `changed: crl-001-a`, which the report has not"],
        ),
        (
            NAMED,
            &[],
            none.clone(),
            &["has `REJECT-TO-ACCEPT: crl-001-a`, which"],
        ),
        (
            "[\"changed: crl-001-a, crl-001-c\"]",
            &[],
            one("changed: crl-001-a"),
            &["has `changed: crl-001-c`"],
        ),
        // The wrong kind, and both kinds of a case the passes differ on.
        (
            "[\"accept-to-reject: crl-001-a\"]",
            &[],
            one("changed: crl-001-a"),
            &[
                "no item `changed: crl-001-a`",
                "has `accept-to-reject: crl-001-a`",
            ],
        ),
        (
            "[\"changed: crl-001-a\"]",
            YES,
            first.clone(),
            &[
                "no item `REJECT-TO-ACCEPT: crl-001-a`",
                "has `changed: crl-001-a`",
            ],
        ),
        (
            "[\"changed: crl-001-a\"]",
            YES,
            crossed.clone(),
            &["no item `REJECT-TO-ACCEPT: crl-001-a`"],
        ),
        (
            "[\"changed: crl-001-a\", \"REJECT-TO-ACCEPT: crl-001-a\"]",
            YES,
            crossed,
            &[],
        ),
        // A name that starts another.
        (
            "[\"changed: crl-001-a\"]",
            &[],
            one("changed: crl-001-ab"),
            &["no item `changed: crl-001-ab`", "has `changed: crl-001-a`"],
        ),
        (
            "[\"changed: crl-001-ab\"]",
            &[],
            one("changed: crl-001-a"),
            &["no item `changed: crl-001-a`", "has `changed: crl-001-ab`"],
        ),
        // A family: its own cases, one at least, and no wider than an entry.
        ("[\"changed: crl-001-*\"]", &[], two.clone(), &[]),
        (
            "[\"changed: crl-001-a-*\"]",
            &[],
            one("changed: crl-001-a-b"),
            &[],
        ),
        (
            "[\"changed: crl-002-*\"]",
            &[],
            one("changed: crl-001-a"),
            &["no item `changed: crl-001-a`", "has `changed: crl-002-*`"],
        ),
        (
            "[\"changed: crl-001-*, crl-002-*\"]",
            &[],
            two.clone(),
            &["has `changed: crl-002-*`"],
        ),
        ("[\"changed: crl-*\"]", &[], two.clone(), &[ITEM]),
        ("[\"changed: crl-0*\"]", &[], two.clone(), &[ITEM]),
        ("[\"changed: *\"]", &[], two, &[ITEM]),
        // One hides no newly accepted case.
        (
            "[\"changed: crl-001-*\"]",
            YES,
            report_of(&["changed: crl-001-b", A], &[]),
            &["no item `REJECT-TO-ACCEPT: crl-001-a`"],
        ),
        (
            "[\"REJECT-TO-ACCEPT: crl-001-*\"]",
            YES,
            first.clone(),
            &[ITEM],
        ),
        // A newly accepted case and the answers.
        (NAMED, YES, first.clone(), &[]),
        (NAMED, &[("yes", "[crl-001-*]")], first.clone(), &[]),
        (
            NAMED,
            &[("no", ""), ("yes", "[crl-001-a]")],
            first.clone(),
            &[],
        ),
        (
            NAMED,
            &[("yes", "[crl-001-a]"), ("not yet", "")],
            first.clone(),
            &[YET],
        ),
        (NAMED, &[], first.clone(), &[NOT_COVERED]),
        (
            NAMED,
            &[("not yet", "[crl-001-a]")],
            first.clone(),
            &[NOT_COVERED, YET],
        ),
        (
            NAMED,
            &[("not answered", "[crl-001-a]")],
            first.clone(),
            &[NOT_COVERED, UNANSWERED],
        ),
        (
            NAMED,
            &[("Not Answered", "[crl-001-a]")],
            first.clone(),
            &[NOT_COVERED, UNANSWERED],
        ),
        (
            NAMED,
            &[("\" NOT YET\"", "[crl-001-a]")],
            first.clone(),
            &[NOT_COVERED, YET],
        ),
        (NAMED, &[("yes", "")], first.clone(), &[NOT_COVERED]),
        // The owner's words are not searched, and an open item takes nothing
        // from an answered one before or after it.
        (
            NAMED,
            &[("yes, crl-001-a", "")],
            first.clone(),
            &[NOT_COVERED],
        ),
        (
            NAMED,
            &[("yes", ""), ("not yet", "[crl-001-a]")],
            first.clone(),
            &[NOT_COVERED, YET],
        ),
        (
            NAMED,
            &[("not yet", "[crl-001-a]"), ("yes", "")],
            first.clone(),
            &[NOT_COVERED, YET],
        ),
        // Another case's, one it starts, and one that starts it.
        (
            NAMED,
            &[("yes", "[crl-001-b]")],
            first.clone(),
            &[NOT_COVERED, "`covers` has `crl-001-b`"],
        ),
        (
            NAMED,
            &[("yes", "[crl-001-ab]")],
            first.clone(),
            &[NOT_COVERED, "`covers` has `crl-001-ab`"],
        ),
        (
            NAMED,
            &[("yes", "[crl-001]")],
            first.clone(),
            &[NOT_COVERED, "`covers` has `crl-001`"],
        ),
        (
            NAMED,
            &[("yes", "[crl-002-*]")],
            first.clone(),
            &[NOT_COVERED, "`covers` has `crl-002-*`"],
        ),
        // One of two is covered, both by one answer, both by two.
        (
            "[\"REJECT-TO-ACCEPT: crl-001-b, crl-001-a\"]",
            &[("yes", "[crl-001-b]")],
            both.clone(),
            &[NOT_COVERED],
        ),
        (
            "[\"REJECT-TO-ACCEPT: crl-001-a, crl-001-b\"]",
            &[("yes", "[crl-001-a, crl-001-b]")],
            both.clone(),
            &[],
        ),
        (
            "[\"REJECT-TO-ACCEPT: crl-001-a, crl-001-b\"]",
            &[("yes", "[crl-001-a]"), ("yes", "[crl-001-b]")],
            both,
            &[],
        ),
        // Nothing else is open, whatever moved.
        ("none", &[("not answered", "")], none.clone(), &[UNANSWERED]),
        // It covers more than was accepted, or what moved another way.
        (
            NAMED,
            &[("yes", "[crl-001-a, crl-002-*]")],
            first.clone(),
            &["`covers` has `crl-002-*`"],
        ),
        (
            "[\"changed: crl-001-a\"]",
            YES,
            one("changed: crl-001-a"),
            &["`covers` has `crl-001-a`"],
        ),
        // The session's own call covers one where the base ended with no
        // result, in both passes, and no other.
        (NAMED, &[], option.clone(), &[NOT_COVERED]),
        (NAMED, &[(DECIDED, "")], option.clone(), &[NOT_COVERED]),
        (NAMED, MINE, option.clone(), &[]),
        (NAMED, &[(DECIDED, "[crl-001-*]")], option.clone(), &[]),
        (NAMED, MINE, first.clone(), &[FILE]),
        (NAMED, MINE, from("exit 2 [a@b]"), &[FILE]),
        (NAMED, MINE, from("exit 12 []"), &[FILE]),
        (NAMED, MINE, from("not run"), &[FILE]),
        (NAMED, MINE, report_of(&[&no_result], &[A]), &[FILE]),
        (NAMED, MINE, report_of(&[A], &[&no_result]), &[FILE]),
        (
            NAMED,
            &[(DECIDED, "[crl-001-b]")],
            option.clone(),
            &[NOT_COVERED, "`covers` has `crl-001-b`"],
        ),
        (
            "[\"changed: crl-001-a\"]",
            MINE,
            one("changed: crl-001-a: exit 2 [] -> exit 1 [a@b]"),
            &["`covers` has `crl-001-a`"],
        ),
        // Beside the owner's: an answer is enough, an open one adds nothing.
        (NAMED, YES, option.clone(), &[]),
        (
            NAMED,
            &[("yes", "[crl-001-a]"), (DECIDED, "[crl-001-a]")],
            option.clone(),
            &[],
        ),
        (
            NAMED,
            &[("yes", "[crl-001-a]"), (DECIDED, "[crl-001-a]")],
            first.clone(),
            &[],
        ),
        (
            NAMED,
            &[("not answered", "[crl-001-a]"), (DECIDED, "[crl-001-a]")],
            option.clone(),
            &[UNANSWERED],
        ),
        (
            NAMED,
            &[("not answered", "[crl-001-a]"), (DECIDED, "[crl-001-a]")],
            first.clone(),
            &[FILE, UNANSWERED],
        ),
        (
            NAMED,
            &[("yes", ""), (DECIDED, "[crl-001-a]")],
            first.clone(),
            &[FILE],
        ),
        (NAMED, &[(DECIDED, "[crl-*]")], option, &[BARE]),
        // `covers` that is no list of names, or is too wide.
        (NAMED, &[("yes", "[crl-*]")], first.clone(), &[BARE]),
        (NAMED, &[("yes", "[\"*\"]")], first.clone(), &[BARE]),
        (NAMED, &[("yes", "[]")], first.clone(), &[BARE]),
        (NAMED, &[("yes", "crl-001-a")], first.clone(), &[BARE]),
        (NAMED, &[("yes", "[crl-001-a, 3]")], first.clone(), &[BARE]),
        (
            NAMED,
            &[("yes", "[crl-001-a crl-001-b]")],
            first.clone(),
            &[BARE],
        ),
        // A malformed field or key.
        ("foo", &[], none.clone(), &["`verdict_moves` is not a list"]),
        ("[]", &[], none.clone(), &["`verdict_moves` is empty"]),
        ("[none]", &[], none.clone(), &[ITEM]),
        ("[3]", &[], none.clone(), &["no nonblank text"]),
        ("[crl-001-a]", &[], none.clone(), &[ITEM]),
        ("[\"moved: crl-001-a\"]", &[], none.clone(), &[ITEM]),
        (
            "[changed: crl-001-a]",
            &[],
            one("changed: crl-001-a"),
            &["put it in double quotes"],
        ),
        (
            "none\nverdict_moves: none",
            &[],
            none.clone(),
            &["not valid YAML"],
        ),
        ("none\nmoves: none", &[], none.clone(), &["unknown field"]),
        (
            NAMED,
            &[("yes", "[crl-001-a]\n    covers: [crl-001-a]")],
            first.clone(),
            &["not valid YAML"],
        ),
        (
            NAMED,
            &[("yes", "[crl-001-a]\n    cover: [crl-001-a]")],
            first.clone(),
            &["an item that is not of"],
        ),
        // A report that is empty, cut short or not as it is written.
        ("none", &[], String::new(), &["the report has 0 passes"]),
        (
            "none",
            &[],
            none.split("== any").next().unwrap().to_owned(),
            &["the report has 1 passes"],
        ),
        (
            "none",
            &[],
            none.replace("0 verdict change(s)", "none"),
            &["counts None moves and lists 0"],
        ),
        (
            "none",
            &[],
            none.replacen("0 verdict", "x verdict", 1),
            &["counts None moves and lists 0"],
        ),
        (
            "none",
            &[],
            none.replace("(--signatures any)\n0 verdict change(s)", "(x): skipped"),
            &["counts None"],
        ),
        (
            "none",
            &[],
            one("moved: crl-001-a"),
            &["counts Some(1) moves and lists 0"],
        ),
        (
            NAMED,
            YES,
            first.replacen("1 verdict", "2 verdict", 1),
            &["counts Some(2) moves and lists 1"],
        ),
        // What one pass lacks the other does not make up for.
        (
            NAMED,
            YES,
            first
                .replacen("1 verdict", "0 verdict", 1)
                .replacen("any)\n0", "any)\n1", 1),
            &["counts Some(0)"],
        ),
    ];
    for (moves, answers, report, says) in rows {
        let (mut answered, mut decided) = (String::new(), String::new());
        for (answer, covers) in *answers {
            let covers = match *covers {
                "" => String::new(),
                covers => format!("    covers: {covers}\n"),
            };
            // The question names the case, and is not searched either.
            if *answer == DECIDED {
                decided += &format!("  - what: crl-001-a\n    why: x\n{covers}");
            } else {
                answered += &format!(
                    "  - date: 2026-12-24\n    question: crl-001-a\n    answer: {answer}\n{covers}"
                );
            }
        }
        let mut text = GOOD.replace("moves: none", &format!("moves: {moves}"));
        for (field, items) in [("answers", answered), ("asking", decided)] {
            if !items.is_empty() {
                text = text.replace(&format!("{field}: []\n"), &format!("{field}:\n{items}"));
            }
        }
        let found = moves_problems(&text, report, &["CRL".to_owned()]);
        let same = found.len() == says.len() && found.iter().zip(*says).all(|(a, b)| a.contains(b));
        assert!(same, "{says:?}\n{found:#?}\n{text}\n{report}");
    }
    assert!(moves_problems("", &none, &[])[0].contains("does not start"));
}

#[test]
fn a_description_over_a_limit_fails_and_says_what_to_cut() {
    let many = format!("\n  - {}", some_words(30)).repeat(40);
    let long = ROW.replace("Opus", &"x".repeat(60_000));
    each_fails(&[
        (
            GOOD.replace("One read, not two.", &some_words(41)),
            "41 words, over 40",
        ),
        // The parts of an item are counted together.
        (
            GOOD.replace("what: the read", &format!("what: {}", some_words(40))),
            "41 words, over 40",
        ),
        (
            GOOD.replace("| fixed |", &format!("| {} |", some_words(44))),
            "51 words, over 50",
        ),
        (
            GOOD.replace("not_checked: []", &format!("not_checked:{many}")),
            "over 1200: cut first how the work went",
        ),
        (
            GOOD.replace(ROW, &long),
            "65,536: cut first how the work went",
        ),
    ]);
}

#[test]
fn a_ready_description_has_no_open_question_or_item() {
    let open = |text: &str| description(text, Some("CRL-T001"), false, &["CRL".to_owned()]).open;
    let shown = GOOD.replace("shown: a_test_in_the_tree", "shown: not yet");
    assert_eq!(open(&shown), ["`done_when` has `shown: not yet`"]);
    assert_eq!(
        open(&answered("not answered")),
        ["`owner_answers` has `answer: not answered`"]
    );
    assert_eq!(open(&answered("yes")), Vec::<String>::new());
    // In any case.
    assert_eq!(open(&shown.replace("not yet", "Not yet")).len(), 1);
    assert_eq!(open(&answered("NOT answered")).len(), 1);
    // Either word is open in either field.
    assert_eq!(open(&answered("not yet")).len(), 1);
    assert_eq!(open(&answered("\" not answered\"")).len(), 1);
    assert_eq!(open(&shown.replace("not yet", "not answered")).len(), 1);
    // The words elsewhere say something else.
    let elsewhere = GOOD.replace("One read, not two.", "not yet two, not answered twice");
    assert_eq!(open(&elsewhere), Vec::<String>::new());
    let elsewhere = GOOD.replace("what: the read", "what: not yet read");
    assert_eq!(open(&elsewhere), Vec::<String>::new());
    let elsewhere = GOOD.replace("One read, not two.", "after merge one read");
    assert_eq!(problems_of(&elsewhere), Vec::<String>::new());
    // What only main can show is no open item, and names what shows it.
    let after = |shown: &str| {
        let shown = format!("shown: \"{shown}\"");
        GOOD.replace("shown: a_test_in_the_tree", &shown)
    };
    for by in ["BUILD-T055", "the fuzz run"] {
        let text = after(&format!("after merge, {by}"));
        assert_eq!(open(&text), Vec::<String>::new());
        assert_eq!(problems_of(&text), Vec::<String>::new());
    }
    each_fails(&[
        (after("after merge"), "not `after merge, <task ID"),
        (after("After merge"), "not `after merge, <task ID"),
        (
            after("after merge BUILD-T055"),
            "not `after merge, <task ID",
        ),
        (after("after merge,  "), "not `after merge, <task ID"),
    ]);
}

#[test]
fn a_claim_changes_nothing_and_names_its_task_alone() {
    let claim = |text: &str, claims| {
        description(text, Some("CRL-T001"), claims, &["CRL".to_owned()]).problems
    };
    let short = "```yaml\ntask: CRL-T001\n```\n\nhttps://claude.ai/code/session_1\n";
    assert_eq!(claim(short, true), Vec::<String>::new());
    assert_eq!(claim(GOOD, true), Vec::<String>::new());
    assert!(!claim(short, false).is_empty());
    let asked = "```yaml\ntask: CRL-T001\nowner_answers:\n  - date: 2026-12-24\n    \
                 question: being prepared\n    answer: not answered\n```\n";
    assert_eq!(claim(asked, true), Vec::<String>::new());
    assert!(!claim(asked, false).is_empty());
    assert!(!claim(&asked.replace("T001", "T002"), true).is_empty());
    assert!(!claim(&format!("{asked}Text.\n"), true).is_empty());
    assert!(!claim(&short.replace("T001", "T002"), true).is_empty());
    assert!(!claim(&format!("{short}Text.\n"), true).is_empty());
}

#[test]
fn a_task_document_has_the_form_or_is_listed() {
    let scopes = ["CRL".to_owned()];
    let good = "# CRL-T001 fix: A\n\nTask detail for **CRL-T001**.\n\n## Task form\n\n```yaml\n\
                goal: One read.\nfacts:\n  - fact: it reads twice\n    source: a_test\n    \
                reason: cost\nchange: [the read]\ndone_when: [it reads once]\nask: []\n\
                waits_for: [CRL-T002]\n```\n";
    let listed = BTreeMap::from([("old.md".to_owned(), 700)]);
    let check =
        |name: &str, text: &str| document_problems(name, "CRL-T001", text, &listed, &scopes);
    let full = format!("{good}{}", some_words(600 - words(good)));
    for (name, text) in [
        ("new.md", good),
        ("new.md", &full),
        ("old.md", &some_words(700)),
    ] {
        assert_eq!(check(name, text), Vec::<String>::new());
    }
    let without = good.replace("goal: One read.\n", "");
    for (name, text, says) in [
        (
            "old.md",
            some_words(701),
            "701 words, over 700: cut first history",
        ),
        ("new.md", format!("{full} more"), "601 words, over 600"),
        ("new.md", some_words(5), "has no \"## Task form\""),
        ("new.md", good.replace("```yaml", "text"), "does not start"),
        ("new.md", without.clone(), "has no `goal`"),
        (
            "new.md",
            good.replace("waits_for: [CRL-T002]\n", ""),
            "has no `waits_for`",
        ),
        // A listed document that has the form is held to it.
        ("old.md", without, "has no `goal`"),
        (
            "new.md",
            good.replace("[CRL-T002]", "[CRL-T001]"),
            "names the task itself",
        ),
        (
            "new.md",
            good.replace("[CRL-T002]", "\n  - CRL-T002"),
            "is not on one line",
        ),
        (
            "new.md",
            good.replace("[CRL-T002]", "[CRL-T002] # CRL-T003"),
            "is not on one line",
        ),
    ] {
        let found = check(name, &text);
        assert!(
            found.len() == 1 && found[0].contains(says),
            "{says}: {found:?}"
        );
    }
}

/// The block as `scripts/status.sh` reads it too: blanks may end the heading
/// and the fences, and nothing but blank lines stands between them.
#[test]
fn the_block_of_a_task_document_is_under_its_heading() {
    assert_eq!(form_block("# X\n"), None);
    assert_eq!(form_block("### Task form\n\n```yaml\na: 1\n```\n"), None);
    assert_eq!(
        form_block("## Task form \n\n```yaml \na: 1\n## b\n```  \nc: 2\n```\n"),
        Some(Ok("a: 1\n## b\n".to_owned()))
    );
    for broken in [
        "## Task form\n\ntext\n\n```yaml\na: 1\n```\n",
        "## Task form\n\n```text\na: 1\n```\n",
        "## Task form\n\n```yaml\na: 1\n",
    ] {
        assert!(form_block(broken).unwrap().is_err(), "{broken}");
    }
}

#[test]
fn a_date_is_one_of_the_calendar() {
    let last = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (month, last) in (1..).zip(last) {
        assert!(is_date(&format!("2026-{month:02}-{last}")), "{month}");
        assert!(
            !is_date(&format!("2026-{month:02}-{}", last + 1)),
            "{month}"
        );
    }
    assert!(is_date("2028-02-29") && is_date("2000-02-29"));
    for date in [
        "2100-02-29",
        "2028-02-30",
        "2026-13-01",
        "2026-00-10",
        "2026-12-00",
        "2026/12-22",
        "2026-12/22",
        "2026-12-2",
        "2026-12-222",
        "soon",
    ] {
        assert!(!is_date(date), "{date}");
    }
}
